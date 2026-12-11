"""Vulnerability Scanner (VAT) service integration."""
import ipaddress
import json
import logging
import os
import re
import requests
from typing import Dict, Any, List, Optional, Set
from dotenv import load_dotenv
from app.services.stix_validator import validate_stix_bundle
from app.services.stix_ingestion import extract_iocs_from_stix_bundle

# Load environment variables
load_dotenv()

# Configure logging
logger = logging.getLogger(__name__)

# Vulnerability Scanner (VAT) configuration
VULN_SCANNER_API_URL = os.getenv(
    "VULN_SCANNER_API_URL",
    os.getenv("VULN_API_URL", "https://vat.example.org"),
)
VULN_SCANNER_REPORT_PATH = os.getenv("VULN_SCANNER_REPORT_PATH", "/reports/last")
VULN_SCANNER_REPORTS_PATH = os.getenv("VULN_SCANNER_REPORTS_PATH", "/reports")
VULN_SCANNER_API_KEY = os.getenv("VULN_SCANNER_API_KEY", os.getenv("VULN_API_KEY", ""))
VULN_SCANNER_TIMEOUT = int(os.getenv("VULN_SCANNER_TIMEOUT", "60"))
# The asset listing gets its own, much shorter budget. /reports is a cheap
# pagination endpoint; when it is unhealthy it does not error, it simply never
# replies, so on the shared 60s timeout the proactive path stalls for a full
# minute and still returns nothing. Measured live: no response at 4s, 45s or 60s.
VAT_ASSETS_TIMEOUT = int(os.getenv("VAT_ASSETS_TIMEOUT", "8"))
VAT_ASSETS_PAGE_SIZE = int(os.getenv("VAT_ASSETS_PAGE_SIZE", "100"))
VULN_SCANNER_HEADERS_JSON = os.getenv("VULN_SCANNER_HEADERS_JSON", "")
VULN_SCANNER_VALIDATE_STIX = os.getenv("VULN_SCANNER_VALIDATE_STIX", "true").strip().lower() in {"1", "true", "yes", "on"}
# Comma-separated CIDRs for k8s pod-tier ephemeral IPs unlikely to appear in VAT scan records.
# 10.10.0.0/16 is intentionally excluded: VAT scans hosts in that range (e.g. 10.10.32.x).
VAT_K8S_POD_CIDRS = os.getenv("VAT_K8S_POD_CIDRS", "10.244.0.0/16,10.96.0.0/12")


def _build_headers() -> Dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if VULN_SCANNER_API_KEY:
        headers["Authorization"] = f"Bearer {VULN_SCANNER_API_KEY}"

    if VULN_SCANNER_HEADERS_JSON:
        try:
            extra_headers = json.loads(VULN_SCANNER_HEADERS_JSON)
            if isinstance(extra_headers, dict):
                for key, value in extra_headers.items():
                    if isinstance(key, str) and isinstance(value, str):
                        headers[key] = value
        except Exception as e:
            logger.warning(f"Ignoring invalid VULN_SCANNER_HEADERS_JSON: {e}")

    return headers


def _extract_alert_ip(alert: Dict[str, Any]) -> Optional[str]:
    ip_candidates = [
        alert.get("ip"),
        alert.get("src_ip"),
        alert.get("source_ip"),
        alert.get("destination_ip"),
        alert.get("dst_ip"),
        alert.get("asset_ip"),
    ]

    additional_context = alert.get("additional_context")
    if isinstance(additional_context, dict):
        ip_candidates.extend(
            [
                additional_context.get("ip"),
                additional_context.get("src_ip"),
                additional_context.get("asset_ip"),
            ]
        )

    context = alert.get("context")
    if isinstance(context, dict):
        ip_candidates.extend(
            [
                context.get("ip"),
                context.get("src_ip"),
                context.get("asset_ip"),
            ]
        )

    asset = alert.get("asset")
    if isinstance(asset, dict):
        ip_candidates.extend([asset.get("ip"), asset.get("address")])

    for candidate in ip_candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue

        value = candidate.strip()
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            logger.debug("Ignoring invalid VAT IP candidate: %s", value)

    return None


# ---------------------------------------------------------------------------
# Pod IP / stable host-key helpers
# ---------------------------------------------------------------------------

_VAT_POD_NETWORKS: Optional[List[ipaddress.IPv4Network]] = None  # lazy-parsed once


def _get_pod_cidr_networks() -> List[ipaddress.IPv4Network]:
    global _VAT_POD_NETWORKS
    if _VAT_POD_NETWORKS is None:
        nets: List[ipaddress.IPv4Network] = []
        for cidr in VAT_K8S_POD_CIDRS.split(","):
            cidr = cidr.strip()
            if cidr:
                try:
                    nets.append(ipaddress.ip_network(cidr, strict=False))  # type: ignore[arg-type]
                except ValueError:
                    logger.debug("Invalid VAT_K8S_POD_CIDRS entry: %s", cidr)
        _VAT_POD_NETWORKS = nets
    return _VAT_POD_NETWORKS


def _is_pod_cidr_ip(ip: str) -> Optional[str]:
    """Return the matching CIDR string if *ip* falls in a k8s pod network, else None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for net in _get_pod_cidr_networks():
        if addr in net:
            return str(net)
    return None



def _is_stix_bundle(payload: Dict[str, Any]) -> bool:
    return isinstance(payload, dict) and payload.get("type") == "bundle" and isinstance(payload.get("objects"), list)


def _iter_bundle_candidates(payload: Any):
    if _is_stix_bundle(payload):
        yield payload
        return

    if isinstance(payload, str):
        text = payload.strip()
        if not text:
            return
        try:
            parsed = json.loads(text)
        except Exception:
            return
        yield from _iter_bundle_candidates(parsed)
        return

    if isinstance(payload, list):
        for item in payload:
            yield from _iter_bundle_candidates(item)
        return

    if isinstance(payload, dict):
        for value in payload.values():
            yield from _iter_bundle_candidates(value)


def _extract_bundle_from_vat_response(response: requests.Response) -> Optional[Dict[str, Any]]:
    candidates: List[Any] = []

    try:
        candidates.append(response.json())
    except Exception:
        pass

    if response.text:
        candidates.append(response.text)

    for candidate in candidates:
        for bundle in _iter_bundle_candidates(candidate):
            return bundle

    return None


def _get_response_json(response: requests.Response) -> Optional[Any]:
    try:
        return response.json()
    except Exception:
        return None


def _get_response_text(response: requests.Response) -> str:
    text = getattr(response, "text", "")
    return text if isinstance(text, str) else ""


def _parse_vat_error_message(response: requests.Response) -> str:
    payload = _get_response_json(response)
    if isinstance(payload, dict):
        message = payload.get("message")
        if isinstance(message, str) and message.strip():
            return message.strip()
    text = _get_response_text(response).strip()
    if text:
        return text
    return f"VAT returned HTTP {response.status_code}"


def _is_empty_vat_placeholder(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False

    normalized_keys = set(payload.keys())
    if not normalized_keys.issubset({"type", "id", "objects"}):
        return False

    payload_type = str(payload.get("type") or "").strip()
    payload_id = str(payload.get("id") or "").strip()
    payload_objects = payload.get("objects")

    return not payload_type and not payload_id and payload_objects in (None, [], "")


def _build_report_endpoint() -> str:
    return _build_endpoint(VULN_SCANNER_REPORT_PATH)


def _build_reports_endpoint() -> str:
    return _build_endpoint(VULN_SCANNER_REPORTS_PATH)


def _build_endpoint(path: str) -> str:
    base_url = (VULN_SCANNER_API_URL or "").strip()
    report_path = (path or "").strip()

    if not base_url:
        return ""

    if not report_path:
        return base_url.rstrip("/")

    normalized_base = base_url.rstrip("/")
    normalized_path = report_path.lstrip("/")

    if normalized_base.lower().endswith(normalized_path.lower()):
        return normalized_base

    return f"{normalized_base}/{normalized_path}"


def _validate_vat_bundle(vuln_bundle: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not VULN_SCANNER_VALIDATE_STIX:
        return None

    validation = validate_stix_bundle(vuln_bundle, allow_custom=True)
    if validation.get("valid"):
        return None

    errors = validation.get("errors") or ["Unknown STIX validation error"]
    return {
        "error": "Invalid VAT STIX bundle",
        "message": "; ".join(str(error) for error in errors if error),
        "data": {
            "validation_errors": errors,
            "bundle_id": vuln_bundle.get("id"),
        },
    }


def _verify_vat_bundle_matches_asset_ip(vuln_bundle: Dict[str, Any], expected_ip: Optional[str]) -> Optional[Dict[str, Any]]:
    if not expected_ip:
        return None

    extracted = extract_iocs_from_stix_bundle(vuln_bundle)
    observed_ips = extracted.get("ips", []) if isinstance(extracted, dict) else []
    if expected_ip in observed_ips:
        return None

    return {
        "skipped": True,
        "reason": "VAT bundle does not match requested asset IP",
        "data": {
            "bundle_id": vuln_bundle.get("id"),
            "requested_ip": expected_ip,
            "observed_ips": observed_ips,
        },
    }


_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)

# NOTE: NVD/NIST enrichment was removed. NVD is not one of the use-case sources
# (UC2-SC1 / UC3-SC1 only involve OpenCTI, the VAT scanner, the GNN correlation
# engine and the SIEM). Vulnerability objects now carry only the data produced
# by those components — no out-of-scope CVSS/CWE/CPE back-fill from NIST.


def fetch_all_vat_assets() -> List[Dict[str, Any]]:
    """Return all x-asset objects from every VAT report in the /reports listing.

    Used by the proactive path (UC3-SC4) to discover deployed assets that match
    CPEs extracted from externally-supplied vulnerability SDOs.  Failures are
    swallowed — an empty list means the caller should note the gap.
    """
    endpoint = _build_reports_endpoint()
    if not endpoint:
        return []
    try:
        # Its OWN short timeout, not VULN_SCANNER_TIMEOUT. Live probing found that
        # /reports accepts the connection and never replies: no response at 4s, 45s
        # or 60s. On the shared timeout this call therefore stalls the proactive
        # path for the full 60s and returns [] every single time. An asset listing
        # is a cheap lookup; if it has not answered in a few seconds it is down.
        #
        # Paginated per the service's own published spec (/swagger/doc.json), which
        # documents page/per_page on /reports. The previous unpaginated GET asked
        # for every report at once.
        r = requests.get(
            endpoint,
            headers=_build_headers(),
            params={"page": 1, "per_page": VAT_ASSETS_PAGE_SIZE},
            timeout=VAT_ASSETS_TIMEOUT,
        )
        if r.status_code != 200:
            logger.debug("VAT /reports returned HTTP %s for all-assets fetch", r.status_code)
            return []
        payload = _get_response_json(r)
        if payload is None:
            return []
        records = payload.get("reports") if isinstance(payload, dict) else payload
        if not isinstance(records, list):
            records = [payload]
        assets: List[Dict[str, Any]] = []
        for record in records:
            for bundle in _iter_bundle_candidates(record):
                for obj in (bundle.get("objects") or []):
                    if isinstance(obj, dict) and obj.get("type") == "x-asset":
                        assets.append(obj)
        return assets
    except Exception as exc:
        logger.debug("VAT fetch_all_vat_assets failed: %s", exc)
        return []


def group_vulnerabilities_by_product_family(bundle: Dict[str, Any]) -> Dict[str, List[str]]:
    """Group CVEs by their software product family using x_doa_product_family labels.

    Returns a dict mapping product_family -> list of CVE names.
    """
    groups: Dict[str, List[str]] = {}
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return groups

    for obj in (bundle.get("objects") or []):
        if not isinstance(obj, dict) or obj.get("type") != "vulnerability":
            continue
        family = obj.get("x_doa_product_family")
        cve_name = str(obj.get("name") or "").strip().upper()
        if family and cve_name:
            groups.setdefault(family, [])
            if cve_name not in groups[family]:
                groups[family].append(cve_name)

    if groups:
        logger.info("Grouped vulnerabilities into %d product families", len(groups))
    return groups


def deduplicate_bundle_vulnerabilities(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Remove duplicate vulnerability objects from a VAT STIX bundle.

    Deduplicates by CVE name (case-insensitive). Keeps the first occurrence
    of each CVE and all non-vulnerability objects unchanged.
    """
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return bundle

    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return bundle

    seen_cves: Set[str] = set()
    deduped: List[Dict[str, Any]] = []
    removed = 0

    for obj in objects:
        if not isinstance(obj, dict):
            deduped.append(obj)
            continue

        if obj.get("type") != "vulnerability":
            deduped.append(obj)
            continue

        cve_name = str(obj.get("name") or "").strip().upper()
        if not cve_name:
            deduped.append(obj)
            continue

        if cve_name in seen_cves:
            removed += 1
            continue

        seen_cves.add(cve_name)
        deduped.append(obj)

    if removed:
        logger.info("Deduplicated %d duplicate vulnerability objects from VAT bundle", removed)

    result = dict(bundle)
    result["objects"] = deduped
    return result


def derive_potential_vulnerabilities(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Derive potential related vulnerabilities from confirmed CVEs in the bundle.

    For each confirmed vulnerability, identifies other CVEs referenced in its
    description or external_references that are not already present in the
    bundle, and creates new 'potential' vulnerability objects for them.
    """
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return bundle

    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return bundle

    existing_cves: Set[str] = set()
    vuln_objects: List[Dict[str, Any]] = []

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "vulnerability":
            cve_name = str(obj.get("name") or "").strip().upper()
            if cve_name:
                existing_cves.add(cve_name)
            vuln_objects.append(obj)

    if not vuln_objects:
        return bundle

    # Scan descriptions and external_references for referenced CVEs not yet in the bundle
    potential_cves: Dict[str, str] = {}  # cve_id -> source_cve that referenced it
    for obj in vuln_objects:
        source_cve = str(obj.get("name") or "").strip().upper()
        description = str(obj.get("description") or "")
        for match in _CVE_RE.findall(description):
            normalized = match.upper()
            if normalized not in existing_cves and normalized not in potential_cves:
                potential_cves[normalized] = source_cve

        for ref in (obj.get("external_references") or []):
            if not isinstance(ref, dict):
                continue
            for field in ("external_id", "description", "url"):
                text = str(ref.get(field) or "")
                for match in _CVE_RE.findall(text):
                    normalized = match.upper()
                    if normalized not in existing_cves and normalized not in potential_cves:
                        potential_cves[normalized] = source_cve

    if not potential_cves:
        logger.debug("No potential vulnerabilities derived from VAT bundle")
        return bundle

    from datetime import datetime, timezone
    import uuid as _uuid
    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    # Deterministic namespace for DOA-derived vulnerability IDs (fixed UUID5 seed).
    _VULN_NS = _uuid.UUID("00000000-0000-5000-8000-000000000000")

    new_objects = list(objects)
    for cve_id, source_cve in potential_cves.items():
        stix_id = f"vulnerability--{_uuid.uuid5(_VULN_NS, cve_id.upper())}"
        potential_vuln = {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": stix_id,
            "created": timestamp,
            "modified": timestamp,
            "name": cve_id,
            "description": f"Potential related vulnerability derived from {source_cve} in VAT report.",
            "labels": ["potential", "vat-derived"],
            "external_references": [
                {
                    "source_name": "cve",
                    "external_id": cve_id,
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                }
            ],
        }
        new_objects.append(potential_vuln)

    logger.info(
        "Derived %d potential vulnerability objects from %d confirmed CVEs in VAT bundle",
        len(potential_cves),
        len(vuln_objects),
    )

    result = dict(bundle)
    result["objects"] = new_objects
    return result


def enrich_vat_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Deduplicate vulnerabilities in *bundle* (VAT data only).

    Only real VAT vulnerability objects are kept — no synthetic derivation and
    no out-of-scope NVD/NIST back-fill.
    """
    return deduplicate_bundle_vulnerabilities(bundle)


def query_vuln_scanner(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Query VAT for the latest STIX report bundle by alert IP.

    Args:
        alert: Alert object containing an IP field

    Returns:
        STIX bundle on success, or structured error payload
    """
    try:
        logger.info(f"Querying VAT for alert: {alert.get('id', 'unknown ID')}")

        if not VULN_SCANNER_API_URL:
            logger.warning("VAT API URL is not configured")
            return {
                "error": "Vulnerability scanner not configured",
                "message": "Vulnerability scanner API URL not provided",
                "data": {},
            }

        ip = _extract_alert_ip(alert)
        if not ip:
            return {
                "error": "Missing required IP",
                "message": "Could not resolve a valid asset IP from alert payload",
                "data": {},
            }

        endpoint = _build_report_endpoint()
        if not endpoint:
            logger.warning("VAT report endpoint could not be constructed")
            return {
                "error": "Vulnerability scanner not configured",
                "message": "Vulnerability scanner report endpoint is empty",
                "data": {},
            }

        # VAT spec (VulnerabilityAssessment_DOA_OpenApi_new.yaml) defines
        # GET /reports/last with a JSON request body carrying the asset IP.
        response = requests.request(
            "GET",
            endpoint,
            json={"ip": ip},
            headers=_build_headers(),
            timeout=VULN_SCANNER_TIMEOUT,
        )

        if response.status_code == 200:
            vuln_bundle = _extract_bundle_from_vat_response(response)
            if not vuln_bundle:
                raw_payload = _get_response_json(response)
                if raw_payload is None:
                    raw_payload = _get_response_text(response)
                if _is_empty_vat_placeholder(raw_payload):
                    pod_cidr = _is_pod_cidr_ip(ip)
                    if pod_cidr:
                        logger.warning(
                            "Asset IP %s is a pod-tier ephemeral IP (CIDR %s) — "
                            "VAT scan coverage is unlikely for ephemeral pod IPs", ip, pod_cidr
                        )
                    logger.info("VAT returned empty placeholder for IP %s — no scan data available", ip)
                    return {
                        "skipped": True,
                        "reason": "VAT returned no latest report for the requested asset",
                        "x_doa_vat_pod_ip": bool(pod_cidr),
                        "x_doa_vat_pod_cidr": pod_cidr,
                        "data": raw_payload,
                    }
                else:
                    logger.error("VAT response is not a valid STIX bundle")
                    return {
                        "error": "Invalid VAT response format",
                        "message": "Response is not a STIX 2.1 bundle",
                        "data": raw_payload,
                    }

            validation_error = _validate_vat_bundle(vuln_bundle)
            if validation_error:
                logger.error("VAT bundle failed STIX validation for IP %s: %s", ip, validation_error.get("message"))
                return validation_error

            bundle_match_error = _verify_vat_bundle_matches_asset_ip(vuln_bundle, ip)
            if bundle_match_error:
                logger.warning(
                    "Skipping VAT bundle for IP %s because extracted observable IPs %s do not match",
                    ip,
                    bundle_match_error.get("data", {}).get("observed_ips", []),
                )
                return bundle_match_error

            logger.info(
                f"Successfully retrieved VAT STIX bundle for IP {ip} with {len(vuln_bundle.get('objects', []))} objects"
            )
            return vuln_bundle

        error_message = _parse_vat_error_message(response)
        logger.warning("VAT returned HTTP %s for IP %s: %s", response.status_code, ip, error_message)
        return {
            "error": f"Vulnerability scanner HTTP error: {response.status_code}",
            "message": error_message,
            "data": {"http_status": response.status_code},
        }
            
    except requests.RequestException as e:
        logger.error(f"Error communicating with VAT: {str(e)}")
        return {
            "error": "Vulnerability scanner communication failed",
            "message": f"Communication error: {str(e)}",
            "data": {},
        }
    except Exception as e:
        logger.error(f"Unexpected error querying VAT: {str(e)}")
        return {
            "error": "Vulnerability scanner query failed",
            "message": f"Unexpected error: {str(e)}",
            "data": {},
        }

