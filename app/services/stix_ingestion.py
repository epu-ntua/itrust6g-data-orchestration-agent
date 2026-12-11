"""
Service: STIX bundle ingestion & enrichment

In-memory helpers, no network calls:

1. extract_iocs_from_stix_bundle: IOCs (ips, domains, hashes, cves, malware
   names) of a STIX 2.1 bundle.
2. extract_vulnerability_records_from_stix_bundle: normalized vulnerability
   records of a bundle.
3. enrich_alert_with_stix_bundles: loads bundle files named by the request
   fields ``opencti_bundle_path`` and ``gnn_bundle_path``, merges and
   de-duplicates their IOCs with source attribution, and returns
   ``(enriched_alert, enrichment_stats)``. It adds a top-level key
   ``static_stix_enrichment`` to the alert::

       {
         "sources": {"opencti": {...}, "gnn": {...}},
         "merged": {"ips": [...], "domains": [...], "hashes": [...], "cves": [...], "malware": [...]}
       }

   The merged IOC lists keep the order of first appearance.
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any, List, Tuple, Optional


def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _coerce_float(value: Any) -> Optional[float]:
    try:
        if value in (None, ""):
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _severity_from_score(score: Optional[float]) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _extract_cvss_score(obj: Dict[str, Any]) -> Optional[float]:
    for key in ("x_doa_cvss_score", "cvss_score", "cvss", "cvss_v3", "base_score", "x_cvss_score", "x_opencti_base_score"):
        score = _coerce_float(obj.get(key))
        if score is not None:
            return score

    # VAT extension format: extensions.x-metrics.cvss-base-score
    x_metrics = (obj.get("extensions") or {}).get("x-metrics") if isinstance(obj.get("extensions"), dict) else None
    if isinstance(x_metrics, dict):
        for key in ("cvss-base-score", "cvss_base_score", "base_score", "score"):
            score = _coerce_float(x_metrics.get(key))
            if score is not None:
                return score

    for ref in obj.get("external_references", []) or []:
        if not isinstance(ref, dict):
            continue
        for key in ("cvss_score", "cvss", "cvss_v3", "base_score", "score"):
            score = _coerce_float(ref.get(key))
            if score is not None:
                return score

    return None


def _infer_vulnerability_severity(obj: Dict[str, Any], cvss_score: Optional[float]) -> str:
    direct = str(obj.get("severity") or "").strip().lower()
    if direct in {"critical", "high", "medium", "low"}:
        return direct

    # Check DOA NVD enrichment severity
    doa_severity = str(obj.get("x_doa_cvss_severity") or "").strip().lower()
    if doa_severity in {"critical", "high", "medium", "low"}:
        return doa_severity

    # VAT extension format: extensions.x-metrics.severity
    x_metrics = (obj.get("extensions") or {}).get("x-metrics") if isinstance(obj.get("extensions"), dict) else None
    if isinstance(x_metrics, dict):
        vat_sev = str(x_metrics.get("severity") or "").strip().lower()
        if vat_sev in {"critical", "high", "medium", "low"}:
            return vat_sev

    for label in obj.get("labels", []) or []:
        normalized = str(label or "").strip().lower()
        if normalized in {"critical", "high", "medium", "low"}:
            return normalized

    return _severity_from_score(cvss_score)


def _extract_cve_ids_from_object(obj: Dict[str, Any]) -> List[str]:
    import re

    cve_regex = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
    cve_ids: List[str] = []

    for value in [obj.get("name"), obj.get("description")]:
        if isinstance(value, str):
            cve_ids.extend(match.upper() for match in cve_regex.findall(value))

    for ref in obj.get("external_references", []) or []:
        if not isinstance(ref, dict):
            continue
        for value in [ref.get("external_id"), ref.get("description"), ref.get("url")]:
            if isinstance(value, str):
                cve_ids.extend(match.upper() for match in cve_regex.findall(value))

    return _unique_preserve_order(cve_ids)


def extract_vulnerability_records_from_stix_bundle(
    bundle: Dict[str, Any],
    source_name: str = "bundle",
    asset_ip: Optional[str] = None,
    extracted_at: Optional[str] = None,
) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    if not isinstance(bundle, dict):
        return records

    collected_at = extracted_at or _now_utc_iso()
    bundle_id = bundle.get("id")

    for obj in bundle.get("objects", []) or []:
        if not isinstance(obj, dict) or obj.get("type") != "vulnerability":
            continue

        cve_ids = _extract_cve_ids_from_object(obj)
        if not cve_ids:
            continue

        cvss_score = _extract_cvss_score(obj)
        severity = _infer_vulnerability_severity(obj, cvss_score)
        severity_metadata = {
            "cvss_score": cvss_score,
            "confidence": obj.get("confidence"),
            "x_opencti_score": obj.get("x_opencti_score"),
            "labels": [str(label) for label in (obj.get("labels") or []) if label],
        }

        timestamps = {
            "first_seen": collected_at,
            "last_seen": collected_at,
            "source_created": obj.get("created"),
            "source_modified": obj.get("modified"),
            "collected_at": collected_at,
        }

        evidence = {
            "stix_object_id": obj.get("id"),
            "bundle_id": bundle_id,
            "external_references": [
                {
                    "source_name": ref.get("source_name"),
                    "external_id": ref.get("external_id"),
                    "url": ref.get("url"),
                }
                for ref in (obj.get("external_references") or [])
                if isinstance(ref, dict)
            ],
        }

        for cve_id in cve_ids:
            records.append(
                {
                    "record_id": f"{asset_ip or 'unknown'}::{cve_id}",
                    "cve_id": cve_id,
                    "asset_ip": asset_ip,
                    "source": source_name,
                    "sources": [source_name],
                    "severity": severity,
                    "severity_metadata": severity_metadata,
                    "timestamps": timestamps,
                    "evidence": {
                        source_name: evidence,
                    },
                }
            )

    return records


def _safe_load_bundle(path_str: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Attempt to load a STIX bundle from path. Returns (bundle, stats)."""
    if not path_str:
        return {}, {"path": path_str, "loaded": False, "reason": "empty path"}
    path = Path(path_str)
    if not path.exists():
        return {}, {"path": path_str, "loaded": False, "reason": "file not found"}
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        # Basic bundle validation check
        if data.get("type") != "bundle":
            return {}, {"path": path_str, "loaded": False, "reason": "not a bundle"}
        return data, {"path": path_str, "loaded": True, "object_count": len(data.get("objects", []))}
    except Exception as e:  # noqa: BLE001
        return {}, {"path": path_str, "loaded": False, "reason": str(e)}


def _unique_preserve_order(values: List[str]) -> List[str]:
    seen = set()
    ordered = []
    for v in values:
        if v and v not in seen:
            seen.add(v)
            ordered.append(v)
    return ordered


def _extract_with_source(bundle: Dict[str, Any], source_name: str) -> Dict[str, Any]:
    """Extract IOCs directly from a STIX bundle (no external dependency)."""
    if not bundle:
        return {
            "source": source_name,
            "ips": [],
            "domains": [],
            "hashes": [],
            "cves": [],
            "malware": [],
            "extraction_success": False,
        }
    objects = bundle.get("objects") or []
    ips: List[str] = []
    domains: List[str] = []
    hashes: List[str] = []
    cves: List[str] = []
    malware: List[str] = []
    command_lines: List[str] = []
    usernames: List[str] = []

    import re
    ip_regex = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    domain_regex = re.compile(r"\b[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
    sha256_regex = re.compile(r"\b[a-fA-F0-9]{64}\b")
    sha1_regex = re.compile(r"\b[a-fA-F0-9]{40}\b")
    md5_regex = re.compile(r"\b[a-fA-F0-9]{32}\b")
    cve_regex = re.compile(r"CVE-\d{4}-\d{4,7}")

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        otype = obj.get("type")
        if otype == "ipv4-addr":
            val = obj.get("value")
            if val:
                ips.append(val)
        elif otype == "x-asset":
            for key in ("ip", "address", "asset_ip", "src_ip", "dst_ip"):
                val = obj.get(key)
                if isinstance(val, str) and val:
                    ips.append(val)
            for key in ("hostname", "domain", "fqdn"):
                val = obj.get(key)
                if isinstance(val, str) and val:
                    domains.append(val)
        elif otype == "domain-name":
            val = obj.get("value")
            if val:
                domains.append(val)
        elif otype == "file":
            hashes_dict = obj.get("hashes") if isinstance(obj.get("hashes"), dict) else {}
            for hv in [hashes_dict.get("SHA-256"), hashes_dict.get("SHA-1"), hashes_dict.get("MD5")]:
                if hv:
                    hashes.append(hv)
        elif otype == "malware":
            name = obj.get("name")
            if name:
                malware.append(name)
        elif otype == "vulnerability":
            name = obj.get("name")
            if name and cve_regex.search(name):
                cves.append(name)
            for ref in obj.get("external_references", []) or []:
                if not isinstance(ref, dict):
                    continue
                ref_id = ref.get("external_id") or ""
                if ref_id and cve_regex.search(ref_id):
                    cves.append(ref_id)
        elif otype == "process":
            cmd = obj.get("command_line")
            if isinstance(cmd, str) and cmd:
                command_lines.append(cmd)
        elif otype == "user-account":
            # `account_login` is the actual login name ("admin") and is what SIEM
            # rows key on; `user_id` is the numeric uid ("1"), which matches nothing
            # and used to be the ONLY value looked up. Prefer the login, then the
            # display name, and keep user_id only when it is non-numeric (some
            # sources put the login there) — a bare uid is never a useful lookup.
            for value in (
                obj.get("account_login"),
                obj.get("display_name"),
                obj.get("user_id"),
            ):
                if not isinstance(value, str):
                    continue
                value = value.strip()
                if not value or value in usernames:
                    continue
                if value.isdigit():
                    continue  # numeric uid, not a username
                usernames.append(value)
        elif otype == "indicator":
            pattern = obj.get("pattern", "")
            pattern_type = obj.get("pattern_type", "")
            if pattern and pattern_type != "sigma":
                # Only apply regex IOC extraction for STIX/SNORT patterns,
                # not sigma rules (whose field names like source.ip are false positives).
                ips.extend(ip_regex.findall(pattern))
                domains.extend(domain_regex.findall(pattern))
                hashes.extend(sha256_regex.findall(pattern))
                hashes.extend(sha1_regex.findall(pattern))
                hashes.extend(md5_regex.findall(pattern))
                cves.extend(cve_regex.findall(pattern))

        # Generic scan of description fields
        for text_field in [obj.get("name"), obj.get("description"), obj.get("x_opencti_observable_value")]:
            if isinstance(text_field, str):
                ips.extend(ip_regex.findall(text_field))
                domains.extend(domain_regex.findall(text_field))
                hashes.extend(sha256_regex.findall(text_field))
                hashes.extend(sha1_regex.findall(text_field))
                hashes.extend(md5_regex.findall(text_field))
                cves.extend(cve_regex.findall(text_field))

    extracted = {
        "source": source_name,
        "ips": _unique_preserve_order(ips),
        "domains": _unique_preserve_order(domains),
        "hashes": _unique_preserve_order(hashes),
        "cves": _unique_preserve_order(cves),
        "malware": _unique_preserve_order(malware),
        "command_lines": _unique_preserve_order(command_lines),
        "usernames": _unique_preserve_order(usernames),
        "extraction_success": True,
    }
    return extracted


def extract_iocs_from_stix_bundle(bundle: Dict[str, Any]) -> Dict[str, List[str]]:
    """Extract SIEM-friendly IOC lists from an in-memory STIX 2.1 bundle.

    Returns a dict with keys: ips, domains, hashes, cves, malware.
    """
    extracted = _extract_with_source(bundle, source_name="bundle")
    return {
        "ips": extracted.get("ips", []),
        "domains": extracted.get("domains", []),
        "hashes": extracted.get("hashes", []),
        "cves": extracted.get("cves", []),
        "malware": extracted.get("malware", []),
        "command_lines": extracted.get("command_lines", []),
        "usernames": extracted.get("usernames", []),
    }


def enrich_alert_with_stix_bundles(alert: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Enrich alert by ingesting static STIX bundles referenced by file paths in alert.

    Expected alert keys (optional):
      opencti_bundle_path: str
      gnn_bundle_path: str
    """
    opencti_path = alert.get("opencti_bundle_path")
    gnn_path = alert.get("gnn_bundle_path")

    opencti_bundle, opencti_load_stats = _safe_load_bundle(opencti_path)
    gnn_bundle, gnn_load_stats = _safe_load_bundle(gnn_path)

    opencti_extracted = _extract_with_source(opencti_bundle, "opencti")
    gnn_extracted = _extract_with_source(gnn_bundle, "gnn")

    merged_ips = _unique_preserve_order(opencti_extracted["ips"] + gnn_extracted["ips"])
    merged_domains = _unique_preserve_order(opencti_extracted["domains"] + gnn_extracted["domains"])
    merged_hashes = _unique_preserve_order(opencti_extracted["hashes"] + gnn_extracted["hashes"])
    merged_cves = _unique_preserve_order(opencti_extracted["cves"] + gnn_extracted["cves"])
    merged_malware = _unique_preserve_order(opencti_extracted["malware"] + gnn_extracted["malware"])
    merged_command_lines = _unique_preserve_order(opencti_extracted.get("command_lines", []) + gnn_extracted.get("command_lines", []))
    merged_usernames = _unique_preserve_order(opencti_extracted.get("usernames", []) + gnn_extracted.get("usernames", []))

    enrichment_block = {
        "sources": {
            "opencti": {"load": opencti_load_stats, "iocs": opencti_extracted},
            "gnn": {"load": gnn_load_stats, "iocs": gnn_extracted},
        },
        "merged": {
            "ips": merged_ips,
            "domains": merged_domains,
            "hashes": merged_hashes,
            "cves": merged_cves,
            "malware": merged_malware,
            "command_lines": merged_command_lines,
            "usernames": merged_usernames,
        },
    }

    # Non-destructive: work on a shallow copy
    enriched_alert = dict(alert)
    enriched_alert["static_stix_enrichment"] = enrichment_block

    enrichment_stats = {
        "stage": "static_stix_ingestion",
        "opencti_loaded": opencti_load_stats.get("loaded", False),
        "gnn_loaded": gnn_load_stats.get("loaded", False),
        "opencti_objects": opencti_load_stats.get("object_count", 0),
        "gnn_objects": gnn_load_stats.get("object_count", 0),
        "merged_counts": {
            "ips": len(merged_ips),
            "domains": len(merged_domains),
            "hashes": len(merged_hashes),
            "cves": len(merged_cves),
            "malware": len(merged_malware),
        },
        "source_success": {
            "opencti": opencti_extracted["extraction_success"],
            "gnn": gnn_extracted["extraction_success"],
        },
    }

    return enriched_alert, enrichment_stats
