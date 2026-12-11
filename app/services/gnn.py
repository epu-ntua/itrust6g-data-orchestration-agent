"""Graph Neural Network (Correlation Engine) service integration."""

import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

try:
    from app.services.rabbitmq import publish_message, receive_matching, drain_queue as _rmq_drain_queue
    GNN_RABBITMQ_AVAILABLE = True
except Exception as exc:  # noqa: BLE001
    GNN_RABBITMQ_AVAILABLE = False
    _tmp_logger = logging.getLogger(__name__)
    _tmp_logger.warning("RabbitMQ helpers unavailable for GNN transport: %s", exc)

    def publish_message(*args, **kwargs):  # type: ignore[no-redef]
        raise RuntimeError("RabbitMQ transport is unavailable")

    def receive_matching(*args, **kwargs):  # type: ignore[no-redef]
        raise RuntimeError("RabbitMQ transport is unavailable")

    def _rmq_drain_queue(*args, **kwargs) -> int:  # type: ignore[no-redef]
        return 0

# NOTE (dual-queue refactor): the in-process / Redis ``gnn_bridge`` was removed.
# ``doa_gnn`` is no longer permanently consumed by a startup thread.  Instead the
# workflow consumes it ON-DEMAND during the GNN wait window via
# ``receive_matching`` (see ``_poll_rabbitmq_gnn_queue``).  Only ``siem_doa`` is
# permanently consumed (it triggers the workflow).  This keeps the two queues
# cleanly separated: ``siem_doa`` = inbound trigger, ``doa_gnn`` = mid-workflow
# GNN result delivery.

try:
    from app.services.rabbitmq import get_queue_status as _rmq_get_queue_status
except Exception:  # noqa: BLE001
    _rmq_get_queue_status = None  # type: ignore[assignment]

try:
    from app.services.opencti import publish_stix_bundle_to_opencti
    GNN_OPENCTI_AVAILABLE = True
except Exception as exc:  # noqa: BLE001
    GNN_OPENCTI_AVAILABLE = False
    _tmp_logger2 = logging.getLogger(__name__)
    _tmp_logger2.warning("OpenCTI helpers unavailable for GNN opencti transport: %s", exc)

    def publish_stix_bundle_to_opencti(*args, **kwargs):  # type: ignore[no-redef]
        return {"success": False, "error": "OpenCTI service unavailable"}

# Configure logging
logger = logging.getLogger(__name__)

# GNN (Correlation Engine) configuration
GNN_API_URL = os.getenv("GNN_API_URL", "http://correlation-engine:5000")
GNN_API_KEY = os.getenv("GNN_API_KEY", "")
GNN_TIMEOUT = int(os.getenv("GNN_TIMEOUT", "120"))  # 2 minutes for heavy ML processing
GNN_WEBHOOK_PATH = os.getenv("GNN_WEBHOOK_PATH", "/webhook")
GNN_TRIGGER_PATH = os.getenv("GNN_TRIGGER_PATH", "/trigger")
GNN_ENABLE_TRIGGER_FALLBACK = str(os.getenv("GNN_ENABLE_TRIGGER_FALLBACK", "false")).strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
GNN_LOGS_PATH = os.getenv("GNN_LOGS_PATH", "/logs")
GNN_RESULT_POLL_ATTEMPTS = max(1, int(os.getenv("GNN_RESULT_POLL_ATTEMPTS", "5")))
GNN_RESULT_POLL_INTERVAL_MS = max(0, int(os.getenv("GNN_RESULT_POLL_INTERVAL_MS", "1000")))
GNN_TRANSPORT = str(os.getenv("GNN_TRANSPORT", "http")).strip().lower() or "http"
GNN_RABBITMQ_QUEUE = os.getenv("RABBITMQ_GNN_QUEUE", "doa_gnn")
GNN_RABBITMQ_TIMEOUT = max(1, int(os.getenv("GNN_RABBITMQ_TIMEOUT", str(GNN_TIMEOUT))))
GNN_RABBITMQ_POLL_INTERVAL_MS = max(0, int(os.getenv("GNN_RABBITMQ_POLL_INTERVAL_MS", "500")))
# Runs share doa_gnn. On: a GNN reply that names a report is taken only by the run that sent that report
# (same name and published time: the engine's copy of the report has OpenCTI's id, not DOA's); doa_gnn is
# no longer emptied when a run starts; a reply no run can still be waiting for (its report published more than
# GNN_RABBITMQ_TIMEOUT + 300 s ago) is dropped; the others go back on the queue after every pass. A reply that
# names no report is taken as before (run 40, 2026-10-02). 2026-10-20, one run at a time: dos-rudy took the
# reply the engine made for dos after DOA's final push of dos. Off (the default): as before.
DOA_GNN_MATCH_OWN_REPORT = os.getenv("DOA_GNN_MATCH_OWN_REPORT", "false").strip().lower() in {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Strict real-data mode
# ---------------------------------------------------------------------------
# DOA never synthesizes GNN-like data.  When the correlation engine is
# unavailable, analyze_with_gnn() returns status="unavailable" with
# gnn_bundle=None and NO synthetic analysis.  The workflow continues with
# whatever real CTI was already gathered by DOA's direct OpenCTI / SIEM / VAT
# integrations.  (Static enriched-bundle / sample fallbacks were removed.)
#
#   GNN_ENABLE_TRIGGER_FALLBACK  HTTP /webhook → /trigger fallback chain
#                                (a real correlation-engine API call, not
#                                synthetic).  Default: false.
# ---------------------------------------------------------------------------


GNN_HEALTH_PATHS = [
    part.strip()
    for part in os.getenv("GNN_HEALTH_PATHS", "/health,/").split(",")
    if part.strip()
]


def analyze_with_gnn(alert: Dict[str, Any], stix_bundle: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Analyze alert using correlation-engine GNN service.
    
    The correlation-engine expects a report_id from OpenCTI. It will:
    1. Fetch the report data from OpenCTI
    2. Extract observables (IPs, domains, vulnerabilities, indicators)
    3. Run RGCN inference to predict relationships
    4. Generate STIX 2.1 bundle with predicted relationships
    
    Args:
        alert: Alert data to analyze (must contain report_id or opencti_report_id)
        
    Returns:
        GNN analysis results with predicted relationships and STIX bundle
    """
    try:
        # Extract report_id from alert
        report_id = alert.get("report_id") or alert.get("opencti_report_id")
        
        webhook_payload = stix_bundle if isinstance(stix_bundle, dict) and stix_bundle.get("type") == "bundle" else None

        if not report_id and not webhook_payload:
            logger.warning("No report_id or STIX bundle found in alert - GNN analysis cannot be executed")
            return _create_fallback_response(
                "GNN analysis requires report_id (trigger mode) or STIX bundle (webhook mode)",
                alert,
            )
        
        # Remove 'report--' prefix if present
        if isinstance(report_id, str) and report_id.startswith("report--"):
            report_id = report_id.replace("report--", "")
        
        started = time.time()
        headers = _get_headers()
        webhook_error = None
        required_fingerprints = _alert_observable_fingerprints(alert)

        if GNN_TRANSPORT == "opencti":
            if not webhook_payload:
                return _create_fallback_response(
                    "OpenCTI GNN transport requires a STIX bundle payload",
                    alert,
                )
            return _analyze_with_gnn_via_opencti(
                alert=alert,
                stix_bundle=webhook_payload,
                report_id=report_id,
                required_fingerprints=required_fingerprints,
                started=started,
            )

        if GNN_TRANSPORT == "rabbitmq":
            if not webhook_payload:
                return _create_fallback_response(
                    "RabbitMQ GNN transport requires a STIX bundle payload",
                    alert,
                )
            return _analyze_with_gnn_via_rabbitmq(
                alert=alert,
                stix_bundle=webhook_payload,
                report_id=report_id,
                headers=headers,
                required_fingerprints=required_fingerprints,
                started=started,
            )

        if webhook_payload:
            webhook_url = _build_url(GNN_WEBHOOK_PATH)
            ok, response_data, err = _post_json(webhook_url, webhook_payload, headers=headers, timeout=GNN_TIMEOUT)
            if ok:
                resolved_report_id = _resolve_report_id(report_id, response_data)
                gnn_bundle, bundle_source = _resolve_enriched_bundle(
                    response_data=response_data,
                    headers=headers,
                    report_id=resolved_report_id,
                    source_bundle=webhook_payload,
                    required_fingerprints=required_fingerprints,
                )
                elapsed_ms = int((time.time() - started) * 1000)
                return _build_success_response(
                    mode="webhook",
                    endpoint=webhook_url,
                    response_data=response_data,
                    report_id=resolved_report_id,
                    latency_ms=elapsed_ms,
                    gnn_bundle=gnn_bundle,
                    bundle_source=bundle_source,
                )
            webhook_error = err
            logger.warning("Correlation webhook call failed, attempting fallback if enabled: %s", err)

        if GNN_ENABLE_TRIGGER_FALLBACK and report_id:
            trigger_url = _build_url(GNN_TRIGGER_PATH)
            ok, response_data, err = _post_json(
                trigger_url,
                {"report_id": report_id},
                headers=headers,
                timeout=GNN_TIMEOUT,
            )
            if ok:
                resolved_report_id = _resolve_report_id(report_id, response_data)
                gnn_bundle, bundle_source = _resolve_enriched_bundle(
                    response_data=response_data,
                    headers=headers,
                    report_id=resolved_report_id,
                    source_bundle=webhook_payload,
                    required_fingerprints=required_fingerprints,
                )
                elapsed_ms = int((time.time() - started) * 1000)
                result = _build_success_response(
                    mode="trigger",
                    endpoint=trigger_url,
                    response_data=response_data,
                    report_id=resolved_report_id,
                    latency_ms=elapsed_ms,
                    gnn_bundle=gnn_bundle,
                    bundle_source=bundle_source,
                )
                if webhook_error:
                    result["fallback_from"] = "webhook"
                    result["fallback_reason"] = webhook_error
                return result

            error_msg = f"Trigger fallback failed: {err}"
            if webhook_error:
                error_msg = f"Webhook failed: {webhook_error}; {error_msg}"
            return _create_fallback_response(error_msg, alert)

        if webhook_error:
            return _create_fallback_response(webhook_error, alert)

        if not report_id:
            return _create_fallback_response(
                "No report_id available for trigger fallback and no STIX bundle provided for webhook",
                alert,
            )

        return _create_fallback_response("GNN integration not executed", alert)
            
    except requests.Timeout:
        error_msg = f"Correlation-engine timeout after {GNN_TIMEOUT} seconds"
        logger.error(error_msg)
        return _create_fallback_response(error_msg, alert)
        
    except requests.ConnectionError as e:
        error_msg = f"Failed to connect to correlation-engine at {GNN_API_URL}"
        logger.error(f"{error_msg}: {str(e)}")
        return _create_fallback_response(error_msg, alert)
        
    except Exception as e:
        error_msg = f"Unexpected error in GNN analysis: {str(e)}"
        logger.error(error_msg)
        return _create_fallback_response(error_msg, alert)

def query_gnn(query_params: Dict[str, Any]) -> Dict[str, Any]:
    """
    Query GNN service with specific parameters.
    
    Note: The correlation-engine currently only supports the /trigger endpoint
    which processes entire OpenCTI reports. This function provides a compatibility
    layer for future query capabilities.
    
    Args:
        query_params: Query parameters (must include report_id)
        
    Returns:
        GNN query results
    """
    try:
        logger.info(f"Querying GNN with parameters: {query_params}")
        
        # Extract report_id from query params
        report_id = query_params.get("report_id")
        
        if not report_id:
            return {
                "error": "Missing report_id",
                "message": "GNN queries require an OpenCTI report_id",
                "results": []
            }
        
        # Use analyze_with_gnn as the underlying implementation
        result = analyze_with_gnn({"report_id": report_id})
        
        return {
            "query_type": query_params.get("query_type", "standard"),
            "results": result,
            "total": 1
        }
            
    except Exception as e:
        logger.error(f"Error in GNN query: {str(e)}")
        return {
            "error": "GNN query failed",
            "message": str(e),
            "results": []
        }


def check_gnn_health() -> Dict[str, Any]:
    """
    Check if correlation-engine service is healthy and responsive.
    
    Returns:
        Health status dictionary
    """
    try:
        headers = _get_headers()
        for path in GNN_HEALTH_PATHS:
            url = _build_url(path)
            response = requests.get(url, timeout=5, headers=headers)
            if response.status_code == 200:
                payload = _safe_json(response)
                message = payload.get("message") if isinstance(payload, dict) else "GNN service is up"
                return {
                    "status": "healthy",
                    "available": True,
                    "message": message or "GNN service is up",
                    "endpoint": url,
                }

        return {
            "status": "unhealthy",
            "available": False,
            "message": f"GNN health endpoints returned non-200: {', '.join(GNN_HEALTH_PATHS)}",
            "endpoint": GNN_API_URL,
        }
            
    except requests.ConnectionError:
        return {
            "status": "unavailable",
            "available": False,
            "message": f"Cannot connect to GNN service at {GNN_API_URL}",
            "endpoint": GNN_API_URL
        }
    except Exception as e:
        return {
            "status": "error",
            "available": False,
            "message": f"Error checking GNN health: {str(e)}",
            "endpoint": GNN_API_URL
        }


def _get_headers() -> Dict[str, str]:
    """Get HTTP headers for GNN API requests."""
    headers = {
        "Content-Type": "application/json"
    }
    
    if GNN_API_KEY:
        headers["Authorization"] = f"Bearer {GNN_API_KEY}"
    
    return headers


def _build_url(path: str) -> str:
    clean_base = GNN_API_URL.rstrip("/")
    clean_path = path if path.startswith("/") else f"/{path}"
    return f"{clean_base}{clean_path}"


def _safe_json(response: requests.Response) -> Any:
    try:
        return response.json()
    except Exception:
        return {"raw": response.text}


def _post_json(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: int) -> Tuple[bool, Any, str]:
    try:
        response = requests.post(url, json=payload, timeout=timeout, headers=headers)
    except requests.Timeout:
        return False, None, f"Timeout after {timeout}s calling {url}"
    except requests.ConnectionError as exc:
        return False, None, f"Connection error calling {url}: {exc}"
    except Exception as exc:  # noqa: BLE001
        return False, None, f"Unexpected error calling {url}: {exc}"

    data = _safe_json(response)
    if response.status_code >= 200 and response.status_code < 300:
        return True, data, ""
    return False, data, f"HTTP {response.status_code} from {url}: {response.text}"


def _get_json(url: str, headers: Dict[str, str], timeout: int) -> Tuple[bool, Any, str]:
    try:
        response = requests.get(url, timeout=timeout, headers=headers)
    except requests.Timeout:
        return False, None, f"Timeout after {timeout}s calling {url}"
    except requests.ConnectionError as exc:
        return False, None, f"Connection error calling {url}: {exc}"
    except Exception as exc:  # noqa: BLE001
        return False, None, f"Unexpected error calling {url}: {exc}"

    data = _safe_json(response)
    if 200 <= response.status_code < 300:
        return True, data, ""
    return False, data, f"HTTP {response.status_code} from {url}: {response.text}"


def _resolve_report_id(report_id: Optional[str], response_data: Any) -> Optional[str]:
    if isinstance(response_data, dict):
        for key in ("report_id", "reportId", "id"):
            value = response_data.get(key)
            if isinstance(value, str) and value.strip():
                return value.replace("report--", "")
    return report_id


def _looks_like_bundle(candidate: Any) -> bool:
    return isinstance(candidate, dict) and candidate.get("type") == "bundle" and isinstance(candidate.get("objects"), list)


def _iter_bundle_candidates(payload: Any):
    if _looks_like_bundle(payload):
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


def _bundle_object_ids(bundle: Optional[Dict[str, Any]]) -> set[str]:
    if not _looks_like_bundle(bundle):
        return set()
    return {
        obj.get("id")
        for obj in bundle.get("objects", [])
        if isinstance(obj, dict) and isinstance(obj.get("id"), str)
    }


def _make_observable_fingerprint(obj_type: str, value: str) -> str:
    normalized_type = str(obj_type).strip().lower()
    normalized_value = str(value).strip()
    if normalized_type == "vulnerability":
        normalized_value = normalized_value.upper()
    else:
        normalized_value = normalized_value.lower()
    return f"{normalized_type}:{normalized_value}"


def _collect_observable_fingerprints(obj: Dict[str, Any]) -> set[str]:
    fingerprints: set[str] = set()
    obj_type = obj.get("type")

    if obj_type in {"ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr"}:
        value = obj.get("value")
        if isinstance(value, str) and value.strip():
            fingerprints.add(_make_observable_fingerprint(str(obj_type), value))
        return fingerprints

    if obj_type == "file":
        hashes = obj.get("hashes")
        if isinstance(hashes, dict):
            for algorithm, value in hashes.items():
                if isinstance(value, str) and value.strip():
                    fingerprints.add(f"file-hash:{str(algorithm).lower()}:{value.strip().lower()}")
        return fingerprints

    if obj_type == "vulnerability":
        name = obj.get("name")
        if isinstance(name, str) and name.strip():
            fingerprints.add(_make_observable_fingerprint("vulnerability", name))
        return fingerprints

    if obj_type == "indicator":
        pattern = obj.get("pattern")
        if isinstance(pattern, str) and pattern.strip():
            fingerprints.add(f"indicator:{pattern.strip().lower()}")
        return fingerprints

    if obj_type == "observed-data":
        nested = obj.get("objects")
        if isinstance(nested, dict):
            for nested_obj in nested.values():
                if isinstance(nested_obj, dict):
                    fingerprints.update(_collect_observable_fingerprints(nested_obj))

    return fingerprints


def _bundle_observable_fingerprints(bundle: Optional[Dict[str, Any]]) -> set[str]:
    if not _looks_like_bundle(bundle):
        return set()

    fingerprints: set[str] = set()
    for obj in bundle.get("objects", []):
        if isinstance(obj, dict):
            fingerprints.update(_collect_observable_fingerprints(obj))
    return fingerprints


def _iter_alert_values(alert: Dict[str, Any], fields: Tuple[str, ...]) -> List[str]:
    values: List[str] = []
    for field in fields:
        raw = alert.get(field)
        if isinstance(raw, str) and raw.strip():
            values.append(raw.strip())
        elif isinstance(raw, list):
            values.extend(str(item).strip() for item in raw if str(item).strip())
    return values


def _alert_observable_fingerprints(alert: Dict[str, Any]) -> set[str]:
    if not isinstance(alert, dict):
        return set()

    fingerprints: set[str] = set()
    for value in _iter_alert_values(alert, ("ip", "src_ip", "dst_ip", "remote_ip", "source_ip", "destination_ip")):
        fingerprints.add(_make_observable_fingerprint("ipv4-addr", value))
    for value in _iter_alert_values(alert, ("domain", "domains", "hostname", "fqdn", "dns_query")):
        fingerprints.add(_make_observable_fingerprint("domain-name", value))
    for value in _iter_alert_values(alert, ("url", "urls")):
        fingerprints.add(_make_observable_fingerprint("url", value))
    for value in _iter_alert_values(alert, ("email", "emails", "email_address")):
        fingerprints.add(_make_observable_fingerprint("email-addr", value))
    for value in _iter_alert_values(alert, ("cve", "cves", "cve_id", "related_cves", "vulnerabilities")):
        fingerprints.add(_make_observable_fingerprint("vulnerability", value))

    enrichment = alert.get("static_stix_enrichment")
    merged = (enrichment.get("merged") or {}) if isinstance(enrichment, dict) else {}
    if isinstance(merged, dict):
        for value in merged.get("ips", []) or []:
            fingerprints.add(_make_observable_fingerprint("ipv4-addr", str(value)))
        for value in merged.get("domains", []) or []:
            fingerprints.add(_make_observable_fingerprint("domain-name", str(value)))
        for value in merged.get("urls", []) or []:
            fingerprints.add(_make_observable_fingerprint("url", str(value)))
        for value in merged.get("cves", []) or []:
            fingerprints.add(_make_observable_fingerprint("vulnerability", str(value)))

    return fingerprints


def _bundle_matches_report(bundle: Dict[str, Any], report_id: Optional[str]) -> bool:
    if not report_id:
        return False
    prefixed = report_id if report_id.startswith("report--") else f"report--{report_id}"
    for obj in bundle.get("objects", []):
        if isinstance(obj, dict) and obj.get("type") == "report" and obj.get("id") == prefixed:
            return True
    return False


def _utc(value: Any) -> Optional[datetime]:
    try:
        ts = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _report_keys(bundle: Optional[Dict[str, Any]]) -> List[Tuple[str, datetime]]:
    """(name, published) of each report in *bundle* that has both."""
    keys = []
    for obj in (bundle or {}).get("objects") or []:
        if isinstance(obj, dict) and obj.get("type") == "report" and obj.get("name"):
            published = _utc(obj.get("published"))
            if published:
                keys.append((str(obj["name"]), published))
    return keys


def _names_report_of(candidate_keys: List[Tuple[str, datetime]], own_keys: List[Tuple[str, datetime]]) -> bool:
    """A reply names this run's report: the same name and published time. OpenCTI keeps milliseconds
    (DOA's 08:38:36.737046Z comes back as 08:38:36.737Z)."""
    return any(name == own_name and abs((published - own_published).total_seconds()) < 0.001
               for name, published in candidate_keys for own_name, own_published in own_keys)


def _reply_age_s(candidate: Optional[Dict[str, Any]]) -> Optional[float]:
    """Seconds since the engine made *candidate* (its x_gnn_inference timestamp), or None."""
    made = _utc(((candidate or {}).get("x_gnn_inference") or {}).get("timestamp"))
    return (datetime.now(timezone.utc) - made).total_seconds() if made else None


def _is_enriched_candidate(
    candidate: Dict[str, Any],
    source_bundle: Optional[Dict[str, Any]],
    report_id: Optional[str],
    required_fingerprints: Optional[set[str]] = None,
) -> bool:
    if not _looks_like_bundle(candidate):
        return False

    source_ids = _bundle_object_ids(source_bundle)
    candidate_ids = _bundle_object_ids(candidate)
    if not candidate_ids:
        return False

    if _bundle_matches_report(candidate, report_id):
        return True

    # Accept any bundle that carries x_gnn_inference — this is the CE's
    # signature field and is never present in DOA-generated bundles.  The
    # Step-0 bridge flush guarantees that anything in the buffer at poll time
    # is the response to the current run, not a stale previous result.
    if candidate.get("x_gnn_inference"):
        logger.debug(
            "GNN candidate accepted: x_gnn_inference field present (CE signature)"
        )
        return True

    source_observables = _bundle_observable_fingerprints(source_bundle)
    expected_observables = source_observables | set(required_fingerprints or set())
    if expected_observables:
        candidate_observables = _bundle_observable_fingerprints(candidate)
        # A live GNN bundle is accepted when it shares at least one observable
        # fingerprint with the alert/source bundle.  We deliberately do NOT
        # require expected_observables.issubset(candidate_observables): the GNN
        # engine frequently re-normalizes, prunes, or re-ids observables (e.g.
        # collapsing VAT-added CVEs or dropping derived domains), and a strict
        # subset check would reject an otherwise-valid enriched bundle and stall
        # the workflow until timeout.  The Step-0 drain clears stale messages, so
        # the only message arriving after publish is the current GNN result.
        if not (expected_observables & candidate_observables):
            logger.debug(
                "GNN candidate rejected: no shared observable fingerprint "
                "(expected=%d, candidate=%d)",
                len(expected_observables), len(candidate_observables),
            )
            return False

    if not source_ids:
        return True

    overlap = len(source_ids & candidate_ids)
    if overlap == 0:
        return False

    if len(candidate_ids) > len(source_ids):
        return True

    return candidate_ids != source_ids


def _extract_bundle_from_response(
    response_data: Any,
    source_bundle: Optional[Dict[str, Any]],
    report_id: Optional[str],
    required_fingerprints: Optional[set[str]] = None,
) -> Optional[Dict[str, Any]]:
    for candidate in _iter_bundle_candidates(response_data):
        if _is_enriched_candidate(candidate, source_bundle, report_id, required_fingerprints):
            return candidate
    return None


def _poll_logs_for_bundle(
    headers: Dict[str, str],
    report_id: Optional[str],
    source_bundle: Optional[Dict[str, Any]],
    required_fingerprints: Optional[set[str]] = None,
    timeout_seconds: Optional[int] = None,
    poll_interval_ms: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    logs_url = _build_url(GNN_LOGS_PATH)
    last_error = None
    interval_ms = GNN_RESULT_POLL_INTERVAL_MS if poll_interval_ms is None else max(0, poll_interval_ms)
    if timeout_seconds is None:
        total_attempts = GNN_RESULT_POLL_ATTEMPTS
    else:
        interval_for_attempts = max(interval_ms, 1000)
        total_attempts = max(1, int((max(1, timeout_seconds) * 1000) / interval_for_attempts))

    for attempt in range(total_attempts):
        ok, response_data, err = _get_json(logs_url, headers=headers, timeout=min(GNN_TIMEOUT, 30))
        if ok:
            for candidate in _iter_bundle_candidates(response_data):
                if _is_enriched_candidate(candidate, source_bundle, report_id, required_fingerprints):
                    logger.info(
                        "Resolved GNN bundle from logs endpoint on attempt %s with %s objects",
                        attempt + 1,
                        len(candidate.get("objects", [])),
                    )
                    return candidate
        else:
            last_error = err

        if attempt < total_attempts - 1 and interval_ms > 0:
            time.sleep(interval_ms / 1000)

    if last_error:
        logger.debug("GNN logs polling did not yield a bundle: %s", last_error)
    return None


def _resolve_enriched_bundle(
    response_data: Any,
    headers: Dict[str, str],
    report_id: Optional[str],
    source_bundle: Optional[Dict[str, Any]],
    required_fingerprints: Optional[set[str]] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    direct_bundle = _extract_bundle_from_response(response_data, source_bundle, report_id, required_fingerprints)
    if direct_bundle:
        return direct_bundle, "response"

    polled_bundle = _poll_logs_for_bundle(headers, report_id, source_bundle, required_fingerprints)
    if polled_bundle:
        return polled_bundle, "logs"

    return None, None


def _build_success_response(
    mode: str,
    endpoint: str,
    response_data: Any,
    report_id: Optional[str],
    latency_ms: int,
    gnn_bundle: Optional[Dict[str, Any]] = None,
    bundle_source: Optional[str] = None,
) -> Dict[str, Any]:
    message = "GNN analysis completed"
    if isinstance(response_data, dict):
        message = response_data.get("message") or response_data.get("status") or message

    result = {
        "status": "success",
        "mode": mode,
        "endpoint": endpoint,
        "message": str(message),
        "report_id": report_id,
        "latency_ms": latency_ms,
        "raw_response": response_data,
    }
    if gnn_bundle:
        result["gnn_bundle"] = gnn_bundle
        result["bundle_source"] = bundle_source or "response"
        result["bundle_object_count"] = len(gnn_bundle.get("objects", []))
    return result



def _extract_bundle_from_queue_message(data: Any) -> Optional[Dict[str, Any]]:
    """Extract a STIX bundle from a queue message (raw bundle or envelope)."""
    if isinstance(data, dict):
        if data.get("type") == "bundle":
            return data
        inner = data.get("bundle")
        if isinstance(inner, dict) and inner.get("type") == "bundle":
            return inner
    return None


def _poll_rabbitmq_gnn_queue(
    source_bundle: Optional[Dict[str, Any]],
    report_id: Optional[str],
    required_fingerprints: Optional[set],
    timeout_seconds: int,
    poll_interval_ms: int,
) -> Optional[Dict[str, Any]]:
    """Poll the doa_gnn RabbitMQ queue for a GNN-enriched bundle.

    GNN processes the OpenCTI report and publishes the enriched STIX bundle to
    the doa_gnn queue.  We use receive_matching() so unrelated messages are
    preserved on the queue.

    Returns the enriched bundle dict on success, or None on timeout.
    """
    source_fps = _bundle_observable_fingerprints(source_bundle)
    all_fps = source_fps | (required_fingerprints or set())
    own_reports = _report_keys(source_bundle) if DOA_GNN_MATCH_OWN_REPORT else []
    told: set = set()  # replies for another run already logged (each pass sees them again)

    def _message_correlation_id(props: Any) -> Optional[str]:
        """Best-effort extraction of the AMQP correlation_id from properties."""
        if props is None:
            return None
        cid = getattr(props, "correlation_id", None)
        if cid is None and isinstance(props, dict):
            cid = props.get("correlation_id")
        return str(cid) if cid else None

    def matcher(body: bytes, _method: Any, _properties: Any) -> bool:
        # Robust fast-path: if GNN stamps the originating report_id into the
        # AMQP correlation_id, match on that property FIRST — before any JSON
        # parsing.  This guarantees a consumer claims ONLY its own run's
        # enriched bundle (preventing a competing k8s DOA pod from stealing it
        # via broker round-robin) and immediately rejects bundles belonging to
        # other runs so they remain on the queue for their rightful owner.
        msg_cid = _message_correlation_id(_properties)
        if report_id and msg_cid:
            if msg_cid == report_id:
                logger.info(
                    "GNN doa_gnn matcher: correlation_id match (report_id=%s) — ACCEPTED via property fast-path",
                    report_id,
                )
                return True
            logger.info(
                "GNN doa_gnn matcher: correlation_id=%s belongs to another run (this report_id=%s) — leaving on queue",
                msg_cid,
                report_id,
            )
            return False
        # No correlation_id stamped by GNN → fall back to content fingerprint
        # matching (backward compatible with GNN builds that omit the property).
        try:
            data = json.loads(body)
        except Exception:
            logger.debug("GNN doa_gnn matcher: message body is not JSON (%d bytes) — ignoring", len(body or b""))
            return False
        candidate = _extract_bundle_from_queue_message(data)
        if candidate is None:
            # Also try _extract_bundle_from_response which handles nested structures
            candidate = _extract_bundle_from_response(
                data,
                source_bundle=source_bundle,
                report_id=report_id,
                required_fingerprints=required_fingerprints,
            )
        if candidate is None:
            logger.debug(
                "GNN doa_gnn matcher: message has no extractable STIX bundle (keys=%s) — ignoring",
                list(data.keys()) if isinstance(data, dict) else type(data).__name__,
            )
            return False
        named = _report_keys(candidate) if own_reports else []
        if named:
            if _names_report_of(named, own_reports):
                logger.info("GNN doa_gnn matcher: reply for this run's report %r — ACCEPTED", own_reports[0][0])
                return True
            if candidate.get("id") not in told:
                told.add(candidate.get("id"))
                logger.info("GNN doa_gnn matcher: reply for report %r published %s belongs to another run — left on the queue",
                            named[0][0], named[0][1].isoformat())
            return False
        accepted = _is_enriched_candidate(candidate, source_bundle, report_id, all_fps or None)
        logger.info(
            "GNN doa_gnn matcher: candidate bundle with %d objects %s (report_id=%s)",
            len(candidate.get("objects", [])),
            "ACCEPTED" if accepted else "rejected",
            report_id,
        )
        return accepted

    logger.info(
        "GNN opencti transport: polling RabbitMQ queue %s for enriched bundle (timeout=%ds, interval=%dms)",
        GNN_RABBITMQ_QUEUE,
        timeout_seconds,
        poll_interval_ms,
    )

    # On-demand consume of doa_gnn during the GNN wait window.  receive_matching
    # claims only the message that satisfies ``matcher`` (CE-enriched bundle for
    # this run) and re-publishes any unrelated messages, so a back-to-back run's
    # response is never swallowed.  doa_gnn is NOT permanently consumed elsewhere,
    # so there is no competing consumer to race with.
    def expired(body: bytes, _method: Any, _properties: Any) -> bool:
        """A reply for another run that no run can still be waiting for. Its age is the age of the report it
        names (published when DOA built it, on DOA's clock), else of the engine's x_gnn_inference timestamp.
        2026-10-21: 7 copies the engine sent at 14:23 UTC for dos and port_scan were still kept at 19:48."""
        try:
            data = json.loads(body)
        except Exception:
            return False
        candidate = _extract_bundle_from_queue_message(data)
        if candidate is None:
            candidate = _extract_bundle_from_response(data, source_bundle=source_bundle, report_id=report_id,
                                                      required_fingerprints=required_fingerprints)
        named = _report_keys(candidate)
        age = ((datetime.now(timezone.utc) - max(published for _name, published in named)).total_seconds()
               if named else _reply_age_s(candidate))
        if age is None or age <= GNN_RABBITMQ_TIMEOUT + 300:
            return False
        logger.info("GNN doa_gnn: dropped a reply for report %r, %.0f s old (no run waits that long)",
                    named[0][0] if named else None, age)
        return True

    shared = {"discard": expired, "requeue_each_pass": True} if own_reports else {}
    result = receive_matching(
        GNN_RABBITMQ_QUEUE,
        matcher,
        timeout_seconds=timeout_seconds,
        poll_interval_ms=poll_interval_ms,
        **shared,
    )
    if result is None:
        logger.warning(
            "GNN doa_gnn queue: no matching enriched bundle received within %ds",
            timeout_seconds,
        )
        return None

    body, _method, _properties = result
    try:
        data = json.loads(body)
    except Exception as exc:
        logger.warning("GNN doa_gnn queue: failed to parse received message: %s", exc)
        return None

    bundle = _extract_bundle_from_queue_message(data)
    if bundle is None:
        bundle = _extract_bundle_from_response(
            data,
            source_bundle=source_bundle,
            report_id=report_id,
            required_fingerprints=required_fingerprints,
        )
    if bundle:
        logger.info(
            "GNN doa_gnn queue: received enriched bundle with %d objects",
            len(bundle.get("objects", [])),
        )
    return bundle


def _analyze_with_gnn_via_opencti(
    alert: Dict[str, Any],
    stix_bundle: Dict[str, Any],
    report_id: Optional[str],
    required_fingerprints: Optional[set[str]],
    started: float,
) -> Dict[str, Any]:
    """OpenCTI GNN transport: publish pre-GNN STIX to OpenCTI, then consume result from doa_gnn queue.

    Flow:
      1. Publish the pre-GNN STIX bundle to OpenCTI (for threat-intel storage).
      2. OpenCTI playbook triggers the GNN correlation engine, which reads the report
         and publishes its enriched STIX bundle to the doa_gnn RabbitMQ queue.
      3. DOA polls doa_gnn (via receive_matching) until the enriched bundle arrives
         or GNN_RABBITMQ_TIMEOUT expires.
      4. If no result within the timeout, proceed without GNN enrichment (no file fallback).
    """
    if not GNN_OPENCTI_AVAILABLE:
        return _create_fallback_response("OpenCTI service is not available for GNN transport", alert)

    if not GNN_RABBITMQ_AVAILABLE:
        return _create_fallback_response("RabbitMQ is not available for GNN opencti transport", alert)

    # Step 0: Drain any stale GNN results left in doa_gnn from previous runs.
    # This must happen BEFORE publishing to OpenCTI so GNN has not been triggered
    # yet and the queue contains only old messages.  Any message arriving after
    # this point belongs to the current run.
    if DOA_GNN_MATCH_OWN_REPORT and _report_keys(stix_bundle):
        # Other runs may be waiting on doa_gnn: each takes only the reply for its own report.
        logger.info("GNN opencti transport: '%s' not emptied; this run takes the reply for its own report",
                    GNN_RABBITMQ_QUEUE)
    else:
        try:
            stale = _rmq_drain_queue(GNN_RABBITMQ_QUEUE)
            if stale:
                logger.info(
                    "GNN opencti transport: drained %d stale message(s) from '%s' before triggering GNN",
                    stale, GNN_RABBITMQ_QUEUE,
                )
        except Exception as _drain_exc:
            logger.debug("GNN stale-drain skipped: %s", _drain_exc)

    # Step 1: Publish the pre-GNN bundle to OpenCTI
    logger.info(
        "GNN opencti transport: publishing pre-GNN STIX bundle to OpenCTI (%d objects)",
        len(stix_bundle.get("objects", [])),
    )
    opencti_result = publish_stix_bundle_to_opencti(stix_bundle)
    if not opencti_result.get("success"):
        err_msg = opencti_result.get("error") or opencti_result.get("message") or "unknown error"
        logger.warning(
            "GNN opencti transport: failed to publish pre-GNN bundle to OpenCTI: %s — continuing to GNN consume/fallback",
            err_msg,
        )
    else:
        logger.info(
            "GNN opencti transport: pre-GNN bundle published to OpenCTI via %s",
            opencti_result.get("mutation", "unknown"),
        )

    # Step 2: Consume enriched bundle from doa_gnn RabbitMQ queue (pushed by GNN
    # after inference).  In the opencti transport, doa_gnn is the RESPONSE queue:
    # the GNN engine PUBLISHES its enriched bundle to doa_gnn and DOA CONSUMES it
    # via the timeout-bounded poll below.  No static/sample fallback — if no live
    # result arrives, DOA surfaces status="timeout" with gnn_bundle=None.
    gnn_bundle = _poll_rabbitmq_gnn_queue(
        source_bundle=stix_bundle,
        report_id=report_id,
        required_fingerprints=required_fingerprints,
        timeout_seconds=GNN_RABBITMQ_TIMEOUT,
        poll_interval_ms=GNN_RABBITMQ_POLL_INTERVAL_MS,
    )

    elapsed_ms = int((time.time() - started) * 1000)

    if gnn_bundle is None:
        logger.warning(
            "GNN opencti transport: doa_gnn queue did not yield a matching bundle within %ds — no GNN enrichment",
            GNN_RABBITMQ_TIMEOUT,
        )
        return _build_success_response(
            mode="opencti",
            endpoint="opencti+doa_gnn",
            response_data={
                "status": "timeout",
                "opencti_publish": {
                    "success": opencti_result.get("success"),
                    "mutation": opencti_result.get("mutation"),
                },
                "bundle_resolved": False,
            },
            report_id=report_id,
            latency_ms=elapsed_ms,
            gnn_bundle=None,
            bundle_source=None,
        )

    return _build_success_response(
        mode="opencti",
        endpoint="opencti+doa_gnn",
        response_data={
            "status": "received",
            "opencti_publish": {
                "success": opencti_result.get("success"),
                "mutation": opencti_result.get("mutation"),
            },
            "bundle_resolved": True,
        },
        report_id=report_id,
        latency_ms=elapsed_ms,
        gnn_bundle=gnn_bundle,
        bundle_source="doa_gnn",
    )


def _analyze_with_gnn_via_rabbitmq(
    alert: Dict[str, Any],
    stix_bundle: Dict[str, Any],
    report_id: Optional[str],
    headers: Dict[str, str],
    required_fingerprints: Optional[set[str]],
    started: float,
) -> Dict[str, Any]:
    if not GNN_RABBITMQ_AVAILABLE:
        return _create_fallback_response("RabbitMQ transport is not available", alert)

    request_id = str(uuid.uuid4())
    envelope = {
        "request_id": request_id,
        "report_id": report_id,
        "submitted_at": int(started * 1000),
        "source": "doa",
        "transport": "rabbitmq",
        "bundle": stix_bundle,
    }

    publish_message(
        GNN_RABBITMQ_QUEUE,
        envelope,
        properties={
            "correlation_id": request_id,
            "type": "gnn.request",
            "headers": {"source": "doa", "transport": "rabbitmq"},
        },
    )

    # Poll the GNN HTTP /logs endpoint for the enriched bundle.
    # In the rabbitmq-direct transport, DOA publishes a request to doa_gnn and
    # the GNN worker processes it, storing the result at the /logs endpoint.
    # There is no direct DOA↔GNN queue response in this path; the HTTP poll
    # is the intended retrieval mechanism for this transport mode.
    gnn_bundle = _poll_logs_for_bundle(
        headers=headers,
        report_id=report_id,
        source_bundle=stix_bundle,
        required_fingerprints=required_fingerprints,
        timeout_seconds=GNN_RABBITMQ_TIMEOUT,
        poll_interval_ms=GNN_RABBITMQ_POLL_INTERVAL_MS,
    )
    elapsed_ms = int((time.time() - started) * 1000)
    result = _build_success_response(
        mode="rabbitmq",
        endpoint=f"rabbitmq://{GNN_RABBITMQ_QUEUE}",
        response_data={
            "status": "published",
            "request_id": request_id,
            "queue": GNN_RABBITMQ_QUEUE,
            "bundle_resolved": bool(gnn_bundle),
        },
        report_id=report_id,
        latency_ms=elapsed_ms,
        gnn_bundle=gnn_bundle,
        bundle_source="rabbitmq",
    )
    result["request_id"] = request_id
    if not gnn_bundle:
        result["warning"] = "Published GNN request to RabbitMQ but did not resolve an enriched bundle from correlation-engine logs within the timeout"
    return result


def _create_fallback_response(error_message: str, alert: Dict[str, Any]) -> Dict[str, Any]:
    """Return a clean "GNN unavailable" response (no synthetic enrichment).

    Session 16 strict-real-data policy: when the correlation engine cannot be
    reached, DOA must surface that fact transparently rather than fabricate a
    risk score or invent connected entities.  The downstream workflow keeps
    whatever real CTI was already gathered (OpenCTI direct, SIEM, VAT) and
    proceeds with ``gnn_bundle=None``.  RM / FA consumers can inspect
    ``status`` to know the GNN leg was skipped.
    """
    return {
        "status": "unavailable",
        "error": error_message,
        "reason": error_message,
        "gnn_bundle": None,
        "bundle_source": None,
        "analysis": None,
        "nodes": [],
        "edges": [],
        "communities": [],
        "note": (
            "GNN correlation-engine returned no result. DOA continues with "
            "OpenCTI / SIEM / VAT enrichment only; no synthetic data was "
            "injected (see Session 16 strict-real-data policy)."
        ),
    }
