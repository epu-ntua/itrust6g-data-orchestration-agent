"""External remediation delivery service."""

import logging
import os
from typing import Any, Dict, Optional

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _configured_url() -> str:
    return (os.getenv("EXTERNAL_REMEDIATION_URL") or "").strip()


def _configured_token() -> str:
    return (os.getenv("EXTERNAL_REMEDIATION_API_KEY") or "").strip()


def _configured_timeout() -> int:
    raw_timeout = (os.getenv("EXTERNAL_REMEDIATION_TIMEOUT") or "30").strip()
    try:
        return max(1, int(raw_timeout))
    except ValueError:
        return 30


def is_external_remediation_enabled() -> bool:
    return _env_bool("EXTERNAL_REMEDIATION_ENABLED", False)


def _build_headers(token: Optional[str]) -> Dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    value = (token or "").strip()
    if value:
        if value.lower().startswith("bearer "):
            headers["Authorization"] = value
        else:
            headers["Authorization"] = f"Bearer {value}"
    return headers


def publish_incident_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Deliver the enriched incident report to an external remediation system."""
    endpoint = _configured_url()
    token = _configured_token()
    timeout = _configured_timeout()

    if not is_external_remediation_enabled():
        return {
            "success": False,
            "status": "disabled",
            "message": "EXTERNAL_REMEDIATION_ENABLED is disabled",
        }

    if not endpoint:
        return {
            "success": False,
            "status": "not_configured",
            "message": "EXTERNAL_REMEDIATION_URL not provided",
        }

    if not isinstance(payload, dict) or not payload:
        return {
            "success": False,
            "status": "invalid_payload",
            "message": "publish_incident_report expects a non-empty payload dict",
        }

    try:
        response = requests.post(
            endpoint,
            json=payload,
            headers=_build_headers(token),
            timeout=timeout,
        )
        try:
            body: Any = response.json()
        except Exception:
            body = response.text

        if 200 <= response.status_code < 300:
            logger.info("Delivered incident report to external remediation system: %s", endpoint)
            return {
                "success": True,
                "status": "delivered",
                "endpoint": endpoint,
                "http_status": response.status_code,
                "response": body,
            }

        logger.warning(
            "External remediation system returned HTTP %s for %s",
            response.status_code,
            endpoint,
        )
        return {
            "success": False,
            "status": "http_error",
            "endpoint": endpoint,
            "http_status": response.status_code,
            "response": body,
        }
    except requests.RequestException as exc:
        logger.error("External remediation delivery failed: %s", exc)
        return {
            "success": False,
            "status": "request_error",
            "endpoint": endpoint,
            "error": str(exc),
        }