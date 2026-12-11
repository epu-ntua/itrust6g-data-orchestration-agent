"""OpenCTI Service for Cyber Threat Intelligence integration and alert retrieval."""
import logging
import os
import requests
import threading
import uuid
from typing import Dict, Any, List, Optional, Tuple
from dotenv import load_dotenv
import json
import time
from datetime import datetime, timedelta, timezone

# Load environment variables
load_dotenv()

# Configure logging
logger = logging.getLogger(__name__)

# OpenCTI configuration
OPENCTI_API_URL = os.getenv("OPENCTI_API_URL", "http://localhost:8080")
OPENCTI_TOKEN = os.getenv("OPENCTI_TOKEN", "")
OPENCTI_TIMEOUT = int(os.getenv("OPENCTI_TIMEOUT", "30"))  # seconds

# Reuse one pooled HTTPS connection instead of opening a fresh TCP+TLS
# connection per GraphQL call. A single bundle build issues 150+ queries, and
# measured latency is bimodal: a small number of calls land on the ~1s TCP
# initial-RTO and account for the majority of all OpenCTI wall time. Pooling
# sends the same requests over an already-established connection.
OPENCTI_HTTP_POOL = os.getenv("OPENCTI_HTTP_POOL", "true").strip().lower() in {"1", "true", "yes", "on"}
OPENCTI_POOL_CONNECTIONS = int(os.getenv("OPENCTI_POOL_CONNECTIONS", "1"))
OPENCTI_POOL_MAXSIZE = int(os.getenv("OPENCTI_POOL_MAXSIZE", "8"))
# Retry only a failure to ESTABLISH the connection. urllib3 already discards a
# pooled connection the peer closed while idle, but a peer that closes between
# that check and the write still raises, and a reused connection is exposed to
# that race where a fresh one was not. Connect-only is safe to retry because the
# request never reached the server, so a mutation cannot be applied twice; read
# and status retries stay off so a slow or failing OpenCTI is never re-sent.
OPENCTI_POOL_RETRIES = int(os.getenv("OPENCTI_POOL_RETRIES", "1"))

# Memoise identical (query, variables) pairs WITHIN ONE RUN. The pre-GNN build
# and the final build resolve the same technique and CVE ids, so the second pass
# repeats queries the first already answered.
#
# The cache key includes the active run's task id, and calls made outside a run
# (the inbound webhook resolve, the read endpoints) are never cached at all.
# That matters: the webhook path re-reads the SAME report id this workflow
# already read, and a stale hit there would let a retrigger see the previous
# run's label state. Scoping by run makes that impossible rather than relying on
# reset ordering.
OPENCTI_QUERY_CACHE_TTL = int(os.getenv("OPENCTI_QUERY_CACHE_TTL", "300"))

# Fetch a report's observed-data / network-traffic / process / file /
# user-account objects as well as its SDOs. Defaults ON because leaving them out
# silently deletes the detection evidence from every report DOA ingests (see
# _REPORT_FRAGMENTS_OBSERVABLES). Set false to restore the previous projection
# byte-for-byte. Either way an extended query rejected by OpenCTI falls back to
# the legacy one automatically, so this can never leave a report unresolved.
OPENCTI_FETCH_OBSERVABLES = os.getenv("DOA_OPENCTI_FETCH_OBSERVABLES", "true").strip().lower() in {"1", "true", "yes", "on"}
# Page size for a report's `objects` connection. OpenCTI returns at most this
# many and DOA does not paginate, so a report larger than this loses the
# remainder silently; raise it when reports grow.
OPENCTI_REPORT_OBJECTS_PAGE = int(os.getenv("DOA_OPENCTI_REPORT_OBJECTS_PAGE", "500"))
# A run id the report's producer filled in, read when the report is fetched. OpenCTI
# drops custom x_ fields, so the run id travels as an external reference named
# DOA_RUN_ID_REFERENCE (its external_id), as the Remediation Manager already writes
# it on DOA's reports. The report query then also asks for the report's external
# references. Off (the default): the query and the result as before.
DOA_RUN_ID_FROM_INPUT_REPORT = os.getenv("DOA_RUN_ID_FROM_INPUT_REPORT", "false").strip().lower() in {"1", "true", "yes", "on"}
DOA_RUN_ID_REFERENCE = os.getenv("DOA_RUN_ID_REFERENCE", "x_run_id").strip()

# Resolve ids and fetch courses-of-action for the whole id set in one query
# instead of one query per technique / per CVE. A live build issued 26 + 26 +
# 35 + 35 round trips here, 5.3s of a 6.1s bundle build. Every batched query is
# the SAME query shape with more values in an already list-typed argument, and
# each one falls back to the per-item loop if the server rejects it, so the
# worst case is one wasted round trip and today's behaviour.
OPENCTI_BATCH_LOOKUPS = os.getenv("DOA_OPENCTI_BATCH_LOOKUPS", "true").strip().lower() in {"1", "true", "yes", "on"}
# Cap for the batched relationship fetches. Raise if a build ever logs that it
# hit the cap; a silent truncation here would drop real remediation.
OPENCTI_BATCH_REL_LIMIT = int(os.getenv("DOA_OPENCTI_BATCH_REL_LIMIT", "1000"))


def _first_graphql_error(result: Any) -> str:
    """Render a GraphQL error array for a log line, all of it, not just the first.

    Validation reports every failure at once, so truncating to errors[0] costs a
    rebuild/redeploy cycle per wrong field name.
    """
    errs = result.get("errors") if isinstance(result, dict) else None
    if not errs:
        return "no error reported"
    if not isinstance(errs, list):
        errs = [errs]
    return "; ".join(
        str(e.get("message")) if isinstance(e, dict) else str(e) for e in errs
    )[:1000]

_session: Optional[requests.Session] = None
_session_lock = threading.Lock()
_query_cache: Dict[str, Any] = {}
_query_cache_lock = threading.Lock()


def _connect_only_retry(total: int) -> Any:
    """Retry budget that covers connection setup and nothing else.

    Falls back to the plain integer (urllib3's default behaviour) if the Retry
    class cannot be imported, so an environment without it still works.
    """
    if total <= 0:
        return 0
    try:
        from urllib3.util.retry import Retry
    except Exception:  # noqa: BLE001
        return 0
    return Retry(
        total=total,
        connect=total,
        read=0,
        status=0,
        redirect=0,
        allowed_methods=False,  # connect errors are safe to retry for any method
        raise_on_status=False,
    )


def _http() -> Any:
    """Return the pooled Session, or the bare ``requests`` module when pooling is off."""
    global _session
    if not OPENCTI_HTTP_POOL:
        return requests
    if _session is None:
        with _session_lock:
            if _session is None:
                session = requests.Session()
                retries = max(0, OPENCTI_POOL_RETRIES)
                adapter = requests.adapters.HTTPAdapter(
                    pool_connections=max(1, OPENCTI_POOL_CONNECTIONS),
                    pool_maxsize=max(1, OPENCTI_POOL_MAXSIZE),
                    max_retries=_connect_only_retry(retries),
                )
                session.mount("https://", adapter)
                session.mount("http://", adapter)
                _session = session
    return _session


def reset_query_cache() -> None:
    """Drop every memoised OpenCTI response. Called at the start of each run."""
    with _query_cache_lock:
        _query_cache.clear()


def _current_run_id() -> str:
    """The active run's task id, or '-' when no run is bound to this context."""
    try:
        from app.services.run_logging import current_task_id
        return current_task_id()
    except Exception:  # noqa: BLE001
        return "-"


def _cache_key(query: str, variables: Any) -> Optional[str]:
    """Cache key for one query within one run, or None when caching must not apply.

    A GraphQL *mutation* is never memoised: serving a cached response would skip
    a real write. Neither is a call made outside a run, since nothing would
    scope or clear it.
    """
    if OPENCTI_QUERY_CACHE_TTL <= 0:
        return None
    if str(query or "").lstrip().lower().startswith("mutation"):
        return None
    run_id = _current_run_id()
    if not run_id or run_id == "-":
        return None
    return json.dumps({"r": run_id, "q": query, "v": variables}, sort_keys=True, default=str)


def _token_is_configured(token: Optional[str]) -> bool:
    value = (token or "").strip()
    if not value:
        return False
    return value.lower() not in {"changeme", "change_me", "placeholder"}


def _graphql_endpoint() -> str:
    base = (OPENCTI_API_URL or "").rstrip("/")
    if base.endswith("/graphql"):
        return base
    return f"{base}/graphql"


def _graphql_headers() -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {OPENCTI_TOKEN}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def check_opencti_connection() -> Dict[str, Any]:
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return {
            "status": "not_configured",
            "available": False,
            "endpoint": _graphql_endpoint(),
            "message": "OPENCTI_API_URL or a valid OPENCTI_TOKEN not provided",
        }

    graphql_url = _graphql_endpoint()
    try:
        response = _http().post(
            graphql_url,
            json={"query": "query HealthCheck { about { version } }"},
            headers=_graphql_headers(),
            timeout=OPENCTI_TIMEOUT,
        )
        try:
            body = response.json()
        except Exception:
            body = {"raw": response.text}

        if response.status_code == 200 and isinstance(body, dict) and not body.get("errors"):
            return {
                "status": "healthy",
                "available": True,
                "endpoint": graphql_url,
                "version": ((body.get("data") or {}).get("about") or {}).get("version"),
            }

        return {
            "status": "unhealthy",
            "available": False,
            "endpoint": graphql_url,
            "message": body.get("errors") if isinstance(body, dict) else response.text,
        }
    except requests.RequestException as exc:
        return {
            "status": "unhealthy",
            "available": False,
            "endpoint": graphql_url,
            "message": str(exc),
        }


def get_identity_by_name(name: str) -> Dict[str, Any]:
        identity_name = str(name or "").strip()
        if not identity_name:
                return {}

        query = {
                "query": """
                query IdentityByName($name: String!) {
                    identities(
                        first: 1
                        filters: {
                            mode: and
                            filters: [
                                {
                                    key: \"name\"
                                    operator: eq
                                    values: [$name]
                                }
                            ]
                            filterGroups: []
                        }
                    ) {
                        edges {
                            node {
                                standard_id
                                name
                            }
                        }
                    }
                }
                """,
                "variables": {"name": identity_name},
        }

        result = query_opencti(query)
        edges = (((result.get("data") or {}).get("identities") or {}).get("edges") or []) if isinstance(result, dict) else []
        if not edges:
                return {}

        node = (edges[0] or {}).get("node") or {}
        standard_id = node.get("standard_id")
        if not standard_id:
                return {}

        return {
                "id": standard_id,
                "name": node.get("name") or identity_name,
                "identity_class": "organization",
                "description": "Distributed Orchestration and Automation",
        }


def resolve_doa_identity() -> Dict[str, Any]:
    """DOA's author identity: the OpenCTI identity named DOA when it resolves,
    else a deterministic local one."""
    fallback = {
        "id": f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'doa')}",
        "name": "DOA",
        "identity_class": "organization",
        "description": "Distributed Orchestration and Automation",
    }

    try:
        resolved = get_identity_by_name("DOA")
        if isinstance(resolved, dict) and resolved.get("id"):
            fallback.update({k: v for k, v in resolved.items() if v})
    except Exception as exc:
        logger.debug("Falling back to local DOA identity: %s", exc)

    return fallback


def get_import_connector_id() -> str:
    configured = (os.getenv("OPENCTI_IMPORT_CONNECTOR_ID") or "").strip()
    if configured:
        return configured

    query = {
        "query": """
        query ImportConnectors {
          connectorsForImport {
            id
            name
            active
            connector_type
          }
        }
        """
    }

    result = query_opencti(query)
    connectors = ((result.get("data") or {}).get("connectorsForImport") or []) if isinstance(result, dict) else []
    if not isinstance(connectors, list):
        return ""

    preferred_names = ["ImportFileStix", "ImportDocument"]
    for preferred_name in preferred_names:
        for connector in connectors:
            if not isinstance(connector, dict):
                continue
            if connector.get("name") == preferred_name and connector.get("active") is True and connector.get("id"):
                return str(connector["id"])

    for connector in connectors:
        if not isinstance(connector, dict):
            continue
        if connector.get("active") is True and connector.get("id"):
            return str(connector["id"])

    return ""


def publish_stix_bundle_to_opencti(stix_bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Publish a final STIX bundle to OpenCTI using a GraphQL mutation.

    The exact OpenCTI import schema varies by deployment, so this function supports
    an env-provided mutation and otherwise tries a small set of common raw-string
    mutation shapes.
    """
    try:
        if not isinstance(stix_bundle, dict) or stix_bundle.get("type") != "bundle":
            return {
                "success": False,
                "error": "Invalid STIX bundle",
                "message": "publish_stix_bundle_to_opencti expects a STIX bundle dict",
            }

        if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
            return {
                "success": False,
                "error": "OpenCTI not configured",
                "message": "OPENCTI_API_URL or a valid OPENCTI_TOKEN not provided",
            }

        stix_text = json.dumps(stix_bundle, ensure_ascii=False)
        graphql_url = _graphql_endpoint()
        connector_id = get_import_connector_id() or get_import_connector_id()
        mutation_override = (os.getenv("OPENCTI_PUBLISH_MUTATION") or "").strip()
        variable_name = (os.getenv("OPENCTI_PUBLISH_VARIABLE_NAME") or "stix").strip() or "stix"
        extra_variables_raw = (os.getenv("OPENCTI_PUBLISH_EXTRA_VARIABLES_JSON") or "").strip()
        extra_variables: Dict[str, Any] = {}
        if extra_variables_raw:
            try:
                parsed = json.loads(extra_variables_raw)
                if isinstance(parsed, dict):
                    extra_variables = parsed
            except Exception as exc:
                logger.warning("Ignoring invalid OPENCTI_PUBLISH_EXTRA_VARIABLES_JSON: %s", exc)

        attempts: List[Dict[str, Any]] = []
        candidate_mutations: List[Dict[str, Any]] = []
        if mutation_override:
            candidate_mutations.append(
                {
                    "name": "env_override",
                    "query": mutation_override,
                    "variables": {variable_name: stix_text, **extra_variables},
                }
            )
        else:
            if connector_id:
                candidate_mutations.extend(
                    [
                        {
                            "name": "stixBundlePush_bundle_connectorId",
                            "query": "mutation ImportStix($bundle: String!, $connectorId: String!) { stixBundlePush(bundle: $bundle, connectorId: $connectorId) }",
                            "variables": {"bundle": stix_text, "connectorId": connector_id},
                        },
                    ]
                )
            candidate_mutations.extend(
                [
                    {
                        "name": "stix2ImportPush_stix",
                        "query": "mutation ImportStix($stix: String!) { stix2ImportPush(stix: $stix) { id standard_id } }",
                        "variables": {"stix": stix_text},
                    },
                    {
                        "name": "stix2ImportPush_content",
                        "query": "mutation ImportStix($content: String!) { stix2ImportPush(content: $content) { id standard_id } }",
                        "variables": {"content": stix_text},
                    },
                    {
                        "name": "stix2ImportPush_data",
                        "query": "mutation ImportStix($data: String!) { stix2ImportPush(data: $data) { id standard_id } }",
                        "variables": {"data": stix_text},
                    },
                ]
            )

        for candidate in candidate_mutations:
            response = _http().post(
                graphql_url,
                json={"query": candidate["query"], "variables": candidate["variables"]},
                headers=_graphql_headers(),
                timeout=OPENCTI_TIMEOUT,
            )
            try:
                body = response.json()
            except Exception:
                body = {"raw": response.text}

            attempt = {
                "name": candidate["name"],
                "status": response.status_code,
                "body": body,
            }
            attempts.append(attempt)

            if response.status_code == 200 and isinstance(body, dict) and not body.get("errors"):
                logger.info("Published STIX bundle to OpenCTI using mutation '%s'", candidate["name"])
                return {
                    "success": True,
                    "endpoint": graphql_url,
                    "mutation": candidate["name"],
                    "response": body,
                    "attempts": attempts,
                }

        logger.warning("Failed to publish STIX bundle to OpenCTI after %d attempts", len(attempts))
        return {
            "success": False,
            "endpoint": graphql_url,
            "error": "OpenCTI publish failed",
            "attempts": attempts,
        }
    except Exception as exc:
        logger.error("Error publishing STIX bundle to OpenCTI: %s", exc)
        return {
            "success": False,
            "endpoint": _graphql_endpoint(),
            "error": str(exc),
        }

def query_opencti(cti_query: Dict[str, Any]) -> Dict[str, Any]:
    """Query OpenCTI for threat intelligence.
    
    Args:
        cti_query: Query parameters for OpenCTI
        
    Returns:
        Threat intelligence data from OpenCTI
    """
    try:
        logger.info(f"Querying OpenCTI with: {cti_query}")
        
        # Check if OpenCTI is configured
        if not OPENCTI_API_URL or not OPENCTI_TOKEN:
            logger.warning("OpenCTI API URL or Token not configured")
            return {
                "error": "OpenCTI not configured",
                "message": "OpenCTI API URL or authentication token not provided",
                "data": {}
            }
        
        # Set up the headers with authentication
        headers = {
            "Authorization": f"Bearer {OPENCTI_TOKEN}",
            "Content-Type": "application/json",
            "Accept": "application/json"
        }
        
        _query_text = cti_query.get("query", "")
        _variables = cti_query.get("variables", {})
        _key = _cache_key(_query_text, _variables)
        if _key is not None:
            with _query_cache_lock:
                _hit = _query_cache.get(_key)
            if _hit is not None and (time.time() - _hit[0]) < OPENCTI_QUERY_CACHE_TTL:
                logger.debug("Serving OpenCTI response from this run's query cache")
                return _hit[1]

        try:
            # Make the API call to OpenCTI over the pooled connection.
            response = _http().post(
                f"{OPENCTI_API_URL}/graphql",
                json={"query": _query_text, "variables": _variables},
                headers=headers,
                timeout=OPENCTI_TIMEOUT
            )

            # Check if the request was successful
            if response.status_code == 200:
                cti_data = response.json()
                logger.info(f"Successfully retrieved CTI data from OpenCTI")
                # Only successful responses are memoised; errors must retry. A
                # GraphQL error arrives with HTTP 200 and an "errors" list, and
                # was cached too, so one transient error in the pre-GNN build was
                # replayed to the final build.
                if _key is not None and not (isinstance(cti_data, dict) and cti_data.get("errors")):
                    with _query_cache_lock:
                        _query_cache[_key] = (time.time(), cti_data)
                return cti_data
            else:
                logger.warning(f"Error querying OpenCTI: {response.status_code} - {response.text}")
                return {
                    "error": f"OpenCTI HTTP error: {response.status_code}",
                    "message": response.text,
                    "data": {}
                }
                
        except requests.RequestException as e:
            logger.warning(f"Connection error with OpenCTI: {str(e)}")
            return {
                "error": "OpenCTI connection failed",
                "message": f"Connection error: {str(e)}",
                "data": {}
            }

    except Exception as e:
        logger.error(f"Unexpected error querying OpenCTI: {str(e)}")
        return {
            "error": "OpenCTI query failed",
            "message": f"Unexpected error: {str(e)}",
            "data": {}
        }


def _unique_terms(values: List[Any]) -> List[str]:
    seen = set()
    ordered: List[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, (list, tuple, set)):
            for nested in _unique_terms(list(value)):
                if nested.lower() not in seen:
                    seen.add(nested.lower())
                    ordered.append(nested)
            continue
        term = str(value).strip()
        if not term:
            continue
        lowered = term.lower()
        if lowered in seen:
            continue
        seen.add(lowered)
        ordered.append(term)
    return ordered


def _extract_alert_search_terms(alert: Dict[str, Any]) -> Dict[str, List[str]]:
    merged = ((alert.get("static_stix_enrichment") or {}).get("merged") or {}) if isinstance(alert, dict) else {}
    labels: List[Any] = []
    for key in ["labels", "label", "tags", "tag"]:
        value = alert.get(key) if isinstance(alert, dict) else None
        if isinstance(value, list):
            labels.extend(value)
        elif value:
            labels.append(value)
    for key in ["category", "threat_type", "type", "source"]:
        value = alert.get(key) if isinstance(alert, dict) else None
        if value:
            labels.append(value)

    return {
        "ips": _unique_terms([
            alert.get("ip") if isinstance(alert, dict) else None,
            alert.get("src_ip") if isinstance(alert, dict) else None,
            alert.get("dst_ip") if isinstance(alert, dict) else None,
            merged.get("ips") if isinstance(merged, dict) else None,
        ]),
        "domains": _unique_terms([
            alert.get("domain") if isinstance(alert, dict) else None,
            alert.get("hostname") if isinstance(alert, dict) else None,
            alert.get("fqdn") if isinstance(alert, dict) else None,
            merged.get("domains") if isinstance(merged, dict) else None,
        ]),
        "cves": _unique_terms([
            alert.get("cve") if isinstance(alert, dict) else None,
            alert.get("cve_id") if isinstance(alert, dict) else None,
            merged.get("cves") if isinstance(merged, dict) else None,
        ]),
        "labels": _unique_terms(labels),
    }


def _has_opencti_edges(result: Dict[str, Any], root_field: str) -> bool:
    if not isinstance(result, dict) or result.get("error"):
        return False
    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    root = data.get(root_field) if isinstance(data.get(root_field), dict) else {}
    edges = root.get("edges") if isinstance(root.get("edges"), list) else []
    return bool(edges)


def _search_opencti_connection(connection: str, term: str, limit: int = 5) -> Dict[str, Any]:
    query_specs = {
        "labels": {
            "operation": "SearchLabels",
            "query": """
            query SearchLabels($term: String!, $limit: Int!) {
                labels(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            value
                            color
                        }
                    }
                }
            }
            """,
            "root": "labels",
        },
        "indicators": {
            "operation": "SearchIndicators",
            "query": """
            query SearchIndicators($term: String!, $limit: Int!) {
                indicators(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            standard_id
                            name
                            pattern
                            created_at
                        }
                    }
                }
            }
            """,
            "root": "indicators",
        },
        "vulnerabilities": {
            "operation": "SearchVulnerabilities",
            "query": """
            query SearchVulnerabilities($term: String!, $limit: Int!) {
                vulnerabilities(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            standard_id
                            name
                            description
                            created_at
                        }
                    }
                }
            }
            """,
            "root": "vulnerabilities",
        },
        "reports": {
            "operation": "SearchReports",
            "query": """
            query SearchReports($term: String!, $limit: Int!) {
                reports(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            standard_id
                            name
                            description
                            created_at
                        }
                    }
                }
            }
            """,
            "root": "reports",
        },
        "incidents": {
            "operation": "SearchIncidents",
            "query": """
            query SearchIncidents($term: String!, $limit: Int!) {
                incidents(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            standard_id
                            name
                            description
                            created_at
                            severity
                            priority
                        }
                    }
                }
            }
            """,
            "root": "incidents",
        },
    }

    spec = query_specs.get(connection)
    if not spec:
        return {
            "error": "Unsupported OpenCTI search connection",
            "message": f"Unsupported OpenCTI connection: {connection}",
            "data": {},
        }

    result = query_opencti(
        {
            "query": spec["query"],
            "variables": {"term": term, "limit": limit},
        }
    )
    if _has_opencti_edges(result, spec["root"]):
        return result

    if isinstance(result, dict) and result.get("error"):
        return result

    return {
        "error": f"No {connection} found",
        "message": f"No OpenCTI {connection} found for '{term}'",
        "data": {},
    }


def search_alert_context_in_opencti(alert: Dict[str, Any], limit: int = 5) -> Dict[str, Any]:
    terms = _extract_alert_search_terms(alert)
    connection_plan = {
        "ips": ["indicators", "reports", "incidents"],
        "domains": ["indicators", "reports", "incidents"],
        "cves": ["vulnerabilities", "reports", "incidents", "indicators"],
        "labels": ["labels", "reports", "incidents", "indicators"],
    }

    matches: List[Dict[str, Any]] = []
    attempts: List[Dict[str, Any]] = []
    for category, category_terms in terms.items():
        for term in category_terms:
            for connection in connection_plan.get(category, []):
                result = _search_opencti_connection(connection, term, limit=limit)
                match_entry = {
                    "category": category,
                    "term": term,
                    "connection": connection,
                    "result": result,
                }
                attempts.append(
                    {
                        "category": category,
                        "term": term,
                        "connection": connection,
                        "success": _has_opencti_edges(result, connection),
                        "error": result.get("error") if isinstance(result, dict) else None,
                    }
                )
                if _has_opencti_edges(result, connection):
                    matches.append(match_entry)

    if matches:
        return {
            "terms": terms,
            "matches": matches,
            "attempts": attempts,
            "match_count": len(matches),
        }

    return {
        "error": "OpenCTI alert-context search returned no matches",
        "message": "OpenCTI returned no broader alert-context matches for IP, domain, CVE, or labels",
        "terms": terms,
        "attempts": attempts,
        "matches": [],
    }


def _cti_context_has_hits(cti_context: Dict[str, Any]) -> bool:
    for value in cti_context.values():
        if not isinstance(value, dict):
            continue
        for key in ["details", "related_indicators"]:
            result = value.get(key)
            data = result.get("data") if isinstance(result, dict) and isinstance(result.get("data"), dict) else {}
            if data and not (isinstance(result, dict) and result.get("error")):
                return True
    return False

def get_indicator_details(indicator_value: str, indicator_type: str = "ipv4-addr") -> Dict[str, Any]:
    """Get details about a specific indicator.
    
    Args:
        indicator_value: The value of the indicator (e.g., IP address)
        indicator_type: The type of indicator (e.g., ipv4-addr, domain-name)
        
    Returns:
        Indicator details from OpenCTI
    """
    try:
        logger.info(f"Getting details for indicator: {indicator_value} (Type: {indicator_type})")
        
        # Create GraphQL query for indicator details
        graphql_query = {
            "query": """
            query Indicator($type: String!, $value: String!) {
                stixCyberObservables(filters: {mode: and, filters: [{key: "entity_type", values: [$type]}, {key: "value", values: [$value]}]}) {
                    edges {
                        node {
                            id
                            entity_type
                            value
                            created_at
                            objectLabel {
                                edges {
                                    node {
                                        value
                                        color
                                    }
                                }
                            }
                            objectMarking {
                                edges {
                                    node {
                                        definition
                                        x_opencti_color
                                    }
                                }
                            }
                            createdBy {
                                name
                            }
                        }
                    }
                }
            }
            """,
            "variables": {
                "type": indicator_type,
                "value": indicator_value
            }
        }
        
        # Query OpenCTI
        result = query_opencti(graphql_query)
        
        # Check if we got valid data from OpenCTI
        if result and "data" in result and result["data"]["stixCyberObservables"]["edges"]:
            return result
        else:
            # Expected when the observable is not in OpenCTI's knowledge base
            # (common for internal/asset IPs) — informational, not a problem.
            logger.info(f"No OpenCTI data for indicator {indicator_value}")
            return {
                "error": "Indicator not found",
                "message": f"No data found for indicator {indicator_value}",
                "data": {}
            }
            
    except Exception as e:
        logger.error(f"Error getting indicator details: {str(e)}")
        return {
            "error": "Indicator details query failed",
            "message": f"Failed to get indicator details: {str(e)}",
            "data": {}
        }

def get_observable_by_id(entity_id: str) -> Dict[str, Any]:
    """Fetch a single StixCyberObservable from OpenCTI by its internal ID.

    Used by the Teams Adaptive Card webhook handler to resolve an instance_id
    extracted from a playbook notification URL back to a structured entity
    (entity_type, value, x_opencti_score).

    Args:
        entity_id: OpenCTI internal UUID of the observable (e.g. from
                   https://<host>/dashboard/id/<entity_id>)

    Returns:
        Dict with keys {id, entity_type, value, x_opencti_score} or {} on miss.
    """
    try:
        logger.info(f"Resolving observable by id: {entity_id}")
        graphql_query = {
            "query": """
            query ObservableById($id: String!) {
                stixCyberObservables(
                    filters: {mode: and, filters: [{key: "id", values: [$id]}]}
                ) {
                    edges {
                        node {
                            id
                            entity_type
                            ... on IPv4Addr { value }
                            ... on IPv6Addr { value }
                            ... on DomainName { value }
                            ... on Url { value }
                            x_opencti_score
                        }
                    }
                }
            }
            """,
            "variables": {"id": entity_id},
        }
        result = query_opencti(graphql_query)
        edges = (
            (result or {}).get("data", {})
            .get("stixCyberObservables", {})
            .get("edges", [])
        )
        if edges:
            node = edges[0]["node"]
            return {
                "id": node.get("id", ""),
                "entity_type": node.get("entity_type", ""),
                "value": node.get("value", ""),
                "x_opencti_score": node.get("x_opencti_score"),
            }
        # Part of the multi-strategy report/observable resolver — a miss here just
        # means the next strategy is tried (e.g. resolving a report id). Not a problem.
        logger.debug(f"Observable {entity_id} not found in OpenCTI")
        return {}
    except Exception as exc:
        logger.error(f"get_observable_by_id({entity_id}) failed: {exc}")
        return {}


def get_report_observables_by_standard_id(report_id: str, opencti_id: str = "") -> Dict[str, Any]:
    """Resolve a Report STIX id (``report--<uuid>``) and return its IPv4/IPv6/Domain
    observables via the report's ``object_refs`` (the OpenCTI ``objects`` connection).

    Used by the /opencti/webhook handler when an OpenCTI playbook triggers DOA with
    only a Report standard_id (no observable). Without this, the webhook would
    proceed with ip=None, SIEM entity lookups would be skipped, and the bundle
    would be stamped ``watchlist-only`` (suppressing the doa_rm publish).

    Args:
        report_id: Report STIX standard_id (e.g. ``report--04514237-...``).

    Returns:
        Dict ``{"report_id": str, "name": str, "ips": [str], "domains": [str],
        "first_ip": str | ""}`` or ``{}`` when the report is not found / has no
        observables.
    """
    try:
        logger.info(f"Resolving report observables by standard_id: {report_id}")
        graphql_query = {
            "query": """
            query ReportObservables($id: String!) {
                reports(
                    filters: {mode: and, filters: [{key: "standard_id", values: [$id]}]}
                    first: 1
                ) {
                    edges {
                        node {
                            id
                            standard_id
                            name
                            objects {
                                edges {
                                    node {
                                        ... on StixCyberObservable {
                                            id
                                            entity_type
                                            ... on IPv4Addr { value }
                                            ... on IPv6Addr { value }
                                            ... on DomainName { value }
                                        }
                                        ... on Vulnerability {
                                            id
                                            entity_type
                                            name
                                        }
                                        ... on AttackPattern {
                                            id
                                            entity_type
                                            name
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            """,
            "variables": {"id": report_id},
        }
        result = query_opencti(graphql_query)
        edges = (
            (result or {}).get("data", {})
            .get("reports", {})
            .get("edges", [])
        )
        # Fallback 1: some OpenCTI versions store the original STIX ID under the
        # "stix_ids" filter key (the GraphQL filter key is "stix_ids"; the output
        # field is named "x_opencti_stix_ids" — they are different).
        if not edges:
            graphql_fallback = {
                "query": graphql_query["query"].replace(
                    '"standard_id"', '"stix_ids"'
                ),
                "variables": {"id": report_id},
            }
            result2 = query_opencti(graphql_fallback)
            edges = (
                (result2 or {}).get("data", {})
                .get("reports", {})
                .get("edges", [])
            )
        # Fallback 2: singular report(id:) using the same report_id.
        # OpenCTI's singular resolver sometimes finds the report when the plural
        # filter (standard_id / stix_ids) returns empty (different lookup path).
        if not edges:
            logger.info(f"Resolving report via singular query with report_id: {report_id}")
            _singular_q = {
                "query": """
                query ReportById($id: String!) {
                    report(id: $id) {
                        id
                        standard_id
                        name
                        objects {
                            edges {
                                node {
                                    ... on StixCyberObservable {
                                        id
                                        entity_type
                                        ... on IPv4Addr { value }
                                        ... on IPv6Addr { value }
                                        ... on DomainName { value }
                                    }
                                    ... on Vulnerability {
                                        id
                                        entity_type
                                        name
                                    }
                                    ... on AttackPattern {
                                        id
                                        entity_type
                                        name
                                    }
                                }
                            }
                        }
                    }
                }
                """,
                "variables": {"id": report_id},
            }
            _r3 = query_opencti(_singular_q)
            _node3 = (((_r3 or {}).get("data") or {}).get("report") or {})
            if _node3:
                edges = [{"node": _node3}]

        # Fallback 3: query by OpenCTI internal UUID (singular report() query).
        # Requires the caller to pass the x_opencti_id from the webhook payload.
        if not edges and opencti_id and opencti_id != report_id:
            logger.info(f"Resolving report by OpenCTI internal id: {opencti_id}")
            singular_query = {
                "query": """
                query ReportById($id: String!) {
                    report(id: $id) {
                        id
                        standard_id
                        name
                        objects {
                            edges {
                                node {
                                    ... on StixCyberObservable {
                                        id
                                        entity_type
                                        ... on IPv4Addr { value }
                                        ... on IPv6Addr { value }
                                        ... on DomainName { value }
                                    }
                                    ... on Vulnerability {
                                        id
                                        entity_type
                                        name
                                    }
                                    ... on AttackPattern {
                                        id
                                        entity_type
                                        name
                                    }
                                }
                            }
                        }
                    }
                }
                """,
                "variables": {"id": opencti_id},
            }
            result3 = query_opencti(singular_query)
            _report_node = ((result3 or {}).get("data", {}).get("report") or {})
            if _report_node:
                edges = [{"node": _report_node}]
        if not edges:
            logger.warning(f"Report {report_id} not found in OpenCTI")
            return {}
        node = edges[0]["node"]
        ips: List[str] = []
        domains: List[str] = []
        cves: List[str] = []
        for obj_edge in ((node.get("objects") or {}).get("edges") or []):
            obj = obj_edge.get("node") or {}
            etype = str(obj.get("entity_type") or "").lower()
            val = str(obj.get("value") or "")
            name = str(obj.get("name") or "")
            if "ipv4" in etype or "ipv6" in etype:
                if val and val not in ips:
                    ips.append(val)
            elif "domain" in etype:
                if val and val not in domains:
                    domains.append(val)
            elif "vulnerability" in etype:
                if name and name not in cves:
                    cves.append(name)
        result_dict = {
            "report_id": node.get("standard_id") or report_id,
            "name": node.get("name") or "",
            "ips": ips,
            "domains": domains,
            "cves": cves,
            "first_ip": ips[0] if ips else "",
        }
        logger.info(
            f"Report {report_id} resolved: name='{result_dict['name']}' "
            f"ips={len(ips)} domains={len(domains)} cves={len(cves)}"
        )
        return result_dict
    except Exception as exc:
        logger.error(f"get_report_observables_by_standard_id({report_id}) failed: {exc}")
        return {}


def get_related_indicators(indicator_value: str, indicator_type: str = "ipv4-addr", limit: int = 10) -> Dict[str, Any]:
    """Get indicators related to a specific indicator.
    
    Args:
        indicator_value: The value of the indicator (e.g., IP address)
        indicator_type: The type of indicator (e.g., ipv4-addr, domain-name)
        limit: Maximum number of related indicators to return
        
    Returns:
        Related indicators from OpenCTI
    """
    try:
        logger.info(f"Getting related indicators for: {indicator_value} (Type: {indicator_type})")
        
        # Create GraphQL query for related indicators
        graphql_query = {
            "query": """
            query RelatedIndicators($type: String!, $value: String!, $limit: Int!) {
                stixCyberObservables(filters: {mode: and, filters: [{key: "entity_type", values: [$type]}, {key: "value", values: [$value]}]}) {
                    edges {
                        node {
                            id
                            objectStixCoreRelationship {
                                edges {
                                    node {
                                        to {
                                            ... on StixCyberObservable {
                                                id
                                                entity_type
                                                value
                                                created_at
                                            }
                                        }
                                        relationship_type
                                    }
                                }
                            }
                        }
                    }
                }
            }
            """,
            "variables": {
                "type": indicator_type,
                "value": indicator_value,
                "limit": limit
            }
        }
        
        # Query OpenCTI
        result = query_opencti(graphql_query)
        
        # Check if we got valid data from OpenCTI
        if result and "data" in result and result["data"]["stixCyberObservables"]["edges"]:
            return result
        else:
            # Expected when the IOC has no related observables in OpenCTI — normal.
            logger.info(f"No related indicators in OpenCTI for {indicator_value}")
            return {
                "error": "Related indicators not found",
                "message": f"No related indicators found for {indicator_value}",
                "data": {}
            }
            
    except Exception as e:
        logger.error(f"Error getting related indicators: {str(e)}")
        return {
            "error": "Related indicators query failed",
            "message": f"Failed to get related indicators: {str(e)}",
            "data": {}
        }

def query_opencti_for_related_threat_intel(
    cves: List[str],
    ips: List[str],
    limit: int = 10,
) -> Dict[str, Any]:
    """Query OpenCTI for existing threat intelligence linked to CVEs and IPs.

    Called after publishing the STIX bundle to discover pre-existing threat intel
    (indicators, attack patterns, malware, intrusion sets) already in the platform.
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return {"skipped": True, "reason": "OpenCTI not configured"}

    results: Dict[str, Any] = {"cves": {}, "ips": {}, "found_objects": 0}

    for cve in (cves or [])[:20]:
        cve_query = {
            "query": """
            query FindByCVE($term: String!, $limit: Int!) {
                vulnerabilities(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            standard_id
                            name
                            description
                            x_opencti_score
                        }
                    }
                }
                stixCoreRelationships(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            relationship_type
                            from { ... on StixDomainObject { id standard_id entity_type name } }
                            to { ... on StixDomainObject { id standard_id entity_type name } }
                        }
                    }
                }
            }
            """,
            "variables": {"term": cve, "limit": limit},
        }
        result = query_opencti(cve_query)
        data = result.get("data") if isinstance(result, dict) else {}
        vuln_edges = ((data or {}).get("vulnerabilities") or {}).get("edges") or []
        rel_edges = ((data or {}).get("stixCoreRelationships") or {}).get("edges") or []
        if vuln_edges or rel_edges:
            results["cves"][cve] = {
                "vulnerabilities": [e.get("node") for e in vuln_edges if isinstance(e, dict)],
                "relationships": [e.get("node") for e in rel_edges if isinstance(e, dict)],
            }
            results["found_objects"] += len(vuln_edges) + len(rel_edges)

    for ip in (ips or [])[:10]:
        ip_query = {
            "query": """
            query FindByIP($term: String!, $limit: Int!) {
                indicators(search: $term, first: $limit) {
                    edges {
                        node {
                            id
                            standard_id
                            name
                            pattern
                            x_opencti_score
                        }
                    }
                }
            }
            """,
            "variables": {"term": ip, "limit": limit},
        }
        result = query_opencti(ip_query)
        data = result.get("data") if isinstance(result, dict) else {}
        ind_edges = ((data or {}).get("indicators") or {}).get("edges") or []
        if ind_edges:
            results["ips"][ip] = {
                "indicators": [e.get("node") for e in ind_edges if isinstance(e, dict)],
            }
            results["found_objects"] += len(ind_edges)

    logger.info(
        "OpenCTI bidirectional query: %d CVEs checked, %d IPs checked, %d objects found",
        len(cves or []), len(ips or []), results["found_objects"],
    )
    return results


def fetch_attack_patterns_by_technique_ids(technique_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Fetch real attack-pattern objects from OpenCTI by ATT&CK technique ID.

    Queries OpenCTI's knowledge base for each technique ID and returns a
    mapping of normalised technique ID → raw OpenCTI node dict.  Only objects
    actually present in OpenCTI are returned; callers must handle missing IDs.

    No description is synthesised — if OpenCTI is unreachable the function
    returns an empty dict and the caller falls back to a minimal stub.
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return {}

    results: Dict[str, Dict[str, Any]] = {}
    for tech_id in (technique_ids or []):
        normalised = tech_id.upper()
        try:
            result = query_opencti({
                "query": """
                query APByMitreId($mitre_id: Any!) {
                    attackPatterns(
                        filters: {
                            mode: and,
                            filters: [{key: "x_mitre_id", values: [$mitre_id]}],
                            filterGroups: []
                        },
                        first: 1
                    ) {
                        edges {
                            node {
                                id
                                name
                                description
                                x_mitre_id
                                killChainPhases { kill_chain_name phase_name }
                                x_mitre_platforms
                                x_mitre_detection
                            }
                        }
                    }
                }
                """,
                "variables": {"mitre_id": normalised},
            })
            edges = (
                (((result or {}).get("data") or {}).get("attackPatterns") or {}).get("edges") or []
            )
            if edges:
                node = (edges[0] or {}).get("node") or {}
                # OpenCTI's GraphQL field is camelCase (``killChainPhases``);
                # remap to STIX snake_case (``kill_chain_phases``) so the rest
                # of the codebase (which builds STIX 2.1 objects) finds it.
                if 'killChainPhases' in node and 'kill_chain_phases' not in node:
                    node['kill_chain_phases'] = node.pop('killChainPhases') or []
                if node.get("name"):
                    results[normalised] = node
        except Exception as exc:
            logger.debug("OpenCTI attack-pattern fetch failed for %s: %s", normalised, exc)

    if results:
        logger.info(
            "Fetched %d attack-pattern(s) from OpenCTI: %s",
            len(results), list(results.keys()),
        )
    return results


def _attack_pattern_standard_ids(technique_ids: List[str]) -> Dict[str, str]:
    """Resolve ATT&CK technique IDs (e.g. ``T1071.001``) to OpenCTI
    **internal** UUIDs (the ``id`` field, not ``standard_id``).

    OpenCTI's ``stixCoreRelationships.toId`` argument is matched against
    the internal UUID, so returning ``standard_id`` here would silently
    yield zero matches.  The name is retained for historical reasons.

    Returns mapping ``technique_id → internal UUID`` for the technique IDs
    that exist in OpenCTI.
    """
    ap_map: Dict[str, str] = {}
    _wanted = [str(t).upper() for t in (technique_ids or []) if str(t or "").strip()]
    if not _wanted:
        return ap_map

    if OPENCTI_BATCH_LOOKUPS and len(_wanted) > 1:
        # One query for every technique instead of one per technique. The filter
        # already takes a values LIST, so this is the same query shape with more
        # values, not a new one. `x_mitre_id` comes back on each node, which is
        # what maps the result rows back to the requested ids.
        try:
            result = query_opencti({
                "query": """
                query APInternalIdBatch($mitre_ids: [Any!]!, $limit: Int!) {
                    attackPatterns(
                        filters: {
                            mode: and,
                            filters: [{key: "x_mitre_id", values: $mitre_ids}],
                            filterGroups: []
                        },
                        first: $limit
                    ) {
                        edges { node { id standard_id x_mitre_id } }
                    }
                }
                """,
                "variables": {"mitre_ids": _wanted, "limit": max(len(_wanted) * 2, 10)},
            })
            if not (isinstance(result, dict) and result.get("errors")):
                edges = (
                    (((result or {}).get("data") or {}).get("attackPatterns") or {}).get("edges") or []
                )
                for edge in edges:
                    node = (edge or {}).get("node") or {}
                    mid = str(node.get("x_mitre_id") or "").upper()
                    if mid in _wanted and node.get("id"):
                        ap_map.setdefault(mid, node["id"])
                if ap_map:
                    logger.debug(
                        "Resolved %d/%d attack-pattern id(s) in one batched query",
                        len(ap_map), len(_wanted),
                    )
                    return ap_map
            else:
                logger.warning(
                    "Batched attack-pattern id lookup rejected (%s); falling back to per-id queries",
                    _first_graphql_error(result),
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Batched attack-pattern id lookup failed (%s); falling back", exc)

    for tech_id in _wanted:
        normalised = tech_id.upper()
        try:
            result = query_opencti({
                "query": """
                query APInternalId($mitre_id: Any!) {
                    attackPatterns(
                        filters: {
                            mode: and,
                            filters: [{key: "x_mitre_id", values: [$mitre_id]}],
                            filterGroups: []
                        },
                        first: 1
                    ) {
                        edges { node { id standard_id x_mitre_id } }
                    }
                }
                """,
                "variables": {"mitre_id": normalised},
            })
            edges = (
                (((result or {}).get("data") or {}).get("attackPatterns") or {}).get("edges") or []
            )
            if edges:
                node = (edges[0] or {}).get("node") or {}
                internal_id = node.get("id")
                if internal_id:
                    ap_map[normalised] = internal_id
        except Exception as exc:
            logger.debug("OpenCTI AP id lookup failed for %s: %s", normalised, exc)
    return ap_map


def _vulnerability_internal_ids(cve_names: List[str]) -> Dict[str, str]:
    """Resolve CVE names (e.g. ``CVE-2021-42013``) to OpenCTI internal UUIDs.

    Returns a mapping ``CVE-name (upper) → internal id``. CVEs that aren't
    present in OpenCTI are simply omitted.
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return {}
    cve_map: Dict[str, str] = {}
    _wanted: List[str] = []
    for raw in (cve_names or []):
        _n = str(raw or '').strip().upper()
        if _n and _n not in _wanted:
            _wanted.append(_n)
    if not _wanted:
        return cve_map

    if OPENCTI_BATCH_LOOKUPS and len(_wanted) > 1:
        # Same filter shape as the per-name query below, with more values in the
        # already list-typed `values` argument. `name` comes back on each node,
        # which is what maps rows to the requested CVEs.
        try:
            result = query_opencti({
                "query": """
                query VulnIdBatch($names: [Any!]!, $limit: Int!) {
                  vulnerabilities(
                    filters: {mode: and, filters: [{key: "name", values: $names}], filterGroups: []},
                    first: $limit
                  ) { edges { node { id name } } }
                }
                """,
                "variables": {"names": _wanted, "limit": max(len(_wanted) * 2, 10)},
            })
            if isinstance(result, dict) and result.get("errors"):
                logger.warning(
                    "Batched vulnerability id lookup rejected (%s); falling back to per-CVE queries",
                    _first_graphql_error(result),
                )
            else:
                edges = (((result or {}).get("data") or {}).get("vulnerabilities") or {}).get("edges") or []
                for edge in edges:
                    node = (edge or {}).get("node") or {}
                    nm = str(node.get("name") or '').strip().upper()
                    if nm in _wanted and node.get("id"):
                        cve_map.setdefault(nm, node["id"])
                if cve_map:
                    logger.debug(
                        "Resolved %d/%d vulnerability id(s) in one batched query",
                        len(cve_map), len(_wanted),
                    )
                    return cve_map
        except Exception as exc:  # noqa: BLE001
            logger.warning("Batched vulnerability id lookup failed (%s); falling back", exc)

    for name in _wanted:
        if name in cve_map:
            continue
        try:
            result = query_opencti({
                "query": """
                query VulnId($name: Any!) {
                  vulnerabilities(
                    filters: {mode: and, filters: [{key: "name", values: [$name]}], filterGroups: []},
                    first: 5
                  ) { edges { node { id name } } }
                }
                """,
                "variables": {"name": name},
            })
            edges = (((result or {}).get("data") or {}).get("vulnerabilities") or {}).get("edges") or []
            for edge in edges:
                node = (edge or {}).get("node") or {}
                if str(node.get("name") or '').strip().upper() == name and node.get("id"):
                    cve_map[name] = node["id"]
                    break
        except Exception as exc:
            logger.debug("OpenCTI vuln id lookup failed for %s: %s", name, exc)
    return cve_map


def fetch_adversaries_by_cves(cve_names: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    """Return malware and threat-actor/intrusion-set SDOs that ``target`` or
    ``exploit`` any of the given CVEs in OpenCTI.

    Returns a dict ``{"malware": [...], "actors": [...]}``. Each entry contains
    a list of CVEs the entity is linked to under ``cve_ids`` so the caller can
    materialise real STIX relationships.  Pure pass-through — no synthesis.
    """
    out: Dict[str, List[Dict[str, Any]]] = {"malware": [], "actors": []}
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return out
    vuln_ids = _vulnerability_internal_ids(cve_names)
    if not vuln_ids:
        return out

    malware_seen: Dict[str, Dict[str, Any]] = {}
    actor_seen: Dict[str, Dict[str, Any]] = {}

    for cve_name, vuln_id in vuln_ids.items():
        try:
            result = query_opencti({
                "query": """
                query RelByVuln($id: [String]!) {
                  stixCoreRelationships(toId: $id, first: 100) {
                    edges {
                      node {
                        relationship_type
                        from {
                          ... on Malware {
                            id standard_id entity_type name description malware_types is_family aliases
                          }
                          ... on ThreatActor {
                            id standard_id entity_type name description aliases threat_actor_types sophistication resource_level primary_motivation
                          }
                          ... on IntrusionSet {
                            id standard_id entity_type name description aliases resource_level primary_motivation
                          }
                        }
                      }
                    }
                  }
                }
                """,
                "variables": {"id": [vuln_id]},
            })
            edges = (((result or {}).get("data") or {}).get("stixCoreRelationships") or {}).get("edges") or []
            for edge in edges:
                node = (edge or {}).get("node") or {}
                rel_type = str(node.get("relationship_type") or '').lower()
                if rel_type not in {"targets", "exploits"}:
                    continue
                src = node.get("from") or {}
                ent_type = str(src.get("entity_type") or '').lower()
                sid = src.get("standard_id") or src.get("id")
                name = src.get("name")
                if not (sid and name):
                    continue
                if ent_type == "malware":
                    entry = malware_seen.setdefault(sid, {
                        "id": sid,
                        "name": name,
                        "description": src.get("description") or "",
                        "malware_types": src.get("malware_types") or [],
                        "is_family": bool(src.get("is_family")),
                        "aliases": src.get("aliases") or [],
                        "cve_ids": [],
                    })
                    if cve_name not in entry["cve_ids"]:
                        entry["cve_ids"].append(cve_name)
                elif ent_type in {"threat-actor", "threat-actor-group", "threat-actor-individual", "intrusion-set"}:
                    entry = actor_seen.setdefault(sid, {
                        "id": sid,
                        "entity_type": src.get("entity_type") or "Threat-Actor",
                        "name": name,
                        "description": src.get("description") or "",
                        "aliases": src.get("aliases") or [],
                        "threat_actor_types": src.get("threat_actor_types") or [],
                        "sophistication": src.get("sophistication"),
                        "resource_level": src.get("resource_level"),
                        "primary_motivation": src.get("primary_motivation"),
                        "cve_ids": [],
                    })
                    if cve_name not in entry["cve_ids"]:
                        entry["cve_ids"].append(cve_name)
        except Exception as exc:
            logger.debug("OpenCTI CVE adversary fetch failed for %s: %s", cve_name, exc)

    out["malware"] = list(malware_seen.values())
    out["actors"] = list(actor_seen.values())
    if out["malware"] or out["actors"]:
        logger.info(
            "Fetched %d malware + %d actor(s) directly linked to %d CVE(s) from OpenCTI",
            len(out["malware"]), len(out["actors"]), len(vuln_ids),
        )
    return out


def fetch_malware_by_attack_patterns(technique_ids: List[str]) -> List[Dict[str, Any]]:
    """Return real malware SDOs that use any of the given ATT&CK techniques.

    Resolves technique IDs to OpenCTI attack-pattern standard IDs, then
    queries ``stixCoreRelationships`` for ``uses`` edges with ``toId`` =
    AP and ``fromTypes`` = ``Malware``.  Only objects present in OpenCTI
    are returned — no synthesis.
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return []
    ap_ids = _attack_pattern_standard_ids(technique_ids)
    if not ap_ids:
        return []
    seen: Dict[str, Dict[str, Any]] = {}
    for tech_id, ap_sid in ap_ids.items():
        try:
            result = query_opencti({
                "query": """
                query MalwareByAP($ap_id: [String]!) {
                    stixCoreRelationships(
                        fromTypes: ["Malware"],
                        toId: $ap_id,
                        relationship_type: "uses",
                        first: 50
                    ) {
                        edges {
                            node {
                                from {
                                    ... on Malware {
                                        id standard_id name description malware_types is_family aliases
                                    }
                                }
                            }
                        }
                    }
                }
                """,
                "variables": {"ap_id": [ap_sid]},
            })
            edges = (
                (((result or {}).get("data") or {}).get("stixCoreRelationships") or {}).get("edges") or []
            )
            for edge in edges:
                src = ((edge or {}).get("node") or {}).get("from") or {}
                m_id = src.get("standard_id") or src.get("id")
                if not m_id or not src.get("name"):
                    continue
                entry = seen.setdefault(m_id, {
                    "id": m_id,
                    "name": src.get("name"),
                    "description": src.get("description") or "",
                    "malware_types": src.get("malware_types") or [],
                    "is_family": bool(src.get("is_family")),
                    "aliases": src.get("aliases") or [],
                    "technique_ids": [],
                })
                if tech_id not in entry["technique_ids"]:
                    entry["technique_ids"].append(tech_id)
        except Exception as exc:
            logger.debug("OpenCTI malware fetch failed for %s/%s: %s", tech_id, ap_sid, exc)
    malware_list = list(seen.values())
    if malware_list:
        logger.info("Fetched %d malware SDO(s) from OpenCTI", len(malware_list))
    return malware_list


def fetch_course_of_action_by_attack_patterns(
    technique_ids: List[str],
    *,
    exclude_authors: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Return real course-of-action SDOs that mitigate any of the given
    ATT&CK techniques.

    Two-step lookup via attack-pattern standard IDs.  Queries
    ``stixCoreRelationships`` with ``relationship_type=mitigates``,
    ``toId=AP`` and ``fromTypes=["Course-Of-Action"]``.  Only objects present
    in OpenCTI are returned — no synthesis.

    ``exclude_authors`` lists identities (OpenCTI internal id, standard id or
    name) whose ``mitigates`` edges are ignored. DOA passes its own identity
    here for the final report, because OpenCTI also holds the edges DOA pushed
    in earlier runs, and reading them back lets DOA corroborate itself. An edge
    with no recorded author is kept: its authorship is not proven. Left at
    ``None``, the query, its fields and the result are exactly as before.

    Output entries have shape::

        {
            "id": <standard_id>,
            "name": <str>,
            "description": <str>,
            "labels": [...],
            "external_references": [...],
            "technique_ids": [<T-id>, ...],
        }
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return []
    ap_ids = _attack_pattern_standard_ids(technique_ids)
    if not ap_ids:
        return []
    seen: Dict[str, Dict[str, Any]] = {}
    # internal id -> technique id, so a batched result can be mapped back
    _by_internal = {sid: tech for tech, sid in ap_ids.items()}
    _excluded_authors = {
        str(value).strip().lower() for value in (exclude_authors or []) if str(value or "").strip()
    }
    _own_edges_ignored = 0

    def _absorb(edges: List[Any], fallback_tech: Optional[str]) -> None:
        nonlocal _own_edges_ignored
        for edge in edges:
            node = (edge or {}).get("node") or {}
            if _excluded_authors:
                _author = node.get("createdBy") or {}
                if any(
                    str(_author.get(key) or "").strip().lower() in _excluded_authors
                    for key in ("id", "standard_id", "name")
                ):
                    _own_edges_ignored += 1
                    continue
            src = node.get("from") or {}
            c_id = src.get("standard_id") or src.get("id")
            name = src.get("name")
            if not c_id or not name:
                continue
            # Which technique this CoA mitigates. In the batched form it comes
            # from the relationship's `to` side; in the per-id form the caller
            # already knows.
            _dst = node.get("to") or {}
            tech = (
                _by_internal.get(_dst.get("id"))
                or _by_internal.get(_dst.get("standard_id"))
                or (str(_dst.get("x_mitre_id") or "").upper() or None)
                or fallback_tech
            )
            ext_refs: List[Dict[str, Any]] = []
            for er in (((src.get("externalReferences") or {}).get("edges")) or []):
                n = (er or {}).get("node") or {}
                if n.get("source_name"):
                    ref = {"source_name": n.get("source_name")}
                    if n.get("external_id"):
                        ref["external_id"] = n.get("external_id")
                    if n.get("url"):
                        ref["url"] = n.get("url")
                    if n.get("description"):
                        ref["description"] = n.get("description")
                    ext_refs.append(ref)
            entry = seen.setdefault(c_id, {
                "id": c_id,
                "name": name,
                "description": src.get("description") or "",
                "external_references": ext_refs,
                "technique_ids": [],
            })
            if tech and tech not in entry["technique_ids"]:
                entry["technique_ids"].append(tech)

    _COA_FROM = """
                                from {
                                    ... on CourseOfAction {
                                        id standard_id name description x_opencti_aliases x_mitre_id
                                        externalReferences { edges { node { source_name external_id url description } } }
                                    }
                                }"""
    # The edge's author, requested only when some authors are to be ignored, so
    # the default query stays exactly as it was.
    _REL_AUTHOR = """
                                createdBy { id standard_id name }""" if _excluded_authors else ""

    _batched = False
    if OPENCTI_BATCH_LOOKUPS and len(ap_ids) > 1:
        # `toId` is already declared [String]!, and the per-technique form passes
        # a one-element list. Batching is the same query with more values, plus
        # the `to` side so each CoA can still be attributed to its technique.
        try:
            result = query_opencti({
                "query": """
                query CoAByAPBatch($ap_id: [String]!, $limit: Int!) {
                    stixCoreRelationships(
                        fromTypes: ["Course-Of-Action"],
                        toId: $ap_id,
                        relationship_type: "mitigates",
                        first: $limit
                    ) {
                        edges {
                            node {
""" + _COA_FROM + _REL_AUTHOR + """
                                to { ... on AttackPattern { id standard_id x_mitre_id } }
                            }
                        }
                    }
                }
                """,
                "variables": {"ap_id": list(ap_ids.values()), "limit": OPENCTI_BATCH_REL_LIMIT},
            })
            if isinstance(result, dict) and result.get("errors"):
                logger.warning(
                    "Batched CoA-by-technique fetch rejected (%s); falling back to per-technique queries",
                    _first_graphql_error(result),
                )
            else:
                edges = (
                    (((result or {}).get("data") or {}).get("stixCoreRelationships") or {}).get("edges") or []
                )
                if len(edges) >= OPENCTI_BATCH_REL_LIMIT:
                    logger.warning(
                        "Batched CoA-by-technique fetch hit the %d-row cap; some remediation "
                        "may be missing. Raise DOA_OPENCTI_BATCH_REL_LIMIT.",
                        OPENCTI_BATCH_REL_LIMIT,
                    )
                _absorb(edges, None)
                _batched = True
                logger.debug(
                    "Fetched CoAs for %d technique(s) in one batched query", len(ap_ids)
                )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Batched CoA-by-technique fetch failed (%s); falling back", exc)

    if not _batched:
        for tech_id, ap_sid in ap_ids.items():
            try:
                result = query_opencti({
                    "query": """
                    query CoAByAP($ap_id: [String]!) {
                        stixCoreRelationships(
                            fromTypes: ["Course-Of-Action"],
                            toId: $ap_id,
                            relationship_type: "mitigates",
                            first: 50
                        ) {
                            edges {
                                node {
""" + _COA_FROM + _REL_AUTHOR + """
                                }
                            }
                        }
                    }
                    """,
                    "variables": {"ap_id": [ap_sid]},
                })
                edges = (
                    (((result or {}).get("data") or {}).get("stixCoreRelationships") or {}).get("edges") or []
                )
                _absorb(edges, tech_id)
            except Exception as exc:
                logger.debug("OpenCTI CoA fetch failed for %s/%s: %s", tech_id, ap_sid, exc)
    if _own_edges_ignored:
        logger.info(
            "CoA-by-technique fetch: ignored %d 'mitigates' edge(s) authored by an excluded "
            "identity (DOA's own earlier pushes)",
            _own_edges_ignored,
        )
    coa_list = list(seen.values())
    if coa_list:
        logger.info("Fetched %d course-of-action SDO(s) from OpenCTI", len(coa_list))
    return coa_list


def fetch_course_of_action_by_vulnerabilities(
    cve_names: List[str],
    *,
    exclude_authors: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Return real course-of-action SDOs that mitigate any of the given CVEs.

    Looks up each CVE name in OpenCTI, then queries ``stixCoreRelationships``
    with ``relationship_type=mitigates`` and ``toId=vuln_internal_id``.  Used
    so DOA never embeds static vendor-advisory text; remediation comes from
    the operator-curated OpenCTI knowledge base.

    ``exclude_authors`` works as in :func:`fetch_course_of_action_by_attack_patterns`:
    'mitigates' edges authored by one of these identities (DOA's own earlier
    pushes read back) are ignored. Left at ``None``, the query, its fields and
    the result are exactly as before.

    Output entry shape mirrors :func:`fetch_course_of_action_by_attack_patterns`
    but uses ``cve_ids`` instead of ``technique_ids``.
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return []
    cve_id_map = _vulnerability_internal_ids(cve_names)
    if not cve_id_map:
        return []
    seen: Dict[str, Dict[str, Any]] = {}
    # internal id -> CVE name, so a batched result can be mapped back
    _by_internal = {vid: cve for cve, vid in cve_id_map.items()}
    _excluded_authors = {
        str(value).strip().lower() for value in (exclude_authors or []) if str(value or "").strip()
    }
    _own_edges_ignored = 0

    def _absorb_vuln(edges: List[Any], fallback_cve: Optional[str]) -> None:
        nonlocal _own_edges_ignored
        for edge in edges:
            node = (edge or {}).get("node") or {}
            if _excluded_authors:
                _author = node.get("createdBy") or {}
                if any(
                    str(_author.get(key) or "").strip().lower() in _excluded_authors
                    for key in ("id", "standard_id", "name")
                ):
                    _own_edges_ignored += 1
                    continue
            src = node.get("from") or {}
            c_id = src.get("standard_id") or src.get("id")
            name = src.get("name")
            if not c_id or not name:
                continue
            _dst = node.get("to") or {}
            cve = (
                _by_internal.get(_dst.get("id"))
                or (str(_dst.get("name") or "").strip().upper() or None)
                or fallback_cve
            )
            ext_refs: List[Dict[str, Any]] = []
            for er in (((src.get("externalReferences") or {}).get("edges")) or []):
                n = (er or {}).get("node") or {}
                if n.get("source_name"):
                    ref = {"source_name": n.get("source_name")}
                    if n.get("external_id"):
                        ref["external_id"] = n.get("external_id")
                    if n.get("url"):
                        ref["url"] = n.get("url")
                    if n.get("description"):
                        ref["description"] = n.get("description")
                    ext_refs.append(ref)
            entry = seen.setdefault(c_id, {
                "id": c_id,
                "name": name,
                "description": src.get("description") or "",
                "external_references": ext_refs,
                "cve_ids": [],
            })
            if cve and cve not in entry["cve_ids"]:
                entry["cve_ids"].append(cve)

    _VULN_COA_FROM = """
                                from {
                                    ... on CourseOfAction {
                                        id standard_id name description x_opencti_aliases x_mitre_id
                                        externalReferences { edges { node { source_name external_id url description } } }
                                    }
                                }"""
    # The edge's author, requested only when some authors are to be ignored, so
    # the default query stays exactly as it was.
    if _excluded_authors:
        _VULN_COA_FROM += """
                                createdBy { id standard_id name }"""

    _batched = False
    if OPENCTI_BATCH_LOOKUPS and len(cve_id_map) > 1:
        try:
            result = query_opencti({
                "query": """
                query CoAByVulnBatch($vid: [String]!, $limit: Int!) {
                    stixCoreRelationships(
                        fromTypes: ["Course-Of-Action"],
                        toId: $vid,
                        relationship_type: "mitigates",
                        first: $limit
                    ) {
                        edges {
                            node {
""" + _VULN_COA_FROM + """
                                to { ... on Vulnerability { id standard_id name } }
                            }
                        }
                    }
                }
                """,
                "variables": {"vid": list(cve_id_map.values()), "limit": OPENCTI_BATCH_REL_LIMIT},
            })
            if isinstance(result, dict) and result.get("errors"):
                logger.warning(
                    "Batched CoA-by-CVE fetch rejected (%s); falling back to per-CVE queries",
                    _first_graphql_error(result),
                )
            else:
                edges = (
                    (((result or {}).get("data") or {}).get("stixCoreRelationships") or {}).get("edges") or []
                )
                if len(edges) >= OPENCTI_BATCH_REL_LIMIT:
                    logger.warning(
                        "Batched CoA-by-CVE fetch hit the %d-row cap; some remediation may be "
                        "missing. Raise DOA_OPENCTI_BATCH_REL_LIMIT.",
                        OPENCTI_BATCH_REL_LIMIT,
                    )
                _absorb_vuln(edges, None)
                _batched = True
        except Exception as exc:  # noqa: BLE001
            logger.warning("Batched CoA-by-CVE fetch failed (%s); falling back", exc)

    if not _batched:
        for cve_name, vuln_id in cve_id_map.items():
            try:
                result = query_opencti({
                    "query": """
                    query CoAByVuln($vid: [String]!) {
                        stixCoreRelationships(
                            fromTypes: ["Course-Of-Action"],
                            toId: $vid,
                            relationship_type: "mitigates",
                            first: 50
                        ) {
                            edges {
                                node {
""" + _VULN_COA_FROM + """
                                }
                            }
                        }
                    }
                    """,
                    "variables": {"vid": [vuln_id]},
                })
                edges = (
                    (((result or {}).get("data") or {}).get("stixCoreRelationships") or {}).get("edges") or []
                )
                _absorb_vuln(edges, cve_name)
            except Exception as exc:
                logger.debug("OpenCTI CoA-by-vuln fetch failed for %s/%s: %s", cve_name, vuln_id, exc)
    if _own_edges_ignored:
        logger.info(
            "CoA-by-CVE fetch: ignored %d 'mitigates' edge(s) authored by an excluded identity "
            "(DOA's own earlier pushes)",
            _own_edges_ignored,
        )
    coa_list = list(seen.values())
    if coa_list:
        logger.info("Fetched %d CVE-linked course-of-action SDO(s) from OpenCTI", len(coa_list))
    return coa_list


def fetch_threat_actors_by_attack_patterns(technique_ids: List[str]) -> List[Dict[str, Any]]:
    """Return real threat-actor / intrusion-set SDOs that use any of the
    given ATT&CK techniques.  Two-step lookup via attack-pattern standard IDs.
    Only objects present in OpenCTI are returned — no synthesis.
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return []
    ap_ids = _attack_pattern_standard_ids(technique_ids)
    if not ap_ids:
        return []
    seen: Dict[str, Dict[str, Any]] = {}
    for tech_id, ap_sid in ap_ids.items():
        try:
            result = query_opencti({
                "query": """
                query ActorByAP($ap_id: [String]!) {
                    stixCoreRelationships(
                        fromTypes: ["Threat-Actor-Group", "Threat-Actor-Individual", "Intrusion-Set"],
                        toId: $ap_id,
                        relationship_type: "uses",
                        first: 50
                    ) {
                        edges {
                            node {
                                from {
                                    ... on ThreatActor {
                                        id standard_id entity_type name description aliases threat_actor_types sophistication resource_level primary_motivation
                                    }
                                    ... on IntrusionSet {
                                        id standard_id entity_type name description aliases resource_level primary_motivation
                                    }
                                }
                            }
                        }
                    }
                }
                """,
                "variables": {"ap_id": [ap_sid]},
            })
            edges = (
                (((result or {}).get("data") or {}).get("stixCoreRelationships") or {}).get("edges") or []
            )
            for edge in edges:
                src = ((edge or {}).get("node") or {}).get("from") or {}
                a_id = src.get("standard_id") or src.get("id")
                if not a_id or not src.get("name"):
                    continue
                entry = seen.setdefault(a_id, {
                    "id": a_id,
                    "entity_type": src.get("entity_type") or "Threat-Actor",
                    "name": src.get("name"),
                    "description": src.get("description") or "",
                    "aliases": src.get("aliases") or [],
                    "threat_actor_types": src.get("threat_actor_types") or [],
                    "sophistication": src.get("sophistication"),
                    "resource_level": src.get("resource_level"),
                    "primary_motivation": src.get("primary_motivation"),
                    "technique_ids": [],
                })
                if tech_id not in entry["technique_ids"]:
                    entry["technique_ids"].append(tech_id)
        except Exception as exc:
            logger.debug("OpenCTI actor fetch failed for %s/%s: %s", tech_id, ap_sid, exc)
    actor_list = list(seen.values())
    if actor_list:
        logger.info("Fetched %d threat-actor/intrusion-set SDO(s) from OpenCTI", len(actor_list))
    return actor_list


def fetch_vulnerability_descriptions(cve_names: List[str]) -> Dict[str, str]:
    """Fetch vulnerability descriptions from OpenCTI for a batch of CVE names.

    Returns a mapping of CVE name → description for CVEs that have descriptions
    in the OpenCTI knowledge base.
    """
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return {}

    descriptions: Dict[str, str] = {}
    for cve in (cve_names or [])[:30]:
        try:
            result = query_opencti({
                "query": """
                query VulnDesc($term: String!) {
                    vulnerabilities(search: $term, first: 1) {
                        edges {
                            node { name description }
                        }
                    }
                }
                """,
                "variables": {"term": cve},
            })
            edges = (((result or {}).get("data") or {}).get("vulnerabilities") or {}).get("edges") or []
            for edge in edges:
                node = (edge or {}).get("node") or {}
                name = (node.get("name") or "").strip()
                desc = (node.get("description") or "").strip()
                if name.upper() == cve.upper() and desc:
                    descriptions[cve] = desc
                    break
        except Exception as exc:
            logger.debug("Failed to fetch description for %s: %s", cve, exc)
    if descriptions:
        logger.info("Fetched %d vulnerability description(s) from OpenCTI", len(descriptions))
    return descriptions


_VULN_SCORE_FIELDS = (
    "x_opencti_cvss_vector_string", "x_opencti_cvss_base_score", "x_opencti_cvss_base_severity",
    "x_opencti_cvss_v4_vector_string", "x_opencti_cvss_v4_base_score", "x_opencti_cvss_v4_base_severity",
    "x_opencti_cvss_v2_vector_string", "x_opencti_cvss_v2_base_score", "x_opencti_cwe",
    "x_opencti_cisa_kev",
)


def fetch_vulnerability_scores(cve_names: List[str]) -> Dict[str, Dict[str, Any]]:
    """OpenCTI's own CVSS (v3, v4, v2), CWE and CISA KEV values for the given
    CVEs, in one read-only query: {CVE: {field: value}} with only the fields
    OpenCTI fills. A CVE OpenCTI does not hold, or holds without any, is left out."""
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return {}
    wanted = list(dict.fromkeys(str(c or "").strip().upper() for c in cve_names or [] if str(c or "").strip()))
    if not wanted:
        return {}
    try:
        result = query_opencti({
            "query": "query VulnScores($names: [Any!]!, $limit: Int!) { vulnerabilities(filters: {mode: and, "
                     "filters: [{key: \"name\", values: $names}], filterGroups: []}, first: $limit) "
                     "{ edges { node { name " + " ".join(_VULN_SCORE_FIELDS) + " } } } }",
            "variables": {"names": wanted, "limit": max(len(wanted) * 2, 10)},
        })
    except Exception as exc:  # noqa: BLE001
        logger.debug("OpenCTI vulnerability score lookup failed: %s", exc)
        return {}
    scores: Dict[str, Dict[str, Any]] = {}
    for edge in (((result or {}).get("data") or {}).get("vulnerabilities") or {}).get("edges") or []:
        node = (edge or {}).get("node") or {}
        name = str(node.get("name") or "").strip().upper()
        values = {k: node[k] for k in _VULN_SCORE_FIELDS if node.get(k) not in (None, "", []) and node.get(k) is not False}
        if name in wanted and values:
            scores.setdefault(name, values)
    return scores


# Inline fragments shared by both report projections below.
#
# A node whose concrete type matches NO inline fragment comes back as an empty
# object `{}` — GraphQL simply selects nothing from it. _graphql_node_to_stix
# then finds no `standard_id` and drops it. So this fragment list is not merely
# "what detail we fetch": it is the exhaustive set of object types a report can
# carry into DOA at all. Anything missing here is silently deleted from the
# report on the way in.
_REPORT_FRAGMENTS_CORE = """
          ... on IPv4Addr { id standard_id entity_type value }
          ... on DomainName { id standard_id entity_type value }
          ... on Indicator { id standard_id entity_type name pattern pattern_type valid_from }
          ... on Vulnerability { id standard_id entity_type name description x_opencti_score }
          ... on Malware { id standard_id entity_type name description malware_types is_family }
          ... on AttackPattern { id standard_id entity_type name description x_mitre_id killChainPhases { kill_chain_name phase_name } }
          ... on CourseOfAction { id standard_id entity_type name description }
          ... on ThreatActor { id standard_id entity_type name description threat_actor_types }
          ... on StixCoreRelationship { id standard_id entity_type relationship_type
              from { ... on StixDomainObject { id standard_id entity_type } ... on StixCyberObservable { id standard_id entity_type }
                     ... on StixRelationship { id standard_id entity_type } ... on MarkingDefinition { id standard_id entity_type } }
              to { ... on StixDomainObject { id standard_id entity_type } ... on StixCyberObservable { id standard_id entity_type }
                   ... on StixRelationship { id standard_id entity_type } ... on MarkingDefinition { id standard_id entity_type } }
          }
          ... on Identity { id standard_id entity_type name description identity_class }
          ... on Infrastructure { id standard_id entity_type name description infrastructure_types }
          ... on MarkingDefinition { id standard_id entity_type definition_type definition }
"""

# Observable/evidence fragments (DOA_OPENCTI_FETCH_OBSERVABLES).
#
# Without these, a report's observed-data, network-traffic, process, file and
# user-account objects are dropped on ingest. For UC2-SC1 that is the netflow
# detection that IS the alert, so the bundle DOA reasons over and publishes to
# the Remediation Manager contains no evidence that anything happened.
#
# observed-data carries its `objects` connection because STIX observed-data
# without object_refs is rejected as malformed downstream, and because those
# ref-links are what keep the SCOs from being pruned as orphans.
#
# network-traffic carries `toStix`, NOT `src`/`dst`. OpenCTI models the flow
# endpoints as ref relationships, so there is no scalar field that returns them:
# `src`/`dst` do not exist, and the `src_ref`/`dst_ref` that DO appear in the SDL
# are typed Int with no resolver behind them, so they would validate and return
# null. `toStix` resolves the observable through the normal STIX converter, which
# emits src_ref/dst_ref as proper standard_ids. Without them the Remediation
# Manager sees two IP addresses and cannot tell which one attacked.
#
# StixFile aliases `name`. OpenCTI declares StixFile.name as nullable `String`
# while every SDO here declares `name: String!`, and GraphQL's field-merge rule
# compares response SHAPE across fragments even when the parent types are
# mutually exclusive. Selecting the bare key on both is a validation error that
# kills the whole document (it produced 8 errors against the live 6.8.11 server
# and silently cost us every observable in the report).
#
# `observable_value` is deliberately NOT selected: _graphql_node_to_stix never
# reads it, and on StixFile it returns a hash rather than the filename.
_REPORT_FRAGMENTS_OBSERVABLES = """
          ... on ObservedData { id standard_id entity_type first_observed last_observed number_observed
              objects(first: 100) {
                edges { node { ... on StixCyberObservable { standard_id } ... on StixDomainObject { standard_id } } }
              }
          }
          ... on NetworkTraffic { id standard_id entity_type src_port dst_port protocols toStix }
          ... on Process { id standard_id entity_type pid command_line }
          ... on StixFile { id standard_id entity_type file_name: name hashes { algorithm hash } }
          ... on UserAccount { id standard_id entity_type user_id account_login }
"""


_REPORT_EXTERNAL_REFERENCES = "    externalReferences { edges { node { source_name external_id } } }\n"


def _build_report_query(include_observables: bool, include_external_refs: bool = False) -> str:
    """*include_external_refs* (DOA_RUN_ID_FROM_INPUT_REPORT): the report's own
    external references too; without it the query is as before, to the byte."""
    return """
query FetchReport($id: String!) {
  report(id: $id) {
    id
    standard_id
    name
    description
    published
    report_types
    created
    modified
    createdBy { name }
    objectLabel { value color }
    objectMarking { definition definition_type x_opencti_order standard_id }
%s    objects(first: %d) {
      edges {
        node {
%s%s        }
      }
    }
  }
}
""" % (
        _REPORT_EXTERNAL_REFERENCES if include_external_refs else "",
        OPENCTI_REPORT_OBJECTS_PAGE,
        _REPORT_FRAGMENTS_CORE,
        _REPORT_FRAGMENTS_OBSERVABLES if include_observables else "",
    )


# Legacy projection, kept verbatim as the fallback: if the extended query is
# rejected by an OpenCTI whose schema names these types differently, we must
# still resolve the report rather than fail the run.
_REPORT_QUERY = _build_report_query(include_observables=False, include_external_refs=DOA_RUN_ID_FROM_INPUT_REPORT)
_REPORT_QUERY_WITH_OBSERVABLES = _build_report_query(include_observables=True,
                                                     include_external_refs=DOA_RUN_ID_FROM_INPUT_REPORT)


def _report_run_id(report: Dict[str, Any]) -> Optional[str]:
    """The run id the report's producer wrote as an external reference named
    DOA_RUN_ID_REFERENCE, verbatim. None when there is none, or when the report
    gives different ones (nothing is forwarded then)."""
    values = []
    for edge in ((report.get("externalReferences") or {}).get("edges") or []):
        node = (edge or {}).get("node") or {}
        value = str(node.get("external_id") or "").strip()
        if str(node.get("source_name") or "").strip().lower() == DOA_RUN_ID_REFERENCE.lower() and value:
            values.append(value)
    if len(set(values)) > 1:
        logger.warning("Report %s gives %d different %s values; none is forwarded",
                       report.get("standard_id") or report.get("id"), len(set(values)), DOA_RUN_ID_REFERENCE)
        return None
    return values[0] if values else None


def fetch_report_from_opencti(report_id: str) -> Dict[str, Any]:
    """Fetch a published report by ID from OpenCTI using GraphQL."""
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return {"success": False, "error": "OpenCTI not configured"}

    def _run(query_text: str) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
        res = query_opencti({"query": query_text, "variables": {"id": report_id}})
        data = (res or {}).get("data") if isinstance(res, dict) else None
        rep = (data or {}).get("report") if isinstance(data, dict) else None
        return rep, (res if isinstance(res, dict) else {})

    if OPENCTI_FETCH_OBSERVABLES:
        report, result = _run(_REPORT_QUERY_WITH_OBSERVABLES)
        # Retry ONLY on an actual schema rejection, never on a merely absent
        # report. A rejected query returns HTTP 200 with a populated `errors`
        # array and `data: null`; a report that does not exist returns
        # `data: {report: null}` with NO errors. Keying the retry on `not report`
        # alone would re-query on every legitimate miss — and UC3-SC1 is
        # permanently in that state, because remove_report_label looks up a
        # run-salted pre-GNN report id that OpenCTI has not seen yet. That cost
        # UC3 an extra round trip and a false-alarm warning on every run.
        _errs = result.get("errors") if isinstance(result, dict) else None
        if not report and _errs:
            logger.warning(
                "Report %s rejected with observable fragments; retrying on the "
                "legacy projection without observables. GraphQL reported %d "
                "error(s): %s",
                report_id,
                len(_errs) if isinstance(_errs, list) else 1,
                _first_graphql_error(result),
            )
            report, result = _run(_REPORT_QUERY)
    else:
        report, result = _run(_REPORT_QUERY)

    if not report:
        return {"success": False, "error": "Report not found", "graphql_response": result}

    objects_edges = ((report.get("objects") or {}).get("edges") or [])
    objects = [e.get("node") for e in objects_edges if isinstance(e, dict) and e.get("node")]
    run_id = _report_run_id(report) if DOA_RUN_ID_FROM_INPUT_REPORT else None

    return {
        "success": True,
        "report": {
            "id": report.get("id"),
            "standard_id": report.get("standard_id"),
            "name": report.get("name"),
            "description": report.get("description"),
            "published": report.get("published"),
            "report_types": report.get("report_types"),
            "created": report.get("created"),
            "modified": report.get("modified"),
            "created_by": (report.get("createdBy") or {}).get("name"),
            "labels": report.get("objectLabel") or [],
            # The report's TLP markings (DOA_REPORT_TLP_INHERIT keeps the most
            # restrictive on DOA's own report).
            "tlp": [
                {"definition": m.get("definition"), "order": m.get("x_opencti_order"),
                 "standard_id": m.get("standard_id")}
                for m in report.get("objectMarking") or []
                if isinstance(m, dict) and str(m.get("definition_type") or "").upper() == "TLP"
            ],
            # Only when the producer filled one in (DOA_RUN_ID_FROM_INPUT_REPORT).
            **({"run_id": run_id} if run_id else {}),
        },
        "objects": objects,
        "object_count": len(objects),
    }


def _resolve_label_internal_id(label_value: str) -> Optional[str]:
    """Return the OpenCTI internal id for a label by its exact ``value`` (or None)."""
    if not label_value:
        return None
    query = """
    query SearchLabels($term: String!, $limit: Int!) {
        labels(search: $term, first: $limit) {
            edges { node { id value } }
        }
    }
    """
    result = query_opencti({"query": query, "variables": {"term": label_value, "limit": 20}})
    edges = (((result or {}).get("data") or {}).get("labels") or {}).get("edges") or []
    for edge in edges:
        node = edge.get("node") or {}
        if str(node.get("value")) == str(label_value):
            return node.get("id")
    return None


def remove_report_label(report_standard_id: str, label_value: str) -> bool:
    """Remove ONE label from an existing OpenCTI report. Returns True iff removed.

    Used to clear DOA's ``doa-enriched-final`` marker before re-publishing a pre-GNN
    report, so an OpenCTI playbook that triggers GNN with a ``label != doa-enriched-final``
    exclusion re-fires on a re-run of the SAME alert (whose report id is deterministic).
    ``stixBundlePush`` only MERGES labels (never removes), so a dedicated mutation is
    required.

    No-op (returns False) when OpenCTI is unconfigured, the report does not exist (a first
    run), or it does not carry the label. Never raises — label removal must not break a run.
    """
    if not report_standard_id or not label_value:
        return False
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return False
    try:
        fetched = fetch_report_from_opencti(report_standard_id)
        if not fetched.get("success"):
            return False  # report not in OpenCTI yet (fresh alert) -> nothing to clear
        report = fetched.get("report") or {}
        current = [
            str((lbl or {}).get("value"))
            for lbl in (report.get("labels") or [])
            if isinstance(lbl, dict)
        ]
        if label_value not in current:
            return False  # report exists but does not carry the marker
        internal_id = report.get("id")
        if not internal_id:
            return False
        label_id = _resolve_label_internal_id(label_value)
        if not label_id:
            logger.debug("remove_report_label: could not resolve label id for %r", label_value)
            return False
        # OpenCTI removes a label by deleting the object-label ref on the SDO. The
        # relationDelete arg types can differ across OpenCTI versions (ID vs StixRef);
        # this shape targets the label by its internal id.
        mutation = """
        mutation RemoveObjectLabel($id: ID!, $toId: StixRef!) {
            stixDomainObjectEdit(id: $id) {
                relationDelete(toId: $toId, relationship_type: "object-label") { id }
            }
        }
        """
        result = query_opencti({"query": mutation, "variables": {"id": internal_id, "toId": label_id}})
        if isinstance(result, dict) and (result.get("error") or (result.get("errors"))):
            logger.warning(
                "remove_report_label: mutation error for report %s label %r: %s",
                report_standard_id, label_value, result.get("error") or result.get("errors"),
            )
            return False
        logger.info(
            "Removed label %r from OpenCTI report %s (re-trigger prep)",
            label_value, report_standard_id,
        )
        return True
    except Exception as exc:  # noqa: BLE001 - must never break the workflow
        logger.debug("remove_report_label failed for %s: %s", report_standard_id, exc)
        return False


def remove_stored_report_labels(report_id: str, labels: Any) -> List[str]:
    """Remove *labels* from the stored OpenCTI report *report_id*; returns those removed.

    Reads the report's labels with a query of its own: remove_report_label's full
    report lookup can come from this run's query cache, which still holds the "not
    found" of the lookup made before the pre-GNN copy existed (2026-10-20: 7 of 13
    UC3-SC3 copies kept 'siem-triggered'). Never raises: the push must go on.
    """
    wanted = {str(label) for label in labels or [] if str(label)}
    if not report_id or not wanted or not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return []
    try:
        found = query_opencti({
            "query": "query StoredReportLabels($id: String!) { report(id: $id) { id objectLabel { id value } } }",
            "variables": {"id": report_id},
        })
        report = ((found or {}).get("data") or {}).get("report") or {}
        removed: List[str] = []
        for label in report.get("objectLabel") or []:
            value = str((label or {}).get("value") or "")
            if value not in wanted or not label.get("id") or not report.get("id"):
                continue
            result = query_opencti({"query": """
            mutation RemoveObjectLabel($id: ID!, $toId: StixRef!) {
                stixDomainObjectEdit(id: $id) {
                    relationDelete(toId: $toId, relationship_type: "object-label") { id }
                }
            }
            """, "variables": {"id": report["id"], "toId": label["id"]}})
            if isinstance(result, dict) and (result.get("error") or result.get("errors")):
                logger.warning("remove_stored_report_labels: mutation error for report %s label %r: %s",
                               report_id, value, result.get("error") or result.get("errors"))
                continue
            removed.append(value)
        if removed:
            logger.info("Removed label(s) %s from OpenCTI report %s", ", ".join(removed), report_id)
        return removed
    except Exception as exc:  # noqa: BLE001 - must never break the workflow
        logger.debug("remove_stored_report_labels failed for %s: %s", report_id, exc)
        return []


def lower_report_confidence(report_id: str, confidence: Any) -> bool:
    """Lower an existing OpenCTI report's confidence to ``confidence``. Returns True iff lowered.

    OpenCTI applies an upsert only when its confidence is at least the stored one. The
    final report is pushed under its pre-GNN copy's id, so a final below that copy's
    confidence (the SIEM floor of 80) changed nothing: OpenCTI kept the pre-GNN labels
    and objects, without the use-case label and the GNN content.

    No-op (returns False) when OpenCTI is unconfigured, the report is not there or its
    confidence is not higher. Never raises: the push must go on.
    """
    if not report_id or not isinstance(confidence, int):
        return False
    if not OPENCTI_API_URL or not _token_is_configured(OPENCTI_TOKEN):
        return False
    try:
        found = query_opencti({
            "query": "query ReportConfidence($id: String!) { report(id: $id) { id confidence } }",
            "variables": {"id": report_id},
        })
        report = ((found or {}).get("data") or {}).get("report") or {}
        stored = report.get("confidence")
        if not report.get("id") or not isinstance(stored, int) or stored <= confidence:
            return False
        mutation = """
        mutation LowerReportConfidence($id: ID!, $input: [EditInput]!) {
            stixDomainObjectEdit(id: $id) { fieldPatch(input: $input) { id } }
        }
        """
        result = query_opencti({"query": mutation, "variables": {
            "id": report["id"], "input": [{"key": "confidence", "value": [confidence]}]}})
        if isinstance(result, dict) and (result.get("error") or result.get("errors")):
            logger.warning(
                "lower_report_confidence: mutation error for report %s: %s",
                report_id, result.get("error") or result.get("errors"),
            )
            return False
        logger.info(
            "Lowered OpenCTI report %s confidence from %d to %d, so the final report's upsert applies",
            report_id, stored, confidence,
        )
        return True
    except Exception as exc:  # noqa: BLE001 - must never break the workflow
        logger.debug("lower_report_confidence failed for %s: %s", report_id, exc)
        return False


def _graphql_node_to_stix(node: Dict[str, Any], timestamp: str) -> Optional[Dict[str, Any]]:
    """Convert a single OpenCTI GraphQL report-object node into a STIX 2.1 dict.

    OpenCTI's GraphQL nodes use ``entity_type`` + ``standard_id`` rather than the
    STIX ``type`` + ``id`` fields, so they cannot be consumed directly by
    ``generate_stix_bundle``.  This maps a node onto a STIX-shaped object,
    deriving the STIX type from the ``standard_id`` prefix (the most reliable
    source) and preserving the substantive CTI fields (MITRE id, kill-chain
    phases, patterns, descriptions, observable values, relationship endpoints).
    """
    if not isinstance(node, dict):
        return None
    standard_id = str(node.get("standard_id") or node.get("id") or "")
    if "--" not in standard_id:
        return None
    stix_type = standard_id.split("--", 1)[0]

    # STIX Cyber Observables (SCOs) must not carry created/modified (those are
    # SDO/SRO properties). Only stamp temporal fields on SDOs and relationships.
    _SCO_TYPES = {
        "ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "email-addr",
        "email-message", "user-account", "network-traffic", "mac-addr",
        "autonomous-system", "windows-registry-key", "x509-certificate",
        "mutex", "process", "software", "directory", "artifact",
    }

    obj: Dict[str, Any] = {
        "type": stix_type,
        "id": standard_id,
        "spec_version": "2.1",
    }
    if stix_type not in _SCO_TYPES:
        obj["created"] = node.get("created") or timestamp
        obj["modified"] = node.get("modified") or node.get("created") or timestamp

    if stix_type == "relationship":
        rel_from = node.get("from") or {}
        rel_to = node.get("to") or {}
        source_ref = str(rel_from.get("standard_id") or "")
        target_ref = str(rel_to.get("standard_id") or "")
        if not source_ref or not target_ref:
            return None
        obj["relationship_type"] = node.get("relationship_type") or "related-to"
        obj["source_ref"] = source_ref
        obj["target_ref"] = target_ref
        return obj

    # Common SDO/SCO fields
    for field in ("name", "description", "value", "pattern", "pattern_type",
                  "valid_from", "report_types", "malware_types", "is_family",
                  "threat_actor_types", "x_opencti_score"):
        if node.get(field) is not None:
            obj[field] = node[field]

    # Evidence objects (DOA_OPENCTI_FETCH_OBSERVABLES). These are the telemetry
    # that makes a report actionable rather than a list of assertions, so they
    # are mapped field by field instead of being passed through generically.
    if stix_type == "observed-data":
        for field in ("first_observed", "last_observed", "number_observed"):
            if node.get(field) is not None:
                obj[field] = node[field]
        refs = [
            str((e.get("node") or {}).get("standard_id") or "")
            for e in (((node.get("objects") or {}).get("edges")) or [])
            if isinstance(e, dict) and isinstance(e.get("node"), dict)
        ]
        refs = [r for r in refs if "--" in r]
        if refs:
            obj["object_refs"] = refs
    elif stix_type == "network-traffic":
        # `protocols` is a STIX required property; without it the object is
        # rejected downstream as malformed.
        protocols = node.get("protocols")
        obj["protocols"] = list(protocols) if isinstance(protocols, list) and protocols else ["tcp"]
        for field in ("src_port", "dst_port"):
            if node.get(field) is not None:
                obj[field] = node[field]
        # The flow endpoints, recovered from the server-rendered STIX. These are
        # what carry attacker-versus-victim direction; without them the RM sees
        # two unrelated addresses. See the fragment comment for why `toStix` is
        # the only route.
        _raw = node.get("toStix")
        if isinstance(_raw, str) and _raw:
            try:
                _flow = json.loads(_raw)
            except (ValueError, TypeError):
                _flow = {}
            if isinstance(_flow, dict):
                for field in ("src_ref", "dst_ref"):
                    ref = str(_flow.get(field) or "")
                    if "--" in ref:
                        obj[field] = ref
    elif stix_type == "process":
        if node.get("pid") is not None:
            obj["pid"] = node["pid"]
        if node.get("command_line"):
            obj["command_line"] = node["command_line"]
    elif stix_type == "file":
        hashes = {
            str(h.get("algorithm")): str(h.get("hash"))
            for h in (node.get("hashes") or [])
            if isinstance(h, dict) and h.get("algorithm") and h.get("hash")
        }
        if hashes:
            obj["hashes"] = hashes
        # The filename arrives under its alias (see the fragment comment), so the
        # generic copy loop above never sees it. A STIX file with neither `name`
        # nor `hashes` is invalid, so this is not merely cosmetic.
        if node.get("file_name"):
            obj["name"] = node["file_name"]
    elif stix_type == "user-account":
        for field in ("user_id", "account_login"):
            if node.get(field):
                obj[field] = node[field]
    elif stix_type == "identity":
        # identity_class is required by STIX; OpenCTI reports it lowercase already.
        obj["identity_class"] = str(node.get("identity_class") or "organization").lower()
    elif stix_type == "infrastructure":
        itypes = node.get("infrastructure_types")
        if isinstance(itypes, list) and itypes:
            obj["infrastructure_types"] = list(itypes)
    elif stix_type == "marking-definition":
        # marking-definition is immutable in STIX: `modified` is not a valid
        # property on it, and the generic SDO stamp above would emit one.
        obj.pop("modified", None)
        if node.get("definition_type"):
            obj["definition_type"] = node["definition_type"]
        if node.get("definition"):
            obj["definition"] = node["definition"]

    # Attack-pattern MITRE id → external_references + kill_chain_phases
    if stix_type == "attack-pattern":
        mitre_id = node.get("x_mitre_id")
        if mitre_id:
            obj["external_references"] = [{
                "source_name": "mitre-attack",
                "external_id": str(mitre_id),
            }]
        phases = node.get("killChainPhases") or []
        kcp = [
            {"kill_chain_name": p.get("kill_chain_name"), "phase_name": p.get("phase_name")}
            for p in phases
            if isinstance(p, dict) and p.get("kill_chain_name") and p.get("phase_name")
        ]
        if kcp:
            obj["kill_chain_phases"] = kcp

    return obj


def fetch_report_bundle_from_opencti(
    report_id: str, opencti_id: str = "", report_info: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Fetch a report's full object graph from OpenCTI as a STIX 2.1 bundle.

    Unlike :func:`get_report_observables_by_standard_id` (which extracts only the
    report's IPs / domains / CVE names), this returns ALL report objects —
    attack-patterns (incl. T1190), courses-of-action, vulnerabilities, indicators,
    observables, malware, threat-actors and their relationships — as proper
    STIX-shaped dicts.  This lets the incoming OpenCTI report flow into
    ``state["opencti_bundle"]`` without losing the rich CTI context, so the
    pre-GNN bundle published back to OpenCTI retains the original alert data.

    Args:
        report_id: Report STIX standard_id (``report--<uuid>``) or internal id.
        opencti_id: Optional OpenCTI internal UUID fallback when ``report_id``
            does not resolve.
        report_info: Optional dict, filled with the report's own fields (name,
            created_by, labels, ...) when the report resolves. The bundle is the
            same either way.

    Returns:
        ``{"type": "bundle", "id": "bundle--<uuid>", "objects": [...]}`` or ``{}``
        when the report cannot be resolved / has no objects.
    """
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    result = fetch_report_from_opencti(report_id)
    if not result.get("success") and opencti_id and opencti_id != report_id:
        result = fetch_report_from_opencti(opencti_id)
    if not result.get("success"):
        logger.warning(f"fetch_report_bundle_from_opencti: report {report_id} not resolved")
        return {}
    if isinstance(report_info, dict):
        report_info.update(result.get("report") or {})

    nodes = result.get("objects") or []
    stix_objects: List[Dict[str, Any]] = []
    for node in nodes:
        converted = _graphql_node_to_stix(node, timestamp)
        if converted:
            stix_objects.append(converted)

    if not stix_objects:
        logger.warning(f"fetch_report_bundle_from_opencti: report {report_id} has no convertible objects")
        return {}

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": stix_objects,
    }
    # Surface the source report's labels so callers (e.g. the webhook loop guard)
    # can detect a DOA-authored / already-enriched report and avoid re-processing.
    # This key is dropped by _merge_stix_bundles, so it never pollutes state.
    _report_labels = (result.get("report") or {}).get("labels") or []
    bundle["x_doa_source_report_labels"] = [
        str(lbl.get("value")) if isinstance(lbl, dict) else str(lbl)
        for lbl in _report_labels
    ]
    ap_count = sum(1 for o in stix_objects if o.get("type") == "attack-pattern")
    # Count the evidence types separately: they are the ones this projection used
    # to drop, and a zero here on a report that has them means the observable
    # fragments were rejected and the legacy fallback ran.
    _evidence_types = ("observed-data", "network-traffic", "process", "file", "user-account")
    evidence = {t: sum(1 for o in stix_objects if o.get("type") == t) for t in _evidence_types}
    logger.info(
        "fetch_report_bundle_from_opencti: report %s → %d STIX objects "
        "(%d attack-pattern(s); evidence: %s)",
        report_id, len(stix_objects), ap_count,
        # Every count, including the zeros: a zero here on a report that has the
        # object is how a rejected fragment shows up.
        ", ".join(f"{k}={v}" for k, v in evidence.items()),
    )
    if len(nodes) != len(stix_objects):
        logger.warning(
            "Report %s: %d of %d OpenCTI node(s) had no matching GraphQL fragment "
            "and were dropped on ingest",
            report_id, len(nodes) - len(stix_objects), len(nodes),
        )
    return bundle


def fetch_report_stix(report_id: str) -> Dict[str, Any]:
    """The report object itself as OpenCTI exports it (its ``toStix``), or ``{}``
    when it does not resolve. The report bundle above holds only its members."""
    res = query_opencti({
        "query": "query ReportStix($id: String!) { report(id: $id) { toStix } }",
        "variables": {"id": report_id},
    })
    raw = (((res or {}).get("data") or {}).get("report") or {}).get("toStix") if isinstance(res, dict) else None
    try:
        report = json.loads(raw) if isinstance(raw, str) and raw else {}
    except (ValueError, TypeError):
        report = {}
    return report if isinstance(report, dict) and report.get("type") == "report" else {}


_MARKINGS: Dict[str, Dict[str, Any]] = {}


def fetch_marking_definition(name: str) -> Dict[str, Any]:
    """OpenCTI's marking definition named *name* (e.g. "TLP:AMBER", case ignored):
    ``{"standard_id", "definition", "order", "stix"}``, where order is OpenCTI's
    x_opencti_order (TLP: CLEAR 1, GREEN 2, AMBER 3, AMBER+STRICT 4, RED 5) and
    stix the object as OpenCTI exports it; ``{}`` when OpenCTI has none. The list
    is read once per process; a failed read is tried again on the next call."""
    key = str(name or "").strip().upper()
    if key and not _MARKINGS:
        res = query_opencti({"query": (
            "query Markings { markingDefinitions(first: 100) { edges { node { "
            "standard_id definition definition_type x_opencti_order toStix } } } }")})
        edges = (((res or {}).get("data") or {}).get("markingDefinitions") or {}).get("edges") if isinstance(res, dict) else None
        if isinstance(edges, list):
            _MARKINGS[key] = {}  # the list is read; a name it lacks stays {}
        for edge in edges or []:
            node = edge.get("node") if isinstance(edge, dict) else None
            if not (isinstance(node, dict) and node.get("definition") and node.get("standard_id")):
                continue
            try:
                stix = json.loads(node.get("toStix") or "{}")
            except (ValueError, TypeError):
                stix = {}
            _MARKINGS[str(node["definition"]).strip().upper()] = {
                "standard_id": str(node["standard_id"]), "definition": str(node["definition"]),
                "type": str(node.get("definition_type") or ""), "order": node.get("x_opencti_order"),
                "stix": stix if isinstance(stix, dict) and stix.get("type") == "marking-definition" else {},
            }
    return dict(_MARKINGS.get(key) or {})


def enrich_alert_with_cti(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Enrich an alert with Cyber Threat Intelligence from OpenCTI.
    
    Args:
        alert: The alert data to enrich
        
    Returns:
        Enriched alert data with CTI context
    """
    try:
        logger.info(f"Enriching alert with CTI: {alert.get('id', 'unknown ID')}")
        
        # Initialize enriched alert
        enriched_alert = {"alert": alert, "cti_context": {}}
        
        # Enrich IP if available
        if "ip" in alert and alert["ip"]:
            ip_details = get_indicator_details(alert["ip"], "ipv4-addr")
            related_to_ip = get_related_indicators(alert["ip"], "ipv4-addr")
            
            enriched_alert["cti_context"]["ip"] = {
                "details": ip_details,
                "related_indicators": related_to_ip
            }
            
        # Enrich domain if available
        if "domain" in alert and alert["domain"]:
            domain_details = get_indicator_details(alert["domain"], "domain-name")
            related_to_domain = get_related_indicators(alert["domain"], "domain-name")
            
            enriched_alert["cti_context"]["domain"] = {
                "details": domain_details,
                "related_indicators": related_to_domain
            }
            
        # Enrich CVE if available
        if "cve" in alert and alert["cve"]:
            cve_details = get_indicator_details(alert["cve"], "vulnerability")
            related_to_cve = get_related_indicators(alert["cve"], "vulnerability")
            
            enriched_alert["cti_context"]["cve"] = {
                "details": cve_details,
                "related_indicators": related_to_cve
            }

        broader_search = search_alert_context_in_opencti(alert)
        has_broader_matches = isinstance(broader_search, dict) and bool(broader_search.get("matches"))
        if has_broader_matches or (broader_search.get("terms") and not _cti_context_has_hits(enriched_alert["cti_context"])):
            enriched_alert["cti_context"]["alert_search"] = {
                "details": {"data": broader_search} if has_broader_matches else broader_search,
                "related_indicators": {},
            }
            
        return enriched_alert
            
    except Exception as e:
        logger.error(f"Error enriching alert with CTI: {str(e)}")
        # Return the original alert with an error message
        return {
            "alert": alert,
            "cti_context": {"error": str(e)}
        }

def get_alerts_from_opencti(limit: int = 50, days_back: int = 7) -> Dict[str, Any]:
    """
    Retrieve recent alerts/incidents from OpenCTI.
    
    Args:
        limit: Maximum number of alerts to retrieve
        days_back: Number of days to look back for alerts
        
    Returns:
        List of alerts from OpenCTI
    """
    try:
        logger.info(f"Retrieving alerts from OpenCTI (limit: {limit}, days_back: {days_back})")
        
        # Calculate date filter
        start_date = (datetime.now() - timedelta(days=days_back)).isoformat() + "Z"
        
        # GraphQL query for incidents/cases (which represent alerts in OpenCTI)
        graphql_query = {
            "query": """
            query GetIncidents($limit: Int!, $startDate: DateTime!) {
                incidents(
                    first: $limit
                    filters: {
                        mode: and
                        filters: [
                            {key: "created_at", operator: "gte", values: [$startDate]}
                        ]
                    }
                    orderBy: created_at
                    orderMode: desc
                ) {
                    edges {
                        node {
                            id
                            name
                            description
                            created_at
                            modified
                            severity
                            priority
                            incident_type
                            source
                            objectStixCoreRelationship {
                                edges {
                                    node {
                                        to {
                                            ... on StixCyberObservable {
                                                id
                                                entity_type
                                                value
                                            }
                                            ... on Indicator {
                                                id
                                                name
                                                pattern
                                            }
                                        }
                                    }
                                }
                            }
                            objectLabel {
                                edges {
                                    node {
                                        value
                                        color
                                    }
                                }
                            }
                        }
                    }
                }
            }
            """,
            "variables": {
                "limit": limit,
                "startDate": start_date
            }
        }
        
        # Query OpenCTI
        result = query_opencti(graphql_query)
        
        if result and "data" in result and result["data"].get("incidents"):
            return _format_opencti_alerts(result["data"]["incidents"]["edges"])
        else:
            logger.warning("No incidents found in OpenCTI")
            return {
                "alerts": [],
                "total": 0,
                "message": "No alerts found in OpenCTI"
            }
            
    except Exception as e:
        logger.error(f"Error retrieving alerts from OpenCTI: {str(e)}")
        return {
            "error": "Failed to retrieve alerts",
            "message": str(e),
            "alerts": []
        }

def get_single_alert_from_opencti(alert_id: str) -> Dict[str, Any]:
    """
    Retrieve a specific alert/incident from OpenCTI by ID.
    
    Args:
        alert_id: The OpenCTI ID of the alert/incident
        
    Returns:
        Alert details from OpenCTI
    """
    try:
        logger.info(f"Retrieving alert {alert_id} from OpenCTI")
        
        # GraphQL query for a specific incident
        graphql_query = {
            "query": """
            query GetIncident($id: String!) {
                incident(id: $id) {
                    id
                    name
                    description
                    created_at
                    modified
                    severity
                    priority
                    incident_type
                    source
                    objectStixCoreRelationship {
                        edges {
                            node {
                                to {
                                    ... on StixCyberObservable {
                                        id
                                        entity_type
                                        value
                                    }
                                    ... on Indicator {
                                        id
                                        name
                                        pattern
                                    }
                                    ... on AttackPattern {
                                        id
                                        name
                                        x_mitre_id
                                    }
                                    ... on ThreatActor {
                                        id
                                        name
                                        aliases
                                    }
                                }
                            }
                        }
                    }
                    objectLabel {
                        edges {
                            node {
                                value
                                color
                            }
                        }
                    }
                }
            }
            """,
            "variables": {
                "id": alert_id
            }
        }
        
        # Query OpenCTI
        result = query_opencti(graphql_query)
        
        if result and "data" in result and result["data"].get("incident"):
            incident = result["data"]["incident"]
            return _format_single_opencti_alert(incident)
        else:
            logger.warning(f"Alert {alert_id} not found in OpenCTI")
            return {
                "error": "Alert not found",
                "message": f"Alert {alert_id} not found in OpenCTI",
                "alert": {}
            }
            
    except Exception as e:
        logger.error(f"Error retrieving alert {alert_id} from OpenCTI: {str(e)}")
        return {
            "error": "Failed to retrieve alert",
            "message": str(e),
            "alert": {}
        }

def _format_opencti_alerts(incidents_edges: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Format OpenCTI incidents into standardized alert format."""
    alerts = []
    
    for edge in incidents_edges:
        incident = edge.get("node", {})
        
        # Extract IOCs
        iocs = []
        relationships = incident.get("objectStixCoreRelationship", {}).get("edges", [])
        for rel_edge in relationships:
            target = rel_edge.get("node", {}).get("to", {})
            if target:
                iocs.append({
                    "type": target.get("entity_type", "unknown"),
                    "value": target.get("value") or target.get("pattern") or target.get("name"),
                    "id": target.get("id")
                })
        
        # Extract labels
        labels = []
        label_edges = incident.get("objectLabel", {}).get("edges", [])
        for label_edge in label_edges:
            labels.append(label_edge.get("node", {}).get("value"))
        
        # Format alert
        alert = {
            "id": incident.get("id"),
            "title": incident.get("name", "Unknown Alert"),
            "description": incident.get("description", ""),
            "severity": incident.get("severity", "medium"),
            "priority": incident.get("priority", "medium"),
            "incident_type": incident.get("incident_type", "unknown"),
            "source": incident.get("source", "OpenCTI"),
            "created_at": incident.get("created_at"),
            "modified": incident.get("modified"),
            "labels": labels,
            "iocs": iocs,
            "raw_data": incident
        }
        
        # Extract common IOC fields for easier access
        for ioc in iocs:
            if ioc["type"] == "ipv4-addr" and not alert.get("ip"):
                alert["ip"] = ioc["value"]
            elif ioc["type"] == "domain-name" and not alert.get("domain"):
                alert["domain"] = ioc["value"]
            elif ioc["type"] == "url" and not alert.get("url"):
                alert["url"] = ioc["value"]
        
        alerts.append(alert)
    
    return {
        "alerts": alerts,
        "total": len(alerts),
        "source": "OpenCTI"
    }

def _format_single_opencti_alert(incident: Dict[str, Any]) -> Dict[str, Any]:
    """Format a single OpenCTI incident into standardized alert format."""
    
    # Extract IOCs and related objects
    iocs = []
    threat_actors = []
    attack_patterns = []
    
    relationships = incident.get("objectStixCoreRelationship", {}).get("edges", [])
    for rel_edge in relationships:
        target = rel_edge.get("node", {}).get("to", {})
        if target:
            entity_type = target.get("entity_type", "")
            
            if entity_type in ["ipv4-addr", "domain-name", "url", "file"]:
                iocs.append({
                    "type": entity_type,
                    "value": target.get("value"),
                    "id": target.get("id")
                })
            elif entity_type == "threat-actor":
                threat_actors.append({
                    "id": target.get("id"),
                    "name": target.get("name"),
                    "aliases": target.get("aliases", [])
                })
            elif entity_type == "attack-pattern":
                attack_patterns.append({
                    "id": target.get("id"),
                    "name": target.get("name"),
                    "mitre_id": target.get("x_mitre_id")
                })
    
    # Extract labels
    labels = []
    label_edges = incident.get("objectLabel", {}).get("edges", [])
    for label_edge in label_edges:
        labels.append(label_edge.get("node", {}).get("value"))
    
    # Format alert
    alert = {
        "id": incident.get("id"),
        "title": incident.get("name", "Unknown Alert"),
        "description": incident.get("description", ""),
        "severity": incident.get("severity", "medium"),
        "priority": incident.get("priority", "medium"),
        "incident_type": incident.get("incident_type", "unknown"),
        "source": incident.get("source", "OpenCTI"),
        "created_at": incident.get("created_at"),
        "modified": incident.get("modified"),
        "labels": labels,
        "iocs": iocs,
        "threat_actors": threat_actors,
        "attack_patterns": attack_patterns,
        "raw_data": incident
    }
    
    # Extract common IOC fields for easier access
    for ioc in iocs:
        if ioc["type"] == "ipv4-addr" and not alert.get("ip"):
            alert["ip"] = ioc["value"]
        elif ioc["type"] == "domain-name" and not alert.get("domain"):
            alert["domain"] = ioc["value"]
        elif ioc["type"] == "url" and not alert.get("url"):
            alert["url"] = ioc["value"]
    
    return {
        "alert": alert,
        "source": "OpenCTI"
    }