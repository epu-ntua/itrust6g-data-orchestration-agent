"""SCAR Collector (SIEM) service client.

Provides helpers to authenticate and interact with the Collector API:
- Login with username/password (cookie or bearer)
- List indexes
- Fetch index schema
- Execute queries
"""
import ipaddress
import os
import logging
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List, Optional, Set, Tuple
import fnmatch
from uuid import UUID

import requests

try:
    from app.services.run_logging import current_task_id, use_task_id
except Exception:  # pragma: no cover - run-context tagging is best-effort
    from contextlib import contextmanager

    def current_task_id() -> str:
        return "-"

    @contextmanager
    def use_task_id(_task_id):
        yield

SIEM_API_URL = os.getenv("SIEM_API_URL", "").rstrip("/")
SIEM_API_KEY = os.getenv("SIEM_API_KEY", "")
SIEM_USERNAME = os.getenv("SIEM_USERNAME", "")
SIEM_PASSWORD = os.getenv("SIEM_PASSWORD", "")
SIEM_DEFAULT_INDEX = os.getenv("SIEM_DEFAULT_INDEX", "")
SIEM_INDEX_PATTERN = os.getenv("SIEM_INDEX_PATTERN", "")
SIEM_DOMAIN_INDEX_PATTERN = os.getenv("SIEM_DOMAIN_INDEX_PATTERN", os.getenv("SIEM_DNS_INDEX_PATTERN", ""))
SIEM_CVE_INDEX_PATTERN = os.getenv("SIEM_CVE_INDEX_PATTERN", "")
# Async-query polling (Collector answers HTTP 202 then completes out of band).
# The first poll is issued immediately and only subsequent polls back off, so a
# query that finished server-side right after the 202 is picked up at once
# instead of waiting out a full interval. Measured: most queries complete on the
# first cycle, so the old sleep-then-poll order spent whole seconds per query
# waiting for work that was already done.
SIEM_POLL_INITIAL_INTERVAL = float(os.getenv("SIEM_POLL_INITIAL_INTERVAL", "0.25"))
SIEM_POLL_BACKOFF = float(os.getenv("SIEM_POLL_BACKOFF", "1.5"))
SIEM_POLL_MAX_INTERVAL = float(os.getenv("SIEM_POLL_MAX_INTERVAL", "10.0"))
SIEM_POLL_TIMEOUT_MULTIPLIER = int(os.getenv("SIEM_POLL_TIMEOUT_MULTIPLIER", "3"))

SIEM_FORCE_DOMAIN_LOOKUPS = os.getenv("SIEM_FORCE_DOMAIN_LOOKUPS", "false").strip().lower() in {"1", "true", "yes", "on"}
SIEM_FORCE_CVE_LOOKUPS = os.getenv("SIEM_FORCE_CVE_LOOKUPS", "false").strip().lower() in {"1", "true", "yes", "on"}
# Attempt CVE entity lookups at all. Defaults ON so a Collector that gains a CVE
# column is still queried; set false where no index exposes one, to skip the
# schema sweep that only ever concludes "skipped" (0.947s on a live UC2 run).
SIEM_CVE_LOOKUPS = os.getenv("SIEM_CVE_LOOKUPS", "true").strip().lower() in {"1", "true", "yes", "on"}

# Restrict SIEM queries to indexes the authenticated user can actually read
# (intersect target patterns with /indexes) so we don't waste calls 403-ing on
# inaccessible indexes. Disable to restore the old "query whatever was patterned".
SIEM_INTERSECT_ACCESSIBLE_INDEXES = os.getenv(
    "SIEM_INTERSECT_ACCESSIBLE_INDEXES", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Batch the per-entity SIEM lookups into a single DuckDB-SQL IN(...) query per
# index (the SCAR Collector /query endpoint accepts full SQL). Falls back to the
# per-entity meta-syntax helpers automatically on any non-200/error.
SIEM_USE_SQL_BATCH = os.getenv(
    "SIEM_USE_SQL_BATCH", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Server-side fan-out via a DuckDB `GROUP BY` is exact, but the SCAR Collector's
# distributed two-phase aggregation rejects `... COUNT(DISTINCT ...) GROUP BY
# laddr_ip` with a 500 ("column laddr_ip must appear in the GROUP BY clause")
# EVEN when the column is grouped — it is a Collector engine limitation, not our
# SQL. The query therefore always 500s on this deployment, logs a spurious
# WARNING, and wastes a round trip before falling back to the row-pull. Default
# OFF so we go straight to the working row-pull. Set true only on a Collector
# whose engine supports distributed GROUP BY aggregation.
SIEM_FANOUT_SQL = os.getenv(
    "SIEM_FANOUT_SQL", "false"
).strip().lower() in {"1", "true", "yes", "on"}

# IP -> pod -> process/file correlation. The k8s process & sidewinder indexes are
# keyed by POD identity (k8s_pod_name / namespace), NOT the asset's external IP, so
# a direct `where host='<ip>'` lookup on them always returns 0. With this on, DOA
# instead (a) skips the bogus host=IP query on process/sidewinder and (b) reads the
# pod identity (and pid) out of the matched connection rows and looks the asset's
# process + file telemetry up by pod — schema-aware so it never 400s. Set false to
# restore the prior host=IP lookup + pid-only pivot.
SIEM_POD_PIVOT = os.getenv(
    "SIEM_POD_PIVOT", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Indexes to skip for IP lookups because they do not hold the address space the
# alerts carry. Which index holds which CIDR is a deployment fact DOA cannot
# infer, so it is declared here rather than guessed. Empty by default, which
# reproduces the previous behaviour exactly.
# Allow the pod pivot to fall back to a bare-pid join when no pod identity field
# is shared with the connection rows. A pid is unique only WITHIN a pod, so such
# a join reaches across the whole cluster and attributes other workloads'
# processes and files to the alert's asset. Default false: skip instead.
SIEM_POD_PIVOT_ALLOW_PID_FALLBACK = os.getenv(
    "SIEM_POD_PIVOT_ALLOW_PID_FALLBACK", "false"
).strip().lower() in {"1", "true", "yes", "on"}

# The pod pivot when the SIEM fails. 2026-11-17: a busy SIEM failed the schema reads, so
# the pivot tried all 7 pod field names on both indexes, each as a batch and then pod by
# pod (17 pods): about 250 queries and 26 minutes of a UC3-SC1 run. On: an index whose
# schema read or batched query the SIEM fails is asked nothing more, and a batch the SIEM
# answered with no rows is not asked again pod by pod. Off (the default): as before.
DOA_SIEM_POD_PIVOT_FAIL_FAST = os.getenv(
    "DOA_SIEM_POD_PIVOT_FAIL_FAST", "false"
).strip().lower() in {"1", "true", "yes", "on"}

SIEM_SKIP_IP_INDEXES = {
    i.strip().lower()
    for i in os.getenv("SIEM_SKIP_IP_INDEXES", "").split(",")
    if i.strip()
}

# Reference/citation hosts that leak in as "domains" from CTI free-text (e.g. a
# MITRE technique's external_reference URL https://attack.mitre.org/...). They
# are not threat indicators and must never be looked up in the SIEM (the lookup
# also 500s on indexes lacking a domain column). Comma-separated apex domains;
# any subdomain of these is dropped too.
SIEM_IOC_DOMAIN_DENYLIST = [
    d.strip().lower()
    for d in os.getenv(
        "SIEM_IOC_DOMAIN_DENYLIST",
        "mitre.org,cve.mitre.org,capec.mitre.org,cwe.mitre.org,nvd.nist.gov,first.org",
    ).split(",")
    if d.strip()
]

DEFAULT_TIMEOUT = int(os.getenv("SIEM_TIMEOUT", "30"))
SIEM_LOGIN_TIMEOUT = int(os.getenv("SIEM_LOGIN_TIMEOUT", "10"))  # Shorter timeout for login probes

# The SCAR Collector replies 202 (Accepted), not 200, on a SUCCESSFUL /login —
# the session cookie/token is still set. Accept any 2xx as a successful login.
# After login, optionally probe a cheap authenticated endpoint (/indexes) to
# confirm the credentials really took before proceeding; a 401/403 there means
# the "accepted" login did not actually authenticate. Disable the probe with
# SIEM_LOGIN_VERIFY=false (it adds one GET per fresh session, TTL-bounded).
SIEM_LOGIN_VERIFY = os.getenv(
    "SIEM_LOGIN_VERIFY", "true"
).strip().lower() in {"1", "true", "yes", "on"}

logger = logging.getLogger("doa.siem")

# ---------------------------------------------------------------------------
# Session + index caches  (avoid re-auth / re-opening TLS on every query)
# ---------------------------------------------------------------------------
_session_lock = threading.Lock()
_shared_session: Optional[requests.Session] = None
_session_created_at: float = 0.0
_SESSION_TTL_S: float = 240.0  # reuse for 4 minutes before refreshing

_indexes_lock = threading.Lock()
_indexes_cache: Optional[List[str]] = None
_indexes_cache_at: float = 0.0
_INDEXES_TTL_S: float = 120.0  # 2-minute index list cache
# Negative index cache, mirroring the auth one below. A success caches for
# _INDEXES_TTL_S but a failure used to return [] uncached, so every caller
# re-issued the same failing GET: a live run with the Collector 500-ing made 18
# identical requests where one would do. Kept short so recovery is fast.
_indexes_fail_at: float = 0.0
_indexes_fail_exc: Optional[BaseException] = None
_INDEXES_FAIL_TTL_S: float = float(os.getenv("SIEM_INDEXES_FAIL_TTL", "15"))

_schema_lock = threading.Lock()
_schema_cache: Dict[str, Any] = {}   # key → (timestamp, schema)
_SCHEMA_TTL_S: float = 120.0

# Negative auth cache: when login fails (e.g. 2FA partial session → /indexes 401),
# every SIEM step in the same workflow would otherwise re-attempt login and emit a
# duplicate ERROR. Cache the failure briefly so we attempt + log once per window.
_auth_fail_at: float = 0.0
_auth_fail_err: str = ""
_AUTH_FAIL_TTL_S: float = 30.0


def _get_session() -> requests.Session:
    """Return a cached, authenticated session.  Creates one if none exists or it has expired."""
    global _shared_session, _session_created_at, _auth_fail_at, _auth_fail_err
    now = time.monotonic()
    with _session_lock:
        if _shared_session is not None and (now - _session_created_at) < _SESSION_TTL_S:
            return _shared_session
        # Short-circuit on a recent auth failure to avoid hammering the Collector
        # and spamming identical ERROR lines for every lookup in one workflow.
        if _auth_fail_err and (now - _auth_fail_at) < _AUTH_FAIL_TTL_S:
            raise RuntimeError(_auth_fail_err)
        sess = _new_session()
        try:
            _login_if_needed(sess)
        except Exception as exc:
            _auth_fail_at = time.monotonic()
            _auth_fail_err = str(exc)
            raise
        _auth_fail_err = ""
        _shared_session = sess
        _session_created_at = now
        return sess
SIGMA_LOGSOURCE_RE = re.compile(r"(?im)^\s*logsource\s*:")
SIGMA_ID_RE = re.compile(r"(?m)^id\s*:\s*(.+?)\s*$")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
HASH_TEXT_FIELD_CANDIDATES = (
    "_source",
    "path",
    "filename",
    "file_name",
    "basename",
    "process_name",
    "name",
    "comm",
    "image",
    "process",
    "cmdline",
    "cmd_line",
    "command_line",
    "command",
    "process_path",
    "image_path",
    "executable",
    "exe",
    "target_path",
)


def _compact_query(query: Any, limit: int = 300) -> str:
    q = " ".join(str(query).split())
    if len(q) <= limit:
        return q
    return q[:limit] + "…"


def _parse_rfc3339(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        t = str(ts).strip()
        if t.endswith("Z"):
            t = t[:-1] + "+00:00"
        dt = datetime.fromisoformat(t)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _format_rfc3339(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _window_from_alert(alert: Dict[str, Any], default_hours: int) -> Tuple[str, str]:
    """Derive a time window from STIX observed-data if present; otherwise fallback to now()-hours."""
    try:
        bundle = alert.get("gnn_bundle")
        objs = bundle.get("objects") if isinstance(bundle, dict) else None
        if isinstance(objs, list):
            first: Optional[datetime] = None
            last: Optional[datetime] = None
            for o in objs:
                if not isinstance(o, dict) or o.get("type") != "observed-data":
                    continue
                fo = _parse_rfc3339(o.get("first_observed") or "")
                lo = _parse_rfc3339(o.get("last_observed") or "")
                if fo and (first is None or fo < first):
                    first = fo
                if lo and (last is None or lo > last):
                    last = lo
            if first and last:
                # Add a small padding to capture surrounding evidence
                pad = timedelta(hours=1)
                return _format_rfc3339(first - pad), _format_rfc3339(last + pad)
    except Exception:
        pass

    alert_timestamp = _parse_rfc3339(str(alert.get("timestamp") or "")) if isinstance(alert, dict) else None
    if alert_timestamp:
        start_dt = alert_timestamp - timedelta(hours=default_hours)
        return _format_rfc3339(start_dt), _format_rfc3339(alert_timestamp)

    return iso_window(default_hours)


def _collector_from(index_pattern: Optional[str]) -> str:
    """Return the Collector FROM target.

    Collector supports wildcard patterns and expands them within the provided start/end window.
    Prefer patterns over stripping wildcards.
    """
    p = (index_pattern or "").strip()
    if not p:
        return "*"
    return p


def _collector_where_like(field: str, value: str) -> str:
    # Avoid breaking queries on single quotes
    safe = str(value).replace("'", "''")
    return f"{field} LIKE '%{safe}%'"


def _collector_where_eq(field: str, value: str) -> str:
    safe = str(value).replace("'", "''")
    return f"{field}='{safe}'"


def _collector_query(index_pattern: str, where: str, limit: int) -> str:
    # Collector meta syntax: from <idx> | where <expr> | limit <n>
    return f"from {_collector_from(index_pattern)} | where {where} | limit {int(limit)}"


# Ordered preference for the index that actually holds per-PID process telemetry.
# The internal osquery ``_process`` table is frequently empty on the k8s SIEM
# deployment (every ``from _process | where pid=...`` returns 0 rows), whereas
# the richer ``it6_k8s_process`` index is populated with real pod-scoped
# process records.  Prefer the populated index and only fall back to ``_process``
# when nothing better is available — keeps lookups on REAL data, no synthetic.
_PROCESS_INDEX_PREFERENCE: Tuple[str, ...] = ("it6_k8s_process", "it6_process", "_process")


def _preferred_process_index(available: List[str]) -> Optional[str]:
    """Return the most populated process index present in ``available``.

    Falls back through ``it6_k8s_process`` → ``it6_process`` → ``_process``.
    Returns ``None`` when none of them exist so callers can skip the fan-out.
    """
    avail = set(available or [])
    for name in _PROCESS_INDEX_PREFERENCE:
        if name in avail:
            return name
    return None


def _pid_lookups(
    index: str,
    pids: List[str],
    start: str,
    end: Optional[str],
    size: int,
    pid_field: str = "pid",
) -> Dict[str, List[Dict[str, Any]]]:
    """Look up multiple PIDs in ``index``, optionally in parallel.

    Concurrency is bounded by ``SIEM_PID_LOOKUP_CONCURRENCY`` (default 4; set to
    1 to force the original sequential behaviour).  Concurrent reads share the
    pooled, header-stable session — these lookups never mutate session state, so
    the urllib3 connection pool handles them safely.  Returns ``{pid: rows}``.
    """
    results: Dict[str, List[Dict[str, Any]]] = {}
    if not pids:
        return results

    # Batched path: a single ``WHERE pid IN (...)`` query for all PIDs instead of
    # one query per PID, re-bucketed by pid_field. Falls back to the per-PID
    # (parallel) path on any non-200/error.
    if SIEM_USE_SQL_BATCH and len(pids) > 1:
        in_list = _sql_in_list([str(p) for p in pids])
        if in_list:
            _bsize = max(int(size), int(size) * len(pids))
            sql = f"SELECT * FROM {index} WHERE {pid_field} IN ({in_list}) LIMIT {_bsize}"
            try:
                data, meta = run_query(sql, start=start, end=end, page=0, size=_bsize)
                if isinstance(meta, dict) and meta.get("status") == 200:
                    rows = _aggregate_query_rows(data) if isinstance(data, dict) else []
                    pid_set = {str(p).strip() for p in pids}
                    results = {str(p).strip(): [] for p in pids}
                    for row in rows:
                        rv = str(row.get(pid_field, "")).strip()
                        if rv in pid_set:
                            results[rv].append(row)
                    return results
            except Exception as exc:
                logger.debug("PID batch lookup on %s failed, falling back to per-PID: %s", index, exc)

    try:
        workers = max(1, int(os.getenv("SIEM_PID_LOOKUP_CONCURRENCY", "4")))
    except ValueError:
        workers = 4

    # Capture the current run's task_id on THIS thread; re-bind it inside each
    # worker so their SIEM log lines are tagged with the run and land in the
    # per-run log file (ThreadPoolExecutor workers don't inherit contextvars).
    _run_tid = current_task_id()

    def _one(pid_val: str) -> Tuple[str, List[Dict[str, Any]]]:
        with use_task_id(_run_tid):
            q = _collector_query(index, _collector_where_eq(pid_field, pid_val), size)
            data, _ = run_query(q, start=start, end=end, page=0, size=size)
            rows = _aggregate_query_rows(data) if isinstance(data, dict) else []
            return pid_val, rows

    if workers <= 1 or len(pids) == 1:
        for pid_val in pids:
            _pid, rows = _one(pid_val)
            results[_pid] = rows
        return results

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(workers, len(pids))) as pool:
        for pid_val, rows in pool.map(_one, pids):
            results[pid_val] = rows
    return results


# Pod/identity fields used to pivot from an IP's connection rows to that asset's
# process / file (sidewinder) telemetry. Ordered by precision: an exact pod name is
# cluster-unique; namespace is a coarser scope. `pid` is a LAST resort — a pid is
# only unique within a single pod/host, so it is used only when no pod field is
# shared between the connection rows and the target index schema.
#
# The indexes spell the SAME identity differently: the connection and process
# indexes expose `k8s_pod_name` / `k8s_namespace` / `k8s_pod_uid`, while
# it6_k8s_sidewinder exposes `pod_name` / `namespace` / `pod_uid`. Matching the
# target's spelling against the source rows' spelling therefore found nothing and
# silently fell through to the bare-pid fallback, joining file and process
# evidence across the WHOLE cluster: live runs pulled rows from calico-node,
# engine-image and rabbitmq pods and attributed them to the alert's asset.
#
# So each entry is (field as the TARGET index exposes it, the names the SOURCE
# rows may carry the same identity under).
_POD_PIVOT_FIELD_ALIASES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("k8s_pod_name", ("k8s_pod_name", "pod_name", "pod")),
    ("pod_name", ("k8s_pod_name", "pod_name", "pod")),
    ("pod", ("k8s_pod_name", "pod_name", "pod")),
    ("k8s_pod_uid", ("k8s_pod_uid", "pod_uid")),
    ("pod_uid", ("k8s_pod_uid", "pod_uid")),
    ("k8s_namespace", ("k8s_namespace", "namespace")),
    ("namespace", ("k8s_namespace", "namespace")),
)
_PID_PIVOT_FIELD = "pid"


def _collect_pivot_values(rows: List[Dict[str, Any]], field: str) -> List[str]:
    """Distinct non-empty values of *field* across *rows* (preserving order)."""
    vals: List[str] = []
    seen = set()
    for r in rows:
        if not isinstance(r, dict):
            continue
        v = str(r.get(field, "")).strip()
        if v and v not in seen and v not in ("0", "-", "None", "null"):
            seen.add(v)
            vals.append(v)
    return vals


def _collect_pivot_values_aliased(
    rows: List[Dict[str, Any]],
    source_fields: Tuple[str, ...],
) -> List[str]:
    """Values for the first of *source_fields* the rows actually carry.

    The rows are homogeneous (one index), so the first alias that yields anything
    is the one this index uses; there is no value in merging across aliases.
    """
    for src in source_fields:
        vals = _collect_pivot_values(rows, src)
        if vals:
            return vals
    return []


def _pod_pivot_lookups(
    connection_rows: List[Dict[str, Any]],
    target_indexes: List[str],
    start: str,
    end: Optional[str],
    size: int = 10,
    max_values: int = 20,
) -> List[Dict[str, Any]]:
    """Pivot from an asset's connection rows to its process/file telemetry by POD
    identity (falling back to PID only when no pod field is shared).

    The k8s process & sidewinder indexes are keyed by pod, not by the asset IP, so
    we read the pod identity (and pid) out of the connection rows that DID match the
    IP and look those up. Schema-aware: only references fields the target index
    actually exposes, so it never 400s with a binder error. Each returned row is
    tagged with ``_lookup_source`` and ``_pivot_field`` so SCO builders can see how
    it was joined.
    """
    out: List[Dict[str, Any]] = []
    if not connection_rows:
        return out

    def _pivot_one_index(index: str) -> List[Dict[str, Any]]:
        """Everything this function used to do for a single index.

        Self-contained: it reads only its argument and the enclosing call's
        immutable parameters, and returns its rows rather than appending, so the
        indexes can be walked concurrently without sharing mutable state.
        """
        idx_out: List[Dict[str, Any]] = []
        try:
            schema_fields = set(_extract_schema_field_names(get_index_schema(index, start=start, end=end)))
        except Exception as exc:
            if DOA_SIEM_POD_PIVOT_FAIL_FAST:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                logger.warning("Pod pivot on %s skipped: the SIEM failed its schema read (%s); nothing is asked",
                               index, f"HTTP {status}" if status else type(exc).__name__)
                return idx_out
            schema_fields = set()
        # Pivot fields present in BOTH the connection rows and this index's schema,
        # most-precise first. The TARGET spelling is matched against the schema and
        # the SOURCE spelling against the rows, because the two indexes name the
        # same identity differently (see _POD_PIVOT_FIELD_ALIASES). Only fall back
        # to pid when no pod field can be matched at all — a pid is unique only
        # within one pod, so a pid join spans the whole cluster.
        pivot_plan: List[Tuple[str, List[str]]] = []
        for field, source_fields in _POD_PIVOT_FIELD_ALIASES:
            if schema_fields and field not in schema_fields:
                continue
            vals = _collect_pivot_values_aliased(connection_rows, source_fields)
            if vals:
                pivot_plan.append((field, vals[:max_values]))
        if not pivot_plan and ((not schema_fields) or _PID_PIVOT_FIELD in schema_fields):
            vals = _collect_pivot_values(connection_rows, _PID_PIVOT_FIELD)
            if vals and not SIEM_POD_PIVOT_ALLOW_PID_FALLBACK:
                # Skip rather than guess. A pid is unique only WITHIN a pod, so
                # without a shared pod identity this join reaches across the whole
                # cluster. Measured on a live UC3 run: it queried 20 pids, none of
                # which was one of the alert's five, pulled 267 rows in 4.6s (24%
                # of the run) and published three objects attributed to the asset
                # that share no pid with it. Returning nothing is both faster and
                # more truthful than returning another workload's processes.
                logger.warning(
                    "Pod pivot on %s SKIPPED: no pod identity field shared with the "
                    "connection rows, and a bare-pid join would span the whole "
                    "cluster (a pid is unique only within a pod). Set "
                    "SIEM_POD_PIVOT_ALLOW_PID_FALLBACK=true to restore it.",
                    index,
                )
                return idx_out
            if vals:
                logger.warning(
                    "Pod pivot on %s falling back to bare pid: no pod identity field "
                    "shared with the connection rows. A pid is unique only within a "
                    "pod, so these rows may belong to other workloads.",
                    index,
                )
                pivot_plan.append((_PID_PIVOT_FIELD, vals[:max_values]))
        for field, vals in pivot_plan:
            rows: List[Dict[str, Any]] = []
            batched = SIEM_USE_SQL_BATCH and len(vals) > 1
            failure = ""  # DOA_SIEM_POD_PIVOT_FAIL_FAST: why the SIEM failed this index
            if batched:
                in_list = _sql_in_list(vals)
                _bsize = int(size) * len(vals)
                sql = f"SELECT * FROM {index} WHERE {field} IN ({in_list}) LIMIT {_bsize}"
                try:
                    data, meta = run_query(sql, start=start, end=end, page=0, size=_bsize)
                    if isinstance(meta, dict) and meta.get("status") == 200 and isinstance(data, dict):
                        rows = _aggregate_query_rows(data)
                    else:
                        failure = f"HTTP {meta.get('status') if isinstance(meta, dict) else None}"
                except Exception as exc:
                    logger.debug("Pod-pivot batch on %s.%s failed: %s", index, field, exc)
                    failure = type(exc).__name__
            if not rows and not (batched and DOA_SIEM_POD_PIVOT_FAIL_FAST):
                for v in vals:
                    q = _collector_query(index, _collector_where_eq(field, v), size)
                    data, meta = run_query(q, start=start, end=end, page=0, size=size)
                    if isinstance(data, dict):
                        rows.extend(_aggregate_query_rows(data))
                    if DOA_SIEM_POD_PIVOT_FAIL_FAST and not (isinstance(meta, dict) and meta.get("status") == 200):
                        failure = f"HTTP {meta.get('status') if isinstance(meta, dict) else None}"
                        break
            if not DOA_SIEM_POD_PIVOT_FAIL_FAST:
                failure = ""
            for row in rows:
                if isinstance(row, dict):
                    # Stamp the source index so the SCO builder routes the row to the
                    # right branch (process vs sidewinder-file), since the Collector
                    # does not always echo `_index` on each row.
                    row.setdefault("_index", index)
                    row["_lookup_source"] = f"ip_pod_pivot:{index}"
                    row["_pivot_field"] = field
                    idx_out.append(row)
            if failure:
                logger.warning("Pod pivot on %s stopped: the SIEM failed the %s query (%s); nothing more is asked",
                               index, field, failure)
                break
            if rows:
                # Most-precise pivot field for this index already yielded rows; stop.
                logger.info(
                    "Pod pivot: %s -> %d row(s) in %s via %s",
                    field, len(rows), index, "IN-batch" if len(vals) > 1 else "per-value",
                )
                break
        return idx_out

    _indexes = [i for i in target_indexes if i]
    if not _indexes:
        return out

    try:
        _workers = max(1, int(os.getenv("SIEM_POD_PIVOT_CONCURRENCY", "4")))
    except ValueError:
        _workers = 4

    if _workers <= 1 or len(_indexes) == 1:
        for index in _indexes:
            out.extend(_pivot_one_index(index))
        return out

    # The indexes are independent: each resolves its own schema and queries only
    # itself, and the rows are returned rather than shared. On the live UC3 run
    # the two pod-keyed indexes cost 5.640s and 3.800s back to back with the
    # identical pivot value list, so this is 3.8s of pure serialisation.
    #
    # Same reasoning as _pid_lookups above: these reads never mutate session
    # state, so the pooled session handles them safely. pool.map preserves input
    # order, so `out` is assembled in exactly the documented index order.
    _run_tid = current_task_id()

    def _one(index: str) -> List[Dict[str, Any]]:
        # ThreadPoolExecutor workers do not inherit contextvars, so rebind the
        # run id or these log lines land untagged and outside the run file.
        with use_task_id(_run_tid):
            try:
                return _pivot_one_index(index)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Pod-pivot on %s failed: %s", index, exc)
                return []

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(_workers, len(_indexes))) as pool:
        for rows in pool.map(_one, _indexes):
            out.extend(rows)
    return out


def _pattern_matches_any(pattern: str, indexes: List[str]) -> bool:
    p = (pattern or "").strip()
    if not p:
        return False
    if p == "*":
        return True
    # Collector supports comma-separated sources; treat as OR.
    parts = [x.strip() for x in p.split(",") if x.strip()]
    if not parts:
        return False
    for part in parts:
        if any(fnmatch.fnmatchcase(idx, part) for idx in indexes):
            return True
    return False


def _has_non_internal_indexes(indexes: List[str]) -> bool:
    return any(isinstance(i, str) and i and not i.startswith("_") for i in indexes)


def _effective_cve_index_pattern(available_indexes: List[str], index_pattern_override: Optional[str] = None) -> str:
    # Order of preference:
    # - Explicit override from caller
    # - Env-configured SIEM_CVE_INDEX_PATTERN
    # - Prefer it6_k8s_sidewinder (security scanner, likely to have CVE fields)
    # - Fall back to wildcard '*' (works even for osquery-only Collector deployments)
    candidate = (index_pattern_override or SIEM_CVE_INDEX_PATTERN or "").strip()
    if candidate and _pattern_matches_any(candidate, available_indexes):
        return candidate
    # Prefer sidewinder security-scanner index; it has vuln/CVE fields
    preferred = "it6_k8s_sidewinder,it6_sidewinder"
    if _pattern_matches_any(preferred, available_indexes):
        return preferred
    # Avoid the noisy/invalid default (logs-*) when the deployment has no such indices.
    return "*"


def _matching_indexes(index_pattern: Optional[str], available_indexes: List[str]) -> List[str]:
    pattern = (index_pattern or "").strip()
    if not pattern or pattern == "*":
        return list(available_indexes)
    matches: List[str] = []
    for part in [item.strip() for item in pattern.split(",") if item.strip()]:
        for index in available_indexes:
            if fnmatch.fnmatchcase(index, part) and index not in matches:
                matches.append(index)
    return matches


# Authoritative per-user readable index set, learned from the ``available_indexes``
# field the Collector returns in a 403 "Permission denied" body. ``/indexes`` lists
# indexes that EXIST cluster-wide (not permission-filtered), so it alone does not
# prevent 403s; this learned set does, and persists for the worker's lifetime so
# only the first alert after a restart can emit a (self-correcting) 403.
_USER_ACCESSIBLE_INDEXES: Optional[Set[str]] = None


def _learn_accessible_from_403(response: Any) -> None:
    """Learn the user's readable index set from a Collector 403 response body.

    The body looks like ``{"error": "Permission denied: ... index(es): X",
    "available_indexes": [...]}``. We cache ``available_indexes`` as the
    authoritative grant so subsequent lookups are pre-filtered.
    """
    global _USER_ACCESSIBLE_INDEXES
    try:
        body = response.json()
    except Exception:
        return
    if not isinstance(body, dict):
        return
    avail = body.get("available_indexes")
    if isinstance(avail, list):
        learned = {str(x) for x in avail if isinstance(x, str) and x}
        if learned:
            _USER_ACCESSIBLE_INDEXES = (
                learned if _USER_ACCESSIBLE_INDEXES is None
                else (_USER_ACCESSIBLE_INDEXES & learned)
            )
            logger.info(
                "SIEM: learned %d user-accessible indexes from 403 response",
                len(_USER_ACCESSIBLE_INDEXES),
            )


def accessible_indexes(index_pattern: Optional[str]) -> List[str]:
    """Resolve an index pattern to the concrete indexes the user can read.

    Intersects the pattern with the user's readable grant so DOA never issues
    queries against inaccessible indexes (which 403 and waste round-trips, e.g.
    ``it6_sidewinder`` / ``it6_linux_syslog`` for the DOA's SIEM user). The
    grant is the set learned from a prior 403 body when available (authoritative,
    permission-accurate), otherwise the cluster ``/indexes`` listing. When
    ``SIEM_INTERSECT_ACCESSIBLE_INDEXES`` is disabled — or no grant can be
    determined — the raw comma-split pattern parts are returned unchanged
    (legacy behaviour).
    """
    pattern = (index_pattern or "").strip()
    _raw_parts = [p.strip() for p in pattern.split(",") if p.strip()]
    if not SIEM_INTERSECT_ACCESSIBLE_INDEXES:
        return _raw_parts
    if _USER_ACCESSIBLE_INDEXES is not None:
        base = sorted(_USER_ACCESSIBLE_INDEXES)
    else:
        try:
            base = list_indexes()
        except Exception:
            base = []
    if not base:
        return _raw_parts
    return _matching_indexes(pattern, base)


def _extract_schema_field_names(schema: Any) -> List[str]:
    field_names: List[str] = []

    def _walk(value: Any, parent_key: Optional[str] = None) -> None:
        if isinstance(value, list):
            for item in value:
                _walk(item, parent_key)
            return

        if isinstance(value, dict):
            for key, nested in value.items():
                lowered_key = str(key).strip().lower()
                if lowered_key in {"name", "field", "column", "path", "key"} and isinstance(nested, str):
                    field_names.append(str(nested).strip().lower())
                _walk(nested, lowered_key)

            metadata_keys = {"fields", "columns", "properties", "schema", "mappings", "data", "records", "type"}
            if parent_key not in metadata_keys:
                scalar_values = [nested for nested in value.values() if isinstance(nested, (str, int, float, bool, type(None), dict, list))]
                if scalar_values:
                    for key in value.keys():
                        lowered_key = str(key).strip().lower()
                        if lowered_key not in metadata_keys:
                            field_names.append(lowered_key)
            return

        if isinstance(value, str) and parent_key in {"field", "column", "name", "path", "key"}:
            field_names.append(value.strip().lower())

    _walk(schema)
    deduped: List[str] = []
    seen = set()
    for name in field_names:
        if not name or name in seen:
            continue
        seen.add(name)
        deduped.append(name)
    return deduped


def _discover_cve_lookup_targets(
    available_indexes: List[str],
    start: str,
    end: Optional[str],
    index_pattern_override: Optional[str] = None,
    force_lookup: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    explicit_fields = [
        "cve",
        "cve_id",
        "cve_ids",
        "vulnerability_id",
        "vulnerability_ids",
        "vulnerability",
        "vuln_id",
        "vuln_ids",
    ]
    text_fields = ["message", "description", "title", "rule_name", "alert_name"]

    candidate_pattern = _effective_cve_index_pattern(available_indexes, index_pattern_override=index_pattern_override)
    candidates = _matching_indexes(candidate_pattern, available_indexes)
    if not force_lookup:
        candidates = [index for index in candidates if not str(index).startswith("_")]

    selected: List[Dict[str, Any]] = []
    inspected: List[Dict[str, Any]] = []
    for index in candidates:
        try:
            schema = get_index_schema(index, start=start, end=end)
            fields = _extract_schema_field_names(schema)
            exact_matches = [field for field in explicit_fields if field in fields]
            text_matches = [field for field in text_fields if field in fields]
            inspected.append(
                {
                    "index": index,
                    "fields": fields,
                    "exact_fields": exact_matches,
                    "text_fields": text_matches,
                }
            )
            if exact_matches or (force_lookup and text_matches):
                selected.append(
                    {
                        "index": index,
                        "exact_fields": exact_matches,
                        "text_fields": text_matches,
                    }
                )
        except Exception as exc:
            inspected.append({"index": index, "error": str(exc)})

    return selected, inspected


def _discover_hash_lookup_targets(
    available_indexes: List[str],
    start: str,
    end: Optional[str],
    index_pattern_override: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    explicit_fields = [
        "sha256",
        "sha_256",
        "sha1",
        "sha_1",
        "md5",
        "hash",
        "file_hash",
        "image_hash",
        "exe_sha256",
    ]

    # Include it6_k8s_process and it6_k8s_sidewinder — these are richer k8s-specific
    # indexes that are more likely to hold hash/binary fields than the internal ones.
    candidate_pattern = (
        index_pattern_override
        or "_process,_open_files,it6_k8s_process,it6_k8s_sidewinder"
    ).strip() or "_process,_open_files,it6_k8s_process,it6_k8s_sidewinder"
    candidates = _matching_indexes(candidate_pattern, available_indexes)
    if not candidates:
        candidates = [item.strip() for item in candidate_pattern.split(",") if item.strip()]

    selected: List[Dict[str, Any]] = []
    inspected: List[Dict[str, Any]] = []
    for index in candidates:
        try:
            schema = get_index_schema(index, start=start, end=end)
            fields = _extract_schema_field_names(schema)
            exact_matches = [field for field in explicit_fields if field in fields]
            text_matches = [field for field in HASH_TEXT_FIELD_CANDIDATES if field in fields]
            inspected.append(
                {
                    "index": index,
                    "fields": fields,
                    "exact_fields": exact_matches,
                    "text_fields": text_matches,
                }
            )
            if exact_matches or text_matches:
                selected.append(
                    {
                        "index": index,
                        "exact_fields": exact_matches,
                        "text_fields": text_matches,
                    }
                )
        except Exception as exc:
            inspected.append({"index": index, "error": str(exc)})

    return selected, inspected


def _effective_domain_index_pattern(available_indexes: List[str], index_pattern_override: Optional[str] = None) -> str:
    # Order of preference:
    # - Explicit override from caller
    # - Env-configured SIEM_DOMAIN_INDEX_PATTERN
    # - Default to dns-* (common Collector deployments)
    # If nothing matches the available indexes, fall back to _net_connections for
    # text-based domain evidence when no DNS index is available.
    candidate = (index_pattern_override or SIEM_DOMAIN_INDEX_PATTERN or "dns-*").strip()
    if candidate and _pattern_matches_any(candidate, available_indexes):
        return candidate
    # Fallback: use _net_connections for text-search domain evidence
    if "_net_connections" in available_indexes:
        return "_net_connections"
    return "*"


def _new_session() -> requests.Session:
    sess = requests.Session()
    sess.headers.update({
        "Accept": "application/json",
        "User-Agent": "doa-siem-client/1.0",
    })
    # Prefer API key if provided
    if SIEM_API_KEY:
        sess.headers["Authorization"] = f"Bearer {SIEM_API_KEY}"
    return sess


def _verify_siem_session(sess: requests.Session, context: str) -> None:
    """Confirm a session actually authenticates by probing /indexes on THIS
    session (not _get_session, which would recurse). 401 ⇒ not authenticated
    (hard fail); 403 ⇒ authenticated but forbidden (the accessible-index learning
    handles it, proceed). ``context`` labels the auth method for the logs."""
    if not SIEM_LOGIN_VERIFY:
        return
    try:
        probe = sess.get(f"{SIEM_API_URL}/indexes", timeout=SIEM_LOGIN_TIMEOUT)
    except Exception as _probe_exc:  # noqa: BLE001 — network error, not an auth verdict
        logger.warning("SIEM %s verify probe error (proceeding): %s", context, _probe_exc)
        return
    if probe.status_code == 401:
        logger.error("SIEM %s verify failed: /indexes returned 401", context)
        raise RuntimeError(f"SIEM {context} not authenticated: /indexes status=401")
    if probe.status_code == 403:
        logger.warning("SIEM %s verify: /indexes returned 403 (authenticated but forbidden) — proceeding", context)
    else:
        logger.info("SIEM %s verified via /indexes status=%s", context, probe.status_code)


def _login_if_needed(sess: requests.Session) -> None:
    if not SIEM_API_URL:
        raise RuntimeError("SIEM_API_URL not configured")
    if "Authorization" in sess.headers:
        # API key (or pre-set bearer token) path — no interactive login needed.
        # The Collector's machine-to-machine API keys bypass the 2FA /login flow.
        # Still verify so a bad/expired key fails fast with a clear error instead
        # of silently 401-ing every subsequent query.
        if SIEM_API_KEY:
            logger.info("SIEM auth via API key (Bearer); skipping interactive /login")
            _verify_siem_session(sess, "api-key auth")
        return
    if not (SIEM_USERNAME and SIEM_PASSWORD):
        # No username/password: rely on cookie-less access or API key
        return
    login_url = f"{SIEM_API_URL}/login"
    logger.info("SIEM login attempt url=%s user=%s", login_url, SIEM_USERNAME or "<none>")
    r = sess.post(login_url, json={"username": SIEM_USERNAME, "password": SIEM_PASSWORD}, timeout=SIEM_LOGIN_TIMEOUT)
    # Accept any 2xx (the Collector returns 202 Accepted on success); only retry
    # with a form-encoded body if the JSON post was NOT accepted.
    if not (200 <= r.status_code < 300):
        r = sess.post(login_url, data={"username": SIEM_USERNAME, "password": SIEM_PASSWORD}, timeout=SIEM_LOGIN_TIMEOUT)
    # If body returns a token, attach as Authorization (cookie auth on the
    # session also covers the common case where no token is returned).
    try:
        if r.headers.get("content-type", "").startswith("application/json"):
            body = r.json()
            if isinstance(body, dict):
                token = body.get("access_token") or body.get("token") or body.get("accessToken")
                if token:
                    sess.headers["Authorization"] = f"Bearer {token}"
    except Exception:
        pass
    if not (200 <= r.status_code < 300):
        logger.error("SIEM login failed status=%s", r.status_code)
        raise RuntimeError(f"SIEM login failed: status={r.status_code}")
    logger.info("SIEM login accepted status=%s", r.status_code)
    # Verify guard: confirm the accepted login actually authenticates the session.
    _verify_siem_session(sess, "login")


def list_indexes() -> List[str]:
    global _indexes_cache, _indexes_cache_at, _indexes_fail_at, _indexes_fail_exc
    now = time.monotonic()
    with _indexes_lock:
        if _indexes_cache is not None and (now - _indexes_cache_at) < _INDEXES_TTL_S:
            return list(_indexes_cache)
        # Back off after a recent failure instead of letting every caller retry
        # the same broken endpoint within one workflow.
        if _indexes_fail_at and (now - _indexes_fail_at) < _INDEXES_FAIL_TTL_S:
            if _indexes_fail_exc is not None:
                raise _indexes_fail_exc
            return []
    sess = _get_session()
    # OpenAPI: GET /indexes (preferred). Keep /index as a compatibility fallback.
    url = f"{SIEM_API_URL}/indexes"
    try:
        r = sess.get(url, timeout=DEFAULT_TIMEOUT)
        if r.status_code == 404:
            url = f"{SIEM_API_URL}/index"
            r = sess.get(url, timeout=DEFAULT_TIMEOUT)
    except requests.RequestException as exc:
        logger.warning(
            "SIEM list_indexes failed: %s (suppressing retries for %.0fs)", exc, _INDEXES_FAIL_TTL_S,
        )
        with _indexes_lock:
            _indexes_fail_at = time.monotonic()
            _indexes_fail_exc = exc
        raise
    if r.status_code != 200:
        logger.warning(
            "SIEM list_indexes failed status=%s (suppressing retries for %.0fs)",
            r.status_code, _INDEXES_FAIL_TTL_S,
        )
        with _indexes_lock:
            _indexes_fail_at = time.monotonic()
            _indexes_fail_exc = None
        return []
    try:
        data = r.json()
        result = data if isinstance(data, list) else []
    except Exception:
        result = []
    with _indexes_lock:
        _indexes_cache = result
        _indexes_cache_at = time.monotonic()
        _indexes_fail_at = 0.0
        _indexes_fail_exc = None
    return result


def get_index_schema(index: str, start: Optional[str] = None, end: Optional[str] = None) -> Dict[str, Any]:
    cache_key = f"{index}|{start}|{end}"
    now = time.monotonic()
    with _schema_lock:
        entry = _schema_cache.get(cache_key)
        if entry is not None and (now - entry[0]) < _SCHEMA_TTL_S:
            return entry[1]
    sess = _get_session()
    params: Dict[str, Any] = {}
    if start:
        params["start"] = start
    if end:
        params["end"] = end
    url = f"{SIEM_API_URL}/schema/{index}"
    r = sess.get(url, params=params or None, timeout=DEFAULT_TIMEOUT)
    r.raise_for_status()
    try:
        schema = r.json()
    except Exception:
        schema = {"raw": r.text}
    with _schema_lock:
        stored_at = time.monotonic()
        for stale in [k for k, (ts, _) in _schema_cache.items() if stored_at - ts >= _SCHEMA_TTL_S]:
            del _schema_cache[stale]
        _schema_cache[cache_key] = (stored_at, schema)
    return schema


def run_query(query: str, start: str, end: Optional[str] = None, page: Optional[int] = None,
              size: Optional[int] = None) -> Tuple[Any, Dict[str, Any]]:
    sess = _get_session()
    params: Dict[str, Any] = {"query": query, "start": start}
    if end is not None:
        params["end"] = end
    if page is not None:
        params["page"] = page
    if size is not None:
        params["size"] = size
    url = f"{SIEM_API_URL}/query"

    logger.info(
        "SIEM query url=%s start=%s end=%s page=%s size=%s q=%s",
        url,
        start,
        end,
        page,
        size,
        _compact_query(query),
    )
    r = sess.get(url, params=params, timeout=DEFAULT_TIMEOUT)
    meta = {
        "status": r.status_code,
        "content_type": r.headers.get("content-type"),
        "url": r.url,
    }
    if r.status_code == 403:
        # Learn the authoritative readable-index grant so later lookups skip this
        # (and any other) inaccessible index instead of repeatedly 403-ing.
        _learn_accessible_from_403(r)
    if r.status_code == 202:
        # Async query — Collector returns {"status": "RUNNING", "query_id": "..."}.
        # Poll until the query completes or we hit the timeout.
        try:
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        except Exception:
            body = {}
        query_id = body.get("query_id") if isinstance(body, dict) else None
        if query_id:
            logger.info("SIEM query accepted (HTTP 202), polling query_id=%s", query_id)
            poll_url = f"{SIEM_API_URL}/query"
            poll_deadline = time.monotonic() + DEFAULT_TIMEOUT * SIEM_POLL_TIMEOUT_MULTIPLIER
            poll_interval = SIEM_POLL_INITIAL_INTERVAL
            poll_started = time.monotonic()
            poll_cycles = 0
            while time.monotonic() < poll_deadline:
                # Poll FIRST, then back off. The query is frequently already
                # complete by the time the 202 reaches us.
                poll_cycles += 1
                try:
                    pr = sess.get(poll_url, params={"query_id": query_id}, timeout=DEFAULT_TIMEOUT)
                except Exception as poll_exc:
                    logger.warning("SIEM poll request failed: %s", poll_exc)
                    break
                if pr.status_code == 200:
                    meta["status"] = 200
                    meta["poll_cycles"] = poll_cycles
                    logger.info(
                        "SIEM async query completed after %d poll(s) in %.3fs query_id=%s",
                        poll_cycles, time.monotonic() - poll_started, query_id,
                    )
                    # Continue to normal 200-handling below
                    r = pr  # swap response so downstream parsing sees the final result
                    break
                if pr.status_code == 202:
                    try:
                        _poll_body = pr.json()
                        status = str(_poll_body.get("status") or "") if isinstance(_poll_body, dict) else ""
                    except Exception:
                        status = ""
                    if status.upper() not in ("RUNNING", "PENDING", "QUEUED"):
                        logger.info("SIEM poll returned 202 with status=%s, stopping", status)
                        break
                    # Still running: wait before asking again, then back off.
                    time.sleep(poll_interval)
                    poll_interval = min(poll_interval * SIEM_POLL_BACKOFF, SIEM_POLL_MAX_INTERVAL)
                    continue
                # HTTP 422: Collector considers the query expired.  The 202 preview
                # body may already have partial results — try one last synchronous
                # re-fetch using the original params, then return whatever we have.
                if pr.status_code == 422:
                    logger.warning(
                        "SIEM poll returned HTTP 422 (query expired) for query_id=%s — "
                        "re-submitting original query once for partial results", query_id
                    )
                    try:
                        resubmit = sess.get(url, params=params, timeout=DEFAULT_TIMEOUT)
                        if resubmit.status_code == 200:
                            meta["status"] = 200
                            meta["resubmitted"] = True
                            r = resubmit
                            break
                        # Return whatever preview data the last 202 had
                        try:
                            preview_body = pr.json()
                        except Exception:
                            preview_body = {}
                        if isinstance(preview_body, dict) and preview_body.get("result") is not None:
                            logger.info(
                                "SIEM query_id=%s: returning 202 preview with %d partial rows",
                                query_id, len(preview_body.get("result") or [])
                            )
                            meta["status"] = 200
                            meta["partial"] = True
                            return preview_body, meta
                    except Exception as resub_exc:
                        logger.warning("SIEM re-submit failed: %s", resub_exc)
                    break
                # Unexpected status during poll — give up
                logger.warning("SIEM poll returned unexpected HTTP %s, stopping", pr.status_code)
                break
            else:
                logger.warning("SIEM async query timed out for query_id=%s", query_id)
                return {"error_http": True, "http_status": 202, "body": {"detail": f"Async query timed out (query_id={query_id})"}}, meta
        else:
            logger.warning("SIEM HTTP 202 but no query_id in body=%s", _compact_query(body, 500))
            return {"error_http": True, "http_status": 202, "body": body}, meta
    if r.status_code != 200:
        # Collector is expected to often return HTTP 200 with {"error": "..."},
        # but we defensively handle non-200 as well.
        try:
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {"raw": r.text}
        except Exception:
            body = {"raw": r.text}
        logger.warning("SIEM query HTTP %s body=%s", r.status_code, _compact_query(body, 500))
        return {"error_http": True, "http_status": r.status_code, "body": body}, meta
    try:
        body = r.json()
        if isinstance(body, dict) and "error" in body:
            logger.warning("SIEM query returned error payload=%s", _compact_query(body.get("error", ""), 500))
        elif isinstance(body, dict):
            # SCAR Collector QuerySuccess uses returned_events / total_events.
            returned = body.get("returned_events")
            total = body.get("total_events")
            if returned is not None or total is not None:
                logger.info("SIEM query done status=%s returned=%s total=%s", r.status_code, returned, total)
            else:
                logger.info("SIEM query done status=%s", r.status_code)
        else:
            logger.info("SIEM query done status=%s", r.status_code)
        return body, meta
    except Exception:
        logger.info("SIEM query done status=%s (non-JSON)", r.status_code)
        return {"raw": r.text}, meta


def _extract_rows_from_result_payload(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict):
        # SCAR Collector QuerySuccess always returns rows under "result".
        # Other keys kept for compatibility with non-Collector SIEM integrations.
        for key in ("result", "records", "events", "hits", "data", "rows", "results"):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def _aggregate_query_rows(data: Any) -> List[Dict[str, Any]]:
    rows = _extract_rows_from_result_payload(data)
    if rows:
        return rows
    nested_data = data.get("data") if isinstance(data, dict) else None
    return _extract_rows_from_result_payload(nested_data)


def _default_sigma_logsource(table_name: str) -> Dict[str, str]:
    normalized = (table_name or SIEM_DEFAULT_INDEX or SIEM_INDEX_PATTERN or "_net_connections").strip().lower()
    if "process" in normalized:
        return {"product": "linux", "category": "process_creation"}
    if "dns" in normalized:
        return {"product": "linux", "service": "dns"}
    if "firewall" in normalized:
        return {"product": "linux", "service": "firewall"}
    if "ids" in normalized:
        return {"product": "linux", "service": "ids"}
    return {"product": "linux", "category": "network_connection"}


def _ensure_sigma_logsource(sigma_text: str, table_name: str) -> str:
    normalized = str(sigma_text or "").replace("\r\n", "\n").strip()
    if not normalized or SIGMA_LOGSOURCE_RE.search(normalized):
        return normalized

    logsource_lines = ["logsource:"]
    for key, value in _default_sigma_logsource(table_name).items():
        logsource_lines.append(f"  {key}: {value}")

    lines = normalized.split("\n")
    insert_at = 1 if lines and lines[0].lstrip().startswith("title:") else 0
    lines[insert_at:insert_at] = logsource_lines
    return "\n".join(lines)


def _normalize_sigma_id(sigma_text: str) -> str:
    normalized = str(sigma_text or "").replace("\r\n", "\n").strip()
    if not normalized:
        return normalized

    match = SIGMA_ID_RE.search(normalized)
    if not match:
        return normalized

    raw_id = match.group(1).strip().strip("\"'")
    try:
        UUID(raw_id)
        return normalized
    except Exception:
        logger.info("Removing non-UUID Sigma id before Collector translation: %s", raw_id)
        return SIGMA_ID_RE.sub("", normalized, count=1).strip()


def _repair_sigma_condition_block(sigma_text: str) -> str:
    normalized = str(sigma_text or "").replace("\r\n", "\n").strip()
    if not normalized:
        return normalized

    lines = normalized.split("\n")
    has_detection = any(line.strip() == "detection:" for line in lines)
    if not has_detection:
        return normalized

    has_nested_condition = any(line.startswith("  condition:") for line in lines)
    if has_nested_condition:
        return normalized

    repaired: List[str] = []
    changed = False
    for line in lines:
        if line.startswith("condition:"):
            repaired.append(f"  {line}")
            changed = True
        else:
            repaired.append(line)

    if changed:
        logger.info("Indented top-level Sigma condition under detection block for Collector compatibility")
    return "\n".join(repaired)


def _sigma_field_mapping(table_name: str) -> Dict[str, str]:
    normalized = (table_name or SIEM_DEFAULT_INDEX or SIEM_INDEX_PATTERN or "_net_connections").strip().lower()
    generic_text_field = "_source"
    if "dns" in normalized:
        generic_text_field = "query"

    return {
        "dst_ip": "raddr_ip",
        "src_ip": "laddr_ip",
        "ip": "raddr_ip",
        "cve": generic_text_field,
        "domain": generic_text_field,
        "url": generic_text_field,
    }


def translate_sigma_rule(sigma_rule: Any) -> Dict[str, Any]:
    """Translate a Sigma rule using the Collector helper endpoint when available."""
    sigma_text = sigma_rule
    if isinstance(sigma_rule, (dict, list)):
        sigma_text = json.dumps(sigma_rule, indent=2, sort_keys=True)
    sigma_text = str(sigma_text or "").strip()

    if not SIEM_API_URL:
        return {"implemented": False, "error": "SIEM_API_URL not configured"}
    if not sigma_text:
        return {"implemented": False, "error": "sigma_rule is required"}

    sess = _get_session()
    url = f"{SIEM_API_URL}/sigma/to-sql"

    table_name = SIEM_DEFAULT_INDEX or SIEM_INDEX_PATTERN or "_net_connections"
    normalized_sigma_text = _repair_sigma_condition_block(_normalize_sigma_id(_ensure_sigma_logsource(sigma_text, table_name)))
    field_mapping = _sigma_field_mapping(table_name)

    payload_attempts = [
        # Canonical format per OpenAPI: sigma_rule + table_name + mapping keyed by table_name
        {
            "sigma_rule": normalized_sigma_text,
            "table_name": table_name,
            "mapping": {table_name: field_mapping},
        },
        {
            "sigma_rule": normalized_sigma_text,
            "mapping": {table_name: field_mapping},
        },
        {
            "sigma_rule": normalized_sigma_text,
            "mapping": field_mapping,
        },
        {"sigma": normalized_sigma_text},
        {"rule": normalized_sigma_text},
    ]

    attempts: List[Dict[str, Any]] = []
    last_error_detail = None
    for payload in payload_attempts:
        try:
            response = sess.post(url, json=payload, timeout=DEFAULT_TIMEOUT)
            entry: Dict[str, Any] = {"payload_keys": list(payload.keys()), "status": response.status_code}
            try:
                body: Any = response.json()
            except Exception:
                body = response.text
            entry["body"] = body
            attempts.append(entry)

            if response.status_code != 200:
                if isinstance(body, dict):
                    last_error_detail = body.get("detail") or body.get("error") or last_error_detail
                    detail_text = str(body.get("detail") or body.get("error") or "")
                    if "Failed to parse Sigma rule" in detail_text:
                        return {
                            "implemented": True,
                            "success": False,
                            "endpoint": url,
                            "normalized_sigma_rule": normalized_sigma_text,
                            "error": detail_text,
                            "attempts": attempts,
                        }
                continue

            translated_query = None
            if isinstance(body, str):
                translated_query = body.strip()
            elif isinstance(body, dict):
                translated_query = (
                    body.get("sql_query")
                    or body.get("sql")
                    or body.get("query")
                    or body.get("translated")
                    or body.get("result")
                )
                if isinstance(translated_query, dict):
                    translated_query = translated_query.get("sql") or translated_query.get("query")

            if not isinstance(translated_query, str) or not translated_query.strip():
                if isinstance(body, dict):
                    last_error_detail = body.get("detail") or body.get("error") or "Collector sigma translation returned no query"
                else:
                    last_error_detail = "Collector sigma translation returned no query"
                continue

            return {
                "implemented": True,
                "success": True,
                "endpoint": url,
                "translated_query": translated_query.strip(),
                "normalized_sigma_rule": normalized_sigma_text,
                "raw_response": body,
                "attempts": attempts,
            }
        except Exception as exc:
            last_error_detail = str(exc)
            attempts.append({"payload_keys": list(payload.keys()), "error": str(exc)})

    return {
        "implemented": True,
        "success": False,
        "endpoint": url,
        "normalized_sigma_rule": normalized_sigma_text,
        "error": str(last_error_detail or "Failed to translate sigma rule"),
        "attempts": attempts,
    }


def get_last_records(index: str) -> Dict[str, Any]:
    """Fetch recent in-memory records for a specific index using Collector's sources endpoint."""
    sess = _get_session()
    if not index:
        raise ValueError("index is required")
    url = f"{SIEM_API_URL}/sources/{index}/last_records"
    r = sess.get(url, timeout=DEFAULT_TIMEOUT)
    r.raise_for_status()
    try:
        body = r.json()
        if isinstance(body, dict) and "records" not in body:
            rows = _extract_rows_from_result_payload(body)
            if rows:
                normalized = dict(body)
                normalized["records"] = rows
                return normalized
        return body
    except Exception:
        return {"raw": r.text}


# ---- Entity lookup helpers ---------------------------------------------------

def iso_window(hours: int = 24) -> Tuple[str, str]:
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours)
    return start_dt.isoformat(), end_dt.isoformat()



def _sql_in_list(values: List[str]) -> str:
    """Render a SQL IN(...) value list with single-quote escaping."""
    seen: List[str] = []
    for v in values:
        s = str(v).strip()
        if s and s not in seen:
            seen.append(s)
    return ", ".join("'" + s.replace("'", "''") + "'" for s in seen)


def _ip_where_fields(candidate: str) -> Optional[List[str]]:
    """Return the IP columns to match for *candidate* index, or None to skip.

    Mirrors the per-index field mapping used by IP lookups so the single-IP
    (:func:`query_by_ip`) and batched (:func:`query_ips_batch`) paths stay in
    sync. The ``_net_connections`` family additionally probes the live schema for
    ``src_ip`` / ``dst_ip``.
    """
    idx_lc = candidate.lower()
    if idx_lc in SIEM_SKIP_IP_INDEXES:
        # Operator-declared: this index does not hold the address space the alerts
        # carry, so an IP lookup against it can only ever return nothing. Live
        # probing of this deployment found _net_connections holds the pod-overlay
        # CIDR (laddr_ip=10.244.x) while the alerts carry node IPs (10.5.x), and it
        # is the slowest query in the loop at 2.5-3.1s for a guaranteed zero.
        # Which index holds which address space is a deployment fact, not something
        # DOA can infer, so it is declared rather than guessed. Empty by default.
        return None
    if idx_lc == "_net_connections" or idx_lc.startswith("_net_"):
        ip_fields = ["laddr_ip", "raddr_ip"]
        try:
            schema_fields = _extract_schema_field_names(get_index_schema(candidate))
            if "src_ip" in schema_fields:
                ip_fields.append("src_ip")
            if "dst_ip" in schema_fields:
                ip_fields.append("dst_ip")
        except Exception:
            pass
        return ip_fields
    if "dns" in idx_lc:
        return ["client_ip"]
    if "firewall" in idx_lc or "ids" in idx_lc:
        return ["src_ip", "dst_ip"]
    if idx_lc in ("it6_connections", "it6_k8s_connections"):
        return ["dst_ip", "src_ip"]
    if idx_lc in ("it6_process", "it6_k8s_process"):
        # Process indexes have NO asset-IP column (they key on pod / pid). The old
        # `host='<ip>'` lookup always returned 0. With the pod pivot on, skip the
        # direct IP query here — query_by_ip reaches process telemetry via the
        # IP -> pod -> process pivot instead.
        return None if SIEM_POD_PIVOT else ["host"]
    if idx_lc in ("it6_net", "it6_k8s_net"):
        # NOT IP-keyed. These are per-interface counters (bytesrecv, bytessent,
        # packetssent, dropin, errout) with no src_ip/dst_ip column at all, so the
        # query could only ever fail. Verified live against the Collector:
        #   it6_k8s_net -> HTTP 422 "Index 'it6_k8s_net' does not provide columns:
        #                            dst_ip, src_ip"
        # Returning None skips the index instead of spending a round trip on a
        # guaranteed 422.
        return None
    if idx_lc in ("it6_linux_auth", "it6_linux_syslog"):
        return ["host"]
    if idx_lc in ("it6_sidewinder", "it6_k8s_sidewinder"):
        # Sidewinder (file/exec telemetry) is likewise pod-keyed, not IP-keyed.
        return None if SIEM_POD_PIVOT else ["host"]
    # _process and anything else: no safe IP field mapping.
    return None


def default_lookup_index_pattern() -> str:
    """The indexes a lookup searches when its caller names none: SIEM_INDEX_PATTERN
    (the readable indexes that hold the telemetry), else SIEM_DEFAULT_INDEX, else
    _net_connections. app/main.py resolves its lookups through this too. The Sigma
    translation keeps SIEM_DEFAULT_INDEX first: it needs a single table name, and
    SIEM_INDEX_PATTERN is a list."""
    return (SIEM_INDEX_PATTERN or SIEM_DEFAULT_INDEX or "_net_connections").strip()


def query_ips_batch(
    ips: List[str],
    start: str,
    end: Optional[str] = None,
    index_pattern: Optional[str] = None,
    limit: int = 100,
) -> Dict[str, Any]:
    """Look up MANY IPs in one DuckDB-SQL ``IN(...)`` query per accessible index.

    Returns ``{"hits": {ip: <query_by_ip-shaped hit>}, "queries": [...],
    "meta": {"status": overall}}``. Rows are re-bucketed per IP so the result
    matches the contract ``lookups_for_alert`` consumers expect. The caller
    should fall back to per-IP :func:`query_by_ip` when ``meta.status != 200``.
    """
    available = list_indexes()
    idx = (index_pattern or default_lookup_index_pattern()).strip()
    if idx in ("*", "_*") and "_net_connections" in available:
        idx = "_net_connections"
    candidates = accessible_indexes(idx) or [p.strip() for p in idx.split(",") if p.strip()] or [idx]
    ip_list = [str(i).strip() for i in dict.fromkeys(ips) if str(i).strip()]
    ip_set = set(ip_list)
    per_ip: Dict[str, List[Any]] = {ip: [] for ip in ip_list}
    queries: List[Dict[str, Any]] = []
    overall_status: Optional[int] = None
    any_success = False

    for candidate in candidates:
        fields = _ip_where_fields(candidate)
        if not fields:
            continue
        in_list = _sql_in_list(ip_list)
        if not in_list:
            continue
        where_sql = " OR ".join(f"{f} IN ({in_list})" for f in fields)
        size = max(int(limit), int(limit) * len(ip_list))
        sql = f"SELECT * FROM {candidate} WHERE {where_sql} LIMIT {size}"
        data, meta = run_query(sql, start=start, end=end, page=0, size=size)
        status = meta.get("status") if isinstance(meta, dict) else None
        queries.append({"index": candidate, "query": sql, "meta": meta})
        if overall_status is None or (overall_status != 200 and status == 200):
            overall_status = status
        if status != 200:
            continue
        any_success = True
        rows = _aggregate_query_rows(data) if isinstance(data, dict) else []
        for row in rows:
            row_ips = {str(row.get(f) or "").strip() for f in fields}
            for ip in ip_set & row_ips:
                per_ip[ip].append(row)

    hits: Dict[str, Any] = {}
    for ip in ip_list:
        recs = per_ip[ip][:limit]
        hits[ip] = {
            "data": {
                "number_of_events_returned": len(recs),
                "total_number_of_events": len(recs),
                "records": recs,
            },
            "meta": {"status": overall_status},
            "index_pattern": idx,
            "siem_ip_coverage": bool(recs),
        }
    return {
        "hits": hits,
        "queries": queries,
        "meta": {"status": overall_status if any_success else (overall_status or 0)},
    }


def query_by_ip(ip: str, start: str, end: Optional[str] = None, index_pattern: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
    """Query for IP across multiple index types with appropriate field names.

    Field mappings:
    - _net_connections: laddr_ip, raddr_ip
    - firewall-*: src_ip, dst_ip
    - ids-*: src_ip, dst_ip
    - dns-*: client_ip
    """
    # Prefer Collector meta query syntax to support wildcard/hyphenated index names.
    # IMPORTANT: Collector returns HTTP 400 binder errors if we reference columns which
    # don't exist in the selected FROM source. So we tailor the WHERE clause to the
    # specific index/type.
    available = list_indexes()
    idx = (index_pattern or default_lookup_index_pattern()).strip()

    # If caller uses a broad pattern ("*" or "_*") and this Collector is internal-only,
    # narrow to _net_connections for IP lookups to avoid column mismatches.
    if idx in ("*", "_*") and "_net_connections" in available:
        idx = "_net_connections"

    # Intersect with the user's readable grant (learned from 403s) so we never
    # query an inaccessible index.
    candidates = accessible_indexes(idx) or [part.strip() for part in idx.split(",") if part.strip()] or [idx]
    queries: List[Dict[str, Any]] = []
    combined_records: List[Any] = []
    total_events = 0
    returned_events = 0
    overall_status: Optional[int] = None
    skipped_indexes: List[Dict[str, str]] = []

    for candidate in candidates:
        ip_fields = _ip_where_fields(candidate)
        if not ip_fields:
            skipped_indexes.append({
                "index": candidate,
                "reason": "No safe IP field mapping is defined for this index.",
            })
            continue
        where = " OR ".join([_collector_where_eq(f, ip) for f in ip_fields])

        query = _collector_query(candidate, where, limit)
        data, meta = run_query(query, start=start, end=end, page=0, size=limit)
        queries.append({"index": candidate, "query": query, "data": data, "meta": meta})

        status = meta.get("status") if isinstance(meta, dict) else None
        if overall_status is None:
            overall_status = status
        elif overall_status != 200 and status == 200:
            overall_status = 200

        if isinstance(data, dict):
            combined_records.extend(_aggregate_query_rows(data))
            try:
                total_events += int(data.get("total_events") or 0)
            except Exception:
                pass
            try:
                returned_events += int(data.get("returned_events") or 0)
            except Exception:
                pass

    if returned_events == 0 and combined_records:
        returned_events = len(combined_records)

    # Cross-reference: from the IP's connection rows, reach that asset's process /
    # file telemetry. The k8s process & sidewinder indexes are POD-keyed, not
    # IP-keyed, so we pivot through the pod identity carried on the connection rows
    # (falling back to PID only when no pod field is shared). Target the populated
    # it6_k8s_* indexes, not the frequently-empty internal _process table.
    related_processes: List[Dict[str, Any]] = []
    # An empty /indexes listing (the call failed) must not turn the pivot off; the
    # schema probe in the lookups drops an index that does not exist.
    _pivot_avail = available or candidates
    proc_index = _preferred_process_index(_pivot_avail)
    if combined_records and SIEM_POD_PIVOT:
        avail_set = set(_pivot_avail or [])
        sidewinder_index = next(
            (i for i in ("it6_k8s_sidewinder", "it6_sidewinder") if i in avail_set), None
        )
        pivot_targets = [i for i in (proc_index, sidewinder_index) if i]
        if pivot_targets:
            related_processes = _pod_pivot_lookups(
                combined_records, pivot_targets, start=start, end=end, size=10,
            )
    elif combined_records and proc_index:
        # Legacy pid-only pivot (SIEM_POD_PIVOT off).
        ip_pids = sorted({str(row.get("pid", "")).strip() for row in combined_records if str(row.get("pid", "")).strip() and str(row.get("pid", "")).strip() != "0"})
        if ip_pids:
            logger.info(
                "related_processes: looking up %d PID(s) in %s (parallel)",
                len(ip_pids[:20]), proc_index,
            )
            pid_rows = _pid_lookups(proc_index, ip_pids[:20], start=start, end=end, size=5)
            for pid_val, rows in pid_rows.items():
                for row in rows:
                    row["_lookup_source"] = "ip_connection_pid"
                    related_processes.append(row)

    siem_ip_coverage = returned_events > 0 or bool(combined_records)
    coverage_reason = None if siem_ip_coverage else "no_records_returned"

    return {
        "query": queries[0]["query"] if len(queries) == 1 else None,
        "queries": queries,
        "data": {
            "number_of_events_returned": returned_events,
            "total_number_of_events": total_events or returned_events,
            "records": combined_records[:limit],
        },
        "meta": {"status": overall_status},
        "available_indexes": available,
        "index_pattern": idx,
        "skipped_indexes": skipped_indexes,
        "related_processes": related_processes,
        "siem_ip_coverage": siem_ip_coverage,
        "siem_ip_coverage_reason": coverage_reason,
    }


def query_by_domain(
    domain: str,
    start: str,
    end: Optional[str] = None,
    index_pattern: Optional[str] = None,
    limit: int = 100,
    force_lookup: Optional[bool] = None,
) -> Dict[str, Any]:
    """Query for domain across DNS logs and generic indexes.
    
    Field mappings:
    - dns-*: query (primary field for DNS queries)
    - Other: domain, hostname, fqdn (generic fields)
    """
    available = list_indexes()
    idx = _effective_domain_index_pattern(available, index_pattern_override=index_pattern)
    should_force_lookup = SIEM_FORCE_DOMAIN_LOOKUPS if force_lookup is None else bool(force_lookup)
    # Domain evidence typically lives in DNS/log sources, not internal osquery tables.
    # If the Collector only exposes internal _* tables, skip to avoid 400 binder errors.
    if not _has_non_internal_indexes(available) and not should_force_lookup:
        return {
            "skipped": True,
            "reason": "Collector has no DNS/log indices (only internal _* tables exposed); skipping domain lookup.",
            "available_indexes": available,
            "index_pattern": idx,
        }

    # Schema-aware field selection: a blind `query/domain/hostname/fqdn` OR-clause
    # 500s ("Referenced column … not found") on indexes lacking those columns.
    # Per accessible index, reference ONLY domain-ish columns the schema exposes;
    # skip indexes with none. When the schema can't be read, fall back to a
    # name-based default so coverage isn't lost if the schema endpoint is flaky.
    _DOMAIN_FIELDS = ["query", "domain", "hostname", "fqdn", "dns_query", "question_name", "name"]
    domain_indexes = accessible_indexes(idx) or [p.strip() for p in idx.split(",") if p.strip()]
    queries: List[Dict[str, Any]] = []
    combined_records: List[Any] = []
    total_events = 0
    returned_events = 0
    overall_status: Optional[int] = None
    skipped_indexes: List[Dict[str, Any]] = []

    for candidate in domain_indexes:
        schema_known = True
        try:
            schema_fields = set(_extract_schema_field_names(get_index_schema(candidate, start=start, end=end)))
        except Exception:
            schema_known = False
            schema_fields = set()
        if schema_known and schema_fields:
            fields = [f for f in _DOMAIN_FIELDS if f in schema_fields]
            if not fields:
                skipped_indexes.append({"index": candidate, "reason": "No domain-ish column in schema."})
                continue
        else:
            # Schema unavailable — conservative name-based default.
            fields = ["query"] if "dns" in candidate.lower() else ["domain", "hostname", "fqdn"]
        where = " OR ".join(_collector_where_eq(f, domain) for f in fields)
        q = _collector_query(candidate, where, limit)
        data, meta = run_query(q, start=start, end=end, page=0, size=limit)
        queries.append({"index": candidate, "query": q, "data": data, "meta": meta})
        status = meta.get("status") if isinstance(meta, dict) else None
        if overall_status is None or (overall_status != 200 and status == 200):
            overall_status = status
        if isinstance(data, dict):
            combined_records.extend(_aggregate_query_rows(data))

    if not queries:
        return {
            "skipped": True,
            "reason": "No accessible domain index exposes a domain column.",
            "available_indexes": available,
            "index_pattern": idx,
            "skipped_indexes": skipped_indexes,
        }
    if returned_events == 0 and combined_records:
        returned_events = len(combined_records)
    return {
        "query": queries[0]["query"] if len(queries) == 1 else None,
        "queries": queries,
        "data": {
            "number_of_events_returned": returned_events,
            "total_number_of_events": total_events or returned_events,
            "records": combined_records[:limit],
        },
        "meta": {"status": overall_status},
        "available_indexes": available,
        "index_pattern": idx,
        "skipped_indexes": skipped_indexes,
    }


def query_by_hash(file_hash: str, start: str, end: Optional[str] = None, index_pattern: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
    available = list_indexes()
    targets, inspected = _discover_hash_lookup_targets(
        available,
        start=start,
        end=end,
        index_pattern_override=index_pattern,
    )
    if not targets:
        return {
            "skipped": True,
            "reason": "No SIEM indices expose hash fields for targeted lookup.",
            "available_indexes": available,
            "inspected_indexes": inspected,
        }

    queries: List[Dict[str, Any]] = []
    combined_records: List[Any] = []
    total_events = 0
    returned_events = 0
    overall_status: Optional[int] = None
    skipped_indexes: List[Dict[str, Any]] = []

    for target in targets:
        where_parts = [_collector_where_eq(field, file_hash) for field in target.get("exact_fields", [])]
        text_fields = target.get("text_fields", [])
        if not where_parts and text_fields:
            where_parts = [_collector_where_like(field, file_hash) for field in text_fields]
        if not where_parts:
            skipped_indexes.append(
                {
                    "index": target.get("index"),
                    "reason": "No exact or text fields available for hash lookup.",
                }
            )
            continue
        query = _collector_query(target["index"], " OR ".join(where_parts), limit)
        data, meta = run_query(query, start=start, end=end, page=0, size=limit)
        queries.append(
            {
                "index": target["index"],
                "query": query,
                "fields": {
                    "exact": target.get("exact_fields", []),
                    "text": text_fields,
                },
                "data": data,
                "meta": meta,
            }
        )

        status = meta.get("status") if isinstance(meta, dict) else None
        if overall_status is None:
            overall_status = status
        elif overall_status != 200 and status == 200:
            overall_status = 200

        if isinstance(data, dict):
            combined_records.extend(_aggregate_query_rows(data))
            try:
                total_events += int(data.get("total_events") or 0)
            except Exception:
                pass
            try:
                returned_events += int(data.get("returned_events") or 0)
            except Exception:
                pass

    if returned_events == 0 and combined_records:
        returned_events = len(combined_records)

    return {
        "query": queries[0]["query"] if len(queries) == 1 else None,
        "queries": queries,
        "data": {
            "number_of_events_returned": returned_events,
            "total_number_of_events": total_events or returned_events,
            "records": combined_records[:limit],
        },
        "meta": {"status": overall_status},
        "available_indexes": available,
        "index_pattern": ",".join([target["index"] for target in targets]),
        "inspected_indexes": inspected,
        "skipped_indexes": skipped_indexes,
    }


def query_by_cve(
    cve: str,
    start: str,
    end: Optional[str] = None,
    index_pattern: Optional[str] = None,
    limit: int = 100,
    force_lookup: Optional[bool] = None,
) -> Dict[str, Any]:
    available = list_indexes()
    should_force_lookup = SIEM_FORCE_CVE_LOOKUPS if force_lookup is None else bool(force_lookup)
    if not _has_non_internal_indexes(available) and not should_force_lookup:
        return {
            "skipped": True,
            "reason": "Collector has no log indices (only internal _* tables exposed); skipping CVE lookup.",
            "available_indexes": available,
        }

    targets, inspected = _discover_cve_lookup_targets(
        available,
        start=start,
        end=end,
        index_pattern_override=index_pattern,
        force_lookup=should_force_lookup,
    )
    if not targets:
        return {
            "skipped": True,
            "reason": "No SIEM indices expose CVE or vulnerability fields for targeted lookup.",
            "available_indexes": available,
            "inspected_indexes": inspected,
        }

    queries: List[Dict[str, Any]] = []
    combined_records: List[Any] = []
    total_events = 0
    returned_events = 0
    overall_status: Optional[int] = None

    for target in targets:
        where_parts = [_collector_where_eq(field, cve) for field in target.get("exact_fields", [])]
        text_fields = target.get("text_fields", [])
        if text_fields:
            where_parts.append(_collector_where_like(text_fields[0], cve))
        if not where_parts:
            continue

        query = _collector_query(target["index"], " OR ".join(where_parts), limit)
        data, meta = run_query(query, start=start, end=end, page=0, size=limit)
        queries.append(
            {
                "index": target["index"],
                "query": query,
                "fields": {
                    "exact": target.get("exact_fields", []),
                    "text": text_fields,
                },
                "data": data,
                "meta": meta,
            }
        )

        status = meta.get("status") if isinstance(meta, dict) else None
        if overall_status is None:
            overall_status = status
        elif overall_status != 200 and status == 200:
            overall_status = 200

        if isinstance(data, dict):
            combined_records.extend(_aggregate_query_rows(data))
            try:
                total_events += int(data.get("total_events") or 0)
            except Exception:
                pass
            try:
                returned_events += int(data.get("returned_events") or 0)
            except Exception:
                pass

    if returned_events == 0 and combined_records:
        returned_events = len(combined_records)

    return {
        "query": queries[0]["query"] if len(queries) == 1 else None,
        "queries": queries,
        "data": {
            "number_of_events_returned": returned_events,
            "total_number_of_events": total_events or returned_events,
            "records": combined_records[:limit],
        },
        "meta": {"status": overall_status},
        "available_indexes": available,
        "index_pattern": ",".join([target["index"] for target in targets]),
        "inspected_indexes": inspected,
    }


# Candidate columns/indexes for entity lookups. The Collector rejects an ENTIRE
# query with HTTP 422 ("Index X does not provide column: Y") if it references any
# column absent from the target index — so we must reference ONLY columns each
# index actually exposes, per index. Ordered by likelihood; the FIRST index/column
# combos that exist win.
_USERNAME_COLUMNS: Tuple[str, ...] = ("username", "user", "user_name", "account_login", "login", "user_id")


def _index_tuple_from_env(name: str, default: Tuple[str, ...]) -> Tuple[str, ...]:
    """Comma-separated env override for an entity-lookup index tuple.

    Lets a deployment drop slow/low-value indexes (e.g. the huge it6_*sidewinder
    tables whose `username` lookup goes async and yields no STIX objects) WITHOUT a
    code change. Unset/empty => the default tuple, so behaviour is unchanged.
    """
    raw = os.getenv(name)
    if raw is None:
        return default
    parts = tuple(p.strip() for p in raw.split(",") if p.strip())
    return parts or default


_USERNAME_INDEXES: Tuple[str, ...] = _index_tuple_from_env(
    "SIEM_USERNAME_INDEXES",
    ("it6_k8s_process", "it6_process", "it6_k8s_sidewinder", "it6_sidewinder", "it6_linux_auth", "_process"),
)
# Command-line data lives in `cmdline` (sidewinder) / `cmd` (it6[_k8s]_process),
# NOT in the internal `_process` table (which only has pid/ppid/status/username).
_CMDLINE_COLUMNS: Tuple[str, ...] = ("cmdline", "command_line", "cmd", "cmd_line", "process_command_line")
_CMDLINE_INDEXES: Tuple[str, ...] = _index_tuple_from_env(
    "SIEM_CMDLINE_INDEXES",
    ("it6_k8s_sidewinder", "it6_sidewinder", "it6_k8s_process", "it6_process", "_process"),
)


def _schema_present_columns(
    index: str, candidates: Tuple[str, ...], start: Optional[str] = None, end: Optional[str] = None
) -> List[str]:
    """Return the subset of *candidates* that exist in *index*'s (TTL-cached) schema.

    Empty when the schema cannot be read or none match — the caller then skips that
    index instead of emitting a query that would 422 on the missing column.
    """
    try:
        fields = set(_extract_schema_field_names(get_index_schema(index, start=start, end=end)))
    except Exception:
        return []
    return [c for c in candidates if c in fields]


def _schema_columns_or_error(
    index: str, candidates: Tuple[str, ...], start: Optional[str] = None, end: Optional[str] = None
) -> Tuple[List[str], str]:
    """As _schema_present_columns, plus why the schema could not be read ('' when it was):
    the HTTP status, else the error's type (a timeout, a refused connection)."""
    try:
        fields = set(_extract_schema_field_names(get_index_schema(index, start=start, end=end)))
    except Exception as exc:  # noqa: BLE001 — the reason is reported, not raised
        status = getattr(getattr(exc, "response", None), "status_code", None)
        return [], f"HTTP {status}" if status else type(exc).__name__
    return [c for c in candidates if c in fields], ""


def _schema_aware_field_lookup(
    value: str,
    preferred_indexes: Tuple[str, ...],
    candidate_columns: Tuple[str, ...],
    start: str,
    end: Optional[str],
    limit: int,
    match: str = "eq",
) -> Dict[str, Any]:
    """Look up *value* across indexes that actually expose one of *candidate_columns*.

    Per index, the WHERE clause references ONLY columns present in that index's
    schema, so the Collector never 422s on a missing column. One query per matching
    index; rows are merged. Returns ``{"skipped": True, ...}`` when NO accessible
    index exposes any candidate column, so the caller counts it as skipped (not an
    error) instead of the query failing.
    """
    available = set(list_indexes())
    targets = accessible_indexes(",".join(preferred_indexes)) or list(preferred_indexes)
    if available:
        # An empty listing (the /indexes call failed) keeps every target; the
        # per-index schema probe below drops one that does not exist.
        targets = [i for i in targets if i in available]

    queries: List[Dict[str, Any]] = []
    combined: List[Dict[str, Any]] = []
    overall_status: Optional[int] = None
    matched_any_column = False

    for idx in targets:
        cols = _schema_present_columns(idx, candidate_columns, start, end)
        if not cols:
            continue
        matched_any_column = True
        if match == "like":
            where = " OR ".join(_collector_where_like(c, value) for c in cols)
        else:
            where = " OR ".join(_collector_where_eq(c, value) for c in cols)
        q = _collector_query(idx, where, limit)
        data, meta = run_query(q, start=start, end=end, page=0, size=limit)
        queries.append({"index": idx, "columns": cols, "query": q, "data": data, "meta": meta})
        status = meta.get("status") if isinstance(meta, dict) else None
        if overall_status is None:
            overall_status = status
        elif overall_status != 200 and status == 200:
            overall_status = 200
        if isinstance(data, dict):
            combined.extend(_aggregate_query_rows(data))

    if not matched_any_column:
        return {
            "skipped": True,
            "reason": f"no accessible index exposes any of {list(candidate_columns)}",
            "queries": [],
            "data": {"records": [], "number_of_events_returned": 0, "total_number_of_events": 0},
            "meta": {"status": None},
        }

    return {
        "query": queries[0]["query"] if len(queries) == 1 else None,
        "queries": queries,
        "data": {
            "records": combined[:limit],
            "number_of_events_returned": len(combined),
            "total_number_of_events": len(combined),
        },
        "meta": {"status": overall_status},
    }


def query_by_process_cmdline(cmd_line: str, start: str, end: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
    # Schema-aware: query `cmdline`/`cmd`/… only on indexes that actually have them
    # (sidewinder/process), never the column-less internal `_process` table.
    return _schema_aware_field_lookup(cmd_line, _CMDLINE_INDEXES, _CMDLINE_COLUMNS, start, end, limit, match="like")


def query_by_username(username: str, start: str, end: Optional[str] = None, limit: int = 100) -> Dict[str, Any]:
    # Schema-aware: reference only the username-like columns each index exposes
    # (e.g. `_process` has `username` but not `user`; `_net_connections` has neither).
    return _schema_aware_field_lookup(username, _USERNAME_INDEXES, _USERNAME_COLUMNS, start, end, limit, match="eq")


# Process lineage of a SIEM process alert. A Sigma rule on a process names the
# process, not what it reached: the program starts of its children carry the
# hosts and URLs a script went for (one child per entry of a list such as
# targets.txt), the connection rows give the address the target saw the
# requests come from, and the parent processes lead to the session it ran in
# and that session's remote end. Each parent step is one snapshot query.
SIEM_LINEAGE_PARENT_DEPTH = int(os.getenv("DOA_SIEM_LINEAGE_PARENT_DEPTH", "4"))

# The lineage when the SIEM fails. 2026-11-17: the SIEM answered 503, the three schema
# reads took 30 s each, and the run said "the process is not in the SIEM rows", so the RM
# got neither the attacker IP nor the target URL and nothing said why.
# DOA_SIEM_LINEAGE_STATUS: each schema read or query the SIEM fails (HTTP error, timeout)
# is listed in the lineage's "failed", so the run reports the SIEM as unavailable.
# DOA_SIEM_LINEAGE_FAIL_FAST: the lineage asks nothing more after the first such failure,
# since the reads after it would wait and fail the same way. Both off (the default): as before.
DOA_SIEM_LINEAGE_STATUS = os.getenv("DOA_SIEM_LINEAGE_STATUS", "false").strip().lower() in {"1", "true", "yes", "on"}
DOA_SIEM_LINEAGE_FAIL_FAST = os.getenv("DOA_SIEM_LINEAGE_FAIL_FAST", "false").strip().lower() in {"1", "true", "yes", "on"}

# A host[:port]/path argument with or without a scheme; the host is an IPv4
# address, a [IPv6] address or a dotted name. Local paths carry no host.
_URL_ARGUMENT = re.compile(
    r"(?<![\w/.:-])(?:(?P<scheme>[a-z][a-z0-9+.-]*)://)?"
    r"(?P<host>(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]|(?:[a-z0-9-]+\.)+[a-z]{2,})"
    r"(?::(?P<port>\d{1,5}))?(?P<path>/\S*)",
    re.IGNORECASE,
)


def urls_in_command_line(command_line: str) -> List[Dict[str, Any]]:
    """The URL arguments of a command line. A STIX url value needs a scheme, so
    a bare host/path gets http, the one curl and wget use for it."""
    found = []
    for m in _URL_ARGUMENT.finditer(command_line or ""):
        port = m.group("port")
        found.append({
            "url": f"{m.group('scheme') or 'http'}://{m.group('host')}{':' + port if port else ''}{m.group('path')}",
            "host": m.group("host").strip("[]"),
            "port": int(port) if port else None,
        })
    return found


def _whole(value: Any) -> Optional[int]:
    """A SIEM number (the Collector returns pids as floats) as an int."""
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def process_lineage_for_alert(
    pid: Any,
    command_line: str,
    indexes: List[str],
    start: str,
    end: Optional[str] = None,
    limit: int = 50,
) -> Dict[str, Any]:
    """Follow the alert's process through the SIEM's own rows.

    The process is found by pid and exact command line in a program-start index
    (schema with host, pid, ppid and cmdline); without that match the result
    has no ``host`` and nothing else is asked. Then: its children there; the
    URL arguments of their command lines; the sockets from that host to those
    targets (a connection index: host, pid, src_ip, dst_ip, dst_port and
    status, where src is the local end); the parent chain in a process-snapshot
    index (host, pid, ppid and cmd) and the remote end of the nearest parent
    holding an ESTABLISHED socket; the target pods' program starts while the
    requests were seen. Every value is copied from a row.
    """
    pid_n = _whole(pid)
    command_line = str(command_line or "").strip()
    queries: List[str] = []
    if pid_n is None or not command_line:
        return {"queries": queries}
    # DOA_SIEM_LINEAGE_STATUS / DOA_SIEM_LINEAGE_FAIL_FAST: the SIEM reads that failed.
    failed: List[Dict[str, str]] = []
    watch = DOA_SIEM_LINEAGE_STATUS or DOA_SIEM_LINEAGE_FAIL_FAST

    def _stopped() -> bool:
        return DOA_SIEM_LINEAGE_FAIL_FAST and bool(failed)

    def _failure(step: str, error: str) -> None:
        failed.append({"step": step, "error": error})
        logger.warning("SIEM lineage of pid %s: %s failed (%s)%s", pid_n, step, error,
                       "; nothing more is asked" if DOA_SIEM_LINEAGE_FAIL_FAST else "")

    def _done(result: Dict[str, Any]) -> Dict[str, Any]:
        return {**result, "failed": failed} if failed else result

    def _with(*fields: str) -> List[str]:
        if not watch:
            return [i for i in indexes if len(_schema_present_columns(i, fields, start, end)) == len(fields)]
        found: List[str] = []
        for i in indexes:
            if _stopped():
                break
            columns, error = _schema_columns_or_error(i, fields, start, end)
            if error:
                _failure(f"the schema of {i}", error)
            elif len(columns) == len(fields):
                found.append(i)
        return found

    def _rows(index: str, where: str, size: int = limit) -> List[Dict[str, Any]]:
        if _stopped():
            return []
        sql = f"SELECT * FROM {index} WHERE {where} LIMIT {int(size)}"
        queries.append(sql)
        data, _ = run_query(sql, start=start, end=end, page=0, size=int(size))
        if watch and isinstance(data, dict) and data.get("error_http"):
            _failure(f"a query on {index}", f"HTTP {data.get('http_status')}")
            return []
        return _aggregate_query_rows(data) if isinstance(data, dict) else []

    process: Dict[str, Any] = {}
    index = ""
    for index in _with("host", "pid", "ppid", "cmdline"):
        process = next((r for r in _rows(index, _collector_where_eq("pid", pid_n))
                        if _whole(r.get("pid")) == pid_n and r.get("host")
                        and str(r.get("cmdline") or "").strip() == command_line), {})
        if process:
            break
    if not process:
        return _done({"queries": queries})
    host = str(process["host"])
    on_host = _collector_where_eq("host", host)

    children = [r for r in _rows(index, f"{on_host} AND {_collector_where_eq('ppid', pid_n)}")
                if _whole(r.get("ppid")) == pid_n and str(r.get("host")) == host]
    targets: List[Dict[str, Any]] = []
    for child in children:
        for found in urls_in_command_line(str(child.get("cmdline") or "")):
            if all(t["url"] != found["url"] for t in targets):
                targets.append(dict(found, pid=_whole(child.get("pid"))))
    target_hosts = list(dict.fromkeys(t["host"] for t in targets))
    socket_indexes = _with("host", "pid", "src_ip", "dst_ip", "dst_port", "status")

    requests_seen: List[Dict[str, Any]] = []
    for sock_index in socket_indexes if target_hosts else []:
        for r in _rows(sock_index, f"{on_host} AND dst_ip IN ({_sql_in_list(target_hosts)})"):
            seen = {"src_ip": r.get("src_ip"), "src_port": _whole(r.get("src_port")), "dst_ip": r.get("dst_ip"),
                    "dst_port": _whole(r.get("dst_port")), "status": r.get("status"), "time": r.get("_time")}
            if str(r.get("host")) == host and seen["dst_ip"] in target_hosts and seen["src_ip"] and all(
                    (s["src_ip"], s["src_port"], s["dst_ip"], s["dst_port"])
                    != (seen["src_ip"], seen["src_port"], seen["dst_ip"], seen["dst_port"]) for s in requests_seen):
                requests_seen.append(seen)

    session: List[Dict[str, Any]] = []
    parent = _whole(process.get("ppid"))
    for snap_index in _with("host", "pid", "ppid", "cmd")[:1]:
        for _ in range(max(0, SIEM_LINEAGE_PARENT_DEPTH)):
            row = next((r for r in _rows(snap_index, f"{on_host} AND {_collector_where_eq('pid', parent)}", 1)
                        if _whole(r.get("pid")) == parent), None) if parent and parent > 1 else None
            if row is None:
                break
            session.append({"pid": parent, "ppid": _whole(row.get("ppid")), "name": row.get("name"),
                            "user": row.get("user"), "cmd": row.get("cmd")})
            parent = _whole(row.get("ppid"))
    origin: Dict[str, Any] = {}
    for sock_index in socket_indexes if session else []:
        owned = _rows(sock_index, f"{on_host} AND pid IN ({_sql_in_list([s['pid'] for s in session])}) "
                                  f"AND {_collector_where_eq('status', 'ESTABLISHED')}")
        for step in session:
            row = next((r for r in owned if _whole(r.get("pid")) == step["pid"] and r.get("dst_ip")), None)
            if row is not None:
                origin = dict(step, ip=row.get("dst_ip"), port=_whole(row.get("dst_port")),
                              local_ip=row.get("src_ip"), local_port=_whole(row.get("src_port")))
                break
        if origin:
            break

    pick = ("pid", "ppid", "cmdline", "binary_name", "path", "user", "username", "_time")
    pods: List[Dict[str, Any]] = []
    target_ips = [h for h in target_hosts if _is_ip(h)]
    if target_ips and _schema_present_columns(index, ("pod_ip",), start, end):
        # The target's program starts from the first request to the last socket seen.
        times = [t for t in (_parse_rfc3339(str(r.get("_time") or ""))
                             for r in children + [{"_time": s["time"]} for s in requests_seen]) if t]
        pod_rows = _rows(index, f"pod_ip IN ({_sql_in_list(target_ips)})")
        for ip in target_ips:
            mine = [r for r in pod_rows if str(r.get("pod_ip")) == ip]
            if not mine:
                continue
            pod = {k: mine[0][k] for k in ("pod_ip", "pod_name", "namespace", "container_name",
                                           "worker_node_ip", "worker_node_name") if mine[0].get(k)}
            pod["labels"] = {k: v for k, v in mine[0].items() if k.startswith("app.kubernetes.io/") and v}
            pod["starts"] = []
            for r in mine:
                started = _parse_rfc3339(str(r.get("_time") or ""))
                if started and times and min(times) <= started <= max(times):
                    pod["starts"].append({k: r.get(k) for k in pick if r.get(k) is not None})
            pods.append(pod)

    return _done({
        "host": host,
        "index": index,
        "process": {k: process.get(k) for k in pick if process.get(k) is not None},
        "children": [{k: c.get(k) for k in pick if c.get(k) is not None} for c in children],
        "targets": targets,
        "requests": requests_seen,
        "session": session,
        "origin": origin,
        "pods": pods,
        "queries": queries,
    })


def lookups_for_alert(
    alert: Dict[str, Any],
    hours: int = 24,
    index_pattern: Optional[str] = None,
    limit: int = 100,
    force_domain_lookup: Optional[bool] = None,
    force_cve_lookup: Optional[bool] = None,
    window: Optional[Tuple[str, str]] = None,
) -> Dict[str, Any]:
    """Run comprehensive SIEM lookups for all entity arrays (IPs, domains, hashes, CVEs).

    ``window`` (start, end), when given, is used instead of one derived from the alert."""
    start, end = window or _window_from_alert(alert, hours)
    results: Dict[str, Any] = {
        "window": {"start": start, "end": end},
        "index": index_pattern,
        "hits": {},
        "summary": {"total_queries": 0, "successful": 0, "errors": 0, "skipped": 0},
    }

    # ── Fail-fast: verify SIEM is reachable before doing per-IOC lookups ──
    try:
        _probe_sess = _new_session()
        _login_if_needed(_probe_sess)
    except Exception as exc:
        logger.warning("SIEM unreachable – skipping all lookups: %s", exc)
        results["summary"]["siem_unreachable"] = str(exc)
        return results

    # Extract IOCs from STIX enrichment FIRST (primary source)
    stix_enrichment = alert.get("static_stix_enrichment") or {}
    merged = stix_enrichment.get("merged", {})
    
    # Start with merged IOCs from STIX enrichment
    ips = list(merged.get("ips", []))
    domains = list(merged.get("domains", []))
    hashes = set(merged.get("hashes", []))
    cves = list(merged.get("cves", []))
    command_lines = list(merged.get("command_lines", []))
    usernames = list(merged.get("usernames", []))

    # Add direct alert fields as fallback
    ips.extend(_extract_multi(alert, ["ip", "ips", "src_ip", "dst_ip", "remote_ip", "source_ip", "destination_ip"]))
    domains.extend(_extract_multi(alert, ["domain", "domains", "hostname", "fqdn", "dns_query"]))
    hashes.update(_extract_multi(alert, ["sha256", "sha1", "md5", "hash", "file_hash", "file_hashes"]))
    cves.extend(_extract_multi(alert, ["cve", "cve_id", "vulnerability_id", "cves", "related_cves", "vulnerabilities"]))
    command_lines.extend(_extract_multi(alert, ["command_lines", "command_line", "cmdline"]))
    usernames.extend(_extract_multi(alert, ["usernames", "username", "user_id", "user"]))
    
    # Extract nested file hashes
    fh_nested = alert.get("file_hashes") or {}
    if isinstance(fh_nested, dict):
        for htype in ["sha256", "sha1", "md5"]:
            vals = fh_nested.get(htype)
            if isinstance(vals, list):
                hashes.update(vals)
            elif vals:
                hashes.add(vals)

    # Extract additional IOCs from STIX bundle objects (file/process/user-account SCOs)
    # "opencti_bundle" is the key used when a STIX bundle is submitted inline via the API
    for bundle_key in ("stix_bundle", "gnn_bundle", "static_stix_bundle", "opencti_bundle"):
        stix_bundle_raw = alert.get(bundle_key) or {}
        if isinstance(stix_bundle_raw, dict) and stix_bundle_raw.get("objects"):
            try:
                from app.services.stix_ingestion import extract_iocs_from_stix_bundle as _extract_stix_iocs
                stix_iocs = _extract_stix_iocs(stix_bundle_raw)
                ips.extend(stix_iocs.get("ips", []))
                domains.extend(stix_iocs.get("domains", []))
                hashes.update(stix_iocs.get("hashes", []))
                cves.extend(stix_iocs.get("cves", []))
                command_lines.extend(stix_iocs.get("command_lines", []))
                usernames.extend(stix_iocs.get("usernames", []))
                logger.debug("STIX bundle IOC extraction (%s): +%d ips, +%d domains, +%d hashes", bundle_key, len(stix_iocs.get("ips", [])), len(stix_iocs.get("domains", [])), len(stix_iocs.get("hashes", [])))
            except Exception as exc:
                logger.debug("STIX bundle IOC extraction (%s) failed: %s", bundle_key, exc)
            break
    
    # Deduplicate and filter
    ips = list(dict.fromkeys(ips))  # Preserve order, remove duplicates
    domains = _filter_valid_domains(list(dict.fromkeys(domains)))
    cves = list(dict.fromkeys(cves))  # Deduplicate CVEs
    command_lines = list(dict.fromkeys(command_lines))
    usernames = list(dict.fromkeys(usernames))

    logger.info(
        "SIEM lookups start window_start=%s window_end=%s ips=%s domains=%s hashes=%s cves=%s command_lines=%s usernames=%s limit=%s",
        start,
        end,
        len(ips),
        len(domains),
        len(hashes),
        len(cves),
        len(command_lines),
        len(usernames),
        limit,
    )

    if ips:
        results["hits"]["ips"] = {}
        _ip_pattern = index_pattern or default_lookup_index_pattern()
        _ip_batched = False
        # Batch many IPs into one IN(...) query per index instead of one query
        # per IP. Falls back to the per-IP loop on any non-200 / error.
        if SIEM_USE_SQL_BATCH and len(ips) > 1:
            try:
                batch = query_ips_batch(ips, start, end, index_pattern=_ip_pattern, limit=limit)
                if (batch.get("meta") or {}).get("status") == 200:
                    for ip, hit in (batch.get("hits") or {}).items():
                        results["hits"]["ips"][ip] = hit
                    _bq = batch.get("queries") or []
                    results["summary"]["total_queries"] += len(_bq)
                    results["summary"]["successful"] += sum(1 for q in _bq if ((q.get("meta") or {}).get("status")) == 200)
                    results["summary"]["errors"] += sum(1 for q in _bq if ((q.get("meta") or {}).get("status")) != 200)
                    logger.info("SIEM IP batch: %d IPs in %d index-quer(y/ies)", len(ips), len(_bq))
                    _ip_batched = True
            except Exception as exc:
                logger.debug("SIEM IP batch failed, falling back to per-IP: %s", exc)
        if not _ip_batched:
            for ip in ips:
                logger.info("SIEM lookup ip=%s", ip)
                hit = query_by_ip(ip, start, end, index_pattern=_ip_pattern, limit=limit)
                results["hits"]["ips"][ip] = hit
                status = ((hit.get("meta") or {}).get("status"))
                if status == 200 and not (isinstance(hit.get("data"), dict) and hit["data"].get("error_http")):
                    results["summary"]["successful"] += 1
                else:
                    results["summary"]["errors"] += 1
                results["summary"]["total_queries"] += 1

    if domains:
        results["hits"]["domains"] = {}
        for domain in domains:
            logger.info("SIEM lookup domain=%s", domain)
            # Prefer SIEM_DOMAIN_INDEX_PATTERN; keep SIEM_DNS_INDEX_PATTERN for backward compatibility.
            hit = query_by_domain(
                domain,
                start,
                end,
                index_pattern=(SIEM_DOMAIN_INDEX_PATTERN or None),
                limit=limit,
                force_lookup=force_domain_lookup,
            )
            results["hits"]["domains"][domain] = hit
            if hit.get("skipped"):
                results["summary"]["skipped"] += 1
            else:
                status = ((hit.get("meta") or {}).get("status"))
                if status == 200 and not (isinstance(hit.get("data"), dict) and hit["data"].get("error_http")):
                    results["summary"]["successful"] += 1
                else:
                    results["summary"]["errors"] += 1
            results["summary"]["total_queries"] += 1

    if hashes:
        results["hits"]["hashes"] = {}
        for file_hash in sorted(hashes):
            logger.info("SIEM lookup hash=%s", file_hash)
            hit = query_by_hash(
                file_hash,
                start,
                end,
                index_pattern=index_pattern or "_process,_open_files",
                limit=limit,
            )
            results["hits"]["hashes"][file_hash] = hit
            if hit.get("skipped"):
                results["summary"]["skipped"] += 1
            else:
                status = ((hit.get("meta") or {}).get("status"))
                if status == 200 and not (isinstance(hit.get("data"), dict) and hit["data"].get("error_http")):
                    results["summary"]["successful"] += 1
                else:
                    results["summary"]["errors"] += 1
            results["summary"]["total_queries"] += 1

    if cves and not SIEM_CVE_LOOKUPS:
        # No index in this deployment exposes a cve / vulnerability_id column, so
        # query_by_cve resolves every CVE to `skipped` WITHOUT issuing a query —
        # but only after sweeping every index's schema to find that out, which
        # measured 0.947s on a live UC2 run. Nothing downstream can consume a CVE
        # hit either: _create_observed_data_from_siem_entity_hits handles ips,
        # domains and hashes and then returns, with no cves branch.
        #
        # Skip the sweep and keep the result shape identical (counted as skipped,
        # same summary arithmetic) so callers cannot tell the difference.
        # SIEM_FORCE_CVE_LOOKUPS remains the escape hatch, and this flag defaults
        # ON so a Collector that later gains a CVE column is still queried.
        results["hits"]["cves"] = {
            cve: {"skipped": True, "reason": "CVE lookups disabled (SIEM_CVE_LOOKUPS=false)"}
            for cve in cves
        }
        results["summary"]["skipped"] += len(cves)
        results["summary"]["total_queries"] += len(cves)
        logger.info(
            "SIEM CVE lookups skipped for %d CVE(s): no index exposes a CVE column "
            "and no STIX builder consumes CVE hits", len(cves),
        )
    elif cves:
        results["hits"]["cves"] = {}
        for cve in cves:
            logger.info("SIEM lookup cve=%s", cve)
            hit = query_by_cve(
                cve,
                start,
                end,
                index_pattern=SIEM_CVE_INDEX_PATTERN or None,
                limit=limit,
                force_lookup=force_cve_lookup,
            )
            results["hits"]["cves"][cve] = hit
            if hit.get("skipped"):
                results["summary"]["skipped"] += 1
            else:
                status = ((hit.get("meta") or {}).get("status"))
                if status == 200 and not (isinstance(hit.get("data"), dict) and hit["data"].get("error_http")):
                    results["summary"]["successful"] += 1
                else:
                    results["summary"]["errors"] += 1
            results["summary"]["total_queries"] += 1

    if command_lines:
        results["hits"]["command_lines"] = {}
        for cmd in command_lines:
            logger.info("SIEM lookup command_line=%s", cmd[:120])
            hit = query_by_process_cmdline(cmd, start, end, limit=limit)
            status = ((hit.get("meta") or {}).get("status"))
            _body = (hit.get("data") or {}) if isinstance(hit.get("data"), dict) else {}
            if hit.get("skipped"):
                # No accessible index exposes a command-line column — expected on
                # Collectors whose process table lacks cmdline/cmd. Skipped, not an error.
                logger.debug("SIEM command_line lookup skipped — no command-line column available")
                results["summary"]["skipped"] += 1
            elif status == 200 and not _body.get("error_http"):
                results["summary"]["successful"] += 1
            else:
                results["summary"]["errors"] += 1
            results["hits"]["command_lines"][cmd] = hit
            results["summary"]["total_queries"] += 1

    if usernames:
        results["hits"]["usernames"] = {}
        for uname in usernames:
            logger.info("SIEM lookup username=%s", uname)
            hit = query_by_username(uname, start, end, limit=limit)
            results["hits"]["usernames"][uname] = hit
            status = ((hit.get("meta") or {}).get("status"))
            if hit.get("skipped"):
                results["summary"]["skipped"] += 1
            elif status == 200 and not (isinstance(hit.get("data"), dict) and hit["data"].get("error_http")):
                results["summary"]["successful"] += 1
            else:
                results["summary"]["errors"] += 1
            results["summary"]["total_queries"] += 1

    logger.info(
        "SIEM lookups done total_queries=%s successful=%s errors=%s skipped=%s",
        results["summary"].get("total_queries"),
        results["summary"].get("successful"),
        results["summary"].get("errors"),
        results["summary"].get("skipped"),
    )
    return results


def _extract_multi(alert: Dict[str, Any], fields: List[str]) -> List[str]:
    collected: List[str] = []
    for f in fields:
        val = alert.get(f)
        if not val:
            continue
        if isinstance(val, list):
            collected.extend([str(v) for v in val if v])
        elif isinstance(val, dict):
            continue
        else:
            collected.append(str(val))
    return list(dict.fromkeys(collected))


def _filter_valid_domains(domains: List[str]) -> List[str]:
    """Filter out file names and prose artifacts, keeping only valid domains.

    The STIX IOC extractor scans free-text ``description`` fields (e.g. on
    course-of-action SDOs) with a permissive domain regex.  Concatenated
    sentence fragments such as ``activates.This`` / ``auditing.This`` (where a
    period lost its trailing space) therefore leak through as bogus "domains"
    and waste HTTP 422 SIEM lookups.  We reject these with real-data-safe
    heuristics: a genuine FQDN never has a label that begins with an uppercase
    letter followed by lowercase (that is the ``word.Sentence`` prose pattern),
    and its TLD must look like a real TLD.
    """
    invalid_suffixes = ('.exe', '.virus', '.bin', '.dll', '.sys')
    invalid_prefixes = ('NOTES.', 'README.', 'LICENSE.')
    # Prose sentence-boundary artifact: a label starting with an uppercase
    # letter immediately followed by a lowercase letter (e.g. '.This', '.The').
    _prose_label = re.compile(r'\.[A-Z][a-z]')

    def _is_reference_host(host: str) -> bool:
        # Drop CTI reference/citation hosts (e.g. attack.mitre.org) — these come
        # from external_reference URLs, not from observed traffic.
        h = host.lower().rstrip('.')
        for apex in SIEM_IOC_DOMAIN_DENYLIST:
            if h == apex or h.endswith('.' + apex):
                return True
        return False

    valid_domains = []
    for domain in domains:
        # Skip CTI reference/citation hosts (mitre.org, nvd.nist.gov, ...).
        if _is_reference_host(domain):
            continue
        # Skip if it looks like a filename
        if any(domain.endswith(suffix) for suffix in invalid_suffixes):
            continue
        if any(domain.startswith(prefix) for prefix in invalid_prefixes):
            continue
        # Skip if it doesn't contain a dot (not a FQDN)
        if '.' not in domain:
            continue
        # Skip if it looks like a hash (32+ hex characters)
        if len(domain) >= 32 and all(c in '0123456789abcdefABCDEF-' for c in domain.replace('.', '')):
            continue
        # Skip free-text sentence-boundary artifacts (word.Capitalizedword).
        if _prose_label.search(domain):
            continue
        # Validate the TLD: real TLDs are alphabetic and 2-24 chars. This drops
        # numeric/garbage trailing labels without rejecting real internal FQDNs
        # such as 'svc.cluster.local' or 'siem.example.org'.
        tld = domain.rsplit('.', 1)[-1]
        if not (2 <= len(tld) <= 24 and tld.isalpha()):
            continue
        valid_domains.append(domain)

    return valid_domains


def _normalize_hash_candidate(value: Any) -> Optional[str]:
    text = str(value or "").strip()
    if not text:
        return None
    if SHA256_RE.fullmatch(text) or SHA1_RE.fullmatch(text) or MD5_RE.fullmatch(text):
        return text.lower()
    return None


def _collect_hash_candidates(value: Any, output: List[str]) -> None:
    if isinstance(value, dict):
        for nested in value.values():
            _collect_hash_candidates(nested, output)
        return
    if isinstance(value, list):
        for nested in value:
            _collect_hash_candidates(nested, output)
        return
    candidate = _normalize_hash_candidate(value)
    if candidate and candidate not in output:
        output.append(candidate)


def _extract_process_file_artifacts_from_rows(rows: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    hashes: List[str] = []
    process_names: List[str] = []
    filenames: List[str] = []
    file_paths: List[str] = []
    command_lines: List[str] = []

    hash_fields = (
        "sha256",
        "sha_256",
        "sha1",
        "sha_1",
        "md5",
        "hash",
        "file_hash",
        "image_hash",
        "hashes",
    )
    process_name_fields = ("process_name", "name", "comm", "image", "process")
    file_path_fields = ("path", "process_path", "image_path", "executable", "exe", "file_path", "target_path")
    command_line_fields = ("cmdline", "cmd_line", "command_line", "command")
    filename_fields = ("filename", "file_name", "basename")

    for row in rows:
        if not isinstance(row, dict):
            continue
        for field in hash_fields:
            if field in row:
                _collect_hash_candidates(row.get(field), hashes)

        for field in process_name_fields:
            value = str(row.get(field) or "").strip()
            if value and value not in process_names:
                process_names.append(value)
                break

        path_value = ""
        for field in file_path_fields:
            value = str(row.get(field) or "").strip()
            if value:
                path_value = value
                if value not in file_paths:
                    file_paths.append(value)
                base_name = os.path.basename(value.rstrip("\\/"))
                if base_name and base_name not in filenames:
                    filenames.append(base_name)
                break

        if not path_value:
            for field in filename_fields:
                value = str(row.get(field) or "").strip()
                if value and value not in filenames:
                    filenames.append(value)
                    break

        for field in command_line_fields:
            value = str(row.get(field) or "").strip()
            if value and value not in command_lines:
                command_lines.append(value)
                break

    return {
        "hashes": hashes,
        "process_names": process_names,
        "filenames": filenames,
        "file_paths": file_paths,
        "command_lines": command_lines,
    }


def correlate_pids_across_indexes(
    start: str,
    end: Optional[str] = None,
    limit: int = 200,
) -> Dict[str, Any]:
    """Correlate PIDs across _process, _net_connections, and _open_files.

    Queries _net_connections for active connections, extracts unique PIDs,
    then looks up those PIDs in _process and _open_files to build a
    correlated view of process→network→file activity.

    On hosts where ``_net_connections`` returns many active PIDs (real SIEM
    deployments easily expose 100+) this would otherwise issue ~50 × 4 = 200
    sequential SIEM queries and dominate request latency.  Two env knobs
    bound the work:

    * ``SIEM_DISABLE_PID_CORRELATION=true`` short-circuits the whole step.
    * ``SIEM_PID_CORRELATION_MAX_PIDS`` caps how many PIDs are looked up in
      each auxiliary index (default 10).
    * ``SIEM_PID_CORRELATION_SKIP_AUX=true`` skips ``_open_files``,
      ``_threads`` and ``_io_counters`` (kept only for forensic deep-dives;
      they don't contribute STIX corroboration).
    """
    if str(os.getenv("SIEM_DISABLE_PID_CORRELATION", "false")).strip().lower() in {"1", "true", "yes", "on"}:
        logger.info("PID correlation: skipped (SIEM_DISABLE_PID_CORRELATION=true)")
        return {"correlated": {}, "pids": [], "net_rows": 0, "skipped": True, "reason": "SIEM_DISABLE_PID_CORRELATION"}

    try:
        pid_cap = max(0, int(os.getenv("SIEM_PID_CORRELATION_MAX_PIDS", "10")))
    except ValueError:
        pid_cap = 10
    skip_aux = str(os.getenv("SIEM_PID_CORRELATION_SKIP_AUX", "false")).strip().lower() in {"1", "true", "yes", "on"}

    available = list_indexes()
    pid_field = "pid"
    correlated: Dict[str, Dict[str, Any]] = {}  # pid -> {process, connections, files}
    net_rows: List[Dict[str, Any]] = []
    process_rows: List[Dict[str, Any]] = []
    file_rows: List[Dict[str, Any]] = []

    # Step 1: fetch recent _net_connections rows
    if "_net_connections" in available:
        q = _collector_query("_net_connections", "pid > 0", limit)
        data, _ = run_query(q, start=start, end=end, page=0, size=limit)
        net_rows = _aggregate_query_rows(data) if isinstance(data, dict) else []

    pids: List[str] = sorted({str(row.get(pid_field, "")).strip() for row in net_rows if str(row.get(pid_field, "")).strip()})
    if not pids:
        return {"correlated": {}, "pids": [], "net_rows": len(net_rows)}

    pids_capped = pids[:pid_cap] if pid_cap > 0 else []

    # Step 2: batch-lookup PIDs in the populated process index (it6_k8s_process
    # when present, else _process).  Parallel fan-out keeps latency bounded.
    proc_index = _preferred_process_index(available)
    if proc_index and pids_capped:
        pid_rows = _pid_lookups(proc_index, pids_capped, start=start, end=end, size=10)
        for pid_val, rows in pid_rows.items():
            process_rows.extend(rows)
            for row in rows:
                correlated.setdefault(pid_val, {"connections": [], "process": [], "files": []})
                correlated[pid_val]["process"].append(row)

    # Steps 3-5 (auxiliary lookups) — gated behind SIEM_PID_CORRELATION_SKIP_AUX
    thread_rows: List[Dict[str, Any]] = []
    io_rows: List[Dict[str, Any]] = []
    if not skip_aux and pids_capped:
        # Step 3: batch-lookup PIDs in _open_files
        if "_open_files" in available:
            pid_rows = _pid_lookups("_open_files", pids_capped, start=start, end=end, size=10)
            for pid_val, rows in pid_rows.items():
                file_rows.extend(rows)
                for row in rows:
                    correlated.setdefault(pid_val, {"connections": [], "process": [], "files": []})
                    correlated[pid_val]["files"].append(row)

        # Step 4: batch-lookup PIDs in _threads
        if "_threads" in available:
            pid_rows = _pid_lookups("_threads", pids_capped, start=start, end=end, size=10)
            for pid_val, rows in pid_rows.items():
                thread_rows.extend(rows)
                for row in rows:
                    correlated.setdefault(pid_val, {"connections": [], "process": [], "files": [], "threads": [], "io": []})
                    correlated[pid_val].setdefault("threads", []).append(row)

        # Step 5: batch-lookup PIDs in _io_counters
        if "_io_counters" in available:
            pid_rows = _pid_lookups("_io_counters", pids_capped, start=start, end=end, size=10)
            for pid_val, rows in pid_rows.items():
                io_rows.extend(rows)
                for row in rows:
                    correlated.setdefault(pid_val, {"connections": [], "process": [], "files": [], "threads": [], "io": []})
                    correlated[pid_val].setdefault("io", []).append(row)

    # Attach connection rows to their PID
    for row in net_rows:
        pid_val = str(row.get(pid_field, "")).strip()
        if pid_val in correlated:
            correlated[pid_val]["connections"].append(row)

    logger.info(
        "PID correlation: %d PIDs correlated, %d net rows, %d process rows, %d file rows, %d thread rows, %d io rows (cap=%d, aux=%s, pids_total=%d)",
        len(correlated), len(net_rows), len(process_rows), len(file_rows), len(thread_rows), len(io_rows),
        pid_cap, "skipped" if skip_aux else "on", len(pids),
    )
    return {
        "correlated": correlated,
        "pids": pids_capped,
        "pids_discovered": len(pids),
        "net_rows": len(net_rows),
        "process_rows": len(process_rows),
        "file_rows": len(file_rows),
        "thread_rows": len(thread_rows),
        "io_rows": len(io_rows),
    }


def compute_connection_fanout(
    start: str,
    end: Optional[str] = None,
    limit: int = 500,
) -> Dict[str, Any]:
    """Count distinct remote IPs per source IP from _net_connections rows.

    Returns a dict mapping each local IP to the set of distinct remote IPs
    it communicated with, plus summary counts.
    """
    available = list_indexes()
    if "_net_connections" not in available:
        return {"fanout": {}, "skipped": True, "reason": "_net_connections not available"}

    # Preferred (when the Collector engine supports it): compute fan-out
    # server-side with a DuckDB SQL GROUP BY. This is exact (the row-pull below
    # truncates at `limit` rows, undercounting fan-out) and transfers one row per
    # source IP instead of up to `limit` raw rows. Gated behind SIEM_FANOUT_SQL
    # (default off) because this Collector's distributed aggregation reliably 500s
    # on it — see the flag comment. When off we skip straight to the row-pull and
    # avoid the spurious HTTP-500 WARNING + wasted round trip.
    if SIEM_USE_SQL_BATCH and SIEM_FANOUT_SQL:
        # NOTE: select the grouped column WITHOUT an alias and GROUP BY the same
        # identifier. The Collector's distributed engine does a two-phase
        # aggregation and rejects `SELECT laddr_ip AS src_ip ... GROUP BY laddr_ip`
        # with "column laddr_ip must appear in the GROUP BY clause"; using the bare
        # column on both sides is accepted.
        sql = (
            "SELECT laddr_ip, COUNT(DISTINCT raddr_ip) AS fanout "
            "FROM _net_connections WHERE raddr_ip <> '' AND laddr_ip <> '' "
            "GROUP BY laddr_ip"
        )
        try:
            data, meta = run_query(sql, start=start, end=end, page=0, size=10000)
            if isinstance(meta, dict) and meta.get("status") == 200:
                agg_rows = _aggregate_query_rows(data) if isinstance(data, dict) else []
                counts: Dict[str, int] = {}
                for row in agg_rows:
                    src = str(row.get("src_ip") or row.get("laddr_ip") or "").strip()
                    if not src:
                        continue
                    try:
                        counts[src] = int(row.get("fanout") or 0)
                    except (ValueError, TypeError):
                        continue
                if counts:
                    logger.info(
                        "Fan-out analysis (SQL GROUP BY): %d source IPs, max fan-out=%d",
                        len(counts), max(counts.values()),
                    )
                    return {
                        "fanout": {},
                        "fanout_counts": counts,
                        "total_rows": len(agg_rows),
                        "x_doa_source": "siem_fanout",
                        "x_doa_siem_source": "fanout",
                        "x_doa_fanout_mode": "sql_group_by",
                    }
        except Exception as exc:
            logger.debug("Fan-out GROUP BY SQL failed, falling back to row-pull: %s", exc)

    q = _collector_query("_net_connections", "raddr_ip != '' AND laddr_ip != ''", limit)
    data, _ = run_query(q, start=start, end=end, page=0, size=limit)
    rows = _aggregate_query_rows(data) if isinstance(data, dict) else []

    fanout: Dict[str, set] = {}
    for row in rows:
        local_ip = str(row.get("laddr_ip") or row.get("src_ip") or "").strip()
        remote_ip = str(row.get("raddr_ip") or row.get("dst_ip") or "").strip()
        if local_ip and remote_ip:
            fanout.setdefault(local_ip, set()).add(remote_ip)

    serializable = {ip: sorted(remotes) for ip, remotes in fanout.items()}
    summary = {ip: len(remotes) for ip, remotes in fanout.items()}
    # The row-pull sees at most `limit` rows, so fan-out is a SAMPLE, not exact —
    # state that so downstream consumers do not read it as a full-population count.
    _sampled = len(rows) >= limit
    logger.info(
        "Fan-out analysis: %d source IPs, max fan-out=%d (row-pull%s, %d rows)",
        len(fanout), max(summary.values()) if summary else 0,
        " SAMPLE — counts are a lower bound" if _sampled else "", len(rows),
    )
    return {
        "fanout": serializable,
        "fanout_counts": summary,
        "total_rows": len(rows),
        "x_doa_source": "siem_fanout",
        "x_doa_siem_source": "fanout",
        "x_doa_fanout_mode": "row_pull_sample" if _sampled else "row_pull",
        "x_doa_fanout_sampled": _sampled,
    }


def extract_temporal_windows(entity_hits: Dict[str, Any], recent_events: Dict[str, Any]) -> Dict[str, Any]:
    """Compute actual temporal windows from _time fields in SIEM records.

    Scans all entity-hit rows and recent events for _time (or @timestamp, timestamp)
    fields and returns the earliest/latest observed timestamps per IOC type.
    """
    time_fields = ("_time", "@timestamp", "timestamp", "time", "event_time", "created_at")
    windows: Dict[str, Dict[str, Optional[datetime]]] = {}  # bucket:value -> {first, last}

    def _scan_rows(rows: List[Dict[str, Any]], bucket_key: str) -> None:
        for row in rows:
            if not isinstance(row, dict):
                continue
            ts_val: Optional[datetime] = None
            for tf in time_fields:
                raw = row.get(tf)
                if raw:
                    ts_val = _parse_rfc3339(str(raw))
                    if ts_val:
                        break
            if not ts_val:
                continue
            entry = windows.setdefault(bucket_key, {"first": None, "last": None})
            if entry["first"] is None or ts_val < entry["first"]:
                entry["first"] = ts_val
            if entry["last"] is None or ts_val > entry["last"]:
                entry["last"] = ts_val

    hits = entity_hits.get("hits") if isinstance(entity_hits, dict) and isinstance(entity_hits.get("hits"), dict) else {}
    if isinstance(hits, dict):
        for bucket_name, bucket in hits.items():
            if not isinstance(bucket, dict):
                continue
            for indicator_value, result in bucket.items():
                if not isinstance(result, dict):
                    continue
                rows = _extract_rows_from_result_payload(result.get("data"))
                _scan_rows(rows, f"{bucket_name}:{indicator_value}")

    recent_records = (recent_events or {}).get("records") if isinstance(recent_events, dict) else None
    if isinstance(recent_records, list):
        _scan_rows(recent_records, "recent_events")

    # Compute global window and per-bucket windows
    global_first: Optional[datetime] = None
    global_last: Optional[datetime] = None
    per_bucket: Dict[str, Dict[str, Optional[str]]] = {}
    for key, w in windows.items():
        first, last = w["first"], w["last"]
        if first:
            per_bucket.setdefault(key, {})["first_observed"] = _format_rfc3339(first)
            if global_first is None or first < global_first:
                global_first = first
        if last:
            per_bucket.setdefault(key, {})["last_observed"] = _format_rfc3339(last)
            if global_last is None or last > global_last:
                global_last = last

    return {
        "global_first_observed": _format_rfc3339(global_first) if global_first else None,
        "global_last_observed": _format_rfc3339(global_last) if global_last else None,
        "per_ioc_windows": per_bucket,
    }


def extract_siem_artifacts(entity_hits: Dict[str, Any], recent_events: Dict[str, Any]) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []

    hits = entity_hits.get("hits") if isinstance(entity_hits, dict) and isinstance(entity_hits.get("hits"), dict) else entity_hits
    if isinstance(hits, dict):
        for bucket_name, bucket in hits.items():
            if not isinstance(bucket, dict):
                continue
            for indicator_value, result in bucket.items():
                if not isinstance(result, dict):
                    continue
                rows.extend(_extract_rows_from_result_payload(result.get("data")))
                if bucket_name == "hashes" and str(indicator_value).strip():
                    rows.append({"hash": str(indicator_value).strip()})

    if isinstance(recent_events, dict):
        rows.extend(_extract_rows_from_result_payload(recent_events))

    # Include related process data from IP cross-reference lookups
    if isinstance(hits, dict):
        for bucket_name, bucket in hits.items():
            if not isinstance(bucket, dict):
                continue
            for indicator_value, result in bucket.items():
                if not isinstance(result, dict):
                    continue
                related_procs = result.get("related_processes")
                if isinstance(related_procs, list):
                    rows.extend(related_procs)

    artifacts = _extract_process_file_artifacts_from_rows(rows)
    return {
        "ips": [],
        "domains": [],
        "hashes": artifacts["hashes"],
        "cves": [],
        "malware": [],
        "urls": [],
        "process_names": artifacts["process_names"],
        "filenames": artifacts["filenames"],
        "file_paths": artifacts["file_paths"],
        "command_lines": artifacts["command_lines"],
        "record_count": len(rows),
    }

