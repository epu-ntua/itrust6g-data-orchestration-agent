import logging
import asyncio
import copy
import hashlib
import os
import ipaddress
import re
import time
import uuid
import json
from fastapi import FastAPI, HTTPException, Request, BackgroundTasks, Body, Depends, Query
from fastapi.responses import PlainTextResponse
from fastapi.middleware.cors import CORSMiddleware
import threading
import concurrent.futures
from pydantic import BaseModel
from typing import Dict, List, Any, Optional, Set, Tuple
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv

# Import services
from app.agent.interface import analyze_alert, generate_analyst_narrative, rewrite_report_description
from app.services.stix import generate_stix_bundle, project_bundle_for_rm, project_bundle_for_fa, slim_bundle_for_transport
from app.services.stix import report_as_opencti_holds_it, DOA_ALERT_HOST_AS_ATTACKER_WITHOUT_LINEAGE
from app.services.stix import drop_id_named_attack_patterns, pre_gnn_derived_markers
from app.services.stix import sanitize_external_bundle, get_stix_formatted_time
from app.services.opencti import resolve_doa_identity as _resolve_author_identity
from app.services.opencti import DOA_RUN_ID_FROM_INPUT_REPORT
from app.services.opencti import enrich_alert_with_cti, get_alerts_from_opencti, get_single_alert_from_opencti, publish_stix_bundle_to_opencti, query_opencti_for_related_threat_intel, fetch_report_from_opencti, fetch_report_bundle_from_opencti, fetch_report_stix, fetch_marking_definition, fetch_vulnerability_scores, remove_report_label, remove_stored_report_labels, lower_report_confidence
from app.services.external_remediation import publish_incident_report, is_external_remediation_enabled
from app.services.redis_storage import save_alert_data, get_alert_data, redis_client
from app.services.gnn import analyze_with_gnn, GNN_TRANSPORT as _GNN_TRANSPORT
from app.services.health import get_health_status
try:
    from app.services.rabbitmq import publish_message, consume  # type: ignore
    RABBITMQ_AVAILABLE = True
except Exception as e:  # noqa: BLE001
    RABBITMQ_AVAILABLE = False
    _tmp_logger = logging.getLogger(__name__)
    _tmp_logger.warning(f"RabbitMQ module unavailable or connection failed: {e}; using no-op stubs")
    def publish_message(*args, **kwargs):  # noqa: D401,D403
        """No-op publish when RabbitMQ unavailable."""
        _tmp_logger.debug("publish_message noop")
from app.services.siem import (
    extract_siem_artifacts,
    get_last_records,
    query_by_ip,
    SIEM_DEFAULT_INDEX,
    SIEM_INDEX_PATTERN,
    default_lookup_index_pattern,
    list_indexes,
    accessible_indexes,
    lookups_for_alert,
    get_index_schema,
    run_query,
    iso_window,
    translate_sigma_rule,
    correlate_pids_across_indexes,
    compute_connection_fanout,
    extract_temporal_windows,
    process_lineage_for_alert,
    DOA_SIEM_LINEAGE_STATUS,
)
from app.security.auth import ALLOW_UNAUTH_DOCS, require_api_key
from app.services.run_logging import (
    set_run_context,
    reset_run_context,
    use_task_id,
    start_run_logfile,
    end_run_logfile,
    list_run_logs,
    read_run_log,
    delete_run_log,
    purge_run_logs,
)
from app.services.enrichment_decision import assess_enrichment_needs
from app.services.stix_ingestion import enrich_alert_with_stix_bundles, extract_iocs_from_stix_bundle, extract_vulnerability_records_from_stix_bundle
from app.services.vuln_scanner import query_vuln_scanner, enrich_vat_bundle, group_vulnerabilities_by_product_family, derive_potential_vulnerabilities

# Load environment variables
load_dotenv()

# Configure logging. LOG_LEVEL (DEBUG, INFO, WARNING, ...) is set in k8s and
# .env.example; an unknown value falls back to INFO.
_LOG_LEVEL = getattr(logging, str(os.getenv("LOG_LEVEL", "INFO")).strip().upper(), None)
logging.basicConfig(
    level=_LOG_LEVEL if isinstance(_LOG_LEVEL, int) else logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)
# Per-run logging: stamp each record with the current run's task_id (so stdout is
# filterable and per-run files stay isolated) and, when enabled, tag the console
# format with [task_id]. Falls back to the plain format if the module is missing.
try:
    from app.services.run_logging import install_run_logging, DOA_RUN_LOGS, LOG_FMT
    install_run_logging()
    _log_fmt = LOG_FMT if DOA_RUN_LOGS else "%(asctime)s - %(levelname)s - %(message)s"
except Exception:  # noqa: BLE001
    _log_fmt = "%(asctime)s - %(levelname)s - %(message)s"
# Attach emoji formatter to all root handlers (non-invasive — no log calls change)
try:
    from app.services.log_beauty import install_emoji_formatter as _install_emoji_fmt
    _install_emoji_fmt(fmt=_log_fmt)
except Exception:  # noqa: BLE001
    pass  # Non-critical; plain logs still work if module is unavailable
logger = logging.getLogger(__name__)

# Create FastAPI app
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",") if o.strip()]

# API-key auth is off unless REQUIRE_API_KEY=true (with API_KEYS set). In k8s
# the service is exposed through the Ingress in k8s/doa.yaml.
_REQUIRE_API_KEY = os.getenv("REQUIRE_API_KEY", "false").lower() in ("true", "1", "yes")
# The docs pages are not app routes, so the key check never runs for them; with
# auth on they are served only when ALLOW_UNAUTH_DOCS allows it.
_SERVE_DOCS = not _REQUIRE_API_KEY or ALLOW_UNAUTH_DOCS

app = FastAPI(
    title="Data Orchestrator Agent",
    description="Data Orchestrator Agent with LangGraph integration for security workflows.",
    version="1.0.0",
    dependencies=[Depends(require_api_key)] if _REQUIRE_API_KEY else [],
    docs_url="/docs" if _SERVE_DOCS else None,
    redoc_url="/redoc" if _SERVE_DOCS else None,
    openapi_url="/openapi.json" if _SERVE_DOCS else None,
)

# Add CORS middleware
cors_methods = [m.strip() for m in os.getenv("CORS_METHODS", "GET,POST,PUT,DELETE,OPTIONS").split(",") if m.strip()]
cors_headers = [h.strip() for h in os.getenv("CORS_HEADERS", "Content-Type,Authorization,X-API-Key").split(",") if h.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=cors_methods,
    allow_headers=cors_headers,
)

RABBITMQ_CONSUME_QUEUE = os.getenv("RABBITMQ_CONSUME_QUEUE", "siem_doa")
# RABBITMQ_CONSUME_QUEUES (plural, comma-separated) overrides the singular var.
# Allows listening on multiple inbound queues (e.g. "siem_doa,other_queue").
# The GNN reply queue (RABBITMQ_GNN_QUEUE) is never given a consumer.
_consume_queues_raw = os.getenv("RABBITMQ_CONSUME_QUEUES", "").strip()
RABBITMQ_CONSUME_QUEUES: list[str] = (
    [q.strip() for q in _consume_queues_raw.split(",") if q.strip()]
    if _consume_queues_raw
    else ([RABBITMQ_CONSUME_QUEUE] if RABBITMQ_CONSUME_QUEUE else [])
)
RABBITMQ_GNN_QUEUE = os.getenv("RABBITMQ_GNN_QUEUE", "doa_gnn")
RABBITMQ_STIX_QUEUE = os.getenv("RABBITMQ_STIX_QUEUE", "doa_rm")
RABBITMQ_FA_QUEUE = os.getenv("RABBITMQ_FA_QUEUE", "doa_fa")
_consumer_threads: list[threading.Thread] = []


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, default)).strip())
    except (TypeError, ValueError):
        return default


DOA_DYNAMIC_ENRICHMENT = _env_bool("DOA_DYNAMIC_ENRICHMENT", True)
DOA_ENABLE_VAT = _env_bool("DOA_ENABLE_VAT", True)
# Surface VAT-derived "potential" vulnerabilities — CVEs referenced in the scan
# report's vulnerability descriptions/external_references but not themselves
# scanned. Labeled ["potential","vat-derived"] so RM/FA can tell them apart from
# the confirmed trigger CVE. Real data: derived from VAT's own report text.
DOA_VAT_DERIVE_POTENTIAL = _env_bool("DOA_VAT_DERIVE_POTENTIAL", True)
# Keep ALL real vulnerabilities the VAT scan reported for the asset (tagged
# x_doa_vat_relevance="asset-scan"), not just the alert's trigger CVE. Real scan
# data; bounded by DOA_VULNERABILITY_LIMIT with the trigger CVE always retained
# (relevance-aware sort). Set false to restore strict trigger-only behaviour.
DOA_VAT_KEEP_ASSET_VULNS = _env_bool("DOA_VAT_KEEP_ASSET_VULNS", True)
# Surface VAT's real per-CVE risk metrics (extensions.x-metrics.exploitability /
# impact-score / risk-score) as x_doa_* props on the vulnerability SDOs so RM/FA
# can prioritise by exploitability, not just base CVSS. VAT strips `extensions`
# from the final bundle, so these are copied to custom props that survive.
DOA_VAT_RICH_METRICS = _env_bool("DOA_VAT_RICH_METRICS", True)
# Surface VAT's own remediation course-of-action SDOs (CoA --mitigates--> vuln
# --targets--> asset) so RM/FA get per-asset remediation straight from the scan.
# Only CoAs mitigating a KEPT vulnerability are retained, capped by
# DOA_VAT_COA_LIMIT. Real VAT report data.
DOA_VAT_MAP_COA = _env_bool("DOA_VAT_MAP_COA", True)
DOA_ENABLE_OPENCTI = _env_bool("DOA_ENABLE_OPENCTI", False)
DOA_PUBLISH_PRE_GNN_TO_OPENCTI = _env_bool("DOA_PUBLISH_PRE_GNN_TO_OPENCTI", False)
DOA_PUBLISH_FINAL_STIX_TO_OPENCTI = _env_bool("DOA_PUBLISH_FINAL_STIX_TO_OPENCTI", True)
# Publish the FINAL enriched bundle to OpenCTI even when it is watchlist-only
# (no SIEM corroboration). The pre-GNN bundle was already published to OpenCTI to
# trigger GNN; publishing the final under the SAME report id UPSERTS it — the
# final's enriched content replaces the pre-GNN report instead of leaving a stale
# pre-GNN report with no final data. The final always carries
# DOA_FINAL_REPORT_MARKER_LABEL, and DOA's own webhook ingress short-circuits on
# that label, so this does NOT create a re-trigger loop. Set false to restore the
# old behaviour (skip OpenCTI publish for watchlist-only bundles).
DOA_PUBLISH_FINAL_WHEN_WATCHLIST = _env_bool("DOA_PUBLISH_FINAL_WHEN_WATCHLIST", True)
DOA_ENABLE_GNN = _env_bool("DOA_ENABLE_GNN", True)
DOA_ENABLE_SIEM_RECENT = _env_bool("DOA_ENABLE_SIEM_RECENT", True)
DOA_ENABLE_SIEM_ENTITY_LOOKUPS = _env_bool("DOA_ENABLE_SIEM_ENTITY_LOOKUPS", True)
DOA_FORCE_DOMAIN_LOOKUPS = _env_bool("SIEM_FORCE_DOMAIN_LOOKUPS", False)
DOA_FORCE_CVE_LOOKUPS = _env_bool("SIEM_FORCE_CVE_LOOKUPS", False)

# Marker label stamped on DOA's final enriched report before publishing to
# OpenCTI. The OpenCTI playbook should be configured to ignore reports carrying
# this label so the final publish does NOT re-trigger the GNN correlation flow.
# DOA also uses this label to short-circuit its own webhook (defence in depth)
# so a DOA-authored report can never re-enter the workflow.
DOA_FINAL_REPORT_MARKER_LABEL = os.getenv("DOA_FINAL_REPORT_MARKER_LABEL", "doa-enriched-final")

# Explicit label stamped on the PRE-GNN report so the OpenCTI playbook has ONE stable
# signal to trigger the GNN correlation engine on, in EVERY use case.
#
# Why: the playbook currently fires only for UC2-SC1. UC2 reuses the detection report's
# id (so the push upserts a report the playbook already watches) and its report inherits
# the labels 'opencti' / 'opencti_playbook' — both derived mechanically from the alert's
# source/type. UC3-SC1 (siem_doa) has no inbound report, so DOA creates a new one whose
# labels are 'siem' / 'sigma_rule'; it can NEVER carry 'opencti_playbook', so the
# playbook never fires and GNN silently does nothing (a 300s dead wait per run).
#
# Setting this to e.g. "doa-gnn-trigger" lets the playbook trigger on that one label
# instead of on incidental provenance labels. The playbook MUST also exclude
# DOA_FINAL_REPORT_MARKER_LABEL: OpenCTI merges labels on upsert, so the final report
# ends up carrying both, and without the exclusion the final publish would re-trigger GNN.
#
# Default "" (off) => no label is added and behaviour is byte-identical to today.
DOA_GNN_TRIGGER_LABEL = os.getenv("DOA_GNN_TRIGGER_LABEL", "").strip()

# Re-run convenience: the pre-GNN report id is deterministic (seeded on the alert id),
# so re-running the SAME alert hits the report a prior run already stamped with
# DOA_FINAL_REPORT_MARKER_LABEL. OpenCTI merges labels on upsert (never removes), so the
# marker persists and the GNN-trigger playbook's `label != doa-enriched-final` exclusion
# suppresses the re-trigger -> GNN times out. With this on, DOA removes that marker from
# the existing OpenCTI report right before the pre-GNN publish, so the playbook re-fires;
# the final publish re-adds it. Default off (production alerts are unique, so a fresh
# report is created each time and this never applies).
#
# SAFETY: removing the marker momentarily disables the inbound-webhook loop-guard that
# stops DOA re-ingesting its own report. Only enable when the inbound /opencti/webhook
# playbook does NOT fire on DOA-authored reports — ideally pair with a DEDICATED
# DOA_GNN_TRIGGER_LABEL (not 'opencti_playbook') so the inbound webhook can never match.
DOA_RETRIGGER_CLEAR_MARKER = os.getenv("DOA_RETRIGGER_CLEAR_MARKER", "false").strip().lower() in {"1", "true", "yes", "on"}

# ───────────────────── UC2/UC3-SC1 performance flags ─────────────────────
# All default OFF so the workflow is byte-identical to today unless explicitly
# enabled (typically only in the k8s deployment for the UC3-SC1 demo).
#
# Run the Security-agent reasoning (analyze_alert) CONCURRENTLY with the GNN
# wait + SIEM enrichment instead of blocking on it. analyze_alert reads only the
# alert dict (never GNN/SIEM results — it runs before them today) and the
# correlation pass mutates only `state`, so we snapshot the alert right after the
# OpenCTI query and hand the copy to a worker thread; the awaited result is
# identical to the synchronous call. Removes ~20s of LLM latency from the
# critical path. Off => the original in-line synchronous call runs unchanged.
DOA_PARALLEL_ANALYZE = _env_bool("DOA_PARALLEL_ANALYZE", False)

# UC3-SC1 ONLY: issue the VAT request at the start of the run so its fixed ~10s
# server-side wait overlaps the GNN poll and the SIEM stage instead of sitting
# alone on the critical path. The documented order is UNCHANGED: the result is
# still APPLIED at the post-SIEM VAT stage, and the recorded `order` array is a
# static list selected by trigger source, so no output artefact differs. Only
# the wire call moves earlier.
#
# Three guarantees make this safe:
#   * the worker calls _fetch_vat_result, which takes no `state` and writes
#     nothing — a thread that wrote state["opencti_bundle"] early would put VAT
#     vulnerabilities into the PRE-GNN bundle the correlation engine consumes;
#   * the IP set is re-resolved at the apply point and the prefetch is discarded
#     unless it matches exactly, so this can never query less than the deferred
#     call would;
#   * any prefetch failure falls back to the normal synchronous query.
# Never applies to UC2-SC1, where VAT is already the first stage and its output
# must be in the pre-GNN bundle. Off => the deferred call runs as today.
DOA_PREFETCH_VAT = _env_bool("DOA_PREFETCH_VAT", False)

# UC2-SC1 ONLY: issue the Step 2.5 recent-events SIEM query at the start of the
# run. It is UC2's single largest item (18.7s and 42.5s on the two live runs,
# both returning zero rows — the Collector full-scans when nothing matches), its
# only input is the alert IP, which is final at t=0, and the VAT + GNN window
# that follows it makes no SIEM calls at all. The documented order is UNCHANGED:
# the result is still APPLIED at Step 2.5, and the recorded `order` array is a
# static list selected by trigger source, so no output artefact differs.
#
# What makes it safe:
#   * the worker calls _fetch_siem_recent, which takes no `state` and no
#     `alert` — only immutable scalars, so there is nothing for the thread to
#     mutate and nothing to deep-copy;
#   * the window is computed ONCE at launch and reused by both the prefetch and
#     the synchronous fallback, so the two are provably the same query rather
#     than merely equivalent;
#   * the IP and index list are re-checked at the apply point and the prefetch
#     is discarded unless it covers what Step 2.5 would have asked for;
#   * any prefetch failure falls back to the normal synchronous query.
# Off => the in-line synchronous query runs exactly as today.
DOA_PREFETCH_SIEM_RECENT = _env_bool("DOA_PREFETCH_SIEM_RECENT", False)

# Extend the prefetch to UC3-SC1. Default off deliberately: UC3's recent-events
# query already costs only ~6.9s, and unlike UC2 its pre-Step-2.5 window is NOT
# SIEM-idle (the sigma stage issues a live query), which would put a prefetch
# thread on the shared, non-thread-safe SIEM session concurrently with it.
DOA_PREFETCH_SIEM_RECENT_UC3 = _env_bool("DOA_PREFETCH_SIEM_RECENT_UC3", False)

# Require the Step 2.5 index list to match the prefetched one EXACTLY. Default
# off uses the subset rule: a prefetch that queried a superset still covers
# everything Step 2.5 wants, and the only way the list shrinks mid-run is a 403
# narrowing the grant — on an index that would have returned nothing anyway.
DOA_PREFETCH_SIEM_STRICT_INDEXES = _env_bool("DOA_PREFETCH_SIEM_STRICT_INDEXES", False)

# Recent-events query shape. Previously hardcoded at the call site.
DOA_SIEM_RECENT_WINDOW_HOURS = _int_env("DOA_SIEM_RECENT_WINDOW_HOURS", 72)
DOA_SIEM_RECENT_LIMIT = _int_env("DOA_SIEM_RECENT_LIMIT", 100)

# Follow a SIEM alert's process through the SIEM rows (process_lineage_for_alert):
# its children's URL arguments, the address the target saw the requests come
# from, the session's remote end and the target pod. Read during the GNN wait,
# used by the final report only.
DOA_SIEM_PROCESS_LINEAGE = _env_bool("DOA_SIEM_PROCESS_LINEAGE", False)

# Anchor the recent-events window on the ALERT'S OWN observation times instead of
# on `now`. A live UC3 run queried 2026-09-15..2026-09-18 for an incident whose
# observations are all 2026-05-22: 119 days apart, zero overlap. Every row it
# returned was real telemetry about a different period, and the report's
# severity, confidence and prioritisation were raised on the strength of it.
# Off => the previous now-relative window.
DOA_SIEM_WINDOW_FROM_ALERT = _env_bool("DOA_SIEM_WINDOW_FROM_ALERT", False)
# Padding on each side of the alert's observed span, so activity leading up to
# and following the observation is still captured.
DOA_SIEM_WINDOW_MARGIN_HOURS = _int_env("DOA_SIEM_WINDOW_MARGIN_HOURS", 24)
# UC3-SC1 (SIEM-triggered alert) only: the padding in MINUTES instead. With 24 h,
# an alert from earlier the same day gets a window that runs up to `now`, and the
# query's 100 records are the newest ones: run 30 (alert 13:32Z) used records from
# 19:20Z, six hours later, and took its "attacker" and T1571 from them. 0 (the
# default) keeps DOA_SIEM_WINDOW_MARGIN_HOURS. UC2 is unaffected either way.
DOA_SIEM_WINDOW_MARGIN_MINUTES_UC3 = _int_env("DOA_SIEM_WINDOW_MARGIN_MINUTES_UC3", 0)

# Give the narrative the recent-events query's total ("N of M matching"). Only a
# total the Collector reported is ever given (with none, it fell back to the row
# count, which says nothing); off withholds that one too, for a Collector whose
# total_events does not count the rows matching in the window.
DOA_NARRATIVE_SIEM_TOTAL = _env_bool("DOA_NARRATIVE_SIEM_TOTAL", True)

# UC2-SC1: run the early VAT stage on a worker thread instead of blocking the
# event loop. VAT's multi-IP wait is ~20s and it sits immediately after the SIEM
# prefetch is scheduled — and asyncio.ensure_future only schedules, so a blocking
# call there freezes the prefetch for its whole duration. With the loop free the
# prefetch actually overlaps, which is the entire point of it. Same function,
# same arguments, awaited to completion, so the documented order is unchanged.
# Never applies to UC3-SC1, which defers VAT until after SIEM.
DOA_EARLY_VAT_OFF_LOOP = _env_bool("DOA_EARLY_VAT_OFF_LOOP", False)

# When Step 2.5 reports authoritatively that the asset has NO matching events in
# the whole window (total=0, not merely an empty page), skip the SIEM stages that
# query the same data more narrowly and record the absence instead. On a live UC2
# run those stages pulled 710 rows from unscoped fallbacks and contributed zero
# objects and zero bytes to the published bundle.
#
# Gates on this query's own total, never on a global "the sources were empty"
# judgement, so it cannot misfire on a use case whose SIEM does return data.
DOA_SIEM_SKIP_ON_EMPTY = _env_bool("DOA_SIEM_SKIP_ON_EMPTY", False)

# Run the PID-correlation and connection fan-out enrichment (Step 3b). Its output
# is largely unreachable from the bundle: `pid_correlation` is never read by
# stix.py at all, and the fan-out result only annotates T1046 / T1071.001 / T1571
# descriptions. Off => the pass is skipped entirely.
DOA_SIEM_CORRELATION_ENRICHMENT = _env_bool("DOA_SIEM_CORRELATION_ENRICHMENT", True)

# For SIEM-source alerts (UC3-SC1 / siem_doa) ONLY, skip the SIEM entity-lookup
# pass (Step 3 entity lookups + Step 3b PID-correlation/fan-out). In the live UC3
# run that pass produced ZERO STIX objects (the SIEM SCOs all come from the
# recent-events + pod-pivot pass, which still runs) yet cost ~27s, dominated by a
# slow it6_*sidewinder username async query. Gated on source, so UC2-SC1
# (source=opencti) never matches. An explicit context.enrichment.siem_entity on
# the alert still overrides this. Off => entity pass runs as today.
DOA_SIEM_ENTITY_SKIP_SIEM_SOURCE = _env_bool("DOA_SIEM_ENTITY_SKIP_SIEM_SOURCE", False)
# Alert source values treated as "SIEM" for the gate above.
_SIEM_SOURCE_VALUES = {"siem", "siem_doa", "scar", "scar-collector", "scar_collector"}

# Skip the per-CVE OpenCTI vulnerability-description backfill on the THROWAWAY
# pre-GNN bundle (it only triggers the playbook; descriptions are never read from
# it). The FINAL bundle still backfills, so the published output is unchanged.
# Off => pre-GNN bundle backfills descriptions as today.
DOA_SKIP_PREGNN_VULN_DESC = _env_bool("DOA_SKIP_PREGNN_VULN_DESC", False)

# Mint a report id that is NEW EACH RUN for SIEM-source alerts (UC3-SC1), by salting the
# alert-id seed with this run's task_id.
#
# WHY: the OpenCTI playbook that triggers GNN fires on a report CREATE. UC2-SC1 gets that
# for free — its seed is a fresh webhook id per delivery, so every run creates a new report
# (verified live: UC2's minted id existed in OpenCTI with created == that run's timestamp,
# and its GNN fired in 18.1s). UC3-SC1 seeds on the inbound BUNDLE id, which is identical on
# every replay, so no new report is ever created — an exact standard_id lookup for UC3's
# minted id returned 0 matches while its content sat in an entity created 2026-07-29. No
# create event => the playbook never fires => the doa_gnn poll burns the full 300s.
#
# task_id is unique per run but CONSTANT across the pre-GNN and final builds, so the final
# publish still upserts the pre-GNN report instead of creating a second one (the bug the
# alert-id seeding was introduced to fix).
# Trade-off: each UC3 replay leaves its own report in OpenCTI — exactly what UC2 already does.
#
# Reports from OpenCTI (UC2-SC1 and UC3-SC3) are salted too. Without an IP in the playbook
# event their id is seeded on the OpenCTI report's id, so when OpenCTI sends the same report
# again (it was updated) the pre-GNN push only updated DOA's earlier report and the GNN was
# never triggered (2026-10-13: report--87154049 waited the full 300 s). Their salt is the
# task_id plus the run's start time, since the task_id is the same on every run of one report.
DOA_REPORT_FRESH_PER_RUN = _env_bool("DOA_REPORT_FRESH_PER_RUN", False)

# The OpenCTI copy of the final report sends the objects of the report from OpenCTI
# (UC2-SC1, UC3-SC3) as OpenCTI sent them, not DOA's trimmed copies (labels cut to 5,
# descriptions shortened, names prefixed), which the upsert wrote over those shared
# objects. Off (the default): DOA's copies, as before.
DOA_OPENCTI_INPUT_AS_RECEIVED = _env_bool("DOA_OPENCTI_INPUT_AS_RECEIVED", False)

# UC3-SC1: doa_rm leaves out the CVEs only the GNN predicted (no VAT, SIEM or alert
# support) and the CVE-level mitigations of those alone. The RM listed them as the
# run's CVEs and linked its WAF playbook to them in OpenCTI (2026-10-16: CVE-2024-7672
# and CVE-2025-49596 for an Apache path traversal). doa_fa and OpenCTI keep them.
# Off (the default): as before.
DOA_RM_DROP_GNN_ONLY_CVES = _env_bool("DOA_RM_DROP_GNN_ONLY_CVES", False)

# UC3-SC1: doa_rm carries the report under the id and published time OpenCTI keeps
# for it, taken from the GNN reply (which comes through OpenCTI). The RM's import
# comes back to it from OpenCTI under that id, and on 2026-10-16 the RM, not finding
# its course-of-action for that id, pushed the same WAF rule a second time on every
# run. doa_fa and OpenCTI keep DOA's id. Off (the default): as before.
DOA_RM_REPORT_AS_OPENCTI = _env_bool("DOA_RM_REPORT_AS_OPENCTI", False)

# UC3-SC3: before the final push, the stored report loses the labels only this run's
# pre-GNN copy had. OpenCTI adds a pushed report's labels to the stored ones, so every
# DOA copy of a UC3-SC3 report kept the pre-GNN 'siem-triggered' (2026-10-20: all 50
# since 10-13), which the final report does not claim. A label the input report
# carries is on the final copy and stays. Off (the default): as before.
DOA_OPENCTI_DROP_PRE_GNN_LABELS = _env_bool("DOA_OPENCTI_DROP_PRE_GNN_LABELS", False)

# Most entries the input_report_coverage decision point lists; its counts cover all.
DOA_INPUT_LEDGER_MAX_ENTRIES = _int_env("DOA_INPUT_LEDGER_MAX_ENTRIES", 200)


def _alert_source_is_siem(alert: Dict[str, Any]) -> bool:
    """True when the alert originates from the SIEM/siem_doa flow (UC3-SC1)."""
    return str((alert or {}).get("source") or "").strip().lower() in _SIEM_SOURCE_VALUES


def _received_run_id(alert: Dict[str, Any], warn: bool = True) -> Optional[Any]:
    """The SIEM's own ``x_run_id`` from the received alert bundle, verbatim.

    Read from the bundle's top level first; otherwise from its objects, but only
    when every object that carries one agrees. Absent or conflicting: None, and
    nothing is published. The value is never derived or invented. *warn* False
    skips the conflict warning (the log-line note reads it again).
    """
    bundle = (alert or {}).get("opencti_bundle")
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return None
    top = bundle.get("x_run_id")
    if top not in (None, ""):
        return top
    found: Dict[str, Any] = {}
    for obj in bundle.get("objects") or []:
        if isinstance(obj, dict) and obj.get("x_run_id") not in (None, ""):
            found.setdefault(json.dumps(obj["x_run_id"], sort_keys=True, default=str), obj["x_run_id"])
    if len(found) == 1:
        return next(iter(found.values()))
    if len(found) > 1 and warn:
        logger.warning(
            "Received bundle carries %d different x_run_id values on its objects; "
            "none is forwarded to the RM/FA", len(found),
        )
    return None


def _echo_opencti_attack_patterns(bundle: Dict[str, Any], skip_ids: Optional[Set[str]] = None) -> List[str]:
    """In *bundle* (the OpenCTI copy), give each attack-pattern that OpenCTI holds
    for its MITRE id the name and description OpenCTI holds, so pushing it does
    not rewrite MITRE's object. A technique OpenCTI names by its bare id (a name
    DOA's earlier pushes left, pending restore) keeps DOA's name. A technique
    OpenCTI does not hold is left as built. Uses the per-technique lookup the
    final build already made, so within a run it is served from the query cache.
    *skip_ids*: objects already as OpenCTI sent them. Returns the technique ids
    it changed."""
    from app.services import opencti as _opencti
    from app.services.stix import TECHNIQUE_ID_RE, _extract_attack_pattern_technique_id

    by_tid: Dict[str, List[Dict[str, Any]]] = {}
    for obj in bundle.get("objects") or []:
        if isinstance(obj, dict) and obj.get("type") == "attack-pattern" and obj.get("id") not in (skip_ids or ()):
            tid = _extract_attack_pattern_technique_id(obj) or str(obj.get("x_mitre_id") or "").strip().upper()
            if TECHNIQUE_ID_RE.fullmatch(tid):
                by_tid.setdefault(tid, []).append(obj)
    if not by_tid:
        return []
    try:
        nodes = _opencti.fetch_attack_patterns_by_technique_ids(sorted(by_tid)) or {}
    except Exception as exc:  # noqa: BLE001
        logger.warning("OpenCTI copy: attack-pattern lookup failed, names left as built: %s", exc)
        return []
    changed: List[str] = []
    for tid, objs in by_tid.items():
        node = nodes.get(tid) if isinstance(nodes, dict) else None
        name = str((node or {}).get("name") or "").strip()
        if not name or TECHNIQUE_ID_RE.fullmatch(name):
            continue
        description = str((node or {}).get("description") or "").strip()
        for obj in objs:
            before = (obj.get("name"), obj.get("description"))
            obj["name"] = name
            if description:
                obj["description"] = description
            else:
                obj.pop("description", None)
            if (obj.get("name"), obj.get("description")) != before and tid not in changed:
                changed.append(tid)
    if changed:
        logger.info(
            "OpenCTI copy of the final report: %d attack-pattern(s) carry OpenCTI's own name and "
            "description (%s), so the push does not rewrite MITRE's objects",
            len(changed), ", ".join(changed),
        )
    return changed


def _final_bundle_for_opencti(bundle: Dict[str, Any], alert: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The copy of the final report DOA writes to OpenCTI.

    * Attack-patterns named only by their technique id are left out
      (drop_id_named_attack_patterns): pushed, they renamed MITRE's own
      techniques in the shared OpenCTI.
    * Every other attack-pattern OpenCTI already holds for its MITRE id carries
      OpenCTI's own name and description, so the upsert changes nothing there.
      DOA's catalog names (T1046 "Network Service Scanning", which MITRE has
      renamed "Network Service Discovery") and its run-specific evidence text
      would otherwise overwrite MITRE's objects in the shared OpenCTI.
    * A relationship without created/modified (a GNN edge) gets the build time,
      as STIX 2.1 requires both.
    * The report description is rewritten by the LLM for a human reader and
      carries the SIEM's x_run_id (rewrite_report_description); the builder's
      text is kept whenever the rewrite is off, fails or changes a fact.
    * The report carries the run's use-case label (uc2sc1, uc3sc3, uc3sc1), a
      report from OpenCTI its producer's other labels (attack family), and the
      DOA_REPORT_TLP marking when set.

    state["stix_object"], and with it the RM/FA messages and the run record,
    is not changed. Returns (the copy, what was done, for the decision points).
    """
    out, dropped = drop_id_named_attack_patterns(bundle)
    info: Dict[str, Any] = {"id_named_attack_patterns_left_out": dropped}
    if dropped:
        logger.info(
            "OpenCTI copy of the final report: left out %d attack-pattern(s) named only by their "
            "technique id (%s), so OpenCTI's MITRE objects keep their names; doa_rm/doa_fa keep them",
            len(dropped), ", ".join(dropped),
        )
    # DOA_OPENCTI_INPUT_AS_RECEIVED: the report from OpenCTI's own objects go back as sent.
    inbound_objects = ((alert.get("opencti_bundle") or {}).get("objects") or []) if (
        DOA_OPENCTI_INPUT_AS_RECEIVED and alert.get("type") == "opencti_playbook"
        and not _alert_source_is_siem(alert) and isinstance(alert.get("opencti_bundle"), dict)) else []
    received = {str(o["id"]): o for o in inbound_objects if isinstance(o, dict) and o.get("id")
                and o.get("type") not in ("report", "identity", "marking-definition")}
    as_received = 0
    for i, obj in enumerate(out.get("objects") or []):
        if isinstance(obj, dict) and str(obj.get("id")) in received:
            out["objects"][i] = copy.deepcopy(received[str(obj["id"])])
            as_received += 1
    if as_received:
        info["input_objects_as_received"] = as_received
    echoed = _echo_opencti_attack_patterns(out, skip_ids=set(received))
    if echoed:
        info["attack_patterns_as_opencti_holds_them"] = echoed
    now = get_stix_formatted_time()
    stamped = 0
    for obj in out.get("objects") or []:
        if isinstance(obj, dict) and obj.get("type") == "relationship":
            if not obj.get("created") or not obj.get("modified"):
                obj["created"] = obj.get("created") or obj.get("modified") or now
                obj["modified"] = obj.get("modified") or obj["created"]
                stamped += 1
    if stamped:
        info["relationships_given_timestamps"] = stamped
    # The use-case label: the one the report from OpenCTI came with (UC2-SC1,
    # UC3-SC3), the UC2-SC1 label for a report with none (UC2-SC1 is what ran),
    # or DOA_UC3_SC1_REPORT_LABEL for a SIEM alert (UC3-SC1), unless it was
    # marked for UC3-SC4 (DOA_SIEM_UC3_SC4_MARKERS): then the marker.
    from_opencti = alert.get("type") == "opencti_playbook"
    use_case_label = (
        (alert.get("x_ucsc_id") or DOA_UC3_SC1_REPORT_LABEL) if _alert_source_is_siem(alert)
        else str(alert.get("x_ucsc_id") or ("" if _alert_ctx(alert).get("use_case") else DOA_UC2_SC1_REPORT_LABEL))
        if from_opencti else ""
    )
    if _stamp_report_label(out, use_case_label):
        info["use_case_label"] = use_case_label
    # A report from OpenCTI keeps its producer's other labels (the attack family:
    # port_scan, sqli, shellcode, ..., and mitigation-recommended); other use-case
    # labels are not carried, so a report is found under the use case that ran.
    inbound = alert.get("opencti_bundle") if from_opencti and isinstance(alert.get("opencti_bundle"), dict) else {}
    use_case_labels = DOA_UC2_SC1_REPORT_LABELS | DOA_UC3_SC3_REPORT_LABELS | DOA_UC3_SC4_REPORT_LABELS
    carried = [
        str(label) for label in (inbound.get("x_doa_source_report_labels") or [])
        if str(label).strip() and str(label) != DOA_FINAL_REPORT_MARKER_LABEL
        and _use_case_label(label) not in use_case_labels and _stamp_report_label(out, str(label))
    ]
    if carried:
        info["inbound_labels"] = carried
    report = next((o for o in (out.get("objects") or []) if isinstance(o, dict) and o.get("type") == "report"), None)
    if report is not None:
        rewrite = rewrite_report_description(report.get("description") or "", run_id=_received_run_id(alert))
        report["description"] = rewrite["description"]
        info["description_rewritten_by"] = rewrite["rewritten_by"]
        if rewrite.get("reason"):
            info["description_note"] = rewrite["reason"]
        # TLP marking (_report_tlp): the use case's setting and, with
        # DOA_REPORT_TLP_INHERIT, the input report's; OpenCTI holds the definition.
        marking = _report_tlp(alert)
        if marking:
            refs = list(report.get("object_marking_refs") or [])
            report["object_marking_refs"] = refs + ([marking["standard_id"]] if marking["standard_id"] not in refs else [])
            info["marking"] = marking["definition"]
            info["marking_from"] = marking["from"]
            logger.info("Final report marked %s (from the %s)", marking["definition"], marking["from"])
    return out, info


def _stamp_run_id(bundle: Dict[str, Any], run_id: Optional[Any]) -> Dict[str, Any]:
    """Put the received ``x_run_id`` on an outgoing RM/FA bundle: at its top level
    and on its report object(s). A no-op when there is no run id.

    Applied only to the doa_rm / doa_fa messages, after the RM/FA projection, so
    the pre-GNN report, the GNN exchange and the OpenCTI publish never see it.
    """
    if run_id in (None, "") or not isinstance(bundle, dict):
        return bundle
    bundle["x_run_id"] = run_id
    for obj in bundle.get("objects") or []:
        if isinstance(obj, dict) and obj.get("type") == "report":
            obj["x_run_id"] = run_id
    return bundle


def _queue_run_id(alert: Dict[str, Any], final_bundle: Any) -> Optional[Any]:
    """The x_run_id the doa_rm / doa_fa messages carry: the SIEM's own for a SIEM
    alert (UC3-SC1); for a report from OpenCTI (UC2-SC1), the run id its producer
    filled in (input_run_id, DOA_RUN_ID_FROM_INPUT_REPORT), else the id of DOA's
    final bundle, the same on both messages. None for other alerts."""
    if _alert_source_is_siem(alert):
        return _received_run_id(alert)
    if alert.get("type") == "opencti_playbook" and isinstance(final_bundle, dict):
        return alert.get("input_run_id") or final_bundle.get("id")
    return None


def _known_cves(state: Dict[str, Any], alert: Dict[str, Any]) -> List[str]:
    """The CVEs the run holds so far: the alert's own, and those of the input
    report, the CTI, VAT and GNN bundles. The final report's CVEs come from these."""
    names: List[str] = []
    for field in ("cve", "cve_id", "trigger_cve"):
        names.append(str(alert.get(field) or ""))
    names += [str(c) for c in alert.get("cves") or []]
    for bundle in (alert.get("opencti_bundle"), state.get("opencti_bundle"), state.get("vat_bundle"),
                   state.get("gnn_bundle")):
        if not isinstance(bundle, dict):
            continue
        for obj in bundle.get("objects") or []:
            if isinstance(obj, dict) and obj.get("type") == "vulnerability":
                names.append(str(obj.get("name") or ""))
    return list(dict.fromkeys(n.strip().upper() for n in names if n.strip().upper().startswith("CVE-")))


def _alert_process(alert: Dict[str, Any]) -> Dict[str, Any]:
    """The alert bundle's process that has a pid and a command line (the one the
    SIEM's rule matched), else {}."""
    bundle = alert.get("opencti_bundle") if isinstance(alert.get("opencti_bundle"), dict) else {}
    return next((o for o in bundle.get("objects") or [] if isinstance(o, dict) and o.get("type") == "process"
                 and o.get("pid") is not None and o.get("command_line")), {})


def _apply_security_analysis_result(
    state: Dict[str, Any], task_id: str, analysis_result: Dict[str, Any]
) -> None:
    """Record the Security-agent result on state + decision points (shared by the
    synchronous and DOA_PARALLEL_ANALYZE paths so both behave identically)."""
    state["analysis_result"] = analysis_result
    severity = (
        analysis_result.get("assessment", {}).get("analysis", {}).get("severity", "unknown")
    )
    confidence = (
        analysis_result.get("assessment", {}).get("analysis", {}).get("confidence", 0.0)
    )
    state["decision_points"].append(
        {
            "stage": "analyze_alert",
            "decision": "Alert analyzed with Security agent",
            "severity": severity,
            "confidence": confidence,
        }
    )
    update_task_progress(task_id, "analyzing", 60, f"Analysis complete. Severity: {severity}")


# When this run's pre-GNN copy was not in OpenCTI yet at the final push (OpenCTI's import
# queue was behind, as in the 2026-10-13 burst), lowering its confidence found nothing,
# and OpenCTI then kept that copy over the lower-confidence final. So check again in the
# background: once the copy is stored, lower it and push the final report once more. The
# run does not wait for this. 0 for the time limit: no check.
_FINAL_RECHECK_INTERVAL_S = _int_env("DOA_FINAL_RECHECK_INTERVAL_S", 30)
_FINAL_RECHECK_MAX_S = _int_env("DOA_FINAL_RECHECK_MAX_S", 1800)


def _recheck_final_report(bundle: Dict[str, Any], report_id: str, confidence: Any, task_id: str,
                          labels: Tuple[str, ...] = ()) -> None:
    """Watch for a late pre-GNN copy of *report_id* and push the final *bundle* over it,
    once its confidence is lowered or one of its *labels* removed (DOA_OPENCTI_DROP_PRE_GNN_LABELS)."""
    if _FINAL_RECHECK_MAX_S <= 0 or not report_id:
        return

    def _watch() -> None:
        deadline = time.monotonic() + _FINAL_RECHECK_MAX_S
        while time.monotonic() < deadline:
            time.sleep(max(1, _FINAL_RECHECK_INTERVAL_S))
            lowered = lower_report_confidence(report_id, confidence)
            removed = remove_stored_report_labels(report_id, labels)
            if lowered or removed:
                result = publish_stix_bundle_to_opencti(bundle)
                logger.info(
                    "[%s] OpenCTI stored the pre-GNN copy of %s after the final push; %s and "
                    "pushed the final report again (%s)", task_id, report_id,
                    " and ".join(filter(None, ["lowered it" if lowered else "",
                                               f"removed {', '.join(removed)}" if removed else ""])),
                    "ok" if result.get("success") else result.get("error") or "failed",
                )
                return
        logger.info("[%s] Final report %s: no late pre-GNN copy within %d s", task_id, report_id, _FINAL_RECHECK_MAX_S)

    threading.Thread(target=_watch, name=f"final-recheck-{report_id[-12:]}", daemon=True).start()


def _stamp_report_label(bundle: Any, label: str) -> bool:
    """Append *label* to the report object inside *bundle* (idempotent).

    Returns True when the label was added. Used for both the pre-GNN GNN-trigger label
    and the final report's marker label, so the two stay in lockstep.
    """
    if not label or not isinstance(bundle, dict):
        return False
    report = next(
        (o for o in (bundle.get("objects") or [])
         if isinstance(o, dict) and o.get("type") == "report"),
        None,
    )
    if report is None:
        return False
    labels = list(report.get("labels") or [])
    if label in labels:
        return False
    labels.append(label)
    report["labels"] = labels
    return True

# Treat a bundle that arrives on the inbound trigger queue (siem_doa) but has NO
# `indicator` with pattern_type=="sigma" as a SIEM-origin UC3-SC1 alert anyway,
# instead of falling through to the generic gnn_bundle path (source=gnn,
# skip_opencti). The SIEM partner's newer format is process/file execution
# telemetry (no sigma detection object), yet it is still a SIEM alert on siem_doa
# and must run the full UC3-SC1 flow (OpenCTI enrichment -> GNN -> SIEM -> VAT).
# Set false to restore the prior generic-bundle routing for such messages.
DOA_SIEM_BUNDLE_NO_SIGMA = os.getenv("DOA_SIEM_BUNDLE_NO_SIGMA", "true").strip().lower() in {"1", "true", "yes", "on"}

SIGMA_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
SIGMA_DOMAIN_RE = re.compile(r"\b(?=.{4,253}\b)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:[A-Za-z]{2,63})\b")
SIGMA_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
SIGMA_URL_RE = re.compile(r"\bhttps?://[^\s'\"<>]+", re.IGNORECASE)


def _serialize_sigma_rule(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (dict, list)):
        return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)
    return str(value).strip()


# A sigma rule is YAML whose detection keys are ECS-style FIELD NAMES
# (http.request.method, source.ip, winlog.channel, ...). Those are dotted lowercase
# tokens, so a hostname regex happily matches them and they get looked up in the
# SIEM as if they were threat domains — pure noise, and wrong. They are always
# rooted at a known ECS/sigma namespace, whereas a real IOC domain in a rule
# (`dns.question.name: evil.com` -> "evil.com") never is. Reject on that first
# label. (`stix_ingestion.extract_iocs_from_stix_bundle` already skips sigma
# patterns for the same reason; this second extraction path lacked the guard.)
_SIGMA_FIELD_NAMESPACES = frozenset({
    "agent", "as", "client", "cloud", "container", "data", "destination", "dll",
    "dns", "ecs", "error", "event", "faas", "file", "geo", "group", "host", "http",
    "log", "message", "network", "observer", "orchestrator", "organization", "package",
    "process", "registry", "related", "rule", "server", "service", "source", "span",
    "threat", "tls", "trace", "transaction", "url", "user", "user_agent", "vlan",
    "vulnerability", "winlog", "sysmon", "powershell", "selection", "keywords",
    "condition", "timeframe", "correlation", "detection", "logsource", "fields",
})
# ...and a field-like LAST label. Requiring both matters: plenty of real hostnames
# start with an ECS word (registry.example.org, host.example.com, service.corp.net) and
# must NOT be discarded — dropping a genuine IOC is far worse than logging a noisy
# lookup. A real domain ends in a TLD, which never appears here.
_SIGMA_FIELD_SUFFIXES = frozenset({
    "action", "address", "args", "bytes", "category", "cmdline", "code", "command_line",
    "count", "directory", "domain", "duration", "extension", "executable", "full",
    "gid", "hash", "hostname", "id", "ip", "kind", "level", "mac", "message", "method",
    "name", "original", "os", "parent", "path", "pid", "port", "provider", "reason",
    "request", "response", "result", "size", "state", "status", "sum", "target", "text",
    "time", "title", "type", "uid", "url", "user", "username", "value", "version",
})


def _is_sigma_field_reference(token: str) -> bool:
    """True when a dotted token is a sigma/ECS field NAME rather than a hostname.

    Requires BOTH an ECS namespace head and a field-like tail, so
    ``http.request.method`` / ``source.ip`` are rejected while a real domain that
    merely starts with an ECS word (``registry.example.org``) is preserved.
    """
    labels = [label.strip().lower() for label in token.split(".")]
    if len(labels) < 2:
        return False
    return labels[0] in _SIGMA_FIELD_NAMESPACES and labels[-1] in _SIGMA_FIELD_SUFFIXES


def _extract_sigma_iocs(sigma_rule: str) -> Dict[str, List[str]]:
    text = str(sigma_rule or "")
    ips = sorted({match for match in SIGMA_IP_RE.findall(text)})
    cves = sorted({match.upper() for match in SIGMA_CVE_RE.findall(text)})
    urls = sorted({match.rstrip(").,;\"'<>]") for match in SIGMA_URL_RE.findall(text)})
    domains = sorted(
        {
            match.rstrip(".")
            for match in SIGMA_DOMAIN_RE.findall(text)
            if not SIGMA_IP_RE.fullmatch(match)
            and not _is_sigma_field_reference(match)
        }
    )
    url_hosts = []
    for url in urls:
        try:
            from urllib.parse import urlparse

            host = (urlparse(url).hostname or "").strip().rstrip(".")
            if host:
                url_hosts.append(host)
        except Exception:
            continue
    if url_hosts:
        domains = sorted(set(domains).union(url_hosts))
    return {
        "ips": ips,
        "domains": domains,
        "hashes": [],
        "cves": cves,
        "malware": [],
        "urls": urls,
    }


def _merge_enrichment_source(existing: Optional[Dict[str, Any]], source_name: str, iocs: Dict[str, List[str]], rule_text: str) -> Dict[str, Any]:
    existing = existing if isinstance(existing, dict) else {}
    merged_existing = existing.get("merged") if isinstance(existing.get("merged"), dict) else {}
    return {
        "sources": {
            **(existing.get("sources") if isinstance(existing.get("sources"), dict) else {}),
            source_name: {
                "load": {
                    "loaded": True,
                    "path": "inline:sigma_rule",
                    "rule_length": len(rule_text),
                },
                "iocs": {
                    "source": source_name,
                    **iocs,
                    "extraction_success": True,
                },
            },
        },
        "merged": {
            "ips": _merge_unique_values(merged_existing.get("ips", []), iocs.get("ips", [])),
            "domains": _merge_unique_values(merged_existing.get("domains", []), iocs.get("domains", [])),
            "hashes": _merge_unique_values(merged_existing.get("hashes", []), iocs.get("hashes", [])),
            "cves": _merge_unique_values(merged_existing.get("cves", []), iocs.get("cves", [])),
            "malware": _merge_unique_values(merged_existing.get("malware", []), iocs.get("malware", [])),
            "urls": _merge_unique_values(merged_existing.get("urls", []), iocs.get("urls", [])),
        },
    }


def _apply_siem_artifact_enrichment(alert: Dict[str, Any], siem_artifacts: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(alert, dict) or not isinstance(siem_artifacts, dict):
        return alert

    relevant_lists = {
        key: value
        for key, value in siem_artifacts.items()
        if key in {"ips", "domains", "hashes", "cves", "malware", "urls", "process_names", "filenames", "file_paths", "command_lines"}
        and isinstance(value, list)
        and value
    }
    if not relevant_lists:
        return alert

    existing_enrichment = alert.get("static_stix_enrichment") or {}
    merged_existing = existing_enrichment.get("merged") if isinstance(existing_enrichment, dict) else {}
    merged_existing = merged_existing if isinstance(merged_existing, dict) else {}

    enriched_alert = dict(alert)
    enriched_alert["static_stix_enrichment"] = {
        "sources": {
            **(existing_enrichment.get("sources", {}) if isinstance(existing_enrichment, dict) else {}),
            "siem": {
                "load": {
                    "loaded": True,
                    "record_count": siem_artifacts.get("record_count", 0),
                },
                "iocs": {
                    "source": "siem",
                    "ips": list(siem_artifacts.get("ips", [])),
                    "domains": list(siem_artifacts.get("domains", [])),
                    "hashes": list(siem_artifacts.get("hashes", [])),
                    "cves": list(siem_artifacts.get("cves", [])),
                    "malware": list(siem_artifacts.get("malware", [])),
                    "urls": list(siem_artifacts.get("urls", [])),
                    "extraction_success": True,
                },
                "artifacts": {
                    "process_names": list(siem_artifacts.get("process_names", [])),
                    "filenames": list(siem_artifacts.get("filenames", [])),
                    "file_paths": list(siem_artifacts.get("file_paths", [])),
                    "command_lines": list(siem_artifacts.get("command_lines", [])),
                },
            },
        },
        "merged": {
            "ips": _merge_unique_values(merged_existing.get("ips", []), siem_artifacts.get("ips", [])),
            "domains": _merge_unique_values(merged_existing.get("domains", []), siem_artifacts.get("domains", [])),
            "hashes": _merge_unique_values(merged_existing.get("hashes", []), siem_artifacts.get("hashes", [])),
            "cves": _merge_unique_values(merged_existing.get("cves", []), siem_artifacts.get("cves", [])),
            "malware": _merge_unique_values(merged_existing.get("malware", []), siem_artifacts.get("malware", [])),
            "urls": _merge_unique_values(merged_existing.get("urls", []), siem_artifacts.get("urls", [])),
        },
    }
    return enriched_alert


def _normalize_sigma_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    sigma_value = alert.get("sigma_rule") or alert.get("sigma") or alert.get("rule")
    sigma_text = _serialize_sigma_rule(sigma_value)
    if not sigma_text:
        return alert

    sigma_iocs = _extract_sigma_iocs(sigma_text)
    normalized = dict(alert)
    normalized["sigma_rule"] = sigma_text
    normalized["type"] = normalized.get("type") or "sigma_rule"
    normalized["static_stix_enrichment"] = _merge_enrichment_source(
        normalized.get("static_stix_enrichment"),
        "sigma",
        sigma_iocs,
        sigma_text,
    )

    if not normalized.get("ip") and len(sigma_iocs.get("ips", [])) == 1:
        normalized["ip"] = sigma_iocs["ips"][0]
    if not normalized.get("domain") and len(sigma_iocs.get("domains", [])) == 1:
        normalized["domain"] = sigma_iocs["domains"][0]
    if not normalized.get("cve") and len(sigma_iocs.get("cves", [])) == 1:
        normalized["cve"] = sigma_iocs["cves"][0]

    return normalized


def _run_sigma_siem_query(alert: Dict[str, Any]) -> Dict[str, Any]:
    sigma_text = _serialize_sigma_rule(alert.get("sigma_rule") or alert.get("sigma"))
    if not sigma_text:
        return {"implemented": False, "reason": "No sigma rule provided"}

    translation = translate_sigma_rule(sigma_text)
    result: Dict[str, Any] = {"implemented": True, "translation": translation}
    translated_query = translation.get("translated_query") if isinstance(translation, dict) else None
    if isinstance(translated_query, str) and translated_query.strip():
        try:
            start, end = iso_window(24)
            query_data, meta = run_query(translated_query.strip(), start=start, end=end, page=0, size=100)
            result["query"] = translated_query.strip()
            result["data"] = query_data
            result["meta"] = meta
            if isinstance(query_data, dict) and query_data.get("error_http"):
                body = query_data.get("body") if isinstance(query_data.get("body"), dict) else {}
                result["query_error"] = str(body.get("detail") or body.get("error") or f"Collector query failed with HTTP {query_data.get('http_status')}")
        except Exception as exc:
            result["query_error"] = str(exc)
    return result


def _resolve_enrichment_policy(alert: Dict[str, Any]) -> Dict[str, bool]:
    context = alert.get("context") or {}
    context_enrichment = context.get("enrichment") if isinstance(context, dict) else {}
    context_enrichment = context_enrichment if isinstance(context_enrichment, dict) else {}

    policy = {
        "vat": DOA_ENABLE_VAT,
        "opencti": DOA_ENABLE_OPENCTI,
        "gnn": DOA_ENABLE_GNN,
        "siem_recent": DOA_ENABLE_SIEM_RECENT,
        "siem_entity": DOA_ENABLE_SIEM_ENTITY_LOOKUPS,
        "force_domain_lookup": DOA_FORCE_DOMAIN_LOOKUPS,
        "force_cve_lookup": DOA_FORCE_CVE_LOOKUPS,
    }

    if DOA_DYNAMIC_ENRICHMENT:
        try:
            recommendations = assess_enrichment_needs(alert).get("recommendations", {})
            if isinstance(recommendations, dict):
                policy["opencti"] = policy["opencti"] and bool(recommendations.get("opencti", False))
                policy["vat"] = policy["vat"] and bool(recommendations.get("vuln_scanner", True))
                policy["siem_recent"] = policy["siem_recent"] and bool(recommendations.get("siem_recent", True))
                policy["siem_entity"] = policy["siem_entity"] and bool(recommendations.get("siem_entity", True))
        except Exception as exc:
            logger.warning(f"Failed to assess enrichment policy dynamically: {exc}")

    # UC3-SC1 perf gate: drop the SIEM entity-lookup pass for SIEM-source alerts.
    # Applied BEFORE the per-alert override loop so an explicit
    # context.enrichment.siem_entity can still force it back on. Never affects UC2
    # (source=opencti) because _alert_source_is_siem() is false there.
    if DOA_SIEM_ENTITY_SKIP_SIEM_SOURCE and _alert_source_is_siem(alert):
        policy["siem_entity"] = False

    for key in list(policy.keys()):
        if key in context_enrichment:
            policy[key] = bool(context_enrichment[key])

    return policy


def _labels_have_marker(labels: Any) -> bool:
    """Whether a label list carries DOA_FINAL_REPORT_MARKER_LABEL. Compared
    without case or surrounding spaces; an entry may be a string or an OpenCTI
    label object ({"value": ...})."""
    marker = DOA_FINAL_REPORT_MARKER_LABEL.strip().lower()
    if not marker or not isinstance(labels, list):
        return False
    for label in labels:
        if isinstance(label, dict):
            label = label.get("value")
        if isinstance(label, str) and label.strip().lower() == marker:
            return True
    return False


def _bundle_is_doa_final(bundle: Any) -> bool:
    """Whether a bundle holds a DOA final report: a report object with the
    marker label, or the labels of the OpenCTI report it was fetched from."""
    if not isinstance(bundle, dict):
        return False
    if _labels_have_marker(bundle.get("x_doa_source_report_labels")):
        return True
    return any(
        isinstance(o, dict)
        and str(o.get("id") or "").startswith("report--")
        and _labels_have_marker(o.get("labels"))
        for o in bundle.get("objects") or []
    )


def _resolve_full_report_from_opencti(bundle: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The bundle with its FULL OpenCTI report graph; see _resolve_full_report."""
    return _resolve_full_report(bundle)[0]


def _resolve_full_report(bundle: Optional[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Ensure a report-bearing STIX bundle carries the FULL OpenCTI report graph.

    Returns the bundle and whether its report is a DOA final report (the marker
    label on the inbound report or on the one OpenCTI holds); a final report is
    returned as it came, unresolved.

    An inbound bundle (RabbitMQ ``siem_doa`` or an OpenCTI webhook) may deliver a
    "simple" report — the ``report--`` SDO plus a list of ``object_refs`` ids —
    instead of the full graph (attack-patterns incl. T1190, courses-of-action,
    vulnerabilities and their relationships).  This queries OpenCTI for the
    report's complete object graph and merges it in, so the FULL report — never
    the simple one — is what flows into the pre-GNN bundle published to OpenCTI
    for GNN analysis.

    Real-data-only: if OpenCTI cannot resolve the report (not found / not
    configured) the original bundle is returned unchanged; no synthetic objects
    are ever injected.
    """
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return bundle, False

    report_obj = next(
        (o for o in (bundle.get("objects") or [])
         if isinstance(o, dict) and str(o.get("id") or "").startswith("report--")),
        None,
    )
    if not report_obj:
        return bundle, False

    report_std_id = str(report_obj.get("id") or "")
    if not report_std_id:
        return bundle, False

    # Loop guard: never re-resolve a DOA-enriched final report — that would
    # re-pull our own output and risk a publish→playbook→DOA correlation loop.
    if _labels_have_marker(report_obj.get("labels")):
        return bundle, True

    try:
        full = fetch_report_bundle_from_opencti(report_std_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Full-report resolve failed for %s: %s", report_std_id, exc)
        return bundle, False

    if not (isinstance(full, dict) and full.get("objects")):
        logger.info(
            "OpenCTI has no resolvable full graph for %s; forwarding inbound report as-is",
            report_std_id,
        )
        return bundle, False

    # Loop guard on the resolved report's labels too.
    if _labels_have_marker(full.get("x_doa_source_report_labels")):
        return bundle, True

    merged = _merge_stix_bundles(bundle, full)
    if isinstance(merged, dict) and merged.get("objects"):
        ap_in = sum(1 for o in (bundle.get("objects") or []) if isinstance(o, dict) and o.get("type") == "attack-pattern")
        ap_out = sum(1 for o in (merged.get("objects") or []) if isinstance(o, dict) and o.get("type") == "attack-pattern")
        logger.info(
            "Inbound report %s enriched with full OpenCTI graph: %d → %d objects "
            "(attack-patterns %d → %d)",
            report_std_id,
            len(bundle.get("objects") or []),
            len(merged.get("objects") or []),
            ap_in, ap_out,
        )
        # The merge rebuilds the bundle from type/id/objects only. Keep the inbound
        # bundle's own top-level fields (the SIEM's x_run_id, task_id), or the run
        # id never reaches doa_rm/doa_fa for a report-bearing SIEM bundle.
        for key, value in bundle.items():
            if key not in ("type", "id", "objects") and key not in merged:
                merged[key] = value
        return merged, False
    return bundle, False


def _matched_sigma_rule(bundle_objects: List[Any]) -> Dict[str, List[str]]:
    """The Sigma rule(s) the SIEM reports as matched on the bundle's observations.

    The SIEM's execution-telemetry format carries its detection on each
    observed-data (``x_sigma_rule_matched``, ``x_sigma_rule_name``,
    ``x_sigma_rule_id``, ``x_sigma_tags``) instead of as a sigma indicator. Only
    observations the SIEM marks as matched count. Names, rule ids and tags are
    copied as given, each once, in order; nothing is derived. Empty when no
    observation matched.
    """
    names: List[str] = []
    rule_ids: List[str] = []
    tags: List[str] = []
    for obj in bundle_objects or []:
        if not isinstance(obj, dict) or obj.get("type") != "observed-data":
            continue
        matched = obj.get("x_sigma_rule_matched")
        if not (matched is True or str(matched).strip().lower() == "true"):
            continue
        for value, out in ((obj.get("x_sigma_rule_name"), names), (obj.get("x_sigma_rule_id"), rule_ids)):
            if isinstance(value, str) and value.strip() and value.strip() not in out:
                out.append(value.strip())
        for tag in obj.get("x_sigma_tags") or []:
            if isinstance(tag, str) and tag.strip() and tag.strip() not in tags:
                tags.append(tag.strip())
    found = {"sigma_rule_names": names, "sigma_rule_ids": rule_ids, "sigma_attack_tags": tags}
    return {key: value for key, value in found.items() if value}


def _bundle_tlp(bundle_objects: List[Any]) -> List[Dict[str, str]]:
    """The TLP markings a SIEM bundle puts on its own objects (object_marking_refs,
    named by the bundle's marking-definition objects), in the shape of an
    OpenCTI report's TLP; [] when it marks nothing."""
    names: Dict[str, str] = {}
    for obj in bundle_objects or []:
        if isinstance(obj, dict) and obj.get("type") == "marking-definition" and obj.get("id"):
            definition = obj.get("definition") if isinstance(obj.get("definition"), dict) else {}
            name = str(obj.get("name") or (f"TLP:{definition['tlp']}" if definition.get("tlp") else "")).strip()
            if name.upper().startswith("TLP:"):
                names[obj["id"]] = name.upper()
    used = [ref for obj in bundle_objects or [] if isinstance(obj, dict) for ref in obj.get("object_marking_refs") or []]
    return [{"definition": names[ref]} for ref in dict.fromkeys(used) if ref in names]


def _siem_use_case_fields(msg_obj: Dict[str, Any]) -> Dict[str, Any]:
    """DOA_SIEM_UC3_SC4_MARKERS: the context and x_ucsc_id of a siem_doa message
    whose top-level x_ucsc_id marks it for UC3-SC4; {} for any other message."""
    marker = str(msg_obj.get("x_ucsc_id") or "").strip()
    if not marker or _use_case_label(marker) not in DOA_SIEM_UC3_SC4_MARKERS:
        return {}
    logger.info("siem_doa bundle marked x_ucsc_id %s: the UC3-SC1 flow runs as UC3-SC4 (doa_rm only)", marker)
    return {"context": copy.deepcopy(_UC3_SC4_SIEM_CONTEXT), "x_ucsc_id": marker}


def _workflow_alert_from_rmq_message(msg_obj: Dict[str, Any], queue_name: str, task_id: str) -> Dict[str, Any]:
    """Turn an inbound RabbitMQ message into a workflow alert dict.

    Pure + side-effect-light (only reads OpenCTI to resolve a referenced report),
    so the queue-routing logic can be unit-tested. Three bundle routes + a
    non-bundle fallback:

    * bundle with a ``pattern_type=="sigma"`` indicator -> UC3-SC1 SIEM sigma path
      (source=SIEM, type=sigma_rule) — the original behaviour.
    * bundle with NO sigma indicator, on an inbound trigger queue, when
      ``DOA_SIEM_BUNDLE_NO_SIGMA`` is on -> UC3-SC1 SIEM path WITHOUT a sigma rule
      (source=SIEM, type=siem_alert). Handles the SIEM partner's process/file
      execution-telemetry format.
    * any other bundle -> generic gnn_bundle path (source=gnn, skip_opencti).
    * non-bundle JSON -> normalised as a plain siem alert.
    """
    if msg_obj.get("type") == "bundle":
        bundle_objects = msg_obj.get("objects") or []
        # The SIEM's own TLP on its alert, kept on DOA's report (_report_tlp).
        siem_tlp = _bundle_tlp(bundle_objects) if DOA_REPORT_TLP_INHERIT else []
        sigma_indicator = next(
            (o for o in bundle_objects
             if isinstance(o, dict) and o.get("type") == "indicator"
             and o.get("pattern_type") == "sigma"),
            None,
        )
        if sigma_indicator is not None:
            # SIEM STIX bundle: extract sigma rule, IPs, and alert metadata.
            iocs = extract_iocs_from_stix_bundle(msg_obj)
            siem_ip = ""
            for o in bundle_objects:
                if isinstance(o, dict) and o.get("type") == "ipv4-addr" and o.get("value"):
                    siem_ip = str(o["value"])
                    break
            sighting = next(
                (o for o in bundle_objects
                 if isinstance(o, dict) and o.get("type") == "sighting"),
                None,
            )
            return normalize_alert_input({
                "id": msg_obj.get("id") or task_id,
                "timestamp": (sighting or {}).get("first_seen") or datetime.now().isoformat(),
                "type": "sigma_rule",
                "source": "SIEM",
                "severity": str(sigma_indicator.get("x_sigma_level") or "medium"),
                "ip": siem_ip or (iocs.get("ips") or [""])[0],
                "title": sigma_indicator.get("name") or "SIEM Alert",
                "description": sigma_indicator.get("description") or "",
                "sigma_rule": sigma_indicator.get("pattern") or "",
                # Forward the original SIEM STIX bundle so all real SDOs/SCOs
                # (user-account, url, observed-data, sighting, identity, indicator)
                # flow into the workflow via state["opencti_bundle"] merge. When the
                # bundle carries a report--, resolve its FULL graph from OpenCTI.
                # Real-data-only: a no-op if OpenCTI cannot resolve the report.
                "opencti_bundle": _resolve_full_report_from_opencti(msg_obj),
                **({"x_input_tlp": siem_tlp} if siem_tlp else {}),
                **_siem_use_case_fields(msg_obj),
            })

        if DOA_SIEM_BUNDLE_NO_SIGMA and queue_name in RABBITMQ_CONSUME_QUEUES:
            # SIEM-origin bundle on the inbound trigger queue (siem_doa) with NO sigma
            # indicator — the SIEM partner's process/file execution-telemetry format.
            # Still a SIEM alert, so run the SAME UC3-SC1 flow as the sigma path
            # (source=SIEM), just without a sigma rule (the sigma-translation stage is
            # gated on alert['sigma_rule'] and is simply skipped).
            iocs = extract_iocs_from_stix_bundle(msg_obj)
            siem_ip = ""
            for o in bundle_objects:
                if isinstance(o, dict) and o.get("type") == "ipv4-addr" and o.get("value"):
                    siem_ip = str(o["value"])
                    break
            first_observed = next(
                (o.get("first_observed") for o in bundle_objects
                 if isinstance(o, dict) and o.get("type") == "observed-data" and o.get("first_observed")),
                None,
            )
            asset_ip = siem_ip or (iocs.get("ips") or [""])[0]
            logger.info(
                "siem_doa bundle has no sigma indicator; routing as SIEM alert "
                "(UC3-SC1, source=SIEM) — %d objects, asset ip=%s",
                len(bundle_objects), asset_ip or "(none)",
            )
            # The SIEM may still report a matched Sigma rule on the observations.
            # Its ATT&CK tags are the alert's own techniques: the report builder
            # reads them (sigma_attack_tags) for the pre-GNN report and the final
            # one. The route and the stages are unchanged; with no sigma_rule text
            # the sigma-translation stage stays skipped.
            sigma_match = _matched_sigma_rule(bundle_objects)
            if sigma_match:
                logger.info(
                    "siem_doa bundle: the SIEM reports Sigma rule(s) %s matched, ATT&CK tags %s",
                    sigma_match.get("sigma_rule_names") or "(unnamed)",
                    sigma_match.get("sigma_attack_tags") or "(none)",
                )
            _rule_names = sigma_match.get("sigma_rule_names") or []
            return normalize_alert_input({
                "id": msg_obj.get("id") or task_id,
                "timestamp": first_observed or datetime.now().isoformat(),
                "type": "siem_alert",
                "source": "SIEM",
                "severity": "medium",
                "ip": asset_ip,
                "title": f"SIEM Alert - {asset_ip}" if asset_ip else "SIEM Alert",
                "description": (
                    f"SIEM-origin STIX bundle; Sigma rule matched: {'; '.join(_rule_names)}"
                    if _rule_names else "SIEM-origin STIX bundle (no sigma rule)"
                ),
                "opencti_bundle": _resolve_full_report_from_opencti(msg_obj),
                **sigma_match,
                **({"x_input_tlp": siem_tlp} if siem_tlp else {}),
                **_siem_use_case_fields(msg_obj),
            })

        # GNN / generic STIX bundle.
        iocs = extract_iocs_from_stix_bundle(msg_obj)
        _msg_ctx = msg_obj.get("context") if isinstance(msg_obj.get("context"), dict) else {}
        return {
            "id": msg_obj.get("id") or task_id,
            "title": msg_obj.get("title") or None,
            "timestamp": datetime.now().isoformat(),
            "type": "gnn_bundle",
            "severity": "medium",
            "source": "gnn",
            "context": {"skip_opencti": True, **_msg_ctx},
            "gnn_bundle": msg_obj,
            **iocs,
            "static_stix_enrichment": {
                "sources": {"gnn": {"iocs": iocs}},
                "merged": iocs,
            },
        }

    workflow_alert = normalize_alert_input({
        "timestamp": datetime.now().isoformat(),
        "source": "siem",
        "severity": "medium",
        **msg_obj,
    })
    workflow_alert["id"] = workflow_alert.get("id") or task_id
    return workflow_alert


# Redelivery guard for consumed alerts. The consumer acks a message only once its
# run is over; when the connection drops meanwhile, the broker delivers it again
# (redelivered=True) on the next connection, and a second run would start. Runs
# are keyed by the message's task_id, else its bundle id, else its body; a
# redelivery of a key this process is running or has run is acked and skipped.
# A message published again on purpose is no redelivery and runs; after a pod
# restart this map is empty, so a redelivered message runs too.
_RMQ_RUN_KEYS_MAX = _int_env("DOA_RMQ_RUN_KEYS_MAX", 500)
_rmq_run_keys: Dict[str, str] = {}  # key -> "running" | "done", oldest first
_rmq_run_keys_lock = threading.Lock()


def _rmq_run_key(msg_obj: Dict[str, Any], body: bytes) -> str:
    for field in ("task_id", "id"):
        value = msg_obj.get(field)
        if isinstance(value, str) and value.strip():
            return f"{field}:{value.strip()}"
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _rmq_claim_run(key: str, redelivered: bool) -> Optional[str]:
    """Mark the run for ``key`` as started and return None; for a redelivery of
    a run this process holds, return its state ("running" or "done") instead."""
    with _rmq_run_keys_lock:
        state = _rmq_run_keys.get(key)
        if redelivered and state:
            return state
        _rmq_run_keys.pop(key, None)
        _rmq_run_keys[key] = "running"
        while len(_rmq_run_keys) > max(1, _RMQ_RUN_KEYS_MAX):
            del _rmq_run_keys[next(iter(_rmq_run_keys))]
        return None


def _rmq_finish_run(key: str) -> None:
    with _rmq_run_keys_lock:
        if key in _rmq_run_keys:
            _rmq_run_keys[key] = "done"


def _start_consumer(queue_name: str = ""):
    queue_name = queue_name or RABBITMQ_CONSUME_QUEUE
    if not (RABBITMQ_AVAILABLE and queue_name):
        return
    # DNS readiness: wait for the RMQ host to resolve before consuming.
    import socket
    rmq_host = os.getenv("RABBITMQ_HOST", "").strip()
    if rmq_host:
        for attempt in range(10):
            try:
                socket.getaddrinfo(rmq_host, None)
                logger.info("RMQ DNS resolved for %s (attempt %d)", rmq_host, attempt + 1)
                break
            except socket.gaierror:
                logger.warning("RMQ DNS not ready for %s, retrying (%d/10)…", rmq_host, attempt + 1)
                time.sleep(3)

    def on_message(body, method, properties, connection, channel):
        try:
            payload = body.decode("utf-8", errors="replace")
            logger.info(f"RabbitMQ consumed message from {method.routing_key}: {payload}")
            # Best-effort: stash a copy in Redis for debugging/inspection.
            try:
                if hasattr(redis_client, "lpush"):
                    redis_client.lpush(f"doa:rmq:{queue_name}", payload)
                    if hasattr(redis_client, "ltrim"):
                        redis_client.ltrim(f"doa:rmq:{queue_name}", 0, 199)
            except Exception as re:
                logger.debug(f"Failed to store RMQ message in Redis: {re}")

            # doa_gnn carries GNN-enriched STIX bundles published by the
            # correlation engine.  These are NOT workflow triggers — they are
            # mid-workflow results consumed on-demand by the running workflow via
            # gnn._poll_rabbitmq_gnn_queue (receive_matching).  doa_gnn is
            # therefore NOT in RABBITMQ_CONSUME_QUEUES; this defensive guard only
            # fires if it was misconfigured back in, and prevents a GNN result
            # from being mistaken for an inbound alert.
            if queue_name == RABBITMQ_GNN_QUEUE:
                logger.warning(
                    "doa_gnn is a mid-workflow result queue and must not be permanently "
                    "consumed; ignoring %d-byte message (remove doa_gnn from "
                    "RABBITMQ_CONSUME_QUEUES).",
                    len(body),
                )
                return  # do not trigger a new workflow

            # _workflow_alert_from_rmq_message routes the message: a bundle on a
            # consume queue becomes a UC3-SC1 SIEM alert (with or without a sigma
            # indicator); anything else is processed as a generic alert.
            try:
                msg_obj = json.loads(payload)
                if not isinstance(msg_obj, dict):
                    logger.warning("RMQ message is not a JSON object; skipping workflow execution")
                    return
                task_id = str(msg_obj.get("task_id") or uuid.uuid4())

                run_key = _rmq_run_key(msg_obj, body)
                redelivered = bool(getattr(method, "redelivered", False))
                repeated = _rmq_claim_run(run_key, redelivered)
                if repeated:
                    logger.warning(
                        "RMQ redelivery of %s skipped: this process %s it (the broker "
                        "redelivered it after a connection drop)",
                        run_key, "is still running" if repeated == "running" else "already ran",
                    )
                    return
                if redelivered:
                    logger.info("RMQ message %s is a redelivery with no run in this process; running it", run_key)
                try:
                    workflow_alert = _workflow_alert_from_rmq_message(msg_obj, queue_name, task_id)

                    update_task_progress(task_id, "initiated", 0, "RMQ bundle received; starting workflow...")
                    if _RUN_POOL is not None:
                        # One run at a time (DOA_MAX_CONCURRENT_RUNS): wait for this run's
                        # turn and its end, so the message is still acked after the run.
                        _queue_run(workflow_alert, task_id).result()
                    else:
                        asyncio.run(process_alert_workflow(workflow_alert, task_id))
                finally:
                    _rmq_finish_run(run_key)
            except Exception as we:
                # Do not raise: raising would nack+requeue and cause infinite loops.
                logger.exception(f"Failed to execute workflow for RMQ message: {we}")
        except Exception as e:
            logger.warning(f"Failed to process RabbitMQ message: {e}")
    _backoff_cap = 60
    _backoff = 5
    while True:
        _connected_at = time.monotonic()
        try:
            logger.info(
                "RabbitMQ consumer connecting to queue '%s'...", queue_name
            )
            consume(queue_name, on_message, prefetch=1, block=True, declare=True)
            # consume() returned normally (block=False or broker closed gracefully)
            logger.warning("RabbitMQ consumer loop exited normally; reconnecting in %ds", _backoff)
        except Exception as e:
            logger.warning("RabbitMQ consumer stopped (%s); reconnecting in %ds", e, _backoff)
        # A connection that lived longer than the cap was healthy: this drop is a
        # fresh failure, not the next one of a streak.
        if time.monotonic() - _connected_at >= _backoff_cap:
            _backoff = 5
        time.sleep(_backoff)
        _backoff = min(_backoff * 2, _backoff_cap)  # exponential back-off

def _log_config_preflight():
    """Validate critical configuration at startup and log a readiness report so
    operators see misconfiguration immediately (e.g. missing SIEM_API_KEY) rather
    than discovering it mid-workflow. Non-fatal: warns, never crashes startup."""
    ok, warn = "✓", "⚠"
    lines = ["DOA configuration preflight:"]

    # SIEM auth — the API key is required because the Collector enforces 2FA.
    _siem_key = os.getenv("SIEM_API_KEY", "").strip()
    _siem_user = os.getenv("SIEM_USERNAME", "").strip()
    if _siem_key:
        lines.append(f"  {ok} SIEM auth: API key (Bearer; bypasses 2FA)")
    elif _siem_user:
        lines.append(
            f"  {warn} SIEM auth: username/password ONLY — the Collector enforces 2FA, "
            f"so this yields an unauthenticated session (login 202 / indexes 401). "
            f"Set SIEM_API_KEY."
        )
    else:
        lines.append(f"  {warn} SIEM auth: NONE configured (SIEM enrichment will be skipped)")

    # OpenCTI
    _octi_token = os.getenv("OPENCTI_TOKEN", "").strip()
    _octi_url = os.getenv("OPENCTI_API_URL", "").strip()
    lines.append(
        f"  {ok if (_octi_token and _octi_url) else warn} OpenCTI: "
        f"url={'set' if _octi_url else 'MISSING'} token={'set' if _octi_token else 'MISSING'}"
    )

    # VAT
    _vat_url = (os.getenv("VULN_SCANNER_API_URL") or os.getenv("VULN_API_URL") or "").strip()
    lines.append(f"  {ok if _vat_url else warn} VAT: url={'set' if _vat_url else 'MISSING'}")

    # GNN + RabbitMQ
    lines.append(f"  {ok} GNN transport: {os.getenv('GNN_TRANSPORT', 'opencti')}")
    lines.append(
        f"  {ok if RABBITMQ_AVAILABLE else warn} RabbitMQ: "
        f"{'available' if RABBITMQ_AVAILABLE else 'UNAVAILABLE'} "
        f"consume={RABBITMQ_CONSUME_QUEUES}"
    )
    # Key real-data behaviour flags (visibility).
    lines.append(
        f"  · flags: GNN_KEEP_ALL={os.getenv('DOA_GNN_KEEP_ALL', 'true')} "
        f"VAT_MAP_COA={os.getenv('DOA_VAT_MAP_COA', 'true')} "
        f"PUBLISH_FINAL_WHEN_WATCHLIST={os.getenv('DOA_PUBLISH_FINAL_WHEN_WATCHLIST', 'true')} "
        f"SIEM_INDEX_PATTERN={os.getenv('SIEM_INDEX_PATTERN', '(default)')}"
    )
    logger.info("\n".join(lines))


@app.on_event("startup")
def startup_event():
    try:
        _log_config_preflight()
    except Exception as _pf_exc:  # noqa: BLE001 — preflight is best-effort
        logger.warning("Config preflight skipped: %s", _pf_exc)
    # Log GNN configuration so operators can see whether the correlation
    # engine is expected to respond.  Strict real-data mode: there is no
    # static/synthetic GNN fallback — if GNN is unreachable, DOA surfaces
    # status="unavailable" rather than inject fake enrichment.
    try:
        from app.services.gnn import (
            GNN_API_URL as _gnn_url,
            GNN_TRANSPORT as _gnn_transport,
            GNN_RABBITMQ_QUEUE as _gnn_queue,
            GNN_ENABLE_TRIGGER_FALLBACK as _gnn_fb,
        )
        logger.info(
            "GNN configuration: transport=%s, url=%s, queue=%s, trigger_fallback=%s "
            "(no static fallback — strict real-data mode)",
            _gnn_transport, _gnn_url, _gnn_queue, _gnn_fb,
        )
    except Exception as _exc:  # noqa: BLE001
        logger.warning("Could not log GNN configuration: %s", _exc)

    if RABBITMQ_AVAILABLE and RABBITMQ_CONSUME_QUEUES:
        for q in RABBITMQ_CONSUME_QUEUES:
            if q == RABBITMQ_GNN_QUEUE:
                # A permanent consumer would take (and ack) the GNN replies before
                # the running workflow's wait sees them.
                logger.warning(
                    "%s is the GNN reply queue; not starting a consumer on it "
                    "(remove it from RABBITMQ_CONSUME_QUEUES)", q,
                )
                continue
            t = threading.Thread(target=_start_consumer, args=(q,), daemon=True, name=f"rmq-consumer-{q}")
            t.start()
            _consumer_threads.append(t)
        logger.info(f"Startup complete; RabbitMQ consumers enabled for queues: {RABBITMQ_CONSUME_QUEUES}.")
    else:
        logger.info("Startup complete; RabbitMQ consumer disabled.")

class MQPublishRequest(BaseModel):
    queue: str
    payload: Dict[str, Any]

@app.post("/mq/publish")
def mq_publish(req: MQPublishRequest):
    if not RABBITMQ_AVAILABLE:
        raise HTTPException(status_code=503, detail="RabbitMQ unavailable")
    # publish_message(declare=False) goes to the default exchange, which drops a
    # message for a queue that does not exist; check first (passive declare).
    from app.services.rabbitmq import get_queue_status
    if get_queue_status(req.queue) is None:
        raise HTTPException(status_code=404, detail=f"queue '{req.queue}' not found or broker unreachable")
    try:
        publish_message(req.queue, req.payload, declare=False)
        return {"status": "published", "queue": req.queue}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


def _stamp_external_bundle_doa_metadata(bundle: Dict[str, Any], use_case: str = "UC3-SC4") -> None:
    """Stamp DOA-author identity + refreshed timestamps + UC3-SC4 routing
    metadata onto an externally-supplied STIX bundle.

    Mutates ``bundle`` in place.  Strips trailing ``[…]`` truncation
    markers from CoA descriptions (which arrive from external CTI feeds
    truncated for storage).  Adds a Report-level ``x_doa_relay_path`` /
    ``x_doa_action`` pair so downstream consumers can distinguish the
    router-only proactive path from full enrichment outputs.
    """
    if not isinstance(bundle, dict):
        return
    objs = bundle.get("objects") or []
    if not isinstance(objs, list) or not objs:
        return
    now = get_stix_formatted_time()
    doa_identity = _resolve_author_identity()
    doa_id = doa_identity.get("id")
    if not doa_id:
        return
    _skip_authoring_types = {"identity", "marking-definition", "relationship", "language-content"}
    for obj in objs:
        if not isinstance(obj, dict):
            continue
        ot = obj.get("type")
        if ot in _skip_authoring_types:
            continue
        if not obj.get("created_by_ref"):
            obj["created_by_ref"] = doa_id
        # Refresh modified for router-path SDOs so downstream consumers
        # don't think these are stale entries from months ago.
        obj["modified"] = now
        if ot == "course-of-action":
            desc = str(obj.get("description") or "")
            for _suffix in (" […]", " [\u2026]"):
                if desc.endswith(_suffix):
                    obj["description"] = desc[: -len(_suffix)].rstrip()
                    break
        elif ot == "attack-pattern":
            # Backfill MITRE kill_chain_phases when the AP carries a
            # mitre-attack external_id but no kill_chain_phases (some
            # external CTI feeds drop the field).
            #
            # Source: OpenCTI MITRE connector only — no static catalogs.
            # If OpenCTI is unreachable or has no record for this technique,
            # the AP is emitted without kill_chain_phases (logged as a gap).
            if not obj.get("kill_chain_phases"):
                tid = None
                for ext in (obj.get("external_references") or []):
                    if isinstance(ext, dict) and ext.get("source_name") == "mitre-attack":
                        tid = ext.get("external_id") or None
                        if tid:
                            break
                if tid:
                    phases = None
                    try:
                        from app.services.opencti import fetch_attack_patterns_by_technique_ids
                        _oc = fetch_attack_patterns_by_technique_ids([tid]) or {}
                        _node = _oc.get(tid.upper()) or (
                            _oc.get(tid.split(".", 1)[0].upper()) if "." in tid else None
                        )
                        if isinstance(_node, dict):
                            _kcp = _node.get("kill_chain_phases") or []
                            if isinstance(_kcp, list) and _kcp:
                                phases = [
                                    {
                                        "kill_chain_name": p.get("kill_chain_name") or "mitre-attack",
                                        "phase_name": p.get("phase_name"),
                                    }
                                    for p in _kcp
                                    if isinstance(p, dict) and p.get("phase_name")
                                ]
                                if phases:
                                    logger.info(
                                        "AP kc-phases dynamic: %s resolved via OpenCTI MITRE connector", tid,
                                    )
                    except Exception as _exc:
                        logger.warning("OpenCTI AP kc-phase fetch failed for %s: %s", tid, _exc)
                    if phases:
                        obj["kill_chain_phases"] = list(phases)
                    else:
                        logger.warning(
                            "AP kc-phases gap: %s has no kill_chain_phases in OpenCTI MITRE connector; "
                            "emitting AP without that field", tid,
                        )
        elif ot == "indicator":
            # Tag overly broad indicator patterns so RM can apply a
            # narrower enforcement scope rather than blocking all UDP.
            patt = str(obj.get("pattern") or "")
            _patt_compact = patt.replace(" ", "")
            _is_broad_udp = "protocols[*]='udp'" in _patt_compact and ":src_ref" not in patt and ":dst_ref" not in patt
            _is_broad_tcp = "protocols[*]='tcp'" in _patt_compact and ":src_ref" not in patt and ":dst_ref" not in patt
            if patt and (_is_broad_udp or _is_broad_tcp):
                obj.setdefault("x_doa_pattern_quality", "broad")
                # Narrow broad UDP/TCP scan patterns (T1046 network-service
                # discovery) by qualifying on privileged port range so the RM
                # doesn't end up blocking all UDP/TCP egress.  We append an
                # AND-clause to the pattern's last comparison expression.
                if patt.strip().endswith("]") and "network-traffic:dst_port" not in patt:
                    obj["pattern"] = patt[:-1].rstrip() + " AND network-traffic:dst_port < 1024]"
                    obj["x_doa_pattern_quality_hint"] = "narrowed-to-privileged-ports"
        elif ot == "report":
            if obj.get("created") and not obj.get("x_doa_original_created"):
                obj["x_doa_original_created"] = obj["created"]
            if obj.get("published") and not obj.get("x_doa_original_published"):
                obj["x_doa_original_published"] = obj["published"]
            obj["published"] = now
            # Carry the original created date forward for traceability,
            # but stamp the report as a freshly-routed DOA output.
            obj.setdefault("confidence", 75)
            obj.setdefault("x_doa_prioritisation_score", 0.75)
            obj.setdefault("x_doa_severity", "high")
            obj["x_doa_use_case"] = use_case
            obj["x_doa_destination"] = "Remediation Manager"
            obj["x_doa_relay_path"] = ["ExternalCTIProvider", "DOA", "ReM"]
            obj["x_doa_action"] = "proactive-routing"
    # Inject DOA identity SDO into the bundle if it isn't already present
    # so the freshly-assigned created_by_ref resolves.
    has_doa_identity = any(
        isinstance(o, dict) and o.get("id") == doa_id and o.get("type") == "identity"
        for o in objs
    )
    if not has_doa_identity:
        objs.append(
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": doa_id,
                "created": now,
                "modified": now,
                "name": doa_identity.get("name") or "DOA",
                "identity_class": doa_identity.get("identity_class") or "organization",
                "description": doa_identity.get("description") or "Data Orchestrator Agent",
            }
        )
        bundle["objects"] = objs


def _enrich_external_bundle_vulnerabilities_via_vat(bundle: Dict[str, Any]) -> None:
    """Best-effort: back-fill missing vulnerability descriptions in an
    externally-supplied bundle from OpenCTI (a use-case source).  NVD/NIST
    enrichment was removed — only real-source data is added.  Failures are
    swallowed silently (proactive path is router-only — enrichment is
    opportunistic).
    """
    if not isinstance(bundle, dict):
        return
    objs = bundle.get("objects") or []
    pending = [
        o for o in objs
        if isinstance(o, dict) and o.get("type") == "vulnerability"
        and isinstance(o.get("name"), str) and o.get("name", "").upper().startswith("CVE-")
        and not o.get("description")
    ]
    if not pending:
        return
    # Back-fill descriptions from OpenCTI (real use-case source) only.
    try:
        from app.services.opencti import fetch_vulnerability_descriptions
        need_desc = [v["name"] for v in pending if not v.get("description")]
        if need_desc:
            desc_map = fetch_vulnerability_descriptions(need_desc) or {}
            filled = 0
            for v in pending:
                d = desc_map.get(v.get("name"))
                if isinstance(d, str) and d and not v.get("description"):
                    v["description"] = d
                    filled += 1
            if filled:
                logger.info(
                    "Proactive path: back-filled %d/%d vulnerability description(s) from OpenCTI",
                    filled, len(pending),
                )
    except Exception as exc:
        logger.debug("Proactive path: OpenCTI description back-fill failed: %s", exc)


def _build_proactive_cpe_infra_from_vat(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    """UC3-SC4: discover deployed assets matching CPEs in vulnerability SDOs.

    Queries the VAT /reports endpoint for all x-asset records, then matches
    them against CPE vendor/product pairs extracted from vulnerability SDOs in
    *bundle*.  Returns a list of ``infrastructure`` SDOs (``hosting-target``)
    — one per unique matching asset IP.  Returns an empty list when VAT is
    unreachable or no assets match.
    """
    # Collect (vendor, product) pairs from all vulnerability SDOs' x_doa_cpes
    cpe_targets: List[tuple] = []
    for obj in (bundle.get("objects") or []):
        if not isinstance(obj, dict) or obj.get("type") != "vulnerability":
            continue
        for cpe in (obj.get("x_doa_cpes") or []):
            if not isinstance(cpe, dict):
                continue
            vendor = str(cpe.get("vendor") or "").lower().replace("_", " ").strip()
            product = str(cpe.get("product") or "").lower().replace("_", " ").strip()
            if vendor or product:
                cpe_targets.append((vendor, product))

    if not cpe_targets:
        return []

    try:
        from app.services.vuln_scanner import fetch_all_vat_assets
        all_assets = fetch_all_vat_assets()
    except Exception as exc:
        logger.debug("Proactive CPE infra: VAT asset fetch failed: %s", exc)
        return []

    # Resolve DOA identity id from stamped bundle objects
    doa_id: Optional[str] = None
    now_ts: Optional[str] = None
    for obj in (bundle.get("objects") or []):
        if isinstance(obj, dict) and obj.get("type") == "identity" and obj.get("name") == "DOA":
            doa_id = obj.get("id")
            now_ts = obj.get("created")
            break
    if not doa_id:
        return []

    from app.services.stix import _generate_deterministic_uuid, NAMESPACE_INFRASTRUCTURE

    seen_ips: set = set()
    infras: List[Dict[str, Any]] = []
    for asset in all_assets:
        ip = str(asset.get("ip") or "").strip()
        if not ip or ip in seen_ips:
            continue
        os_name = str(asset.get("os-name") or asset.get("os_name") or "").lower()
        software = str(asset.get("software") or "").lower()
        product_field = str(asset.get("product") or "").lower()
        searchable = f"{os_name} {software} {product_field}"
        match_label = ""
        for vendor, product in cpe_targets:
            if (product and product in searchable) or (not product and vendor and vendor in searchable):
                match_label = f"{vendor}/{product}".strip("/")
                break
        if not match_label:
            continue
        seen_ips.add(ip)
        infra_id = _generate_deterministic_uuid(
            NAMESPACE_INFRASTRUCTURE, f"{ip}:proactive-cpe-asset", "infrastructure"
        )
        infra: Dict[str, Any] = {
            "type": "infrastructure",
            "spec_version": "2.1",
            "id": infra_id,
            "created_by_ref": doa_id,
            "created": now_ts,
            "modified": now_ts,
            "name": f"Asset {ip}",
            "description": (
                f"Deployed asset identified via VAT CPE match ({match_label}). IP: {ip}."
            ),
            "infrastructure_types": ["hosting-target"],
            "x_doa_role": "target",
            "x_doa_asset_ip": ip,
            "x_doa_cpe_match": match_label,
        }
        os_display = str(asset.get("os-name") or "").strip()
        if os_display:
            infra["x_doa_os"] = os_display
        mac = str(asset.get("mac") or "").strip()
        if mac:
            infra["x_doa_mac"] = mac
        infras.append(infra)

    return infras


@app.post("/process_proactive")
def process_proactive(payload: Dict[str, Any] = Body(...)):
    """UC3-SC4 router-only path.

    Accepts an externally-enriched STIX bundle (typically from an external
    CTI provider via the local CTI platform) and forwards it verbatim to
    the Remediation Manager queue ``doa_rm`` without running the LangGraph
    enrichment workflow.  No SIEM/VAT/GNN/LLM enrichment is performed; the
    DOA acts purely as a router for proactive enforcement opportunities.

    The bundle is validated to be a STIX 2.x bundle with ``objects``; no
    other transformation is applied so the downstream consumer receives
    exactly what the upstream CTI provider published.
    """
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Body must be a JSON object")
    bundle = payload
    if payload.get("type") != "bundle" and isinstance(payload.get("bundle"), dict):
        bundle = payload["bundle"]
    if bundle.get("type") != "bundle":
        raise HTTPException(status_code=400, detail="Payload must be a STIX 2.x bundle (type='bundle')")
    objects = bundle.get("objects") or []
    if not isinstance(objects, list) or not objects:
        raise HTTPException(status_code=400, detail="Bundle.objects must be a non-empty list")
    # Sanitize externally-supplied bundle: drop malformed objects (type/id
    # mismatch, attack-patterns without MITRE ids, empty SCO stubs) before
    # forwarding.  This is the router-path equivalent of the build-time
    # validators that run inside ``generate_stix_bundle``.
    bundle = sanitize_external_bundle(bundle)
    objects = bundle.get("objects") or []
    if not objects:
        raise HTTPException(status_code=400, detail="Bundle.objects empty after sanitization")
    # Stamp DOA-author identity / refresh timestamps / add UC3-SC4 metadata
    # on the externally-supplied bundle before projecting to the RM shape.
    # Also optionally enrich vulnerability SDOs with VAT data when the
    # ``DOA_PROACTIVE_VAT_ENRICH`` flag is enabled.
    _stamp_external_bundle_doa_metadata(bundle, use_case="UC3-SC4")
    if str(os.getenv("DOA_PROACTIVE_VAT_ENRICH", "true")).strip().lower() in {"1", "true", "yes", "on"}:
        _enrich_external_bundle_vulnerabilities_via_vat(bundle)
        # UC3-SC4: discover deployed assets matching CPEs in vulnerability SDOs
        cpe_infras = _build_proactive_cpe_infra_from_vat(bundle)
        if cpe_infras:
            bundle.setdefault("objects", []).extend(cpe_infras)
            logger.info(
                "Proactive path: added %d infrastructure SDO(s) from VAT CPE lookup",
                len(cpe_infras),
            )
            # Register new infrastructure SDOs in the report's object_refs
            for _rep in bundle.get("objects", []):
                if isinstance(_rep, dict) and _rep.get("type") == "report":
                    _refs = list(_rep.get("object_refs") or [])
                    _refs.extend(i["id"] for i in cpe_infras)
                    _rep["object_refs"] = _refs
        else:
            logger.info("Proactive path: VAT CPE lookup found no deployed assets")
            # Note the gap in the report description so RM/FA can see it
            _cpe_names = sorted({
                str(c.get("product") or c.get("vendor") or "").replace("_", " ")
                for obj in (bundle.get("objects") or [])
                if isinstance(obj, dict) and obj.get("type") == "vulnerability"
                for c in (obj.get("x_doa_cpes") or [])
                if isinstance(c, dict)
            } - {""})
            if _cpe_names:
                _cpe_str = ", ".join(_cpe_names)
                for _rep in bundle.get("objects", []):
                    if isinstance(_rep, dict) and _rep.get("type") == "report":
                        _desc = _rep.get("description") or ""
                        if "VAT" not in _desc:
                            _rep["description"] = (
                                f"{_desc} VAT CPE lookup found no deployed assets"
                                f" matching: {_cpe_str}."
                            ).strip()
    if not RABBITMQ_AVAILABLE or not RABBITMQ_STIX_QUEUE:
        raise HTTPException(status_code=503, detail="RabbitMQ unavailable; cannot publish")
    # Apply the RM projection so the downstream Remediation Manager receives
    # the same slim, action-only shape it gets from the main workflow path.
    rm_bundle = project_bundle_for_rm(bundle)
    _rm_report = next(
        (o for o in rm_bundle.get("objects", []) if o.get("type") == "report"), None
    )
    _is_watchlist_only = _rm_report is not None and "watchlist-only" in (
        _rm_report.get("labels") or []
    )
    _rm_publish_watchlist = str(os.getenv("DOA_RM_PUBLISH_WATCHLIST", "false")).strip().lower() in {"1", "true", "yes", "on"}
    if _is_watchlist_only and not _rm_publish_watchlist:
        logger.info(
            "[RM-SKIP watchlist-only] /process_proactive suppressed RM publication "
            f"for watchlist-only bundle ({len(rm_bundle.get('objects', []))} objects)"
        )
        return {
            "status": "skipped",
            "reason": "watchlist-only",
            "queue": RABBITMQ_STIX_QUEUE,
            "object_count": len(rm_bundle.get("objects", [])),
            "projection": "rm",
            "mode": "router",
            "bundle": rm_bundle,
        }
    try:
        publish_message(RABBITMQ_STIX_QUEUE, rm_bundle, declare=True, durable=True, compact=True)
    except Exception as exc:
        logger.error(f"/process_proactive publish failed: {exc}")
        raise HTTPException(status_code=502, detail=f"RabbitMQ publish failed: {exc}")
    logger.info(
        f"/process_proactive forwarded RM-projected bundle to '{RABBITMQ_STIX_QUEUE}' "
        f"({len(rm_bundle.get('objects', []))} objects, source had {len(objects)})"
    )
    return {
        "status": "published",
        "queue": RABBITMQ_STIX_QUEUE,
        "object_count": len(rm_bundle.get("objects", [])),
        "projection": "rm",
        "mode": "router",
        "bundle": rm_bundle,
    }


@app.get("/siem/sanity")
def siem_sanity(hours: int = 24):
    """Quick SIEM connectivity + _net_connections ingestion sanity check.

    Returns:
    - available indexes
    - _net_connections schema (best-effort)
    - _net_connections counts from a lightweight query (best-effort)
    """
    try:
        start, end = iso_window(int(hours))
    except Exception:
        start, end = iso_window(24)

    try:
        available = list_indexes()
    except Exception as e:
        return {
            "configured": False,
            "error": f"Failed to list indexes: {e}",
        }

    result: Dict[str, Any] = {
        "configured": True,
        "window": {"start": start, "end": end},
        "available_indexes": available,
        "net_connections": {},
    }

    # Schema (best-effort)
    try:
        schema = get_index_schema("_net_connections", start=start, end=end)
        result["net_connections"]["schema"] = schema
    except Exception as e:
        result["net_connections"]["schema_error"] = str(e)

    # Counts via query response totals (best-effort)
    try:
        q = "from _net_connections | limit 1"
        data, meta = run_query(q, start=start, end=end, page=0, size=1)
        counts: Dict[str, Any] = {"query": q, "meta": meta}
        if isinstance(data, dict):
            counts["number_of_events_returned"] = data.get("number_of_events_returned")
            counts["total_number_of_events"] = data.get("total_number_of_events")
        result["net_connections"]["counts"] = counts
    except Exception as e:
        result["net_connections"]["counts_error"] = str(e)

    # Recent in-memory records (best-effort)
    try:
        recent = get_last_records("_net_connections")
        if isinstance(recent, dict):
            result["net_connections"]["last_records_count"] = len(recent.get("records", []) or [])
        result["net_connections"]["last_records"] = recent
    except Exception as e:
        result["net_connections"]["last_records_error"] = str(e)

    return result

# Task management
task_progress = {}

# Append-only trail of the progress updates for a task. `task_progress` keeps
# only the latest state, so the time each stage took was observable in the log
# and nowhere else — the evaluation harness reads a `stage_timings` map that
# nothing wrote. Every stage boundary already calls update_task_progress, so the
# durations fall out of the calls that are there rather than new instrumentation.
task_stage_trail: Dict[str, List[Dict[str, Any]]] = {}
_STAGE_TRAIL_MAX = _int_env("DOA_STAGE_TRAIL_MAX", 400)
_STAGE_TRAIL_TASKS = _int_env("DOA_STAGE_TRAIL_TASKS", 200)

def update_task_progress(task_id: str, status: str, percent: int, message: str):
    """Update task progress tracking."""
    _now = time.time()
    task_progress[task_id] = {
        "status": status,
        "percent": percent,
        "message": message,
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "_ts": _now,
    }
    if task_id not in task_stage_trail and len(task_stage_trail) >= _STAGE_TRAIL_TASKS:
        # Bounded: this holds one entry per progress update rather than the one
        # entry per task that task_progress keeps, so it is the half that would
        # actually grow in a long-lived worker. Oldest task evicted first.
        for _stale in list(task_stage_trail)[: len(task_stage_trail) - _STAGE_TRAIL_TASKS + 1]:
            task_stage_trail.pop(_stale, None)
    _trail = task_stage_trail.get(task_id)
    if _trail and _trail[-1].get("status") in ("completed", "completed_with_warnings", "failed"):
        # The same task id runs again (a re-triggered UC2 report): its timings
        # must not span both runs.
        task_stage_trail[task_id] = []
    _trail = task_stage_trail.setdefault(task_id, [])
    if len(_trail) < _STAGE_TRAIL_MAX:
        _trail.append({"status": status, "percent": percent, "message": message, "ts": _now})
    logger.info(f"Task {task_id}: {status} ({percent}%) - {message}")


def _derive_stage_timings(task_id: str) -> Dict[str, Any]:
    """Per-stage wall time for a task, derived from its progress trail.

    Each progress update closes the stage the previous one opened, so the
    durations come from the boundaries already in the code. Time is attributed
    to the *status* the run was in, and repeated visits to a status accumulate,
    which is what makes the multi-step SIEM phase come out as one figure.

    Stages that overlap deliberately (the VAT wait and the LLM analysis both
    hide inside the GNN poll) are reported under the status that was current at
    the time, so these are elapsed-time shares of the run and do not sum to more
    than the total.
    """
    trail = task_stage_trail.get(task_id) or []
    if len(trail) < 2:
        return {}
    stages: Dict[str, float] = {}
    for previous, following in zip(trail, trail[1:]):
        delta = following["ts"] - previous["ts"]
        if delta < 0:
            continue
        stages[previous["status"]] = stages.get(previous["status"], 0.0) + delta
    timings = {name: round(seconds, 3) for name, seconds in stages.items()}
    timings["total"] = round(trail[-1]["ts"] - trail[0]["ts"], 3)
    return timings


def _safe_stage_timings(task_id: str) -> Dict[str, Any]:
    """``_derive_stage_timings`` where a failure costs only the timings.

    Called outside the Redis-storage ``try`` so that a defect in the timing
    derivation can never suppress the run record, and logged here so the caller
    stays a single statement.
    """
    try:
        timings = _derive_stage_timings(task_id)
    except Exception as exc:  # noqa: BLE001 — timings are instrumentation, not output
        logger.warning("Stage timings unavailable (non-fatal): %s", exc)
        return {}
    if timings:
        logger.info(
            "Stage timings (s): %s",
            ", ".join(
                f"{name}={value}"
                for name, value in sorted(timings.items(), key=lambda kv: -kv[1])
            ),
        )
    return timings


def _llm_runtime_record() -> Dict[str, Any]:
    """Which model actually served this run, and how it was decoded.

    The failover to the fallback model is sticky for the life of the process, so
    a run can be served by a different model than the one configured without
    anything in the result saying so. Comparing results across runs is only
    meaningful when they were produced by the same model under the same decode
    settings, so both are recorded rather than assumed.
    """
    try:
        from app.agent.agent import (
            OLLAMA_MODEL,
            OLLAMA_TEMPERATURE,
            _decode_options,
        )
        from app.agent.graph import effective_llm_model, llm_fallback_active
        return {
            "configured_model": OLLAMA_MODEL,
            "effective_model": effective_llm_model(),
            "fallback_active": llm_fallback_active(),
            "temperature": OLLAMA_TEMPERATURE,
            "decode_options": _decode_options(),
        }
    except Exception as exc:  # noqa: BLE001 — provenance is best-effort
        logger.debug("LLM runtime record unavailable: %s", exc)
        return {}

def normalize_alert_input(alert: dict) -> dict:
    """Normalize alert input to ensure consistent structure."""
    if not isinstance(alert, dict):
        raise ValueError("Alert must be a dictionary")
    
    # Ensure required fields exist
    normalized = {
        "id": alert.get("id", str(uuid.uuid4())),
        "timestamp": alert.get("timestamp", datetime.now().isoformat()),
        "type": alert.get("type", "generic"),
        "severity": alert.get("severity", "medium"),
        "source": alert.get("source", "unknown"),
        **alert  # Include all original fields
    }

    return _normalize_sigma_alert(normalized)


def _merge_unique_values(primary: List[Any], secondary: List[Any]) -> List[Any]:
    merged: List[Any] = []
    seen = set()
    for value in list(primary or []) + list(secondary or []):
        marker = json.dumps(value, sort_keys=True, default=str) if isinstance(value, (dict, list)) else str(value)
        if marker not in seen:
            seen.add(marker)
            merged.append(value)
    return merged


def _resolve_siem_lookup_pattern() -> str:
    # The same fallback order as the lookups in siem.py.
    return default_lookup_index_pattern()


def _failed_siem_queries(result: Dict[str, Any]) -> List[str]:
    """What went wrong in a query_by_ip result: a non-200 status, or a 200 whose
    body is an error. Empty when every query answered."""
    failures: List[str] = []
    top = (result.get("meta") or {}).get("status") if isinstance(result.get("meta"), dict) else None
    if top is not None and top != 200:
        failures.append(f"HTTP {top}")
    for q in result.get("queries") or []:
        if not isinstance(q, dict):
            continue
        status = (q.get("meta") or {}).get("status") if isinstance(q.get("meta"), dict) else None
        data = q.get("data")
        erred = isinstance(data, dict) and (data.get("error_http") or data.get("error"))
        if (status is not None and status != 200) or erred:
            failures.append(f"HTTP {status} on {q.get('index') or 'index'}")
    return failures


def _collector_reported_total(result: Dict[str, Any]) -> bool:
    """Whether a query behind a query_by_ip result carried the Collector's own
    total_events. Without one, total_number_of_events is the row count."""
    return any(
        isinstance(q, dict) and isinstance(q.get("data"), dict)
        and q["data"].get("total_events") is not None
        for q in (result.get("queries") or [])
    )


def _resolve_siem_recent_indexes() -> List[str]:
    configured_indexes = [
        item.strip()
        for item in _resolve_siem_lookup_pattern().split(",")
        if item.strip()
    ]
    if configured_indexes:
        # Drop indexes the user can't read (learned from prior 403s) so the
        # recent-events step doesn't waste calls 403-ing. No-op when the
        # intersection flag is off or the grant is unknown.
        readable = accessible_indexes(",".join(configured_indexes))
        return readable or configured_indexes

    try:
        idxs = list_indexes()
        selected = next(
            (i for i in idxs if isinstance(i, str) and not i.startswith("_")),
            idxs[0] if idxs else "",
        )
        return [selected] if selected else []
    except Exception:
        return []


def _resolve_alert_time_window(alert: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Return a SIEM window that actually contains the alert's own activity.

    The recent-events query was anchored on ``now`` with a fixed look-back, which
    silently assumes the alert is recent. It is not always: a live UC3 run queried
    2026-09-15 to 2026-09-18 for an incident whose observations are all
    2026-05-22, a gap of 119 days and zero overlap. Every "corroborating" row it
    returned was real telemetry about a different period, and the report's
    severity, confidence and prioritisation were all raised on the strength of it.

    Anchors on the span of the alert's own observed-data (falling back to its
    timestamp), padded by DOA_SIEM_WINDOW_MARGIN_HOURS on each side so activity
    either side of the observation is still captured.

    Returns None when the alert carries no usable time, leaving the caller on the
    previous now-relative behaviour.
    """
    times: List[datetime] = []

    def _parse(value: Any) -> Optional[datetime]:
        if not value:
            return None
        text = str(value).strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

    for bundle_key in ("opencti_bundle", "gnn_bundle"):
        bundle = alert.get(bundle_key)
        if not isinstance(bundle, dict):
            continue
        for obj in (bundle.get("objects") or []):
            if not isinstance(obj, dict) or obj.get("type") != "observed-data":
                continue
            for field in ("first_observed", "last_observed"):
                parsed = _parse(obj.get(field))
                if parsed:
                    times.append(parsed)

    if not times:
        parsed = _parse(alert.get("timestamp"))
        if parsed:
            times.append(parsed)

    if not times:
        return None

    margin = _siem_window_margin(alert)
    try:
        start = min(times) - margin
        end = max(times) + margin
    except OverflowError:
        # A placeholder time (year 1 or 9999) cannot be padded; use the
        # now-relative window, as for an alert without a usable time.
        return None
    # Never query the future: the Collector has nothing there and some backends
    # reject it.
    now = datetime.now(timezone.utc)
    if end > now:
        end = now
    if start >= end:
        return None
    return (
        start.isoformat().replace("+00:00", "Z"),
        end.isoformat().replace("+00:00", "Z"),
    )


def _siem_window_margin(alert: Dict[str, Any]) -> timedelta:
    """Padding on each side of the alert's observed span: the UC3 minutes margin
    for a SIEM-triggered alert when it is set, otherwise the hours margin."""
    if DOA_SIEM_WINDOW_MARGIN_MINUTES_UC3 > 0 and _alert_source_is_siem(alert):
        return timedelta(minutes=DOA_SIEM_WINDOW_MARGIN_MINUTES_UC3)
    return timedelta(hours=max(0, DOA_SIEM_WINDOW_MARGIN_HOURS))


def _resolve_siem_recent_window(alert: Dict[str, Any]) -> Tuple[str, str]:
    """The window the recent-events query should cover.

    Prefers the alert's own timeframe so the query can actually contain the
    incident; falls back to the now-relative look-back. Used by BOTH the prefetch
    and the synchronous path so the two are provably the same query.
    """
    if DOA_SIEM_WINDOW_FROM_ALERT:
        anchored = _resolve_alert_time_window(alert)
        if anchored:
            _margin_min = int(_siem_window_margin(alert).total_seconds() // 60)
            logger.info(
                "SIEM window anchored on the alert's own observations: %s -> %s "
                "(+/-%s margin), instead of the last %dh",
                anchored[0], anchored[1],
                f"{_margin_min // 60}h" if _margin_min % 60 == 0 else f"{_margin_min}min",
                DOA_SIEM_RECENT_WINDOW_HOURS,
            )
            return anchored
        logger.info(
            "SIEM window: alert carries no usable observation time; "
            "falling back to the last %dh", DOA_SIEM_RECENT_WINDOW_HOURS,
        )
    return iso_window(hours=DOA_SIEM_RECENT_WINDOW_HOURS)


def _fetch_siem_recent(
    alert_ip: str,
    index_pattern: str,
    siem_start: str,
    siem_end: str,
    limit: int,
) -> Dict[str, Any]:
    """Run the Step 2.5 recent-events query and return its raw result.

    Pure network work: takes no ``state`` and no ``alert``, only immutable
    scalars, so a worker thread running this ahead of the documented stage has
    nothing it could mutate and needs no defensive copy. Every state write stays
    in the Step 2.5 block, which the caller runs on the main thread.

    Used both by the DOA_PREFETCH_SIEM_RECENT worker and by the synchronous
    fallback, so the two paths cannot drift apart.
    """
    return query_by_ip(
        alert_ip,
        start=siem_start,
        end=siem_end,
        index_pattern=index_pattern,
        limit=limit,
    )


def _merge_siem_recent_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    merged: Dict[str, Any] = {"records": [], "sources": []}
    for result in results:
        if not isinstance(result, dict):
            continue
        source_name = result.get("source")
        if isinstance(source_name, str) and source_name:
            merged["sources"].append(source_name)
        records = result.get("records")
        if isinstance(records, list):
            merged["records"] = _merge_unique_values(merged["records"], records)
        for key, value in result.items():
            if key in {"records", "source"}:
                continue
            if key not in merged:
                merged[key] = value
    return merged


def _merge_stix_bundles(primary: Optional[Dict[str, Any]], secondary: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not primary:
        return secondary
    if not secondary:
        return primary

    if primary.get("type") != "bundle" or secondary.get("type") != "bundle":
        return primary

    merged_objects = _merge_unique_values(primary.get("objects", []), secondary.get("objects", []))
    return {
        "type": "bundle",
        "id": primary.get("id") or secondary.get("id") or f"bundle--{uuid.uuid4()}",
        "objects": merged_objects,
    }


def _filter_bundle_objects_by_type(bundle: Optional[Dict[str, Any]], allowed_types: set[str]) -> Optional[Dict[str, Any]]:
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return bundle

    filtered_objects = [
        obj for obj in (bundle.get("objects") or [])
        if isinstance(obj, dict) and obj.get("type") in allowed_types
    ]
    return {
        "type": "bundle",
        "id": bundle.get("id") or f"bundle--{uuid.uuid4()}",
        "objects": filtered_objects,
    }


def _extract_cves_from_vulnerability_records(vulnerability_records: List[Dict[str, Any]]) -> List[str]:
    cves: List[str] = []
    for record in vulnerability_records or []:
        if not isinstance(record, dict):
            continue
        cve_id = record.get("cve_id")
        if isinstance(cve_id, str) and cve_id and cve_id not in cves:
            cves.append(cve_id)
    return cves


def _bundle_object_refs(bundle: Optional[Dict[str, Any]]) -> List[str]:
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        return []

    preferred_refs: List[str] = []
    for obj in bundle.get("objects", []) or []:
        if not isinstance(obj, dict) or obj.get("type") != "report":
            continue
        for ref in obj.get("object_refs", []) or []:
            if isinstance(ref, str) and ref not in preferred_refs:
                preferred_refs.append(ref)

    if preferred_refs:
        return preferred_refs

    fallback_refs: List[str] = []
    for obj in bundle.get("objects", []) or []:
        if not isinstance(obj, dict):
            continue
        obj_id = obj.get("id")
        if not isinstance(obj_id, str) or obj.get("type") in {"identity", "report"}:
            continue
        if obj_id not in fallback_refs:
            fallback_refs.append(obj_id)
    return fallback_refs


def _has_usable_opencti_data(result: Dict[str, Any]) -> bool:
    if not isinstance(result, dict) or result.get("error"):
        return False

    cti_context = result.get("cti_context") if isinstance(result.get("cti_context"), dict) else {}
    if not cti_context:
        return False

    for source_data in cti_context.values():
        if not isinstance(source_data, dict):
            continue
        details = source_data.get("details") if isinstance(source_data.get("details"), dict) else {}
        related = source_data.get("related_indicators") if isinstance(source_data.get("related_indicators"), dict) else {}
        details_has_data = bool(details.get("data")) and not details.get("error")
        related_has_data = bool(related.get("data")) and not related.get("error")
        if details_has_data or related_has_data:
            return True

    return False


def _query_opencti_for_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    result = enrich_alert_with_cti(alert)
    if _has_usable_opencti_data(result):
        return result

    cti_context = result.get("cti_context") if isinstance(result, dict) else {}
    return {
        "error": "OpenCTI query returned no usable CTI",
        "message": "OpenCTI responded without indicator details or related CTI for this alert",
        "cti_context": cti_context if isinstance(cti_context, dict) else {},
    }


def _normalize_severity_label(value: Any) -> str:
    normalized = str(value or "").strip().lower()
    return normalized if normalized in {"critical", "high", "medium", "low"} else "unknown"


def _severity_rank(value: Any) -> int:
    return {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(_normalize_severity_label(value), 0)


def _normalize_cve_id(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    match = SIGMA_CVE_RE.search(value)
    if not match:
        return None
    return match.group(0).upper()


def _resolve_alert_asset_ip(alert: Dict[str, Any]) -> Optional[str]:
    candidates: List[Any] = [
        alert.get("asset_ip"),
        alert.get("ip"),
        alert.get("src_ip"),
        alert.get("source_ip"),
        alert.get("destination_ip"),
        alert.get("dst_ip"),
    ]

    asset = alert.get("asset")
    if isinstance(asset, dict):
        candidates.extend([asset.get("ip"), asset.get("address")])

    merged = ((alert.get("static_stix_enrichment") or {}).get("merged") or {})
    if isinstance(merged, dict):
        candidates.extend(merged.get("ips", []))

    for candidate in candidates:
        if not isinstance(candidate, str) or not candidate.strip():
            continue
        try:
            return str(ipaddress.ip_address(candidate.strip()))
        except ValueError:
            continue
    return None


def _extract_alert_cves(alert: Dict[str, Any]) -> List[str]:
    cves: List[str] = []
    merged = ((alert.get("static_stix_enrichment") or {}).get("merged") or {})
    if isinstance(merged, dict):
        cves.extend(merged.get("cves", []))

    for key in ["cve", "cve_id", "vulnerability_id", "related_cves", "cves", "vulnerabilities"]:
        value = alert.get(key)
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for field in ["cve", "cve_id", "id", "name"]:
                        normalized = _normalize_cve_id(item.get(field))
                        if normalized:
                            cves.append(normalized)
                else:
                    normalized = _normalize_cve_id(str(item))
                    if normalized:
                        cves.append(normalized)
        elif isinstance(value, dict):
            for field in ["cve", "cve_id", "id", "name"]:
                normalized = _normalize_cve_id(value.get(field))
                if normalized:
                    cves.append(normalized)
        else:
            normalized = _normalize_cve_id(value)
            if normalized:
                cves.append(normalized)

    return _merge_unique_values([], [cve for cve in cves if cve])


def _build_seed_vulnerability_records(alert: Dict[str, Any]) -> List[Dict[str, Any]]:
    asset_ip = _resolve_alert_asset_ip(alert)
    cves = _extract_alert_cves(alert)
    if not cves:
        return []

    alert_timestamp = str(alert.get("timestamp") or datetime.now().isoformat())
    severity = _normalize_severity_label(alert.get("severity"))
    source_map: Dict[str, List[str]] = {}
    enrichment_sources = ((alert.get("static_stix_enrichment") or {}).get("sources") or {})
    if isinstance(enrichment_sources, dict):
        for source_name, source_data in enrichment_sources.items():
            source_iocs = (source_data or {}).get("iocs") if isinstance(source_data, dict) else {}
            source_cves = source_iocs.get("cves", []) if isinstance(source_iocs, dict) else []
            for cve in source_cves:
                normalized = _normalize_cve_id(cve)
                if normalized:
                    source_map.setdefault(normalized, []).append(str(source_name))

    records: List[Dict[str, Any]] = []
    for cve_id in cves:
        sources = _merge_unique_values(source_map.get(cve_id, []), ["alert"])
        primary_source = next((source for source in sources if source != "alert"), sources[0])
        records.append(
            {
                "record_id": f"{asset_ip or 'unknown'}::{cve_id}",
                "cve_id": cve_id,
                "asset_ip": asset_ip,
                "source": primary_source,
                "sources": sources,
                "severity": severity,
                "severity_metadata": {
                    "alert_severity": severity,
                },
                "timestamps": {
                    "first_seen": alert_timestamp,
                    "last_seen": alert_timestamp,
                    "collected_at": alert_timestamp,
                },
                "evidence": {
                    "alert": {
                        "alert_id": alert.get("id"),
                        "alert_source": alert.get("source"),
                        "alert_type": alert.get("type"),
                    }
                },
            }
        )

    return records


def _merge_timestamp_fields(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(existing or {})
    for key, value in (incoming or {}).items():
        if value in (None, "", []):
            continue
        if key == "last_seen":
            merged[key] = value
        elif key not in merged or merged.get(key) in (None, "", []):
            merged[key] = value
    return merged


def _merge_evidence_fields(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(existing or {})
    for key, value in (incoming or {}).items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = {**merged[key], **value}
        else:
            merged[key] = value
    return merged


def _merge_vulnerability_record(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(existing)
    merged["cve_id"] = incoming.get("cve_id") or existing.get("cve_id")
    merged["asset_ip"] = existing.get("asset_ip") or incoming.get("asset_ip")
    merged["record_id"] = f"{merged.get('asset_ip') or 'unknown'}::{merged.get('cve_id') or 'unknown'}"
    merged["sources"] = _merge_unique_values(existing.get("sources", []), incoming.get("sources", []))
    merged["source"] = next((source for source in merged["sources"] if source), incoming.get("source") or existing.get("source") or "unknown")

    existing_severity = _normalize_severity_label(existing.get("severity"))
    incoming_severity = _normalize_severity_label(incoming.get("severity"))
    merged["severity"] = incoming_severity if _severity_rank(incoming_severity) >= _severity_rank(existing_severity) else existing_severity

    severity_metadata = {
        **(existing.get("severity_metadata") if isinstance(existing.get("severity_metadata"), dict) else {}),
        **(incoming.get("severity_metadata") if isinstance(incoming.get("severity_metadata"), dict) else {}),
    }
    severity_metadata["labels"] = _merge_unique_values(
        (existing.get("severity_metadata") or {}).get("labels", []) if isinstance(existing.get("severity_metadata"), dict) else [],
        (incoming.get("severity_metadata") or {}).get("labels", []) if isinstance(incoming.get("severity_metadata"), dict) else [],
    )
    merged["severity_metadata"] = severity_metadata
    merged["timestamps"] = _merge_timestamp_fields(
        existing.get("timestamps") if isinstance(existing.get("timestamps"), dict) else {},
        incoming.get("timestamps") if isinstance(incoming.get("timestamps"), dict) else {},
    )
    merged["evidence"] = _merge_evidence_fields(
        existing.get("evidence") if isinstance(existing.get("evidence"), dict) else {},
        incoming.get("evidence") if isinstance(incoming.get("evidence"), dict) else {},
    )
    return merged


def _upsert_vulnerability_records(state: Dict[str, Any], records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    existing_records = state.get("vulnerability_records", []) if isinstance(state.get("vulnerability_records"), list) else []
    indexed: Dict[str, Dict[str, Any]] = {}

    for record in existing_records:
        if not isinstance(record, dict):
            continue
        key = str(record.get("record_id") or f"{record.get('asset_ip') or 'unknown'}::{record.get('cve_id') or 'unknown'}")
        indexed[key] = record

    for record in records or []:
        if not isinstance(record, dict):
            continue
        cve_id = _normalize_cve_id(record.get("cve_id"))
        if not cve_id:
            continue
        asset_ip = record.get("asset_ip")
        key = f"{asset_ip or 'unknown'}::{cve_id}"
        incoming = dict(record)
        incoming["cve_id"] = cve_id
        incoming["record_id"] = key
        if key in indexed:
            indexed[key] = _merge_vulnerability_record(indexed[key], incoming)
        else:
            indexed[key] = incoming

    ordered = sorted(indexed.values(), key=lambda item: (str(item.get("asset_ip") or ""), str(item.get("cve_id") or "")))
    state["vulnerability_records"] = ordered
    return ordered


def _summarize_siem_cve_hit(hit: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(hit, dict):
        return {"status": "unknown", "sample_count": 0}

    data = hit.get("data") if isinstance(hit.get("data"), dict) else {}
    meta = hit.get("meta") if isinstance(hit.get("meta"), dict) else {}
    sample_records: List[Any] = []
    for key in ["records", "events", "hits", "data"]:
        value = data.get(key)
        if isinstance(value, list):
            sample_records = value[:3]
            break

    returned_events = data.get("number_of_events_returned")
    if returned_events is None and sample_records:
        returned_events = len(sample_records)

    if hit.get("skipped"):
        status = "skipped"
    elif meta.get("status") == 200 and not data.get("error_http"):
        status = "success"
    else:
        status = "warning"

    return {
        "status": status,
        "query": hit.get("query"),
        "index_pattern": hit.get("index_pattern"),
        "reason": hit.get("reason"),
        "http_status": meta.get("status"),
        "returned_events": returned_events or 0,
        "total_events": data.get("total_number_of_events"),
        "sample_count": len(sample_records),
        "sample_records": sample_records,
    }


def _attach_siem_cve_evidence(state: Dict[str, Any]) -> List[Dict[str, Any]]:
    cve_hits = (((state.get("siem_entity_hits") or {}).get("hits") or {}).get("cves") or {})
    if not isinstance(cve_hits, dict):
        return state.get("vulnerability_records", []) or []

    updated_records: List[Dict[str, Any]] = []
    for record in state.get("vulnerability_records", []) or []:
        if not isinstance(record, dict):
            continue
        cve_id = record.get("cve_id")
        hit = cve_hits.get(cve_id)
        if not isinstance(hit, dict):
            updated_records.append(record)
            continue
        incoming = {
            "cve_id": cve_id,
            "asset_ip": record.get("asset_ip"),
            "source": record.get("source"),
            "sources": ["siem"],
            "severity": record.get("severity"),
            "severity_metadata": {},
            "timestamps": {"last_seen": datetime.now().isoformat()},
            "evidence": {"siem": _summarize_siem_cve_hit(hit)},
        }
        updated_records.append(_merge_vulnerability_record(record, incoming))

    state["vulnerability_records"] = updated_records
    return updated_records


def _summarize_vulnerability_records(records: List[Dict[str, Any]]) -> Dict[str, Any]:
    summary = {
        "total_records": 0,
        "unique_cves": 0,
        "assets": [],
        "asset_count": 0,
        "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0},
        "with_siem_evidence": 0,
        "cves": [],
    }

    if not isinstance(records, list):
        return summary

    assets: List[str] = []
    cves: List[str] = []
    with_siem = 0
    for record in records:
        if not isinstance(record, dict):
            continue
        summary["total_records"] += 1
        severity = _normalize_severity_label(record.get("severity"))
        summary["by_severity"][severity] = summary["by_severity"].get(severity, 0) + 1
        cve_id = record.get("cve_id")
        if cve_id:
            cves.append(str(cve_id))
        asset_ip = record.get("asset_ip")
        if asset_ip:
            assets.append(str(asset_ip))
        siem_evidence = (record.get("evidence") or {}).get("siem") if isinstance(record.get("evidence"), dict) else None
        # Count only CVEs for which the SIEM query returned actual results (not skipped/attempted)
        if isinstance(siem_evidence, dict) and siem_evidence.get("status") == "success":
            with_siem += 1

    summary["cves"] = sorted(set(cves))
    summary["unique_cves"] = len(summary["cves"])
    summary["assets"] = sorted(set(assets))
    summary["asset_count"] = len(summary["assets"])
    summary["with_siem_evidence"] = with_siem
    return summary


def _latest_decision(decision_points: List[Dict[str, Any]], stage: str) -> Dict[str, Any]:
    for decision in reversed(decision_points or []):
        if decision.get("stage") == stage:
            return decision
    return {}


def _status_from_decision(decision: Dict[str, Any], success_prefixes: List[str]) -> str:
    text = str(decision.get("decision") or "")
    if not text:
        return "not_run"
    if text.startswith("Skipped"):
        return "skipped"
    if any(text.startswith(prefix) for prefix in success_prefixes):
        return "success"
    return "warning"


def _correlation_engine_status(gnn_decision: Dict[str, Any]) -> str:
    """'success' only when the engine returned a bundle: a wait that timed out
    also records 'Correlation-engine call completed'."""
    status = _status_from_decision(gnn_decision, ["Correlation-engine call completed"])
    if status == "success" and not gnn_decision.get("bundle_object_count"):
        return "warning"
    return status


def _build_workflow_summary(state: Dict[str, Any]) -> Dict[str, Any]:
    decision_points = state.get("decision_points", []) or []
    errors = state.get("errors", []) or []
    stix_object = state.get("stix_object") if isinstance(state.get("stix_object"), dict) else {}
    siem_sigma_query = state.get("siem_sigma_query") if isinstance(state.get("siem_sigma_query"), dict) else {}
    sigma_translation = siem_sigma_query.get("translation") if isinstance(siem_sigma_query.get("translation"), dict) else {}
    opencti_publish = state.get("opencti_publish_result") if isinstance(state.get("opencti_publish_result"), dict) else {}
    pre_gnn_opencti_publish = state.get("pre_gnn_opencti_publish_results") if isinstance(state.get("pre_gnn_opencti_publish_results"), dict) else {}
    rabbitmq_publish = state.get("rabbitmq_publish_result") if isinstance(state.get("rabbitmq_publish_result"), dict) else {}
    rabbitmq_fa_publish = state.get("rabbitmq_fa_publish_result") if isinstance(state.get("rabbitmq_fa_publish_result"), dict) else {}
    remediation_publish = state.get("remediation_publish_result") if isinstance(state.get("remediation_publish_result"), dict) else {}

    siem_sigma_error = siem_sigma_query.get("query_error") or sigma_translation.get("error")
    siem_sigma_status = "not_run"
    if siem_sigma_query:
        if siem_sigma_error:
            siem_sigma_status = "warning"
        elif sigma_translation.get("translated_query") or "data" in siem_sigma_query:
            siem_sigma_status = "success"
        else:
            siem_sigma_status = "skipped"

    siem_recent_decision = _latest_decision(decision_points, "query_siem")
    siem_entity_decision = _latest_decision(decision_points, "query_siem_entities")
    opencti_read_decision = _latest_decision(decision_points, "query_opencti")
    vat_decision = _latest_decision(decision_points, "query_vat")
    gnn_decision = _latest_decision(decision_points, "correlation_engine")
    publish_opencti_decision = _latest_decision(decision_points, "publish_opencti")
    pre_gnn_publish_decision = _latest_decision(decision_points, "publish_opencti_pre_gnn")
    publish_stix_decision = _latest_decision(decision_points, "publish_stix")
    publish_stix_fa_decision = _latest_decision(decision_points, "publish_stix_fa")
    publish_remediation_decision = _latest_decision(decision_points, "publish_remediation")
    vulnerability_summary = _summarize_vulnerability_records(state.get("vulnerability_records", []) or [])

    return {
        "warning_count": len(errors),
        "error_count": len(errors),
        "decision_point_count": len(decision_points),
        "stix_object_count": len(stix_object.get("objects", []) or []),
        "vulnerabilities": vulnerability_summary,
        "sources": {
            "opencti_read": {
                "status": _status_from_decision(opencti_read_decision, ["Retrieved data from OpenCTI"]),
                "decision": opencti_read_decision.get("decision"),
                "error": opencti_read_decision.get("error"),
            },
            "vat": {
                "status": _status_from_decision(vat_decision, ["Retrieved latest VAT STIX bundle"]),
                "decision": vat_decision.get("decision"),
                "error": vat_decision.get("error"),
            },
            "siem_sigma": {
                "status": siem_sigma_status,
                "translated": bool(sigma_translation.get("translated_query")),
                "executed": "data" in siem_sigma_query,
                "error": siem_sigma_error,
            },
            "siem_recent": {
                "status": _status_from_decision(siem_recent_decision, ["Retrieved recent events from SIEM"]),
                "decision": siem_recent_decision.get("decision"),
                "error": siem_recent_decision.get("error"),
            },
            "siem_entity": {
                "status": _status_from_decision(siem_entity_decision, ["Executed multi-entity lookups"]),
                "decision": siem_entity_decision.get("decision"),
                "counts": siem_entity_decision.get("counts"),
                "error": siem_entity_decision.get("error"),
            },
            "correlation_engine": {
                "status": _correlation_engine_status(gnn_decision),
                "decision": gnn_decision.get("decision"),
                "error": gnn_decision.get("error"),
                "passes": sorted((state.get("correlation_runs") or {}).keys()),
            },
            "opencti_publish": {
                "status": (
                    "success"
                    if opencti_publish.get("success")
                    else _status_from_decision(publish_opencti_decision, ["Published STIX output to OpenCTI"])
                ),
                "decision": publish_opencti_decision.get("decision"),
                "mutation": opencti_publish.get("mutation"),
                "error": opencti_publish.get("error"),
            },
            "opencti_publish_pre_gnn": {
                "status": (
                    "success"
                    if any(isinstance(result, dict) and result.get("success") for result in pre_gnn_opencti_publish.values())
                    else _status_from_decision(pre_gnn_publish_decision, ["Published pre-GNN STIX bundle to OpenCTI"])
                ),
                "decision": pre_gnn_publish_decision.get("decision"),
                "passes": sorted(pre_gnn_opencti_publish.keys()),
                "errors": {
                    key: value.get("error")
                    for key, value in pre_gnn_opencti_publish.items()
                    if isinstance(value, dict) and value.get("error")
                },
            },
            "rabbitmq_publish": {
                "status": (
                    "success"
                    if rabbitmq_publish.get("success")
                    else _status_from_decision(publish_stix_decision, ["Published RM-projected STIX output to RabbitMQ", "Published STIX output to RabbitMQ"])
                ),
                "decision": publish_stix_decision.get("decision"),
                "queue": rabbitmq_publish.get("queue") or publish_stix_decision.get("queue"),
                "object_count": rabbitmq_publish.get("object_count"),
                "projection": rabbitmq_publish.get("projection"),
                "error": rabbitmq_publish.get("error") or publish_stix_decision.get("error"),
            },
            "rabbitmq_publish_rm": {
                "status": (
                    "success"
                    if rabbitmq_publish.get("success")
                    else _status_from_decision(publish_stix_decision, ["Published RM-projected STIX output to RabbitMQ", "Published STIX output to RabbitMQ"])
                ),
                "queue": rabbitmq_publish.get("queue") or publish_stix_decision.get("queue"),
                "object_count": rabbitmq_publish.get("object_count"),
                "projection": rabbitmq_publish.get("projection"),
                "error": rabbitmq_publish.get("error") or publish_stix_decision.get("error"),
            },
            "rabbitmq_publish_fa": {
                "status": (
                    "success"
                    if rabbitmq_fa_publish.get("success")
                    else _status_from_decision(publish_stix_fa_decision, ["Published FA-projected STIX output to RabbitMQ queue"])
                ),
                "queue": rabbitmq_fa_publish.get("queue") or publish_stix_fa_decision.get("queue"),
                "object_count": rabbitmq_fa_publish.get("object_count"),
                "projection": rabbitmq_fa_publish.get("projection"),
                "error": rabbitmq_fa_publish.get("error") or publish_stix_fa_decision.get("error"),
            },
            "remediation_manager": {
                "status": (
                    "success"
                    if remediation_publish.get("success")
                    else _status_from_decision(publish_remediation_decision, ["Delivered enriched incident report to external remediation manager"])
                ),
                "decision": publish_remediation_decision.get("decision"),
                "endpoint": remediation_publish.get("endpoint"),
                "http_status": remediation_publish.get("http_status"),
                "error": remediation_publish.get("error"),
            },
        },
    }


def _build_remediation_payload(task_id: str, state: Dict[str, Any]) -> Dict[str, Any]:
    analysis_result = state.get("analysis_result") if isinstance(state.get("analysis_result"), dict) else {}
    assessment = analysis_result.get("assessment") if isinstance(analysis_result.get("assessment"), dict) else {}
    workflow_summary = _build_workflow_summary(state)
    vulnerability_records = state.get("vulnerability_records", []) if isinstance(state.get("vulnerability_records"), list) else []

    recommended_actions = assessment.get("recommended_actions", []) if isinstance(assessment.get("recommended_actions"), list) else []
    remediation_payload = {
        "task_id": task_id,
        "alert": state.get("alert", {}),
        "assessment": assessment,
        "recommended_actions": recommended_actions,
        "vulnerability_records": vulnerability_records,
        "vulnerability_summary": workflow_summary.get("vulnerabilities", {}),
        "stix_bundle": state.get("stix_object", {}),
        "workflow_summary": workflow_summary,
        "decision_points": state.get("decision_points", []),
        "errors": state.get("errors", []),
        "created_at": datetime.now().isoformat(),
    }
    return remediation_payload


def _build_correlation_input(state: Dict[str, Any], alert: Dict[str, Any], *, include_gnn_bundle: bool = False) -> Dict[str, Any]:
    correlation_runs = state.get("correlation_runs") or {}
    preferred_bundle = (correlation_runs.get("post_vat") or {}).get("pre_correlation_bundle") or (
        (correlation_runs.get("initial") or {}).get("pre_correlation_bundle")
    )
    progress = state.get("progress") or {}
    return {
        "opencti_bundle": state.get("opencti_bundle"),
        "gnn_bundle": state.get("gnn_bundle") if include_gnn_bundle else None,
        "preferred_object_ids": _bundle_object_refs(preferred_bundle) if include_gnn_bundle else [],
        # Final build only: what DOA itself put into this run's pre-GNN bundle(s), so the
        # GNN's echo of it is not taken for a GNN prediction (DOA_GNN_DROP_PRE_GNN_ECHO).
        **({"x_doa_pre_gnn_derived": pre_gnn_derived_markers(
            [(correlation_runs.get(name) or {}).get("pre_correlation_bundle") for name in ("initial", "post_vat")],
            {str(o.get("id")) for o in ((alert.get("opencti_bundle") or {}).get("objects") or [])
             if isinstance(o, dict) and o.get("id")},
        )} if include_gnn_bundle else {}),
        "vulnerability_records": state.get("vulnerability_records", []) if isinstance(state.get("vulnerability_records"), list) else [],
        "vat_asset_objects": state.get("vat_asset_objects") or [],
        "siem_data": {
            "recent_events": state.get("siem_recent", {}),
            "entity_hits": state.get("siem_entity_hits", {}),
            "sigma_query": state.get("siem_sigma_query", {}),
            "pid_correlation": state.get("siem_pid_correlation", {}),
            "temporal_windows": state.get("siem_temporal_windows", {}),
            "fanout": state.get("siem_fanout", {}),
            # A measured absence is evidence. Without it the bundle's CVEs read as
            # merely unevidenced, and the RM cannot tell "we did not look" from
            # "we looked and there is nothing on this asset".
            "no_telemetry": state.get("siem_no_telemetry", {}),
        },
        "alert": alert,
        "analysis_result": state.get("analysis_result"),
        "author_identity": state.get("author_identity"),
        "llm_narrative": state.get("llm_narrative"),
        # Per-RUN salt for the minted report id (DOA_REPORT_FRESH_PER_RUN): SIEM alerts
        # and reports from OpenCTI (UC2-SC1, UC3-SC3). See the flag comment for why this
        # is what makes GNN trigger. Constant across the pre-GNN and final builds of one
        # run, so the final still upserts the pre-GNN report rather than creating a
        # second one. An OpenCTI run's task_id is the same on every run of one report
        # (OpenCTI sends the report again when it is updated), so the run's start time
        # is added to it.
        "report_id_salt": (
            progress.get("task_id")
            if DOA_REPORT_FRESH_PER_RUN and _alert_source_is_siem(alert)
            else f"{progress.get('task_id')}@{progress['started_at']}"
            if DOA_REPORT_FRESH_PER_RUN and progress.get("started_at") and alert.get("type") == "opencti_playbook"
            else None
        ),
    }


def _gnn_transport() -> str:
    """Return the current GNN transport mode."""
    return _GNN_TRANSPORT


def _publish_pre_gnn_bundle_to_opencti(
    state: Dict[str, Any],
    bundle: Dict[str, Any],
    *,
    pass_name: str,
) -> None:
    phase_label = "initial" if pass_name == "initial" else "post_vat"
    results = state.setdefault("pre_gnn_opencti_publish_results", {})

    # When GNN_TRANSPORT is "opencti", analyze_with_gnn already publishes the
    # pre-GNN bundle to OpenCTI.  Skip here to avoid a duplicate push.
    if _GNN_TRANSPORT == "opencti":
        state["decision_points"].append(
            {
                "stage": "publish_opencti_pre_gnn",
                "pass": phase_label,
                "decision": "Skipped standalone pre-GNN OpenCTI publish",
                "reason": "GNN_TRANSPORT=opencti — bundle is published to OpenCTI as part of the GNN correlation flow",
            }
        )
        return

    if not DOA_PUBLISH_PRE_GNN_TO_OPENCTI:
        state["decision_points"].append(
            {
                "stage": "publish_opencti_pre_gnn",
                "pass": phase_label,
                "decision": "Skipped pre-GNN OpenCTI publish",
                "reason": "DOA_PUBLISH_PRE_GNN_TO_OPENCTI is disabled",
            }
        )
        return

    publish_result = publish_stix_bundle_to_opencti(bundle)
    results[phase_label] = publish_result
    if not publish_result.get("success"):
        publish_error = publish_result.get("error") or publish_result.get("message") or "unknown error"
        logger.warning("Failed to publish pre-GNN STIX bundle to OpenCTI (%s): %s", phase_label, publish_error)
        state["errors"].append(f"OpenCTI pre-GNN publish error ({phase_label}): {publish_error}")

    state["decision_points"].append(
        {
            "stage": "publish_opencti_pre_gnn",
            "pass": phase_label,
            "decision": "Published pre-GNN STIX bundle to OpenCTI" if publish_result.get("success") else "Failed to publish pre-GNN STIX bundle to OpenCTI",
            "endpoint": publish_result.get("endpoint"),
            "mutation": publish_result.get("mutation"),
            "error": publish_result.get("error"),
        }
    )


def _parse_cpe_vendor_product(cpe: Any) -> tuple:
    """Extract (vendor, product) from a CPE 2.2 (cpe:/a:v:p:ver) or 2.3
    (cpe:2.3:a:v:p:ver:...) URI. Returns (None, None) when unparseable."""
    s = str(cpe or "").strip()
    if not s.lower().startswith("cpe:"):
        return None, None
    body = s[4:]
    if body.startswith("2.3:"):
        parts = body.split(":")  # ['2.3','a','vendor','product','version',...]
        if len(parts) >= 4 and parts[2] and parts[3]:
            return parts[2], parts[3]
    else:
        parts = body.lstrip("/").split(":")  # ['a','vendor','product','version']
        if len(parts) >= 3 and parts[1] and parts[2]:
            return parts[1], parts[2]
    return None, None


def _attach_vat_asset_software(vat_result: Dict[str, Any], vat_asset_objects: List[Dict[str, Any]]) -> None:
    """Attach each asset's real software inventory onto its x-asset object.

    Reads VAT ``software`` SDOs (name/version/cpe) and the ``related-to
    software→x-asset`` relationships, then stamps ``x_doa_software`` (capped) and
    ``x_doa_product_families`` (vendor/product derived from CPEs) onto the
    matching x-asset. When no relationship links them and there is a single
    asset, all software is attributed to that asset. Mutates ``vat_asset_objects``
    in place. Real VAT data only.
    """
    objects = vat_result.get("objects") or []
    software_by_id: Dict[str, Dict[str, Any]] = {}
    for o in objects:
        if isinstance(o, dict) and o.get("type") == "software" and o.get("id"):
            software_by_id[str(o["id"])] = o
    if not software_by_id:
        return
    # Map x-asset id -> [software id] via related-to relationships.
    asset_to_software: Dict[str, List[str]] = {}
    for o in objects:
        if not isinstance(o, dict) or o.get("type") != "relationship":
            continue
        src = str(o.get("source_ref") or "")
        tgt = str(o.get("target_ref") or "")
        if src.startswith("software--") and tgt.startswith("x-asset--"):
            asset_to_software.setdefault(tgt, []).append(src)
        elif tgt.startswith("software--") and src.startswith("x-asset--"):
            asset_to_software.setdefault(src, []).append(tgt)

    _SW_CAP = 50
    _PF_CAP = 20
    single_asset = vat_asset_objects[0] if len(vat_asset_objects) == 1 else None

    for asset in vat_asset_objects:
        if not isinstance(asset, dict):
            continue
        sw_ids = asset_to_software.get(str(asset.get("id") or ""))
        if not sw_ids and single_asset is asset:
            sw_ids = list(software_by_id.keys())  # one asset → attribute all software
        if not sw_ids:
            continue
        inventory: List[Dict[str, Any]] = []
        families: List[str] = []
        seen_sw: set = set()
        seen_fam: set = set()
        for sid in sw_ids:
            sw = software_by_id.get(sid)
            if not isinstance(sw, dict):
                continue
            name = str(sw.get("name") or "").strip()
            version = str(sw.get("version") or "").strip()
            cpe = str(sw.get("cpe") or "").strip()
            _key = (name.lower(), version, cpe)
            if _key in seen_sw:
                continue
            seen_sw.add(_key)
            entry: Dict[str, Any] = {}
            if name:
                entry["name"] = name
            if version:
                entry["version"] = version
            if cpe:
                entry["cpe"] = cpe
            if entry and len(inventory) < _SW_CAP:
                inventory.append(entry)
            vendor, product = _parse_cpe_vendor_product(cpe)
            if vendor and product:
                fam = f"{vendor}/{product}"
                if fam not in seen_fam and len(families) < _PF_CAP:
                    seen_fam.add(fam)
                    families.append(fam)
        if inventory:
            asset["x_doa_software"] = inventory
        if families:
            asset["x_doa_product_families"] = sorted(families)


def _attach_vat_vuln_metrics(vat_result: Dict[str, Any]) -> int:
    """Copy VAT's real per-CVE risk metrics from ``extensions.x-metrics`` onto
    custom ``x_doa_*`` props on each vulnerability SDO. VAT's ``extensions`` block
    is stripped from the final bundle, so the exploitability / impact / risk
    scores would otherwise be lost. Only positive numeric values are stamped (the
    scanner emits 0 for "not computed"). Returns the count of vulns enriched."""
    if not isinstance(vat_result, dict):
        return 0
    _metric_map = {
        "exploitability": "x_doa_exploitability",
        "impact-score": "x_doa_impact_score",
        "risk-score": "x_doa_risk_score",
    }
    enriched = 0
    for obj in vat_result.get("objects", []) or []:
        if not isinstance(obj, dict) or obj.get("type") != "vulnerability":
            continue
        x_metrics = (obj.get("extensions") or {}).get("x-metrics") if isinstance(obj.get("extensions"), dict) else None
        if not isinstance(x_metrics, dict):
            continue
        touched = False
        for src_key, dst_key in _metric_map.items():
            raw = x_metrics.get(src_key)
            if isinstance(raw, bool):
                continue
            if isinstance(raw, (int, float)) and raw > 0:
                obj[dst_key] = float(raw)
                touched = True
        if touched:
            enriched += 1
    return enriched


def _apply_vat_enrichment(state: Dict[str, Any], alert: Dict[str, Any], vat_result: Dict[str, Any]) -> Dict[str, Any]:
    if isinstance(vat_result, dict) and vat_result.get("type") == "bundle":
        vat_result = enrich_vat_bundle(vat_result)
        if DOA_VAT_RICH_METRICS:
            try:
                _m = _attach_vat_vuln_metrics(vat_result)
                if _m:
                    logger.info("VAT: stamped real risk metrics (exploitability/impact/risk) on %d vulnerability SDO(s)", _m)
            except Exception as _mx:  # noqa: BLE001 — best-effort enrichment
                logger.debug("VAT metric stamping skipped: %s", _mx)
        original_object_count = len(vat_result.get("objects", []))
        vat_records = extract_vulnerability_records_from_stix_bundle(
            vat_result,
            source_name="vat",
            asset_ip=_resolve_alert_asset_ip(alert),
            extracted_at=str(alert.get("timestamp") or datetime.now().isoformat()),
        )
        # Surface VAT-derived "potential" vulnerabilities — CVEs referenced in the
        # scanned vulns' descriptions/external_references but not themselves scanned.
        # Real data from the VAT report; the helper labels them ["potential",
        # "vat-derived"]. They flow as SDOs into the final STIX (records stay
        # actual-only). Done before the type filter so the new vulnerability SDOs
        # survive it.
        if DOA_VAT_DERIVE_POTENTIAL:
            _vulns_before = sum(
                1 for o in vat_result.get("objects", [])
                if isinstance(o, dict) and o.get("type") == "vulnerability"
            )
            vat_result = derive_potential_vulnerabilities(vat_result)
            for _o in vat_result.get("objects", []):
                if isinstance(_o, dict) and _o.get("type") == "vulnerability" and "potential" in (_o.get("labels") or []):
                    _o["x_doa_vat_relevance"] = "potential"
            _vulns_after = sum(
                1 for o in vat_result.get("objects", [])
                if isinstance(o, dict) and o.get("type") == "vulnerability"
            )
            if _vulns_after > _vulns_before:
                logger.info(
                    "VAT: derived %d potential vulnerability object(s) from report references",
                    _vulns_after - _vulns_before,
                )
        vat_allowed_types = {"vulnerability", "software", "relationship", "identity"}
        if DOA_VAT_MAP_COA:
            # Let VAT's remediation CoAs + their `mitigates` rels through the type
            # filter; they are pruned to kept-vuln-linked ones just below.
            vat_allowed_types.add("course-of-action")
        # Extract x-asset objects from the raw VAT bundle BEFORE type-filtering so
        # that generate_stix_bundle can convert them into STIX infrastructure SDOs.
        vat_asset_objects = [
            o for o in vat_result.get("objects", [])
            if isinstance(o, dict) and o.get("type") == "x-asset"
        ]
        # Attach the asset's real software inventory (from VAT `software` SDOs,
        # carrying name/version/cpe, linked to the x-asset via `related-to`) onto
        # the x-asset so generate_stix_bundle can stamp it on the asset
        # infrastructure SDO. VAT strips standalone `software` SCOs from the final
        # bundle, so the infrastructure SDO is where this real data survives.
        if vat_asset_objects:
            try:
                _attach_vat_asset_software(vat_result, vat_asset_objects)
            except Exception as _sw_exc:  # noqa: BLE001 — best-effort enrichment
                logger.debug("VAT software-inventory attach skipped: %s", _sw_exc)
            state["vat_asset_objects"] = vat_asset_objects
            logger.info(
                "_apply_vat_enrichment: stored %d x-asset object(s) for infrastructure SDO synthesis",
                len(vat_asset_objects),
            )
        vat_bundle = _filter_bundle_objects_by_type(vat_result, vat_allowed_types) or {"type": "bundle", "objects": []}

        # ── VAT relevance filtering: keep only alert-related CVEs ──
        # Collect CVEs mentioned in the alert (trigger_cve, cve, sigma IOCs, etc.).
        _cve_pat = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
        alert_cves: set = set()
        for field in ("trigger_cve", "cve", "cve_id", "vulnerability_id"):
            val = alert.get(field)
            if isinstance(val, str) and _cve_pat.fullmatch(val.strip()):
                alert_cves.add(val.strip().upper())
        for item in alert.get("cves") or []:
            if isinstance(item, str) and _cve_pat.fullmatch(item.strip()):
                alert_cves.add(item.strip().upper())
        merged_cves = ((alert.get("static_stix_enrichment") or {}).get("merged") or {}).get("cves") or []
        for item in merged_cves:
            if isinstance(item, str) and _cve_pat.fullmatch(item.strip()):
                alert_cves.add(item.strip().upper())

        # Tag VAT vulnerability relevance for RM/FA. When DOA_VAT_KEEP_ASSET_VULNS
        # is on, ALL real scan findings are retained (trigger + asset-scan +
        # potential); otherwise only the trigger CVE + derived potential are kept.
        # Tagging runs regardless so downstream consumers can section the bundle.
        _kept_objs = []
        for o in vat_bundle.get("objects", []):
            if not isinstance(o, dict) or o.get("type") != "vulnerability":
                _kept_objs.append(o)
                continue
            _name = str(o.get("name") or "").upper()
            _is_potential = "potential" in (o.get("labels") or [])
            if alert_cves and _name in alert_cves:
                o["x_doa_vat_relevance"] = "trigger"
                _kept_objs.append(o)
            elif _is_potential:
                _kept_objs.append(o)  # already tagged x_doa_vat_relevance="potential"
            elif DOA_VAT_KEEP_ASSET_VULNS:
                # Real vulnerability the scan reported for the asset, beyond the
                # trigger CVE. Keep it, tagged so RM can prioritise accordingly.
                o.setdefault("x_doa_vat_relevance", "asset-scan")
                _kept_objs.append(o)
            # else (strict trigger-only mode): drop non-trigger actual vulns.
        vat_bundle["objects"] = _kept_objs

        # ── VAT remediation: keep course-of-action SDOs that mitigate a KEPT vuln ──
        # (CoA --mitigates--> vuln --targets--> asset). Capped + tagged so RM/FA get
        # per-asset remediation straight from the scan. Real VAT data only.
        if DOA_VAT_MAP_COA:
            _kept_vuln_ids = {
                str(o.get("id")) for o in _kept_objs
                if isinstance(o, dict) and o.get("type") == "vulnerability"
            }
            _coa_ids_for_kept: List[str] = []
            for _r in vat_result.get("objects", []):
                if (isinstance(_r, dict) and _r.get("type") == "relationship"
                        and _r.get("relationship_type") == "mitigates"
                        and str(_r.get("target_ref")) in _kept_vuln_ids):
                    _cid = str(_r.get("source_ref") or "")
                    if _cid and _cid not in _coa_ids_for_kept:
                        _coa_ids_for_kept.append(_cid)
            try:
                _coa_cap = int(os.getenv("DOA_VAT_COA_LIMIT", "8"))
            except (TypeError, ValueError):
                _coa_cap = 8
            _keep_coa = set(_coa_ids_for_kept[:_coa_cap])
            _kept_after_coa = []
            _coa_kept_n = 0
            for o in vat_bundle.get("objects", []):
                if isinstance(o, dict) and o.get("type") == "course-of-action":
                    if str(o.get("id")) in _keep_coa:
                        o.setdefault("x_doa_provenance", ["VAT/OpenCTI source"])
                        _lbls = list(o.get("labels") or [])
                        if "vat-remediation" not in _lbls:
                            _lbls.append("vat-remediation")
                        o["labels"] = _lbls
                        o["x_doa_vat_relevance"] = "remediation"
                        _kept_after_coa.append(o)
                        _coa_kept_n += 1
                    # else: drop unrelated VAT CoA
                else:
                    _kept_after_coa.append(o)
            vat_bundle["objects"] = _kept_after_coa
            if _coa_kept_n:
                logger.info(
                    "VAT: kept %d course-of-action remediation(s) mapped to asset vulnerabilities",
                    _coa_kept_n,
                )

        # Vulnerability records: include asset-scan when kept, else trigger-only.
        if not DOA_VAT_KEEP_ASSET_VULNS and alert_cves:
            vat_records = [r for r in vat_records if r.get("cve_id", "").upper() in alert_cves]

        # Strip relationships that reference objects excluded by the type filter
        # (e.g. mitigates → course-of-action) to avoid carrying dangling refs.
        kept_ids = {str(o.get("id")) for o in vat_bundle.get("objects", []) if isinstance(o, dict) and o.get("type") != "relationship"}
        vat_bundle["objects"] = [
            o for o in vat_bundle.get("objects", [])
            if not isinstance(o, dict) or o.get("type") != "relationship"
            or (str(o.get("source_ref", "")) in kept_ids and str(o.get("target_ref", "")) in kept_ids)
        ]
        state["vat_bundle"] = vat_bundle
        state["opencti_bundle"] = _merge_stix_bundles(state.get("opencti_bundle"), vat_bundle)

        vat_cves = _extract_cves_from_vulnerability_records(vat_records)
        existing_enrichment = alert.get("static_stix_enrichment") or {}
        merged_existing = existing_enrichment.get("merged") if isinstance(existing_enrichment, dict) else {}
        merged_existing = merged_existing if isinstance(merged_existing, dict) else {}

        enriched_alert = dict(alert)
        enriched_alert["static_stix_enrichment"] = {
            "sources": {
                **(existing_enrichment.get("sources", {}) if isinstance(existing_enrichment, dict) else {}),
                "vat": {
                    "load": {
                        "loaded": True,
                        "path": "remote:/reports/last",
                        "object_count": len(vat_bundle.get("objects", [])),
                        "source_object_count": original_object_count,
                    },
                    "iocs": {
                        "source": "vat",
                        "ips": [],
                        "domains": [],
                        "hashes": [],
                        "cves": vat_cves,
                        "malware": [],
                        "extraction_success": True,
                    },
                },
            },
            "merged": {
                "ips": list(merged_existing.get("ips", [])),
                "domains": list(merged_existing.get("domains", [])),
                "hashes": list(merged_existing.get("hashes", [])),
                "cves": _merge_unique_values(merged_existing.get("cves", []), vat_cves),
                "malware": list(merged_existing.get("malware", [])),
            },
        }
        _upsert_vulnerability_records(state, vat_records)
        state["alert"] = enriched_alert

        # Product-family grouping from NVD CPE data
        product_families = group_vulnerabilities_by_product_family(vat_result)
        if product_families:
            state["vat_product_families"] = product_families

        state["decision_points"].append(
            {
                "stage": "query_vat",
                "decision": "Retrieved latest VAT STIX bundle",
                "bundle_objects": len(vat_bundle.get("objects", [])),
                "source_bundle_objects": original_object_count,
                "vulnerability_records": len(vat_records),
                "product_families": len(product_families),
                "iocs": {
                    "ips": 0,
                    "domains": 0,
                    "hashes": 0,
                    "cves": len(vat_cves),
                },
            }
        )
        _exchange_log(alert, f"received the VAT data: {len(vat_bundle.get('objects', []))} objects", bundle=vat_bundle)
        return enriched_alert

    if isinstance(vat_result, dict) and vat_result.get("skipped"):
        reason = vat_result.get("reason", "Disabled by enrichment policy")
        if reason != "Disabled by enrichment policy":
            _exchange_log(alert, f"no VAT data ({reason})")
        state["decision_points"].append(
            {
                "stage": "query_vat",
                "decision": f"Skipped VAT enrichment: {reason}",
                "reason": reason,
            }
        )
        return alert

    _exchange_log(alert, f"no answer from VAT ({vat_result.get('error') if isinstance(vat_result, dict) else 'unknown'})")
    state["decision_points"].append(
        {
            "stage": "query_vat",
            "decision": "VAT enrichment unavailable",
            "error": vat_result.get("error") if isinstance(vat_result, dict) else "unknown",
        }
    )
    return alert


async def _run_correlation_pass(
    state: Dict[str, Any],
    alert: Dict[str, Any],
    task_id: str,
    enrichment_policy: Dict[str, bool],
    *,
    pass_name: str,
    build_percent: int,
    send_percent: int,
    skip_if_existing_bundle: bool,
) -> None:
    correlation_disabled = not enrichment_policy.get("gnn", True)
    gnn_bundle_already_loaded = isinstance(state.get("gnn_bundle"), dict) and state["gnn_bundle"].get("type") == "bundle"
    phase_label = "initial" if pass_name == "initial" else "post_vat"

    if correlation_disabled:
        state["decision_points"].append(
            {
                "stage": "correlation_engine",
                "pass": phase_label,
                "decision": "Skipped correlation-engine call",
                "reason": "Disabled by enrichment policy",
            }
        )
        return

    # NOTE (S22): even when the inbound RabbitMQ payload is itself a
    # GNN-generated bundle (type=="gnn_bundle"), we still attempt a live
    # correlation-engine call on this run.  If GNN returns no result, the
    # error path in analyze_with_gnn() yields status="unavailable" with
    # gnn_bundle=None and the workflow continues using whatever real CTI
    # was already gathered (including the pre-loaded inbound bundle).
    # No synthetic enrichment is injected.

    # Also skip when skip_if_existing_bundle is set and the initial GNN pass
    # already ran but returned no bundle (GNN offline / timeout).  If GNN
    # couldn't respond to the initial 8k-byte request it won't respond to the
    # larger 32k post-VAT request either — the second wait is pure latency.
    _initial_pass_ran = "initial" in state.get("correlation_runs", {})
    _initial_had_no_bundle = _initial_pass_ran and not gnn_bundle_already_loaded
    if skip_if_existing_bundle and (gnn_bundle_already_loaded or _initial_had_no_bundle):
        state["decision_points"].append(
            {
                "stage": "correlation_engine",
                "pass": phase_label,
                "decision": "Skipped correlation-engine call",
                "reason": (
                    "GNN bundle already provided in request context"
                    if gnn_bundle_already_loaded
                    else "Initial GNN pass returned no bundle; skipping redundant post-VAT pass"
                ),
            }
        )
        return

    phase_text = "initial" if pass_name == "initial" else "post-VAT"
    update_task_progress(task_id, "correlating", build_percent, f"Building {phase_text} pre-correlation STIX bundle...")
    # The pre-GNN bundle only triggers the playbook; DOA_SKIP_PREGNN_VULN_DESC drops the
    # per-CVE OpenCTI description backfill here (the final bundle still backfills).
    pre_correlation_bundle = generate_stix_bundle(
        _build_correlation_input(state, alert, include_gnn_bundle=False),
        skip_vuln_descriptions=DOA_SKIP_PREGNN_VULN_DESC,
    )

    # Stamp the GNN-trigger label BEFORE the bundle is handed to analyze_with_gnn — the
    # publish that actually triggers the playbook happens downstream inside
    # gnn.py::_analyze_with_gnn_via_opencti, so this is the last point we control it.
    # No-op when DOA_GNN_TRIGGER_LABEL is unset (the default).
    if DOA_GNN_TRIGGER_LABEL and _stamp_report_label(pre_correlation_bundle, DOA_GNN_TRIGGER_LABEL):
        logger.info(
            "Stamped GNN-trigger label '%s' on the pre-GNN report (playbook should "
            "trigger GNN on this label, excluding '%s')",
            DOA_GNN_TRIGGER_LABEL,
            DOA_FINAL_REPORT_MARKER_LABEL,
        )

    # Re-run convenience: if this alert's (deterministic-id) report already exists in
    # OpenCTI carrying the final marker from a prior run, remove that marker now so the
    # GNN-trigger playbook (which excludes doa-enriched-final) re-fires. No-op on a first
    # run (no report yet) and when the flag is off. Never fatal.
    if DOA_RETRIGGER_CLEAR_MARKER and DOA_FINAL_REPORT_MARKER_LABEL:
        try:
            _pre_report = next(
                (o for o in (pre_correlation_bundle.get("objects") or [])
                 if isinstance(o, dict) and o.get("type") == "report"),
                None,
            )
            _pre_report_id = (_pre_report or {}).get("id")
            if _pre_report_id and remove_report_label(_pre_report_id, DOA_FINAL_REPORT_MARKER_LABEL):
                logger.info(
                    "Cleared '%s' from pre-existing report %s so the GNN playbook re-fires "
                    "on this re-run", DOA_FINAL_REPORT_MARKER_LABEL, _pre_report_id,
                )
        except Exception as _clr_exc:  # noqa: BLE001 - marker clear must never break the run
            logger.debug("Re-trigger marker clear skipped: %s", _clr_exc)

    correlation_runs = state.setdefault("correlation_runs", {})
    correlation_runs[phase_label] = {
        "pre_correlation_bundle": pre_correlation_bundle,
    }

    _publish_pre_gnn_bundle_to_opencti(
        state,
        pre_correlation_bundle,
        pass_name=pass_name,
    )

    if pass_name == "initial":
        # Logged once the pre-GNN bundle exists, so the line names the bundle sent.
        _exchange_log(alert, "sending the report to the GNN"
                      + (" through OpenCTI" if _gnn_transport() == "opencti" else ""), flag="gnn-post",
                      bundle=pre_correlation_bundle)
    update_task_progress(task_id, "correlating", send_percent, f"Sending {phase_text} STIX bundle to correlation-engine (mode: {_gnn_transport()})...")
    correlation_started = time.time()
    try:
        # Run the blocking GNN call (which contains time.sleep() for up to 300s) in a
        # thread pool so it does NOT block the uvicorn event loop and starve /docs and
        # health probes while waiting for the GNN response.
        correlation_result = await asyncio.to_thread(analyze_with_gnn, alert, stix_bundle=pre_correlation_bundle)
        state["gnn_result"] = correlation_result
        correlation_runs[phase_label]["gnn_result"] = correlation_result

        gnn_bundle = correlation_result.get("gnn_bundle") if isinstance(correlation_result, dict) else None
        if isinstance(gnn_bundle, dict) and gnn_bundle.get("type") == "bundle":
            # Preserve pre-GNN attack patterns: merge them INTO the GNN bundle
            # so they survive even if the correlation engine stripped them.
            pre_gnn_attack_patterns = [
                obj for obj in (pre_correlation_bundle.get("objects") or [])
                if isinstance(obj, dict) and obj.get("type") == "attack-pattern"
            ]
            if pre_gnn_attack_patterns:
                gnn_obj_ids = {
                    str(obj.get("id")) for obj in (gnn_bundle.get("objects") or [])
                    if isinstance(obj, dict) and obj.get("id")
                }
                preserved = [ap for ap in pre_gnn_attack_patterns if str(ap.get("id")) not in gnn_obj_ids]
                if preserved:
                    gnn_bundle = dict(gnn_bundle)
                    gnn_bundle["objects"] = list(gnn_bundle.get("objects") or []) + preserved
                    logger.info("GNN result preservation: merged %d pre-GNN attack patterns into GNN bundle", len(preserved))

            state["gnn_bundle"] = _merge_stix_bundles(state.get("gnn_bundle"), gnn_bundle)

        elapsed_ms = int((time.time() - correlation_started) * 1000)
        state["decision_points"].append(
            {
                "stage": "correlation_engine",
                "pass": phase_label,
                "decision": "Correlation-engine call completed",
                "status": correlation_result.get("status"),
                "mode": correlation_result.get("mode"),
                "endpoint": correlation_result.get("endpoint"),
                "latency_ms": correlation_result.get("latency_ms", elapsed_ms),
                "fallback_reason": correlation_result.get("fallback_reason"),
                "error": correlation_result.get("error"),
                "bundle_source": correlation_result.get("bundle_source"),
                "bundle_object_count": correlation_result.get("bundle_object_count"),
            }
        )
    except Exception as exc:
        correlation_runs[phase_label]["error"] = str(exc)
        state["decision_points"].append(
            {
                "stage": "correlation_engine",
                "pass": phase_label,
                "decision": "Correlation-engine call failed",
                "error": str(exc),
            }
        )
        state["errors"].append(f"Correlation-engine error: {exc}")

@app.get("/")
async def root():
    """Root endpoint."""
    return {"message": "Security Orchestrator Agent", "version": "1.0.0"}

@app.get("/health")
async def health_check():
    """Fast health check endpoint for container probes."""
    return get_health_status(deep=False)


@app.get("/health/deep")
async def deep_health_check():
    """Dependency-aware health check endpoint for diagnostics."""
    return get_health_status(deep=True)

@app.get("/siem/recent")
async def siem_recent(index: str):
    """Return recent in-memory records for a specific SIEM index.

    Query params:
    - index: concrete index name (e.g., logs-2025.08.11)
    """
    try:
        data = get_last_records(index)
        return {"index": index, **(data if isinstance(data, dict) else {"records": data})}
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"SIEM error: {e}")

def _run_workflow_in_thread(alert: dict, task_id: str) -> None:
    """Background-task entry point for a workflow run.

    BackgroundTasks runs a sync function in the thread pool, so the run gets
    its own event loop there, as RabbitMQ-triggered runs do. Awaited on the
    server loop instead, its blocking OpenCTI, SIEM, pika and LLM calls would
    stall every other request, /health included. With DOA_MAX_CONCURRENT_RUNS set,
    the run is queued instead and this returns at once.
    """
    if _RUN_POOL is not None:
        _queue_run(alert, task_id)
        return
    asyncio.run(process_alert_workflow(alert, task_id))


# How many workflow runs execute at once. 0, the default: no limit, as before. Each run
# empties the doa_gnn queue before it triggers the GNN and then takes the first
# GNN-signed reply, so two runs at once can lose or swap each other's GNN replies, and
# they share one LLM: "1" runs them one after another, the rest waiting in order.
DOA_MAX_CONCURRENT_RUNS = _int_env("DOA_MAX_CONCURRENT_RUNS", 0)
_RUN_POOL = (concurrent.futures.ThreadPoolExecutor(max_workers=DOA_MAX_CONCURRENT_RUNS, thread_name_prefix="doa-run")
             if DOA_MAX_CONCURRENT_RUNS > 0 else None)
# Task ids waiting for their turn: the webhook dedup counts them as running however
# long they wait (_claim_webhook_run).
_queued_runs: set = set()
_queued_runs_lock = threading.Lock()


def _start_queued_run(alert: dict, task_id: str) -> None:
    """A queued run's turn: its stage timings start now, not when it was queued."""
    with _queued_runs_lock:
        _queued_runs.discard(task_id)
    task_stage_trail.pop(task_id, None)
    update_task_progress(task_id, "initiated", 0, "Queued run's turn; starting workflow...")
    asyncio.run(process_alert_workflow(alert, task_id))


def _queue_run(alert: dict, task_id: str) -> "concurrent.futures.Future":
    """Queue a run behind the ones before it (DOA_MAX_CONCURRENT_RUNS) and return its Future."""
    with _queued_runs_lock:
        _queued_runs.add(task_id)
        waiting = len(_queued_runs) - 1
    update_task_progress(task_id, "queued", 0, f"Waiting for its turn ({waiting} other run(s) queued)")
    return _RUN_POOL.submit(_start_queued_run, alert, task_id)


def _forward_report_to_rm(alert: dict, task_id: str) -> None:
    """UC3-SC4: send the report from OpenCTI to doa_rm as OpenCTI holds it (the
    report object, its toStix, and the report's objects the webhook fetched), and
    nothing else: no GNN, VAT, SIEM, LLM, OpenCTI publish or doa_fa. Nothing is
    sent when the report object cannot be read, so no partial report goes out."""
    run_token = set_run_context(task_id)
    log_handler = start_run_logfile(task_id)
    started = time.monotonic()
    status = "failed"
    sent: Dict[str, Any] = {}
    try:
        members = alert.get("opencti_bundle") if isinstance(alert.get("opencti_bundle"), dict) else {}
        _exchange_log(alert, f"received the report '{alert.get('title') or ''}' from OpenCTI", bundle=members)
        report = fetch_report_stix(str(alert.get("opencti_report_id") or ""))
        if not report:
            reason = "the report object could not be read from OpenCTI"
        elif not (RABBITMQ_AVAILABLE and RABBITMQ_STIX_QUEUE):
            reason = "RabbitMQ is not available"
        else:
            bundle = {
                "type": "bundle",
                "id": members.get("id") or f"bundle--{uuid.uuid4()}",
                "objects": [report] + list(members.get("objects") or []),
            }
            # DOA_UC3_SC4_FORWARD_RUN_ID: the run id the RM, CMR and PSM logs carry.
            run_id = (alert.get("input_run_id") or bundle["id"]) if DOA_UC3_SC4_FORWARD_RUN_ID else None
            _stamp_run_id(bundle, run_id)
            publish_message(RABBITMQ_STIX_QUEUE, bundle, declare=True, durable=True, compact=True)
            _exchange_log(alert, f"sent the report to the RM ({RABBITMQ_STIX_QUEUE}): {len(bundle['objects'])} objects"
                          + (f", x_run_id {run_id}" if run_id else ""), bundle=bundle)
            status, reason, sent = "completed", "", bundle
        if reason:
            logger.warning("UC3-SC4: nothing sent to the RM: %s", reason)
        update_task_progress(task_id, status, 100 if status == "completed" else 0,
                             "Report forwarded to the RM" if status == "completed" else f"Not forwarded: {reason}")
    except Exception as exc:  # noqa: BLE001
        logger.error("UC3-SC4: forwarding to the RM failed: %s", exc)
        update_task_progress(task_id, "failed", 0, f"Not forwarded: {exc}")
    finally:
        _exchange_log(alert, f"finished: {status} in {time.monotonic() - started:.2f} s", bundle=sent)
        end_run_logfile(log_handler)
        reset_run_context(run_token)


@app.post("/process")
async def process_alert(alert: dict = Body(...), background_tasks: BackgroundTasks = None):
    """Process an alert using the Security agent. Accepts dynamic alert formats."""
    try:
        logger.info(f"Received alert: {alert}")
        normalized_alert = normalize_alert_input(alert)
        task_id = str(uuid.uuid4())
        update_task_progress(
            task_id, "initiated", 0, "Task created, preparing workflow..."
        )
        
        # Start processing in the background
        background_tasks.add_task(_run_workflow_in_thread, normalized_alert, task_id)

        return {
            "message": "Alert processing started",
            "task_id": task_id,
            "status_url": f"/task_status/{task_id}",
            "result_endpoint": f"/alert_results/{task_id}",
        }
    except Exception as e:
        logger.error(f"Error initiating alert processing: {str(e)}")
        raise HTTPException(
            status_code=500, detail=f"Failed to process alert: {str(e)}"
        )


def _resolve_vat_ips(state: Dict[str, Any], alert: Dict[str, Any]) -> List[str]:
    """Unique IPs VAT should be asked about, in query order.

    Pure: reads state and alert, writes nothing. Split out of
    :func:`_perform_vat_enrichment` so the prefetch can resolve the same set the
    deferred call would, and so the two can be compared before a prefetched
    result is trusted.
    """
    ips: List[str] = []
    # Only strings: an "ip" sent as a list or a number used to crash the whole run
    # (the message was then acked and lost). Anything else is not an address here.
    primary = alert.get("ip")
    primary = primary.strip() if isinstance(primary, str) else ""
    if primary:
        ips.append(primary)
    bundle = state.get("opencti_bundle") or state.get("gnn_bundle") or alert.get("opencti_bundle")
    if isinstance(bundle, dict):
        for obj in (bundle.get("objects") or []):
            if isinstance(obj, dict) and obj.get("type") == "ipv4-addr":
                candidate = obj.get("value")
                candidate = candidate.strip() if isinstance(candidate, str) else ""
                if candidate and candidate not in ips:
                    ips.append(candidate)
    return ips


def _alert_ctx(alert: Dict[str, Any]) -> Dict[str, Any]:
    """The alert's ``context`` when it is a dict, else an empty one: a non-bundle
    siem_doa message can carry a string there."""
    ctx = alert.get("context")
    return ctx if isinstance(ctx, dict) else {}


def _exchange_log(alert: Dict[str, Any], text: str, flag: str = "", bundle: Any = None) -> None:
    """One short line per data exchange of a run: what DOA received from which
    component, or sent to which. It starts with the use case and the run's id:
    for UC3-SC1 the SIEM's x_run_id, for a report from OpenCTI (UC2-SC1, UC3-SC3)
    the label that picked its use case, as x_ucsc_id. Then the id of the *bundle*
    exchanged, as bundle_id ('none' when the exchange carries no bundle). A UC3-SC3
    milestone (*flag*: start, gnn-post, gnn-received, data-received, stix-built,
    end) reads 'UC3-SC3 FLAG <flag>', once per run. Other alerts log nothing here."""
    if _alert_source_is_siem(alert):
        run_id = _received_run_id(alert, warn=False)
        # A SIEM alert marked for UC3-SC4 (DOA_SIEM_UC3_SC4_MARKERS) reads UC3-SC4.
        head = (_alert_ctx(alert).get("use_case") if alert.get("x_ucsc_id") else None) or "UC3-SC1"
        tag = f"x_run_id: {'none' if run_id in (None, '') else run_id}"
    elif alert.get("type") == "opencti_playbook":
        head, tag = _alert_ctx(alert).get("use_case") or "UC2-SC1", f"x_ucsc_id: {alert.get('x_ucsc_id') or 'none'}"
    else:
        return
    if flag and head == "UC3-SC3":
        head = f"UC3-SC3 FLAG {flag}"
    bundle_id = bundle.get("id") if isinstance(bundle, dict) else None
    logger.info("%s | %s | bundle_id: %s | %s", head, tag, bundle_id or "none", text, extra={"doa_exchange": True})


def _fetch_vat_result(alert: Dict[str, Any], vat_ips: List[str]) -> Dict[str, Any]:
    """Query VAT for *vat_ips* and return the raw merged result.

    Pure network work: takes no ``state`` and writes nothing anywhere. That is
    what makes it safe to run on a worker thread ahead of its documented stage.
    Every state mutation stays in :func:`_apply_vat_enrichment`, which the
    caller runs on the main thread at the documented point.
    """
    if not vat_ips:
        return {"skipped": True, "reason": "No IP available for VAT query"}
    if len(vat_ips) == 1:
        return query_vuln_scanner({**alert, "ip": vat_ips[0]})

    logger.info("VAT multi-IP query for %d unique IPs: %s", len(vat_ips), vat_ips)
    merged: Dict[str, Any] = {
        "type": "bundle", "id": f"bundle--{uuid.uuid4()}", "spec_version": "2.1", "objects": [],
    }
    errors: List[str] = []
    for ip in vat_ips:
        result = query_vuln_scanner({**alert, "ip": ip})
        if isinstance(result, dict) and result.get("type") == "bundle":
            merged = _merge_stix_bundles(merged, result) or merged
            logger.info("VAT multi-IP: got bundle for %s (%d objects so far)", ip, len(merged.get("objects", [])))
        else:
            logger.debug(
                "VAT multi-IP: no bundle for %s: %s",
                ip, (result or {}).get("error") or (result or {}).get("reason") or "no data",
            )
            if isinstance(result, dict) and result.get("error") and not result.get("skipped"):
                errors.append(f"{ip}: {result.get('message') or result.get('error')}")
    if merged.get("objects"):
        return merged
    if errors:
        return {"error": "VAT failed for all IPs", "message": "; ".join(errors)}
    return {"skipped": True, "reason": "No VAT data for any IP"}


def _perform_vat_enrichment(
    state: Dict[str, Any], alert: Dict[str, Any], enrichment_policy: Dict[str, Any]
) -> Dict[str, Any]:
    """Query VAT for every unique IP in the alert + in-scope STIX bundles and
    merge the resulting vulnerability context into the alert.

    Shared by the early (UC2-SC1, before GNN) and late (UC3-SC1, after SIEM)
    VAT stages so both ordering variants run identical, well-tested logic.
    Real-data only: returns the alert unchanged (skipped result) when no IP or
    VAT data is available; never synthesises vulnerability data.
    """
    if not enrichment_policy.get("vat", True):
        return _apply_vat_enrichment(
            state, alert, {"skipped": True, "reason": "Disabled by enrichment policy"}
        )
    vat_ips = _resolve_vat_ips(state, alert)
    return _apply_vat_enrichment(state, alert, _fetch_vat_result(alert, vat_ips))


async def process_alert_workflow(alert: dict, task_id: str) -> Dict:
    """Process an alert through the simplified workflow."""
    # Bind this run's task_id for the whole workflow: tags every log line with
    # [task_id] and captures the run into logs/runs/<task_id>.log (both no-ops when
    # DOA_RUN_LOGS is off). Torn down in the finally so nothing leaks to the next run.
    _run_token = set_run_context(task_id)
    _run_log_handler = start_run_logfile(task_id)
    _run_started = time.monotonic()
    _from_siem = _alert_source_is_siem(alert)
    _exchange_log(
        alert,
        f"received the {'alert' if _from_siem else 'report'}"
        + (f" '{alert['title']}'" if alert.get("title") else "")
        + f" from {'the SIEM' if _from_siem else 'OpenCTI'}",
        flag="start",
        bundle=alert.get("opencti_bundle"),
    )
    # Visible to the outer finally so an in-flight prefetch is always drained,
    # even when the workflow aborts between launching it and consuming it.
    vat_future = None
    siem_recent_future = None
    analysis_future = None
    try:
        # Initialize the workflow state
        state: Dict[str, Any] = {
            "alert": alert,
            "analysis_result": {},
            "initial_cti": {},
            "stix_object": {},
            "correlation_runs": {},
            "decision_points": [],
            "vulnerability_records": [],
            "errors": [],
            "progress": {
                "task_id": task_id,
                "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            },
        }

        # Start each run with an empty OpenCTI query cache so a memoised response
        # can never be carried from one alert into the next.
        try:
            from app.services.opencti import reset_query_cache as _reset_cti_cache
            _reset_cti_cache()
        except Exception:  # noqa: BLE001
            pass

        alert = _normalize_sigma_alert(alert)
        state["alert"] = alert
        state["author_identity"] = _resolve_author_identity()
        _upsert_vulnerability_records(state, _build_seed_vulnerability_records(alert))

        sigma_rule = alert.get("sigma_rule")
        if sigma_rule:
            sigma_iocs = ((alert.get("static_stix_enrichment") or {}).get("merged") or {})
            state["decision_points"].append(
                {
                    "stage": "sigma_input",
                    "decision": "Normalized sigma rule input",
                    "ioc_counts": {
                        "ips": len(sigma_iocs.get("ips", [])),
                        "domains": len(sigma_iocs.get("domains", [])),
                        "cves": len(sigma_iocs.get("cves", [])),
                        "urls": len(sigma_iocs.get("urls", [])),
                    },
                }
            )

        enrichment_policy = _resolve_enrichment_policy(alert)
        state["decision_points"].append(
            {
                "stage": "enrichment_policy",
                "decision": "Resolved enrichment policy",
                "policy": enrichment_policy,
            }
        )

        # Optional STIX bundle enrichment (operate without live OpenCTI/GNN)
        ctx = _alert_ctx(alert)
        # Direct-injection: allow callers (e.g., RabbitMQ consumer) to provide bundles as dicts.
        if isinstance(alert.get("opencti_bundle"), dict):
            state["opencti_bundle"] = _merge_stix_bundles(state.get("opencti_bundle"), alert.get("opencti_bundle"))
        if isinstance(alert.get("gnn_bundle"), dict):
            state["gnn_bundle"] = alert.get("gnn_bundle")

        opencti_bundle_path = ctx.get("opencti_bundle_path") or alert.get("opencti_bundle_path")
        gnn_bundle_path = ctx.get("gnn_bundle_path") or alert.get("gnn_bundle_path")
        if opencti_bundle_path or gnn_bundle_path:
            logger.info(
                f"STIX bundle enrichment start: opencti={opencti_bundle_path} gnn={gnn_bundle_path}"
            )
            try:
                # Load bundles and store in state for STIX generation
                from app.services.stix_ingestion import _safe_load_bundle
                opencti_bundle, opencti_stats = _safe_load_bundle(opencti_bundle_path)
                gnn_bundle, gnn_stats = _safe_load_bundle(gnn_bundle_path)
                state["opencti_bundle"] = _merge_stix_bundles(state.get("opencti_bundle"), opencti_bundle)
                state["gnn_bundle"] = gnn_bundle
                
                # Function expects paths inside alert dict
                enriched_alert, enrichment_stats = enrich_alert_with_stix_bundles(alert)
                # Replace alert in state and local variable
                alert = enriched_alert
                state["alert"] = enriched_alert
                _upsert_vulnerability_records(state, _build_seed_vulnerability_records(enriched_alert))
                # Record enrichment statistics
                state["enrichment"] = enrichment_stats
                state["decision_points"].append(
                    {
                        "stage": "stix_enrichment",
                        "decision": "Integrated STIX bundle IOCs",
                        "sources": list(enrichment_stats.get("sources", {}).keys()),
                        "stats": enrichment_stats,
                    }
                )
            except Exception as e:
                logger.warning(f"STIX bundle enrichment failed: {e}")
                state["errors"].append(f"stix_enrichment_error: {e}")
                state["decision_points"].append(
                    {
                        "stage": "stix_enrichment",
                        "decision": "Enrichment failed",
                        "error": str(e),
                    }
                )

        # ------------------------------------------------------------------
        # Trigger-based pipeline order
        # ------------------------------------------------------------------
        #   • OpenCTI-triggered (UC2-SC1): VAT runs BEFORE GNN so the pre-GNN
        #     STIX bundle published to OpenCTI already carries vulnerability
        #     context. Order: VAT → (OpenCTI) → GNN → analyze → SIEM → STIX.
        #   • siem_doa queue (UC3-SC1): VAT runs AFTER GNN + SIEM event-log
        #     retrieval, matching the SIEM→CTI→GNN→LLM→SIEM→VAT sequence.
        #     Order: (OpenCTI) → GNN → analyze → SIEM → VAT → STIX.
        _uc_tag = _alert_ctx(alert).get("use_case") or _alert_ctx(alert).get("scenario")
        _alert_src_l = str(alert.get("source") or "").lower()
        _vat_before_gnn = _alert_src_l in ("opencti", "cti-router", "proactive")
        state["_vat_before_gnn"] = _vat_before_gnn
        state["decision_points"].append(
            {
                "stage": "workflow_order",
                "decision": (
                    "OpenCTI-triggered (UC2-SC1): VAT → GNN → SIEM → STIX"
                    if _vat_before_gnn else
                    "siem_doa-triggered (UC3-SC1): GNN → SIEM → VAT → STIX"
                ),
                "use_case": _uc_tag,
                "trigger_source": _alert_src_l or "unknown",
                "order": (
                    ["vat", "opencti_optional", "gnn", "analyze", "siem", "stix"]
                    if _vat_before_gnn else
                    ["opencti_optional", "gnn", "analyze", "siem", "vat", "stix"]
                ),
            }
        )
        # context.llm False (UC3-SC3): no triage, assessment or narrative. The build
        # then uses the alert's own severity, as when the LLM is unavailable.
        _llm_on = _alert_ctx(alert).get("llm") is not False
        if not _llm_on:
            logger.info("LLM steps skipped for %s: triage, assessment and narrative", _uc_tag or "this alert")
            state["decision_points"].append({
                "stage": "llm",
                "decision": "Skipped the LLM steps (triage, assessment, narrative)",
                "use_case": _uc_tag,
            })

        # Step 2a (perf, DOA_PREFETCH_SIEM_RECENT): UC2-SC1's recent-events query
        # is its single largest item and its only input — the alert IP — is final
        # here, before VAT. The VAT + GNN window that follows makes no SIEM calls,
        # so issuing the request now hides the whole latency behind work that has
        # to happen anyway. The result is still APPLIED at the documented Step 2.5
        # stage below; only the wire call moves, and no decision point or progress
        # update is emitted here so the recorded append order is untouched.
        siem_prefetch_ip: Optional[str] = None
        siem_prefetch_window: Optional[Tuple[str, str]] = None
        siem_prefetch_started = time.time()
        if (
            DOA_PREFETCH_SIEM_RECENT
            and (_vat_before_gnn or DOA_PREFETCH_SIEM_RECENT_UC3)
            and enrichment_policy.get("siem_recent", True)
        ):
            siem_prefetch_ip = _resolve_alert_asset_ip(alert)
            if siem_prefetch_ip:
                # Compute the window ONCE and stash it. Step 2.5 reads the same
                # tuple for both the prefetch and the synchronous fallback, so the
                # two are provably the identical query rather than merely
                # equivalent. iso_window is now()-relative, so calling it twice
                # would not be.
                siem_prefetch_window = _resolve_siem_recent_window(alert)
                state["_siem_recent_window"] = siem_prefetch_window
                _siem_task_id = task_id
                _pf_ip = siem_prefetch_ip
                _pf_start, _pf_end = siem_prefetch_window
                _pf_limit = DOA_SIEM_RECENT_LIMIT

                def _prefetch_siem_recent() -> Dict[str, Any]:
                    # contextvars do not cross into worker threads, so rebind the
                    # run id or these log lines land untagged and outside the run file.
                    with use_task_id(_siem_task_id):
                        # Resolved in the worker, not on the event loop: on a cold
                        # cache this performs a blocking SIEM login + GET /indexes.
                        # It also leaves the 120s index/schema caches warm, so the
                        # call at the documented stage becomes a free cache hit.
                        _idx = _resolve_siem_recent_indexes()
                        if not _idx:
                            return {"indexes": [], "result": None}
                        return {
                            "indexes": _idx,
                            "result": _fetch_siem_recent(
                                _pf_ip, ",".join(_idx), _pf_start, _pf_end, _pf_limit
                            ),
                        }

                logger.info(
                    "SIEM recent prefetch started for %s (window %dh, limit %d) — "
                    "result is applied at the documented Step 2.5 stage (order unchanged)",
                    siem_prefetch_ip, DOA_SIEM_RECENT_WINDOW_HOURS, DOA_SIEM_RECENT_LIMIT,
                )
                siem_recent_future = asyncio.ensure_future(
                    asyncio.to_thread(_prefetch_siem_recent)
                )

        # Early VAT — OpenCTI-triggered flows only (UC2-SC1): runs before GNN.
        # Multi-IP: collect all unique IPs from the alert AND from any ipv4-addr
        # objects in the STIX bundle supplied by the caller (e.g. via opencti_bundle).
        # Each unique IP is queried against VAT; resulting bundles are merged so that
        # asset-specific vulnerability context from every observable is captured.
        if _vat_before_gnn:
            logger.info("Running early VAT enrichment ahead of GNN (OpenCTI-triggered / UC2-SC1 flow)")
            update_task_progress(task_id, "fetching_vat", 25, "Querying Vulnerability Assessment Tool...")
            try:
                if DOA_EARLY_VAT_OFF_LOOP:
                    # Run VAT on a worker thread so the event loop keeps turning.
                    # asyncio.ensure_future only SCHEDULES the SIEM prefetch above;
                    # its worker thread cannot start until the loop next gets
                    # control. Calling VAT synchronously here holds the loop for
                    # the full ~20s multi-IP wait, so the prefetch stayed frozen
                    # and saved nothing (measured: launched at 11:12:51,072, wire
                    # call did not leave until 11:13:33,470).
                    #
                    # This is a pure relocation: the same function, the same
                    # arguments, awaited to completion before anything downstream
                    # runs, so the documented order and every artefact are
                    # unchanged. Only the loop is freed while VAT is in flight.
                    _vat_started = time.time()
                    alert = await asyncio.to_thread(
                        _perform_vat_enrichment, state, alert, enrichment_policy
                    )
                    logger.info(
                        "Early VAT completed off the event loop in %.2fs "
                        "(loop stayed free for concurrent prefetches)",
                        time.time() - _vat_started,
                    )
                else:
                    alert = _perform_vat_enrichment(state, alert, enrichment_policy)
                state["alert"] = alert
                state["_vat_already_run"] = True
            except Exception as _vat_exc:
                logger.warning(f"Early VAT enrichment failed: {_vat_exc}")
                state["errors"].append(f"VAT enrichment error (early): {_vat_exc}")
                state["_vat_already_run"] = True  # don't retry later — keep order deterministic
        else:
            logger.info("Deferring VAT until after GNN + SIEM (siem_doa-triggered / UC3-SC1 flow)")
            state["decision_points"].append(
                {"stage": "vat_enrichment", "decision": "Deferred VAT to post-SIEM (UC3-SC1 flow)"}
            )
        # Single GNN pass with VAT context; always skip the post-VAT re-run.
        state["_skip_post_vat_correlation"] = True

        # Step 1: Optional OpenCTI query before reasoning.
        # The pass is skipped when the inbound bundle carries a report SDO (a
        # siem_doa bundle or a STIX-body webhook). UC2-SC1 still runs it: the
        # webhook forces context.enrichment.opencti=True, and the report bundle it
        # fetches holds the report's members, not the report SDO. In k8s UC3-SC1
        # skips it through DOA_ENABLE_OPENCTI=false.
        _have_report_bundle = isinstance(state.get("opencti_bundle"), dict) and any(
            isinstance(o, dict) and o.get("type") == "report"
            for o in (state["opencti_bundle"].get("objects") or [])
        )
        skip_opencti = (
            bool(_alert_ctx(alert).get("skip_opencti"))
            or bool(state.get("gnn_bundle"))
            or _have_report_bundle
            or not enrichment_policy.get("opencti", False)
        )
        if skip_opencti:
            state["decision_points"].append(
                {
                    "stage": "query_opencti",
                    "decision": (
                        "Skipped OpenCTI query (full report already resolved)"
                        if _have_report_bundle
                        else "Skipped OpenCTI query (default workflow)"
                    ),
                }
            )
        else:
            update_task_progress(
                task_id, "fetching_cti", 30, "Querying OpenCTI for threat intelligence..."
            )
            try:
                opencti_result = _query_opencti_for_alert(alert)
                state["initial_cti"] = opencti_result
                opencti_success = _has_usable_opencti_data(opencti_result)
                if not opencti_success:
                    opencti_error = opencti_result.get("error") or opencti_result.get("message") or "OpenCTI returned no usable CTI"
                    state["errors"].append(f"OpenCTI error: {opencti_error}")
                state["decision_points"].append(
                    {
                        "stage": "query_opencti",
                        "decision": "Retrieved data from OpenCTI" if opencti_success else "OpenCTI query returned no usable CTI",
                        "data_found": opencti_success,
                        "error": None if opencti_success else opencti_result.get("error") or opencti_result.get("message"),
                    }
                )
                update_task_progress(task_id, "fetching_cti", 40, "OpenCTI data retrieved" if opencti_success else "OpenCTI query completed without usable CTI")
                _exchange_log(alert, "received the CTI from OpenCTI" if opencti_success else "no usable CTI from OpenCTI")
            except Exception as e:
                logger.error(f"Error querying OpenCTI: {str(e)}")
                state["errors"].append(f"OpenCTI error: {str(e)}")
                update_task_progress(
                    task_id, "warning", 40, f"Error querying OpenCTI: {str(e)}"
                )

        # Step 2b (perf, DOA_PARALLEL_ANALYZE): kick off the Security-agent reasoning
        # NOW so its ~20s of blocking LLM latency overlaps the GNN wait + SIEM
        # enrichment instead of sitting on the critical path. analyze_alert reads only
        # the alert dict, and _run_correlation_pass mutates only `state`, so a deepcopy
        # snapshot taken here yields the exact result the in-line Step 3 call would.
        # Awaited just before the narrative (below) so the two LLM calls don't contend
        # on the same SecLLM endpoint. Off => the synchronous Step 3 call runs as today.
        analysis_future = None
        if DOA_PARALLEL_ANALYZE and _llm_on:
            update_task_progress(
                task_id, "analyzing", 55, "Analyzing alert with Security agent (concurrent)..."
            )
            _analysis_alert_snapshot = copy.deepcopy(alert)
            analysis_future = asyncio.ensure_future(
                asyncio.to_thread(analyze_alert, _analysis_alert_snapshot)
            )

        # Step 2c (perf, DOA_PREFETCH_VAT): UC3-SC1 defers VAT until after SIEM,
        # where its fixed ~10s server-side wait is the only thing happening. Send
        # the request now so it overlaps the GNN poll and the SIEM stage. The
        # result is still APPLIED at the documented post-SIEM stage below; only
        # the wire call moves. The worker calls _fetch_vat_result, which takes no
        # `state` and writes nothing, so nothing can leak into the pre-GNN bundle.
        vat_future = None
        vat_prefetch_ips: List[str] = []
        vat_prefetch_started = time.time()
        if (
            DOA_PREFETCH_VAT
            and not state.get("_vat_already_run")
            and not _vat_before_gnn
            and enrichment_policy.get("vat", True)
        ):
            vat_prefetch_ips = _resolve_vat_ips(state, alert)
            if vat_prefetch_ips:
                _vat_alert_snapshot = copy.deepcopy(alert)
                _vat_task_id = task_id

                def _prefetch_vat() -> Dict[str, Any]:
                    # contextvars do not cross into worker threads, so rebind the
                    # run id or these log lines land untagged and outside the run file.
                    with use_task_id(_vat_task_id):
                        return _fetch_vat_result(_vat_alert_snapshot, vat_prefetch_ips)

                logger.info(
                    "VAT prefetch started for %d IP(s) %s — result is applied at the "
                    "documented post-SIEM stage (order unchanged)",
                    len(vat_prefetch_ips), vat_prefetch_ips,
                )
                vat_future = asyncio.ensure_future(asyncio.to_thread(_prefetch_vat))

        # Step 2d: OpenCTI's CVSS, CWE and CISA KEV values for the CVEs known now,
        # read while the GNN works, so the timed final build makes no OpenCTI call
        # for them. Read only; writes nothing to `state`, so the pre-GNN bundle and
        # the GNN exchange are untouched. CVEs added later are read just before the
        # build (below).
        vuln_scores_asked = _known_cves(state, alert)
        vuln_scores_future = None
        if vuln_scores_asked:
            _scores_task_id = task_id

            def _prefetch_vuln_scores() -> Dict[str, Any]:
                with use_task_id(_scores_task_id):
                    return fetch_vulnerability_scores(vuln_scores_asked)

            vuln_scores_future = asyncio.ensure_future(asyncio.to_thread(_prefetch_vuln_scores))

        # The SIEM alert process's lineage, read while the GNN works (no SIEM call
        # runs until Step 2.5) and used by the final build only.
        lineage_future = None
        _lineage_process = (_alert_process(alert) if DOA_SIEM_PROCESS_LINEAGE and _alert_source_is_siem(alert)
                            and enrichment_policy.get("siem_recent", True) else {})
        if _lineage_process:
            _lineage_task_id = task_id
            _lineage_window = _resolve_siem_recent_window(alert)

            def _read_lineage() -> Dict[str, Any]:
                with use_task_id(_lineage_task_id):
                    return process_lineage_for_alert(_lineage_process["pid"], _lineage_process["command_line"],
                                                     _resolve_siem_recent_indexes(), *_lineage_window)

            lineage_future = asyncio.ensure_future(asyncio.to_thread(_read_lineage))

        # Step 2: Initial correlation pass before LLM reasoning.
        # S22: skip_if_existing_bundle=False — always attempt a live GNN
        # call even when an inbound GNN bundle was already loaded into state
        # (e.g. UC3-SC1 RabbitMQ path).  If the live call fails, the
        # pre-loaded bundle stays in state untouched.  No synthetic data
        # is ever injected on failure.
        _gnn_on = enrichment_policy.get("gnn", True)
        try:
            await _run_correlation_pass(
                state,
                alert,
                task_id,
                enrichment_policy,
                pass_name="initial",
                build_percent=45,
                send_percent=50,
                skip_if_existing_bundle=False,
            )
        except Exception as e:
            logger.warning(f"Initial correlation-engine pass failed unexpectedly: {e}")
            state["errors"].append(f"Correlation-engine error: {e}")
        if _gnn_on:
            _gnn_res = state.get("gnn_result") if isinstance(state.get("gnn_result"), dict) else {}
            _gnn_reply = _gnn_res.get("gnn_bundle")
            _exchange_log(
                alert,
                f"received the GNN reply: {len(_gnn_reply.get('objects') or [])} objects after "
                f"{(_gnn_res.get('latency_ms') or 0) / 1000:.1f} s" if isinstance(_gnn_reply, dict)
                else f"no reply from the GNN ({_gnn_res.get('status') or 'no result'})",
                flag="gnn-received",
                bundle=_gnn_reply,
            )

        # Step 3: Security Agent Analysis after initial CTI/GNN context.
        # When DOA_PARALLEL_ANALYZE is on, this was launched at Step 2b and is awaited
        # just before the narrative; only the synchronous path runs here (flag off).
        if not DOA_PARALLEL_ANALYZE and _llm_on:
            update_task_progress(
                task_id, "analyzing", 55, "Analyzing alert with Security agent..."
            )
            try:
                analysis_result = analyze_alert(alert)
                _apply_security_analysis_result(state, task_id, analysis_result)
            except Exception as e:
                logger.error(f"Error in Security agent analysis: {str(e)}")
                state["errors"].append(f"Security agent analysis error: {str(e)}")
                update_task_progress(
                    task_id, "error", 60, f"Error in Security agent analysis: {str(e)}"
                )

        # Step 4: VAT placement.
        #   • UC2-SC1 (OpenCTI): VAT already ran early (before GNN) — nothing to do.
        #   • UC3-SC1 (siem_doa): VAT is deferred until AFTER the SIEM stages
        #     (see the "Late VAT" block below), matching the
        #     SIEM→CTI→GNN→LLM→SIEM→VAT use-case sequence.
        if state.get("_vat_already_run"):
            logger.info("Step 4 (VAT) skipped — VAT already ran in early enrichment step")
        else:
            logger.info("Step 4 (VAT) deferred — will run after SIEM stages (UC3-SC1 / siem_doa flow)")

        sigma_query_result: Dict[str, Any] = {}
        if alert.get("sigma_rule"):
            try:
                update_task_progress(task_id, "fetching_siem", 62, "Translating sigma rule for SIEM...")
                sigma_query_result = _run_sigma_siem_query(alert)
                state["siem_sigma_query"] = sigma_query_result
                sigma_error = sigma_query_result.get("query_error") or ((sigma_query_result.get("translation") or {}).get("error") if isinstance(sigma_query_result.get("translation"), dict) else None)
                if sigma_error:
                    # Permission/configuration errors are warnings, not workflow errors
                    _sigma_err_lower = sigma_error.lower()
                    if any(kw in _sigma_err_lower for kw in ("permission", "forbidden", "403", "unauthorized", "401")):
                        logger.warning("SIEM sigma permission error (not a workflow error): %s", sigma_error)
                    else:
                        state["errors"].append(f"SIEM sigma query error: {sigma_error}")
                state["decision_points"].append(
                    {
                        "stage": "query_siem_sigma",
                        "decision": "Processed sigma rule for SIEM",
                        "translated": bool((sigma_query_result.get("translation") or {}).get("translated_query")),
                        "executed": "data" in sigma_query_result,
                        "error": sigma_query_result.get("query_error") or (sigma_query_result.get("translation") or {}).get("error"),
                    }
                )
            except Exception as exc:
                state["errors"].append(f"SIEM sigma query error: {exc}")
                state["decision_points"].append(
                    {
                        "stage": "query_siem_sigma",
                        "decision": "Sigma rule processing failed",
                        "error": str(exc),
                    }
                )

        # Step 2.5: Fetch recent SIEM events (if configured)
        if enrichment_policy.get("siem_recent", True):
            try:
                target_indexes = _resolve_siem_recent_indexes()
                if target_indexes:
                    target_label = ",".join(target_indexes)
                    update_task_progress(task_id, "fetching_siem", 65, f"Fetching recent SIEM events from {target_label}...")
                    alert_ip = _resolve_alert_asset_ip(alert)
                    siem_recent_parts: List[Dict[str, Any]] = []
                    if alert_ip:
                        # Query by IP using Collector meta-query syntax; covers all index patterns.
                        # When a prefetch ran, it computed this window at t=0 and stored it, so
                        # both paths issue byte-identical queries.
                        siem_start, siem_end = (
                            state.get("_siem_recent_window")
                            or _resolve_siem_recent_window(alert)
                        )
                        # Recorded on this path too, not only by the prefetch: the
                        # narrative and the no-telemetry record name the window.
                        state["_siem_recent_window"] = (siem_start, siem_end)
                        index_pattern = ",".join(target_indexes)

                        partial_result = None
                        if siem_recent_future is not None:
                            # ALWAYS drain the future before deciding anything. An
                            # asyncio.to_thread future cannot be cancelled, and the
                            # Collector serialises per session, so a synchronous query
                            # issued while the prefetch socket is still open would queue
                            # behind it and cost a second full round trip — worse than
                            # never prefetching, on the exact path meant to be the safe
                            # fallback.
                            _pf_payload = None
                            _await_started = time.time()
                            try:
                                _pf_payload = await siem_recent_future
                            except Exception as _pf_exc:  # noqa: BLE001
                                logger.warning(
                                    "SIEM recent prefetch failed (%s) — falling back to a "
                                    "synchronous query", _pf_exc,
                                )
                            _residual_ms = int((time.time() - _await_started) * 1000)
                            _pf_idx = list((_pf_payload or {}).get("indexes") or [])
                            # The index list is the one input that can legitimately
                            # change mid-run: a 403 narrows the learned grant. A
                            # prefetch that covered a SUPERSET still answers everything
                            # this stage would ask for, so it stays usable.
                            _idx_ok = (
                                target_indexes == _pf_idx
                                if DOA_PREFETCH_SIEM_STRICT_INDEXES
                                else bool(_pf_idx) and set(target_indexes) <= set(_pf_idx)
                            )
                            if (
                                _pf_payload is not None
                                and _pf_payload.get("result") is not None
                                and alert_ip == siem_prefetch_ip
                                and (siem_start, siem_end) == siem_prefetch_window
                                and _idx_ok
                            ):
                                partial_result = _pf_payload["result"]
                                # Report the residual explicitly: once the prefetch
                                # lands, this stage collapses to ~0s and the saving
                                # would otherwise be invisible in the logs.
                                logger.info(
                                    "SIEM recent prefetch consumed at the documented stage"
                                    " | ip=%s indexes=%s in_flight=%.2fs residual wait here=%d ms",
                                    alert_ip, ",".join(_pf_idx),
                                    time.time() - siem_prefetch_started, _residual_ms,
                                )
                            elif _pf_payload is not None:
                                logger.info(
                                    "SIEM recent prefetch discarded, querying synchronously "
                                    "(ip %s -> %s, window %s -> %s, indexes %s -> %s)",
                                    siem_prefetch_ip, alert_ip,
                                    siem_prefetch_window, (siem_start, siem_end),
                                    _pf_idx, target_indexes,
                                )

                        if partial_result is None:
                            partial_result = _fetch_siem_recent(
                                alert_ip, index_pattern, siem_start, siem_end,
                                DOA_SIEM_RECENT_LIMIT,
                            )
                        if isinstance(partial_result, dict):
                            records = partial_result.get("data", {}).get("records", []) if isinstance(partial_result.get("data"), dict) else []
                            # IP -> pod -> process/file pivot rows: the k8s process &
                            # sidewinder indexes are pod-keyed (not IP-keyed), so the
                            # asset's process/file telemetry arrives here, not in the
                            # connection records. Fold them in so they become SCOs.
                            related = partial_result.get("related_processes")
                            if isinstance(related, list) and related:
                                records = list(records) + related
                                logger.info(
                                    "SIEM recent: +%d pod-pivot process/file row(s) for %s",
                                    len(related), alert_ip,
                                )
                            siem_recent_parts.append({"records": records, "source": index_pattern})
                            # Record the AUTHORITATIVE match count for this asset.
                            # `returned=0` only means the page was empty; `total=0`
                            # means nothing in the entire window matched, which is a
                            # fact about the asset rather than about the query. The
                            # later SIEM stages ask narrower questions of the same
                            # data, so they cannot find anything either.
                            _pr_data = partial_result.get("data")
                            _pr_failures = _failed_siem_queries(partial_result)
                            if isinstance(_pr_data, dict) and _pr_failures:
                                # total=0 from a failed query would read as "the
                                # asset has no telemetry" and skip later stages.
                                state["_siem_recent_total"] = None
                                state["errors"].append(
                                    f"SIEM recent events error: {'; '.join(_pr_failures)}"
                                )
                            elif isinstance(_pr_data, dict):
                                try:
                                    state["_siem_recent_total"] = int(
                                        _pr_data.get("total_number_of_events") or 0
                                    )
                                except (TypeError, ValueError):
                                    state["_siem_recent_total"] = None
                                state["_siem_recent_total_reported"] = _collector_reported_total(partial_result)
                    else:
                        # No asset IP: query nothing. The Collector's newest records
                        # of any host are not evidence about this alert; used as
                        # such they named an unrelated host "Attacker" in the report.
                        logger.info(
                            "SIEM recent events skipped: the alert has no asset IP to scope the query"
                        )
                        state["decision_points"].append({
                            "stage": "query_siem",
                            "decision": "Skipped recent SIEM events",
                            "reason": "the alert has no asset IP; unscoped records would not be about this alert",
                        })
                    siem_recent = _merge_siem_recent_results(siem_recent_parts)
                    state["siem_recent"] = siem_recent
                    state["_siem_recent_index"] = target_label
                    if alert_ip:
                        # Only a query that ran is reported as one; the no-IP skip
                        # above records its own decision.
                        state["decision_points"].append(
                            {
                                "stage": "query_siem",
                                "decision": "Retrieved recent events from SIEM",
                                "index": target_label,
                                "records": len(siem_recent.get("records", [])) if isinstance(siem_recent, dict) else None,
                            }
                        )
                    update_task_progress(task_id, "fetching_siem", 68, "Recent SIEM events retrieved")
            except Exception as e:
                logger.warning(f"SIEM recent events unavailable: {e}")
                state["errors"].append(f"SIEM recent events error: {e}")
                state["decision_points"].append(
                    {"stage": "query_siem", "decision": "SIEM recent events unavailable", "error": str(e)}
                )
        else:
            state["decision_points"].append(
                {"stage": "query_siem", "decision": "Skipped SIEM recent events", "reason": "Disabled by enrichment policy"}
            )

        # The asset has NO telemetry in this window, authoritatively: Step 2.5's
        # own total says nothing in the whole window matched, not merely that the
        # page was empty. Every later SIEM stage asks a NARROWER question of the
        # same index, so none of them can find anything. On the live UC2 run they
        # pulled 710 rows from unscoped fallbacks and contributed zero objects and
        # zero bytes to the published bundle.
        #
        # This gates on THIS query's own total, never on a global "the sources were
        # empty" judgement, which is why it cannot misfire on UC3: UC3's Step 2.5
        # returns rows, and UC3 does not run these stages at all.
        _siem_recent_total = state.get("_siem_recent_total")
        _siem_asset_has_no_telemetry = (
            DOA_SIEM_SKIP_ON_EMPTY
            and _siem_recent_total == 0
            and bool(_resolve_alert_asset_ip(alert))
        )
        if _siem_asset_has_no_telemetry:
            logger.info(
                "SIEM reports no telemetry for %s in the queried window (total=0 across %s); "
                "skipping the entity, PID-correlation and fan-out stages, which query the "
                "same data more narrowly",
                _resolve_alert_asset_ip(alert), state.get("_siem_recent_index") or "the target indexes",
            )
            # Tell the RM. An absence that is measured is evidence: without it the
            # bundle's vulnerabilities look merely unevidenced rather than actively
            # uncorroborated, and the RM has no way to tell the two apart.
            state["siem_no_telemetry"] = {
                "asset_ip": _resolve_alert_asset_ip(alert),
                "window_start": state.get("_siem_recent_window", (None, None))[0],
                "window_end": state.get("_siem_recent_window", (None, None))[1],
                "indexes": state.get("_siem_recent_index"),
                "total_matching_events": 0,
            }
            state["decision_points"].append(
                {
                    "stage": "query_siem",
                    "decision": "No SIEM telemetry for the asset in the queried window",
                    "asset_ip": _resolve_alert_asset_ip(alert),
                    "skipped_stages": ["siem_entity", "pid_correlation", "connection_fanout"],
                }
            )

        # Step 3: SIEM entity lookups (multi-entity)
        if enrichment_policy.get("siem_entity", True) and not _siem_asset_has_no_telemetry:
            try:
                # SIEM_ENTITY_LOOKUP_INDEX_PATTERN allows a separate, always-accessible
                # index pattern for entity lookups (session 2) that is independent of
                # the SIEM_INDEX_PATTERN used for recent SIEM events (session 1).  This
                # is necessary when the SIEM backend is load-balanced across nodes with
                # inconsistent permission grants — one node may serve `it6_*` indexes
                # while another only exposes underscore system indexes (_net_connections,
                # _process, etc.).  Default: fall back to _resolve_siem_lookup_pattern().
                _entity_idx_override = os.getenv("SIEM_ENTITY_LOOKUP_INDEX_PATTERN", "").strip()
                index_for_lookups = _entity_idx_override or _resolve_siem_lookup_pattern()
                update_task_progress(task_id, "fetching_siem", 72, "Running multi-entity SIEM lookups...")
                siem_entity_hits = lookups_for_alert(
                    alert,
                    hours=24,
                    index_pattern=index_for_lookups or None,
                    limit=100,
                    force_domain_lookup=enrichment_policy.get("force_domain_lookup"),
                    force_cve_lookup=enrichment_policy.get("force_cve_lookup"),
                    # The window Step 2.5 queried, anchored on the alert's own
                    # observations: the 24 h before the run missed the incident.
                    window=state.get("_siem_recent_window") if DOA_SIEM_WINDOW_FROM_ALERT else None,
                )
                state["siem_entity_hits"] = siem_entity_hits
                siem_artifacts = extract_siem_artifacts(siem_entity_hits, state.get("siem_recent", {}))
                state["siem_artifacts"] = siem_artifacts
                alert = _apply_siem_artifact_enrichment(alert, siem_artifacts)
                state["alert"] = alert
                # Summarize counts: number of queries and successful ones
                summary = siem_entity_hits.get("summary", {})
                counts = {
                    "ips": len(siem_entity_hits.get("hits", {}).get("ips", {})),
                    "domains": len(siem_entity_hits.get("hits", {}).get("domains", {})),
                    "hashes": len(siem_entity_hits.get("hits", {}).get("hashes", {})),
                    "cves": len(siem_entity_hits.get("hits", {}).get("cves", {})),
                    "command_lines": len(siem_entity_hits.get("hits", {}).get("command_lines", {})),
                    "usernames": len(siem_entity_hits.get("hits", {}).get("usernames", {})),
                    "process_names": len(siem_artifacts.get("process_names", [])),
                    "filenames": len(siem_artifacts.get("filenames", [])),
                    "vulnerability_records": len(_attach_siem_cve_evidence(state)),
                    "total_queries": summary.get("total_queries"),
                    "successful": summary.get("successful"),
                    "errors": summary.get("errors"),
                    "skipped": summary.get("skipped"),
                }
                state["decision_points"].append(
                    {
                        "stage": "query_siem_entities",
                        "decision": "Executed multi-entity lookups",
                        "counts": counts,
                    }
                )
                update_task_progress(task_id, "fetching_siem", 75, "SIEM entity lookups completed")
            except Exception as e:
                logger.warning(f"SIEM entity lookups unavailable: {e}")
                state["errors"].append(f"SIEM entity lookup error: {e}")
                state["decision_points"].append(
                    {"stage": "query_siem_entities", "decision": "Entity lookups unavailable", "error": str(e)}
                )
        else:
            state["decision_points"].append(
                {"stage": "query_siem_entities", "decision": "Skipped SIEM entity lookups", "reason": "Disabled by enrichment policy"}
            )

        # Step 3b: SIEM PID correlation, temporal windows, and fan-out analysis
        if (
            enrichment_policy.get("siem_entity", True)
            and DOA_SIEM_CORRELATION_ENRICHMENT
            and not _siem_asset_has_no_telemetry
        ):
            try:
                siem_window = (state.get("siem_entity_hits") or {}).get("window") or {}
                w_start = siem_window.get("start") or iso_window(24)[0]
                w_end = siem_window.get("end") or iso_window(24)[1]

                # PID correlation across _process, _net_connections, _open_files
                pid_correlation = correlate_pids_across_indexes(start=w_start, end=w_end)
                state["siem_pid_correlation"] = pid_correlation
                state["decision_points"].append({
                    "stage": "siem_pid_correlation",
                    "decision": "Correlated PIDs across indexes",
                    "pids_correlated": len(pid_correlation.get("correlated", {})),
                    "net_rows": pid_correlation.get("net_rows", 0),
                    "process_rows": pid_correlation.get("process_rows", 0),
                    "file_rows": pid_correlation.get("file_rows", 0),
                })

                # Temporal window extraction from _time fields
                temporal_windows = extract_temporal_windows(
                    state.get("siem_entity_hits", {}),
                    state.get("siem_recent", {}),
                )
                state["siem_temporal_windows"] = temporal_windows
                state["decision_points"].append({
                    "stage": "siem_temporal_correlation",
                    "decision": "Extracted temporal windows from SIEM _time fields",
                    "global_first_observed": temporal_windows.get("global_first_observed"),
                    "global_last_observed": temporal_windows.get("global_last_observed"),
                    "ioc_windows": len(temporal_windows.get("per_ioc_windows", {})),
                })

                # Connection fan-out analysis
                fanout_result = compute_connection_fanout(start=w_start, end=w_end)
                state["siem_fanout"] = fanout_result
                fanout_counts = fanout_result.get("fanout_counts", {})
                max_fanout = max(fanout_counts.values()) if fanout_counts else 0
                state["decision_points"].append({
                    "stage": "siem_fanout_analysis",
                    "decision": "Computed connection fan-out per source IP",
                    "source_ips": len(fanout_counts),
                    "max_fanout": max_fanout,
                    "total_rows": fanout_result.get("total_rows", 0),
                })
                update_task_progress(task_id, "fetching_siem", 78, "SIEM enrichment (PID correlation, temporal, fan-out) completed")
            except Exception as e:
                logger.warning(f"SIEM advanced enrichment failed: {e}")
                state["errors"].append(f"SIEM advanced enrichment error: {e}")
        if enrichment_policy.get("siem_recent", True) or enrichment_policy.get("siem_entity", True):
            _lookups = (state.get("siem_entity_hits") or {}).get("summary") or {}
            _exchange_log(
                alert,
                f"received the SIEM data: {len((state.get('siem_recent') or {}).get('records') or [])} recent events"
                + (f", {_lookups.get('successful') or 0} of {_lookups.get('total_queries') or 0} entity lookups answered"
                   if _lookups else ""),
            )
        if lineage_future is not None:
            try:
                state["siem_lineage"] = await lineage_future or {}
            except Exception as _lineage_exc:  # noqa: BLE001
                logger.warning("SIEM lineage of the alert process unavailable: %s", _lineage_exc)
                state["siem_lineage"] = ({"failed": [{"step": "the lineage", "error": type(_lineage_exc).__name__}]}
                                         if DOA_SIEM_LINEAGE_STATUS else {})
            _lineage = state["siem_lineage"]
            # DOA_SIEM_LINEAGE_STATUS / _FAIL_FAST: the SIEM reads that failed ("failed").
            _lineage_failed = _lineage.get("failed") or []
            _exchange_log(
                alert,
                f"received the SIEM lineage of pid {_lineage_process['pid']}: "
                + (f"{len(_lineage.get('children') or [])} child processes, "
                   f"{len(_lineage.get('targets') or [])} target URLs, {len(_lineage.get('requests') or [])} "
                   f"request sockets, login origin {(_lineage.get('origin') or {}).get('ip') or 'not seen'}"
                   if _lineage.get("host") else
                   f"unavailable, the SIEM failed {len(_lineage_failed)} read(s) "
                   f"({', '.join(sorted({str(f.get('error')) for f in _lineage_failed}))})"
                   if _lineage_failed else "the process is not in the SIEM rows"),
            )

        # Late VAT — UC3-SC1 (siem_doa) flow: VAT runs AFTER GNN + SIEM event
        # logs so the post-correlation bundle is enriched with vulnerability
        # context, matching the SIEM→CTI→GNN→LLM→SIEM→VAT use-case sequence.
        # No-op for UC2-SC1 (VAT already ran early). Real-data only.
        if not state.get("_vat_already_run"):
            logger.info("Running late VAT enrichment after SIEM (UC3-SC1 / siem_doa flow)")
            update_task_progress(task_id, "fetching_vat", 79, "Querying Vulnerability Assessment Tool (post-SIEM)...")
            try:
                _prefetched_vat = None
                if vat_future is not None:
                    # ALWAYS drain the future before deciding anything. Cancelling
                    # an asyncio.to_thread future does NOT stop the thread, and VAT
                    # serialises server-side, so a synchronous query issued while
                    # the prefetch socket is still open would queue behind it and
                    # cost a second full round trip — worse than never prefetching.
                    _vat_payload = None
                    _await_started = time.time()
                    try:
                        _vat_payload = await vat_future
                    except Exception as _pf_exc:  # noqa: BLE001
                        logger.warning(
                            "VAT prefetch failed (%s) — falling back to a synchronous query",
                            _pf_exc,
                        )
                    _residual_ms = int((time.time() - _await_started) * 1000)

                    # Trust it only if it asked about exactly the IPs the
                    # synchronous call would ask about now; otherwise we would be
                    # fetching less than the documented stage requires.
                    _ips_now = _resolve_vat_ips(state, alert)
                    if _vat_payload is not None and _ips_now == vat_prefetch_ips:
                        _prefetched_vat = _vat_payload
                        # Report the residual explicitly: once the prefetch lands,
                        # the VAT stage timestamps collapse to ~0 and the saving
                        # would otherwise be invisible in the logs.
                        logger.info(
                            "VAT prefetch consumed at the documented post-SIEM stage: "
                            "%d IP(s), in flight %.2fs, residual wait here %d ms "
                            "(hidden behind the GNN + SIEM stages)",
                            len(vat_prefetch_ips),
                            time.time() - vat_prefetch_started,
                            _residual_ms,
                        )
                    elif _vat_payload is not None:
                        logger.info(
                            "VAT prefetch discarded: IP set changed during the run "
                            "(prefetched %s, now %s) — querying synchronously",
                            vat_prefetch_ips, _ips_now,
                        )

                if _prefetched_vat is not None:
                    alert = _apply_vat_enrichment(state, alert, _prefetched_vat)
                else:
                    alert = _perform_vat_enrichment(state, alert, enrichment_policy)
                state["alert"] = alert
            except Exception as _late_vat_exc:
                logger.warning(f"Late VAT enrichment failed: {_late_vat_exc}")
                state["errors"].append(f"VAT enrichment error (late): {_late_vat_exc}")
            finally:
                state["_vat_already_run"] = True
        elif vat_future is not None:
            # VAT ran early after all (e.g. an early-stage failure set the flag).
            # Drain rather than cancel: the thread cannot be cancelled and would
            # otherwise outlive this block holding an executor slot.
            try:
                await vat_future
            except Exception as _drop_exc:  # noqa: BLE001
                logger.debug("Discarded VAT prefetch after early VAT ran: %s", _drop_exc)

        # Step 5: Second correlation pass — always skipped (single GNN pass with
        # VAT context runs at Step 2; a second pass is redundant and adds latency).
        if state.get("_skip_post_vat_correlation"):
            logger.info("Step 5 (post-VAT correlation) skipped — single GNN pass already ran with VAT context")
            state["decision_points"].append(
                {
                    "stage": "correlation_post_vat",
                    "decision": "Skipped — single GNN pass with VAT context is sufficient",
                }
            )
        try:
            if not state.get("_skip_post_vat_correlation"):
                # skip_if_existing_bundle=True: if GNN already returned a bundle
                # from the initial pass, skip the post-VAT re-run.  The second
                # pass adds marginal improvement (richer 44-object input vs 10)
                # but blocks for up to GNN_RABBITMQ_TIMEOUT (120s+) and is the
                # step most likely to be interrupted by a rolling update mid-workflow.
                # The first-pass GNN bundle (attack patterns, relationships) is
                # already merged into state["gnn_bundle"] and will be included in
                # the final STIX output via include_gnn_bundle=True below.
                await _run_correlation_pass(
                    state,
                    alert,
                    task_id,
                    enrichment_policy,
                    pass_name="post_vat",
                    build_percent=80,
                    send_percent=85,
                    skip_if_existing_bundle=True,
                )

            # Await the concurrent Security-agent reasoning (DOA_PARALLEL_ANALYZE)
            # BEFORE the narrative, so the reasoning LLM calls and the narrative LLM
            # call don't contend on the same SecLLM endpoint. No-op when the flag is
            # off (the synchronous Step 3 call already ran).
            if DOA_PARALLEL_ANALYZE and analysis_future is not None:
                try:
                    analysis_result = await analysis_future
                    _apply_security_analysis_result(state, task_id, analysis_result)
                except Exception as e:
                    logger.error(f"Error in Security agent analysis: {str(e)}")
                    state["errors"].append(f"Security agent analysis error: {str(e)}")
                    update_task_progress(
                        task_id, "error", 60, f"Error in Security agent analysis: {str(e)}"
                    )

            # Step 5b: LLM analyst narrative — descriptive context for the final
            # report, synthesised from the initial alert and the bundle it arrived
            # with, the VAT/CVE descriptions, the SIEM query result and the GNN's
            # techniques and CVEs. Best-effort and never authors STIX SDOs
            # (attached as the report's x_doa_llm_analysis property).
            try:
                _llm_narrative = None if not _llm_on else generate_analyst_narrative(
                    alert,
                    vat_context={
                        "vulnerability_records": state.get("vulnerability_records", []),
                        "vat_asset_objects": state.get("vat_asset_objects", []),
                    },
                    siem_context={
                        "recent_events": state.get("siem_recent", {}),
                        "entity_hits": state.get("siem_entity_hits", {}),
                        "sigma_query": state.get("siem_sigma_query", {}),
                        # What the recent-events query was, so the prompt can say
                        # what its rows are: records returned for this asset in this
                        # window, not records assessed as malicious. The total only
                        # when the Collector reported one (DOA_NARRATIVE_SIEM_TOTAL).
                        "asset_ip": _resolve_alert_asset_ip(alert),
                        "indexes": state.get("_siem_recent_index"),
                        "window": state.get("_siem_recent_window"),
                        "total": (
                            state.get("_siem_recent_total")
                            if DOA_NARRATIVE_SIEM_TOTAL and state.get("_siem_recent_total_reported")
                            else None
                        ),
                    },
                    gnn_context={
                        "gnn_bundle": state.get("gnn_bundle"),
                        # Lets the narrative drop DOA's own earlier output echoed
                        # back in the GNN reply, as the final build does.
                        "author_identity": state.get("author_identity"),
                    },
                )
                if _llm_narrative:
                    state["llm_narrative"] = _llm_narrative
                    state["decision_points"].append({
                        "stage": "llm_narrative",
                        "decision": "Generated LLM analyst narrative for final report",
                        "sources": _llm_narrative.get("sources", []),
                    })
            except Exception as _narr_exc:
                logger.warning("LLM analyst narrative step failed (non-fatal): %s", _narr_exc)

            # Step 6: Generate clean STIX report with any fetched GNN bundle included.
            # Every source has answered by now; the two exchange lines around the
            # build carry the run's id, so the time from all the data in hand to the
            # final STIX can be measured per run.
            update_task_progress(
                task_id, "generating_stix", 90, "Generating clean STIX 2.1 report..."
            )
            # The CVE values read during the GNN wait (Step 2d), plus one read for
            # any CVE the GNN, VAT or SIEM added since; both before the build timer.
            vuln_scores: Dict[str, Any] = {}
            if vuln_scores_future is not None:
                try:
                    vuln_scores = dict(await vuln_scores_future or {})
                except Exception as _vs_exc:  # noqa: BLE001
                    logger.debug("CVE values read during the GNN wait failed: %s", _vs_exc)
            _late_cves = [c for c in _known_cves(state, alert) if c not in vuln_scores_asked]
            if _late_cves:
                try:
                    vuln_scores.update(await asyncio.to_thread(fetch_vulnerability_scores, _late_cves) or {})
                except Exception as _vs_exc:  # noqa: BLE001
                    logger.debug("CVE values read before the build failed: %s", _vs_exc)
            _exchange_log(alert, "received all the data, building the final STIX report", flag="data-received")
            _stix_started = time.monotonic()
            # final_build=True turns on the output-quality fixes. It is passed HERE
            # ONLY: the pre-GNN build in _run_correlation_pass, which is what the
            # GNN receives, keeps the default and stays exactly as it is.
            _final_input = _build_correlation_input(state, alert, include_gnn_bundle=True)
            _final_input["x_doa_vuln_scores"] = vuln_scores
            if (state.get("siem_lineage") or {}).get("host"):
                _final_input["x_doa_siem_lineage"] = state["siem_lineage"]
            elif "siem_lineage" in state and (DOA_ALERT_HOST_AS_ATTACKER_WITHOUT_LINEAGE
                                              or (state["siem_lineage"] or {}).get("failed")):
                # The lineage was asked for and gave nothing: the build then takes the
                # alert's host as the attacker (DOA_ALERT_HOST_AS_ATTACKER_WITHOUT_LINEAGE)
                # and says on the report why the SIEM gave none (DOA_SIEM_LINEAGE_STATUS).
                _final_input["x_doa_siem_lineage_missing"] = {
                    "failed": list((state["siem_lineage"] or {}).get("failed") or [])}
            _coverage: Dict[str, Any] = {}
            stix_result = generate_stix_bundle(_final_input, final_build=True, coverage_out=_coverage)
            if _coverage:
                # What became of each object and relationship of the input report.
                state["decision_points"].append({
                    "stage": "input_report_coverage",
                    **{k: v for k, v in _coverage.items() if k != "entries"},
                    "entries": _coverage.get("entries", [])[:DOA_INPUT_LEDGER_MAX_ENTRIES],
                    **({"entries_left_out": len(_coverage["entries"]) - DOA_INPUT_LEDGER_MAX_ENTRIES}
                       if len(_coverage.get("entries") or []) > DOA_INPUT_LEDGER_MAX_ENTRIES else {}),
                })
            _exchange_log(
                alert,
                f"final STIX report built in {time.monotonic() - _stix_started:.3f} s: "
                f"{len((stix_result or {}).get('objects') or []) if isinstance(stix_result, dict) else 0} objects",
                flag="stix-built", bundle=stix_result,
            )
            state["stix_object"] = stix_result

            # Publish final STIX to OpenCTI before RM handoff.
            # The final is published under the SAME report id as the pre-GNN bundle,
            # so this UPSERTS — the enriched final content replaces the pre-GNN
            # report. Watchlist-only bundles are published too when
            # DOA_PUBLISH_FINAL_WHEN_WATCHLIST is set (default), so the report in
            # OpenCTI always reflects the final result rather than a stale pre-GNN
            # snapshot. The final always carries DOA_FINAL_REPORT_MARKER_LABEL and
            # DOA's webhook ingress short-circuits on it, so there is no re-trigger
            # loop even for watchlist-only publishes.
            _pre_rpt = next(
                (o for o in ((state.get("stix_object") or {}).get("objects") or []) if o.get("type") == "report"),
                None,
            )
            _is_wl_pre = _pre_rpt is not None and "watchlist-only" in (_pre_rpt.get("labels") or [])
            _publish_final = bool(state.get("stix_object")) and DOA_PUBLISH_FINAL_STIX_TO_OPENCTI and (
                not _is_wl_pre or DOA_PUBLISH_FINAL_WHEN_WATCHLIST
            )
            if _publish_final:
                # Stamp the final report with a marker label so the OpenCTI playbook
                # can be configured to ignore DOA-enriched reports and NOT re-trigger
                # the GNN correlation flow (the pre-GNN publish inside the GNN step is
                # the single intended GNN trigger). This breaks the publish→playbook→
                # GNN re-run loop where GNN effectively executed twice per alert.
                _stamp_report_label(state.get("stix_object"), DOA_FINAL_REPORT_MARKER_LABEL)
                # OpenCTI gets its own copy: no id-only-named attack-patterns, and a
                # readable description with the SIEM run id. doa_rm/doa_fa below
                # still project state["stix_object"].
                _opencti_final, _opencti_final_info = _final_bundle_for_opencti(state["stix_object"], alert)
                # OpenCTI applies an upsert only when its confidence is at least the
                # stored one: a final below this run's pre-GNN copy (the SIEM floor)
                # left that copy as it was, without the use-case label and the GNN
                # content. Asked only then, so other runs make no extra call.
                _final_rpt = next((o for o in _opencti_final.get("objects") or []
                                   if isinstance(o, dict) and o.get("type") == "report"), {})
                _final_conf = _final_rpt.get("confidence")
                _pre_confs = [
                    o.get("confidence") for _run in (state.get("correlation_runs") or {}).values()
                    for o in ((_run or {}).get("pre_correlation_bundle") or {}).get("objects") or []
                    if isinstance(o, dict) and o.get("type") == "report" and isinstance(o.get("confidence"), int)
                ]
                _needs_lowering = isinstance(_final_conf, int) and any(c > _final_conf for c in _pre_confs)
                if _needs_lowering and lower_report_confidence(str(_final_rpt.get("id") or ""), _final_conf):
                    _opencti_final_info["stored_confidence_lowered_to"] = _final_conf
                    _needs_lowering = False
                # DOA_OPENCTI_DROP_PRE_GNN_LABELS (UC3-SC3): the labels this run's pre-GNN copy
                # had and this copy does not (its 'siem-triggered') come off the stored report;
                # a copy OpenCTI stores late loses them in _recheck_final_report.
                _stale_labels = tuple(sorted({
                    str(label) for _run in (state.get("correlation_runs") or {}).values()
                    for o in ((_run or {}).get("pre_correlation_bundle") or {}).get("objects") or []
                    if isinstance(o, dict) and o.get("type") == "report" for label in o.get("labels") or []
                } - {str(label) for label in _final_rpt.get("labels") or []})) if (
                    DOA_OPENCTI_DROP_PRE_GNN_LABELS and _alert_ctx(alert).get("use_case") == "UC3-SC3") else ()
                _labels_removed = remove_stored_report_labels(str(_final_rpt.get("id") or ""), _stale_labels)
                if _labels_removed:
                    _opencti_final_info["stored_labels_removed"] = _labels_removed
                _stale_labels = tuple(label for label in _stale_labels if label not in _labels_removed)
                state["decision_points"].append({"stage": "opencti_final_copy", **_opencti_final_info})
                opencti_publish_result = publish_stix_bundle_to_opencti(_opencti_final)
                state["opencti_publish_result"] = opencti_publish_result
                if opencti_publish_result.get("success"):
                    _exchange_log(alert, "sent the final report to OpenCTI", bundle=_opencti_final)
                    if _needs_lowering:
                        _recheck_final_report(_opencti_final, str(_final_rpt.get("id") or ""), _final_conf, task_id,
                                              labels=_stale_labels)
                else:
                    publish_error = opencti_publish_result.get("error") or opencti_publish_result.get("message") or "unknown error"
                    logger.warning("Failed to publish STIX output to OpenCTI: %s", publish_error)
                    state["errors"].append(f"OpenCTI publish error: {publish_error}")
                state["decision_points"].append(
                    {
                        "stage": "publish_opencti",
                        "decision": "Published STIX output to OpenCTI" if opencti_publish_result.get("success") else "Failed to publish STIX output to OpenCTI",
                        "watchlist_only": _is_wl_pre,
                        "endpoint": opencti_publish_result.get("endpoint"),
                        "mutation": opencti_publish_result.get("mutation"),
                        "error": opencti_publish_result.get("error"),
                    }
                )
                if _is_wl_pre:
                    logger.info(
                        "Published watchlist-only final report to OpenCTI (upsert over pre-GNN report; marker label set)"
                    )
            elif state.get("stix_object") and _is_wl_pre:
                state["opencti_publish_result"] = {"success": False, "skipped": True, "reason": "watchlist-only"}
                state["decision_points"].append(
                    {
                        "stage": "publish_opencti",
                        "decision": "Skipped OpenCTI publish — watchlist-only bundle (prevents circular webhook loop)",
                        "reason": "watchlist-only",
                    }
                )
            elif state.get("stix_object"):
                state["decision_points"].append(
                    {
                        "stage": "publish_opencti",
                        "decision": "Skipped OpenCTI publish",
                        "reason": "DOA_PUBLISH_FINAL_STIX_TO_OPENCTI is disabled",
                    }
                )

            # Bidirectional OpenCTI enrichment: query back for existing threat intel
            if state.get("opencti_publish_result", {}).get("success"):
                try:
                    merged = ((alert.get("static_stix_enrichment") or {}).get("merged") or {})
                    bi_cves = list(merged.get("cves", []))
                    bi_ips = list(merged.get("ips", []))
                    if bi_cves or bi_ips:
                        opencti_related = query_opencti_for_related_threat_intel(cves=bi_cves, ips=bi_ips)
                        state["opencti_bidirectional"] = opencti_related
                        state["decision_points"].append({
                            "stage": "opencti_bidirectional",
                            "decision": "Queried OpenCTI for related threat intelligence",
                            "cves_checked": len(bi_cves),
                            "ips_checked": len(bi_ips),
                            "found_objects": opencti_related.get("found_objects", 0),
                        })
                except Exception as exc:
                    logger.warning("OpenCTI bidirectional enrichment failed: %s", exc)
                    state["errors"].append(f"OpenCTI bidirectional error: {exc}")

            # context.rm_fa_handoff False (UC3-SC3 without DOA_UC3_SC3_RM_FA_HANDOFF):
            # the result stays in OpenCTI; nothing goes to doa_rm, doa_fa or the
            # external remediation manager.
            _handoff_on = _alert_ctx(alert).get("rm_fa_handoff") is not False
            if not _handoff_on and state.get("stix_object"):
                logger.info("No doa_rm/doa_fa handoff for %s: the enriched report stays in OpenCTI", _uc_tag or "this alert")
                state["decision_points"].append({
                    "stage": "publish_stix",
                    "decision": "Skipped the doa_rm/doa_fa handoff; the enriched report is published to OpenCTI only",
                    "use_case": _uc_tag,
                })

            # The TLP marking the doa_rm/doa_fa messages carry, as on the OpenCTI copy.
            _tlp = _report_tlp(alert) if _handoff_on and state.get("stix_object") else {}
            _tlp_note = f", marked {_tlp['definition']}" if _tlp else ""

            # Publish a *slim* RM-projected bundle to the RM queue.  The
            # projection drops adversary SDOs (malware/intrusion-set/threat-actor)
            # and background SIEM-only attack-patterns that the RM has no
            # remediation playbook for; the full bundle still goes to FA.
            if _handoff_on and RABBITMQ_AVAILABLE and RABBITMQ_STIX_QUEUE and state.get("stix_object"):
                try:
                    rm_bundle = _stamp_marking(_stamp_run_id(
                        slim_bundle_for_transport(project_bundle_for_rm(
                            state["stix_object"],
                            drop_gnn_only_vulns=DOA_RM_DROP_GNN_ONLY_CVES and _alert_source_is_siem(alert))),
                        _queue_run_id(alert, state["stix_object"]),
                    ), _tlp)
                    if DOA_RM_REPORT_AS_OPENCTI and _alert_source_is_siem(alert):
                        _gnn_res = state.get("gnn_result") if isinstance(state.get("gnn_result"), dict) else {}
                        rm_bundle = report_as_opencti_holds_it(rm_bundle, _gnn_res.get("gnn_bundle"))
                    state["stix_object_rm"] = rm_bundle
                    _rm_rpt = next(
                        (o for o in rm_bundle.get("objects", []) if o.get("type") == "report"),
                        None,
                    )
                    _wl_only = _rm_rpt is not None and "watchlist-only" in (
                        _rm_rpt.get("labels") or []
                    )
                    _rm_publish_wl = str(os.getenv("DOA_RM_PUBLISH_WATCHLIST", "false")).strip().lower() in {"1", "true", "yes", "on"}
                    if _wl_only and not _rm_publish_wl:
                        logger.info(
                            "[RM-SKIP watchlist-only] Suppressed RM publication — "
                            "bundle has no SIEM corroboration; RM has no remediation "
                            "playbook for advisory-only threat reports."
                        )
                        state["rabbitmq_publish_result"] = {
                            "success": False,
                            "skipped": True,
                            "reason": "watchlist-only",
                            "queue": RABBITMQ_STIX_QUEUE,
                            "object_count": len(rm_bundle.get("objects", [])),
                            "projection": "rm",
                        }
                        state["decision_points"].append(
                            {
                                "stage": "publish_stix",
                                "decision": "Skipped RM publication — watchlist-only bundle",
                                "queue": RABBITMQ_STIX_QUEUE,
                                "object_count": len(rm_bundle.get("objects", [])),
                                "projection": "rm",
                                "reason": "watchlist-only",
                            }
                        )
                    else:
                        if _wl_only and _rm_publish_wl:
                            logger.info(
                                "[RM-OVERRIDE watchlist-only] DOA_RM_PUBLISH_WATCHLIST=true — "
                                "publishing watchlist-only bundle to RM queue anyway."
                            )
                        # Compact JSON: same content, no separator spaces.
                        publish_message(RABBITMQ_STIX_QUEUE, rm_bundle, declare=True, durable=True, compact=True)
                        _exchange_log(alert, f"sent the final report to the RM ({RABBITMQ_STIX_QUEUE}{_tlp_note})",
                                      bundle=rm_bundle)
                        state["rabbitmq_publish_result"] = {
                            "success": True,
                            "queue": RABBITMQ_STIX_QUEUE,
                            "object_count": len(rm_bundle.get("objects", [])),
                            "projection": "rm",
                            "watchlist_override": bool(_wl_only and _rm_publish_wl),
                        }
                        state["decision_points"].append(
                            {
                                "stage": "publish_stix",
                                "decision": (
                                    "Published RM-projected STIX output to RM queue"
                                    + (" (watchlist-only override)" if _wl_only and _rm_publish_wl else "")
                                ),
                                "queue": RABBITMQ_STIX_QUEUE,
                                "object_count": len(rm_bundle.get("objects", [])),
                                "projection": "rm",
                                **({"marking": _tlp["definition"], "marking_from": _tlp["from"]} if _tlp else {}),
                            }
                        )
                except Exception as pe:
                    logger.warning(f"Failed to publish STIX to RabbitMQ: {pe}")
                    state["rabbitmq_publish_result"] = {
                        "success": False,
                        "queue": RABBITMQ_STIX_QUEUE,
                        "error": str(pe),
                    }
                    state["errors"].append(f"RabbitMQ publish error: {pe}")
                    state["decision_points"].append(
                        {
                            "stage": "publish_stix",
                            "decision": "Failed to publish STIX output to RabbitMQ",
                            "queue": RABBITMQ_STIX_QUEUE,
                            "error": str(pe),
                        }
                    )

            # Publish the FA-projected STIX bundle to the FA queue.  FA gets
            # the broader CTI context (adversaries, observation infra) that
            # is stripped from RM.  context.fa_handoff False (UC3-SC4 through
            # the SIEM): doa_rm only, as the UC3-SC4 chain has no FA.
            _fa_on = _alert_ctx(alert).get("fa_handoff") is not False
            if _handoff_on and not _fa_on and state.get("stix_object"):
                logger.info("No doa_fa handoff for %s: the report goes to the RM only", _uc_tag or "this alert")
                state["decision_points"].append({
                    "stage": "publish_stix_fa",
                    "decision": "Skipped the doa_fa handoff; the report goes to doa_rm only",
                    "use_case": _uc_tag,
                })
            if _handoff_on and _fa_on and RABBITMQ_AVAILABLE and RABBITMQ_FA_QUEUE and state.get("stix_object"):
                try:
                    fa_bundle = _stamp_marking(_stamp_run_id(
                        slim_bundle_for_transport(project_bundle_for_fa(state["stix_object"])),
                        _queue_run_id(alert, state["stix_object"]),
                    ), _tlp)
                    state["stix_object_fa"] = fa_bundle
                    publish_message(RABBITMQ_FA_QUEUE, fa_bundle, declare=True, durable=True, compact=True)
                    _exchange_log(alert, f"sent the final report to the FA ({RABBITMQ_FA_QUEUE}{_tlp_note})",
                                  bundle=fa_bundle)
                    state["rabbitmq_fa_publish_result"] = {
                        "success": True,
                        "queue": RABBITMQ_FA_QUEUE,
                        "object_count": len(fa_bundle.get("objects", [])),
                        "projection": "full",
                    }
                    state["decision_points"].append(
                        {
                            "stage": "publish_stix_fa",
                            "decision": "Published full STIX output to FA queue",
                            "queue": RABBITMQ_FA_QUEUE,
                            "object_count": len(fa_bundle.get("objects", [])),
                            "projection": "full",
                            **({"marking": _tlp["definition"], "marking_from": _tlp["from"]} if _tlp else {}),
                        }
                    )
                except Exception as pe:
                    logger.warning(f"Failed to publish STIX to FA queue: {pe}")
                    state["rabbitmq_fa_publish_result"] = {
                        "success": False,
                        "queue": RABBITMQ_FA_QUEUE,
                        "error": str(pe),
                    }
                    state["errors"].append(f"RabbitMQ FA publish error: {pe}")
                    state["decision_points"].append(
                        {
                            "stage": "publish_stix_fa",
                            "decision": "Failed to publish STIX output to FA RabbitMQ queue",
                            "queue": RABBITMQ_FA_QUEUE,
                            "error": str(pe),
                        }
                    )

            if _handoff_on and state.get("stix_object") and is_external_remediation_enabled():
                remediation_payload = _build_remediation_payload(task_id, state)
                remediation_publish_result = publish_incident_report(remediation_payload)
                state["remediation_publish_result"] = remediation_publish_result
                if not remediation_publish_result.get("success"):
                    remediation_error = remediation_publish_result.get("error") or remediation_publish_result.get("message") or "unknown error"
                    logger.warning("Failed to deliver incident report to external remediation manager: %s", remediation_error)
                    state["errors"].append(f"External remediation publish error: {remediation_error}")
                state["decision_points"].append(
                    {
                        "stage": "publish_remediation",
                        "decision": "Delivered enriched incident report to external remediation manager" if remediation_publish_result.get("success") else "Failed to deliver enriched incident report to external remediation manager",
                        "endpoint": remediation_publish_result.get("endpoint"),
                        "http_status": remediation_publish_result.get("http_status"),
                        "error": remediation_publish_result.get("error") or remediation_publish_result.get("message"),
                    }
                )
            elif state.get("stix_object"):
                state["decision_points"].append(
                    {
                        "stage": "publish_remediation",
                        "decision": "Skipped external remediation publish",
                        "reason": "EXTERNAL_REMEDIATION_ENABLED is disabled",
                    }
                )
            
            # Update decision points with STIX format information
            objects_created = len(stix_result.get("objects", []))
            bundle_id = stix_result.get("id")
            
            state["decision_points"].append(
                {
                    "stage": "generate_stix",
                    "decision": "Generated STIX bundle from input data only (no LLM-generated CTI)",
                    "objects_created": objects_created,
                    "bundle_id": bundle_id,
                    "stix_compliant": True,
                    "format": "STIX 2.1",
                }
            )
            update_task_progress(
                task_id, "generating_stix", 90, f"STIX bundle generated with {objects_created} objects"
            )
        except Exception as e:
            logger.error(f"Error generating STIX: {str(e)}")
            state["errors"].append(f"STIX generation error: {str(e)}")
            update_task_progress(
                task_id, "error", 90, f"Error generating STIX: {str(e)}"
            )

        # Step 4: Store in Redis
        update_task_progress(
            task_id, "storing", 95, "Storing threat intelligence analysis in Redis..."
        )
        # Derived BEFORE the storage try below, and guarded on its own. Inside
        # that try a failure here would be caught by its except, so the record
        # would never be written and the run would end completed_with_warnings —
        # instrumentation destroying the thing it instruments. A timings failure
        # must cost the timings and nothing else.
        _stage_timings = _safe_stage_timings(task_id)
        try:
            correlation_runs = state.get("correlation_runs") or {}
            initial_pre_gnn_bundle = (correlation_runs.get("initial") or {}).get("pre_correlation_bundle", {})
            post_vat_pre_gnn_bundle = (correlation_runs.get("post_vat") or {}).get("pre_correlation_bundle", {})

            # Compact correlation run data for storage: keep metadata, drop full
            # bundle copies (the final stix_object already contains the output).
            compact_correlation_runs = {}
            for run_key, run_val in correlation_runs.items():
                if not isinstance(run_val, dict):
                    compact_correlation_runs[run_key] = run_val
                    continue
                entry: Dict[str, Any] = {}
                for k, v in run_val.items():
                    if k == "pre_correlation_bundle":
                        entry[k] = {"object_count": len((v or {}).get("objects", []))} if isinstance(v, dict) else {}
                    elif k == "gnn_result" and isinstance(v, dict):
                        entry[k] = {rk: rv for rk, rv in v.items() if rk != "gnn_bundle"}
                    else:
                        entry[k] = v
                compact_correlation_runs[run_key] = entry

            # Compact PID correlation: keep summary counts, drop raw records
            raw_pid_corr = state.get("siem_pid_correlation") or {}
            compact_pid_corr: Dict[str, Any] = {}
            if isinstance(raw_pid_corr, dict):
                correlated = raw_pid_corr.get("correlated")
                if isinstance(correlated, dict):
                    summary: Dict[str, Any] = {}
                    for pid, detail in correlated.items():
                        if isinstance(detail, dict):
                            summary[pid] = {k: len(v) if isinstance(v, list) else v for k, v in detail.items()}
                    compact_pid_corr = {"correlated_summary": summary}
                else:
                    compact_pid_corr = raw_pid_corr

            # Prepare complete data structure for Redis storage
            alert_data = {
                "alert": alert,
                "source": alert.get("source", "unknown"),
                "severity": alert.get("severity", "unknown"),
                "pre_gnn_stix_bundle": post_vat_pre_gnn_bundle or initial_pre_gnn_bundle,
                "initial_pre_gnn_stix_bundle": initial_pre_gnn_bundle,
                "correlation_runs": compact_correlation_runs,
                "merged_cti": {
                    "opencti_result": state.get("initial_cti", {}),
                    "pre_gnn_opencti_publish_results": state.get("pre_gnn_opencti_publish_results"),
                    "opencti_publish_result": state.get("opencti_publish_result"),
                    "gnn_result": state.get("gnn_result"),
                    "rabbitmq_publish_result": state.get("rabbitmq_publish_result"),
                    "remediation_publish_result": state.get("remediation_publish_result"),
                },
                "siem_recent": state.get("siem_recent", {}),
                "siem_entity_hits": state.get("siem_entity_hits", {}),
                "siem_sigma_query": state.get("siem_sigma_query", {}),
                "siem_pid_correlation": compact_pid_corr,
                "siem_temporal_windows": state.get("siem_temporal_windows", {}),
                "siem_fanout": state.get("siem_fanout", {}),
                "siem_lineage": state.get("siem_lineage", {}),
                "opencti_bidirectional": state.get("opencti_bidirectional", {}),
                "vat_product_families": state.get("vat_product_families", {}),
                "vulnerability_records": state.get("vulnerability_records", []),
                "vulnerability_summary": _summarize_vulnerability_records(state.get("vulnerability_records", []) or []),
                "stix_object": state["stix_object"],
                # The RM projection is the payload the Remediation Manager
                # actually receives, and it differs from `stix_object` by design
                # (adversary SDOs are dropped). It was built, published and then
                # discarded, so nothing could be checked against what shipped.
                "stix_object_rm": state.get("stix_object_rm"),
                # Narrative plus the prompt that produced it. The prompt is the
                # only reference for whether the narrative is faithful to its
                # input, as opposed to merely consistent with a bundle the model
                # was never shown.
                "llm_narrative": state.get("llm_narrative"),
                "stage_timings": _stage_timings,
                "llm_runtime": _llm_runtime_record(),
                "analysis_result": state["analysis_result"],
                "decision_points": state.get("decision_points", []),
                "errors": state.get("errors", []),
                "progress": state.get("progress", {}),
                "workflow_summary": _build_workflow_summary(state),
                "created_at": datetime.now().isoformat(),
                "task_id": task_id,
            }
            
            # Save to Redis with a 24-hour expiry
            save_result = save_alert_data(task_id, alert_data, expiry_hours=24)
            
            if save_result.get("success", False):
                logger.info(f"Alert data saved to Redis with ID {task_id}")
            else:
                logger.error(f"Failed to save alert data to Redis: {save_result.get('error', 'Unknown error')}")
                state["errors"].append(f"Redis storage error: {save_result.get('error', 'Unknown error')}")
        except Exception as e:
            logger.error(f"Error storing data in Redis: {str(e)}")
            state["errors"].append(f"Redis storage error: {str(e)}")

        # Step 5: Complete workflow
        if state["errors"]:
            status = "completed_with_warnings" if state["stix_object"] else "failed"
            percent = 100 if state["stix_object"] else 99
            message = (
                f"Completed with {len(state['errors'])} warnings"
                if state["stix_object"]
                else "Failed to complete workflow"
            )
        else:
            status = "completed"
            percent = 100
            message = "Threat intelligence analysis completed successfully"

        update_task_progress(task_id, status, percent, message)

        # Save final state
        state["progress"]["completed_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        state["progress"]["final_status"] = status

        return state

    except Exception as e:
        logger.error(f"Critical error in workflow: {str(e)}")
        update_task_progress(task_id, "failed", 0, f"Critical error: {str(e)}")
        return {"error": str(e), "task_id": task_id}
    finally:
        # Drain any VAT prefetch still in flight. An asyncio.to_thread future
        # cannot be cancelled, so without this an aborted run leaves a thread
        # blocked in requests for up to VULN_SCANNER_TIMEOUT holding a default
        # executor slot, plus an unretrieved-exception warning.
        if vat_future is not None and not vat_future.done():
            try:
                await vat_future
            except Exception as _vat_drain_exc:  # noqa: BLE001
                logger.debug("VAT prefetch drained during teardown: %s", _vat_drain_exc)
        # Same for the SIEM recent-events prefetch: never cancelled, always drained.
        if siem_recent_future is not None and not siem_recent_future.done():
            try:
                await siem_recent_future
            except Exception as _siem_drain_exc:  # noqa: BLE001
                logger.debug("SIEM recent prefetch drained during teardown: %s", _siem_drain_exc)
        # And the parallel security analysis: its result is discarded here.
        if analysis_future is not None and not analysis_future.done():
            try:
                await analysis_future
            except Exception as _analysis_drain_exc:  # noqa: BLE001
                logger.debug("Security analysis drained during teardown: %s", _analysis_drain_exc)
        _exchange_log(alert, f"finished: {(task_progress.get(task_id) or {}).get('status') or 'unknown'} "
                             f"in {time.monotonic() - _run_started:.2f} s", flag="end",
                      bundle=state.get("stix_object") if "state" in locals() else None)
        # Close this run's log file and unbind its task_id (idempotent no-ops when
        # DOA_RUN_LOGS is off).
        end_run_logfile(_run_log_handler)
        reset_run_context(_run_token)

@app.get("/task_status/{task_id}")
async def get_task_status(task_id: str):
    """Get the status of a task."""
    if task_id not in task_progress:
        raise HTTPException(status_code=404, detail="Task not found")

    return {
        "task_id": task_id,
        **task_progress[task_id]
    }


# --------------------------------------------------------------------------- #
# Per-run log files (logs/runs/<task_id>.log). These follow the app's global
# auth model: protected when REQUIRE_API_KEY=true, open otherwise. The DELETE
# routes are destructive — enable auth if this port is ever externally exposed.
# --------------------------------------------------------------------------- #
@app.get("/logs/runs")
async def list_run_log_files():
    """List per-run log files (newest first)."""
    files = list_run_logs()
    return {"count": len(files), "runs": files}


@app.get("/logs/runs/{task_id}")
async def get_run_log_file(task_id: str):
    """Return one run's log file as plain text (404 if it does not exist)."""
    content = read_run_log(task_id)
    if content is None:
        raise HTTPException(status_code=404, detail=f"No log file for run {task_id}")
    return PlainTextResponse(content)


@app.delete("/logs/runs/{task_id}")
async def delete_run_log_file(task_id: str):
    """Delete one run's log file."""
    deleted = delete_run_log(task_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"No log file for run {task_id}")
    return {"task_id": task_id, "deleted": True}


@app.delete("/logs/runs")
async def purge_run_log_files(older_than_hours: Optional[float] = Query(None, ge=0, allow_inf_nan=False)):
    """Purge run log files. Without ?older_than_hours=N deletes all; with it,
    deletes only files older than N hours. Returns the number deleted."""
    deleted = purge_run_logs(older_than_hours)
    return {"deleted": deleted, "older_than_hours": older_than_hours}

@app.get("/alert_results/{task_id}")
async def get_alert_results(task_id: str):
    """Get the complete results of an alert analysis."""
    try:
        result = get_alert_data(task_id)
        if not result or not result.get("success"):
            raise HTTPException(
                status_code=404, 
                detail=f"Results not found for task {task_id}"
            )
        
        return {
            "task_id": task_id,
            "summary": result["data"].get("workflow_summary", {}),
            "data": result["data"],
            "status": task_progress.get(task_id, {})
        }

    except HTTPException:
        # "Not found" stays a 404 instead of becoming a 500 below.
        raise
    except Exception as e:
        logger.error(f"Error retrieving results for task {task_id}: {str(e)}")
        raise HTTPException(
            status_code=500, 
            detail=f"Error retrieving results: {str(e)}"
        )

@app.post("/process_opencti_alert")
async def process_opencti_alert(alert_id: str = Body(...), background_tasks: BackgroundTasks = None):
    """Process a specific alert from OpenCTI by ID."""
    try:
        logger.info(f"Processing OpenCTI alert: {alert_id}")
        
        # Retrieve the specific alert from OpenCTI
        alert_result = get_single_alert_from_opencti(alert_id)
        if not alert_result or "alert" not in alert_result:
            raise HTTPException(
                status_code=404,
                detail=f"Alert {alert_id} not found in OpenCTI"
            )
        
        alert = alert_result["alert"]
        alert_context = alert.get("context") if isinstance(alert.get("context"), dict) else {}
        alert["context"] = {
            **alert_context,
            "enrichment": {
                **(alert_context.get("enrichment") if isinstance(alert_context.get("enrichment"), dict) else {}),
                "opencti": True,
            },
        }
        # Load the full report STIX bundle (attack-patterns incl. T1190,
        # courses-of-action, vulnerabilities, relationships) so the rich CTI
        # context flows into state["opencti_bundle"] without loss. Without this
        # the workflow only sees basic incident metadata and the pre-GNN bundle
        # loses the original alert's attack-patterns.
        if not isinstance(alert.get("opencti_bundle"), dict):
            try:
                report_bundle = fetch_report_bundle_from_opencti(alert_id)
                if isinstance(report_bundle, dict) and report_bundle.get("objects"):
                    alert["opencti_bundle"] = report_bundle
                    logger.info(
                        "process_opencti_alert: attached report bundle with %d objects to alert %s",
                        len(report_bundle.get("objects") or []), alert_id,
                    )
            except Exception as _rb_exc:
                logger.warning("process_opencti_alert: report bundle fetch failed for %s: %s", alert_id, _rb_exc)
        normalized_alert = normalize_alert_input(alert)
        task_id = str(uuid.uuid4())
        update_task_progress(
            task_id, "initiated", 0, "Task created, processing OpenCTI alert..."
        )
        
        # Start processing in the background
        background_tasks.add_task(_run_workflow_in_thread, normalized_alert, task_id)

        return {
            "message": "OpenCTI alert processing started",
            "task_id": task_id,
            "alert_id": alert_id,
            "status_url": f"/task_status/{task_id}",
            "result_endpoint": f"/alert_results/{task_id}",
        }
    except HTTPException:
        # "Not found" stays a 404 instead of becoming a 500 below.
        raise
    except Exception as e:
        logger.error(f"Error processing OpenCTI alert: {str(e)}")
        raise HTTPException(
            status_code=500, detail=f"Failed to process OpenCTI alert: {str(e)}"
        )

@app.get("/opencti/alerts")
async def get_opencti_alerts(limit: int = 10, days_back: int = 7):
    """Get recent alerts from OpenCTI."""
    try:
        alerts_result = get_alerts_from_opencti(limit=limit, days_back=days_back)
        alerts = alerts_result.get("alerts", [])
        
        return {
            "alerts": alerts,
            "count": len(alerts),
            "total": alerts_result.get("total", 0),
            "limit": limit,
            "days_back": days_back,
            "source": "OpenCTI",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        logger.error(f"Error retrieving OpenCTI alerts: {str(e)}")
        raise HTTPException(
            status_code=500, detail=f"Failed to retrieve alerts: {str(e)}"
        )

@app.get("/opencti/report/{report_id}")
async def get_opencti_report(report_id: str):
    """Fetch a published report by ID from OpenCTI with all contained objects."""
    try:
        result = fetch_report_from_opencti(report_id)
        if not result.get("success"):
            raise HTTPException(status_code=404, detail=result.get("error", "Report not found"))
        return result
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching OpenCTI report {report_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to fetch report: {e}")

def _webhook_payload_labels(body: Dict[str, Any]) -> List[str]:
    """Labels of the entities a playbook webhook payload carries: Shape 1 event
    data, and Shape 2 dataString (itself or its event data)."""
    labels: List[str] = []

    def _add(value: Any) -> None:
        for item in value if isinstance(value, list) else []:
            if isinstance(item, dict):
                item = item.get("value")
            if isinstance(item, str) and item:
                labels.append(item)

    def _events(container: Any) -> None:
        if not isinstance(container, dict):
            return
        for content_item in container.get("content") or []:
            if not isinstance(content_item, dict):
                continue
            for event in content_item.get("events") or []:
                data = event.get("data") if isinstance(event, dict) else None
                if isinstance(data, dict):
                    _add(data.get("labels"))

    _events(body)
    data_string = body.get("dataString")
    if isinstance(data_string, str):
        try:
            data_string = json.loads(data_string)
        except Exception:
            data_string = None
    if isinstance(data_string, dict):
        _add(data_string.get("labels"))
        _events(data_string)
    return labels


# Webhook dedup. OpenCTI retries a playbook webhook it got no timely answer for;
# a delivery whose run is still going, or finished within the TTL, starts no
# second run.
_WEBHOOK_DEDUP_TTL_S = _int_env("DOA_WEBHOOK_DEDUP_TTL_S", 300)
# A run with no progress update for this long is taken as dead (its task never
# started, or hung), so a new delivery may start it again.
_WEBHOOK_STALE_RUN_S = _int_env("DOA_WEBHOOK_STALE_RUN_S", 1800)
_WEBHOOK_DONE_STATUSES = {"completed", "completed_with_warnings"}
_WEBHOOK_TERMINAL_STATUSES = _WEBHOOK_DONE_STATUSES | {"failed"}
def _use_case_label(value: Any) -> str:
    """A report label as compared with the use-case labels: lower case, letters
    and digits only, so "UC3-SC3" and "uc3_sc3" match "uc3sc3"."""
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


# The use case of a report from OpenCTI, by the label its producer puts on it.
# UC3-SC3 (STDC report) goes to the GNN with no VAT, SIEM or LLM, and its enriched
# report goes back to OpenCTI (and to doa_rm/doa_fa with
# DOA_UC3_SC3_RM_FA_HANDOFF). A UC2-SC1 label, or no
# use-case label, runs UC2-SC1. Comma separated; UC3-SC3 empty: off, and the
# webhook runs exactly as before.
DOA_UC2_SC1_REPORT_LABELS = {
    _use_case_label(a) for a in os.getenv("DOA_UC2_SC1_REPORT_LABELS", "").split(",") if _use_case_label(a)
}
DOA_UC3_SC3_REPORT_LABELS = {
    _use_case_label(a) for a in os.getenv("DOA_UC3_SC3_REPORT_LABELS", "").split(",") if _use_case_label(a)
}
# UC3-SC4: the report goes to doa_rm as OpenCTI holds it, and nothing else runs
# (no GNN, VAT, SIEM, LLM or OpenCTI publish). Empty: off.
DOA_UC3_SC4_REPORT_LABELS = {
    _use_case_label(a) for a in os.getenv("DOA_UC3_SC4_REPORT_LABELS", "").split(",") if _use_case_label(a)
}
# UC3-SC3 runs the LLM steps of UC2-SC1 (triage, assessment, narrative; D6.1
# step 9) when true; false: GNN only, no LLM.
DOA_UC3_SC3_LLM = _env_bool("DOA_UC3_SC3_LLM", False)
# UC3-SC3 also sends its enriched report to doa_rm and doa_fa, as UC2-SC1 and
# UC3-SC1 do (OpenCTI as well). False: OpenCTI only, as before.
DOA_UC3_SC3_RM_FA_HANDOFF = _env_bool("DOA_UC3_SC3_RM_FA_HANDOFF", False)
_UC3_SC3_CONTEXT = {
    "use_case": "UC3-SC3",
    "llm": DOA_UC3_SC3_LLM,
    "rm_fa_handoff": DOA_UC3_SC3_RM_FA_HANDOFF,
    "enrichment": {"opencti": True, "vat": False, "gnn": True, "siem_recent": False, "siem_entity": False},
}
_UC3_SC4_CONTEXT = {"use_case": "UC3-SC4"}
# UC3-SC4 forwarding: the bundle sent to doa_rm carries an x_run_id, the report's
# own x_run_id reference (DOA_RUN_ID_FROM_INPUT_REPORT) else the bundle's id, as
# the UC2-SC1 messages do (_queue_run_id), so the RM, CMR and PSM logs of the run
# can be tied to it. Off (the default): forwarded as OpenCTI holds it.
DOA_UC3_SC4_FORWARD_RUN_ID = _env_bool("DOA_UC3_SC4_FORWARD_RUN_ID", False)
# UC3-SC4 through the SIEM: a siem_doa message whose top-level x_ucsc_id is one of
# these labels runs the UC3-SC1 flow as UC3-SC4: DOA's report says x_doa_use_case
# UC3-SC4, and it goes to doa_rm only (no doa_fa). The SIEM's own alerts carry no
# x_ucsc_id, so UC3-SC1 runs as before. Comma separated; empty (the default): off.
DOA_SIEM_UC3_SC4_MARKERS = {
    _use_case_label(a) for a in os.getenv("DOA_SIEM_UC3_SC4_MARKERS", "").split(",") if _use_case_label(a)
}
_UC3_SC4_SIEM_CONTEXT = {"use_case": "UC3-SC4", "fa_handoff": False}
# The label the final report DOA writes to OpenCTI carries for a UC3-SC1 run (a
# SIEM alert has no OpenCTI label of its own). Empty: none.
DOA_UC3_SC1_REPORT_LABEL = os.getenv("DOA_UC3_SC1_REPORT_LABEL", "").strip()
# A report from OpenCTI with no use-case label runs UC2-SC1, and DOA's report gets
# the first DOA_UC2_SC1_REPORT_LABELS entry as written there.
DOA_UC2_SC1_REPORT_LABEL = next(
    (a.strip() for a in os.getenv("DOA_UC2_SC1_REPORT_LABELS", "").split(",") if a.strip()), ""
)
# TLP marking on DOA's report (the OpenCTI copy and the doa_rm/doa_fa messages),
# by its OpenCTI name (e.g. TLP:AMBER). With DOA_REPORT_TLP_INHERIT, the input's
# own TLP (the OpenCTI report's, or the SIEM bundle's) comes first; only when the
# input carries none, the use case's level, else DOA_REPORT_TLP. All empty: none.
# UC3-SC4 forwards OpenCTI's report with its own marking.
DOA_REPORT_TLP = os.getenv("DOA_REPORT_TLP", "").strip()
DOA_REPORT_TLP_INHERIT = _env_bool("DOA_REPORT_TLP_INHERIT", False)
_TLP_BY_USE_CASE = {
    "UC2-SC1": os.getenv("DOA_REPORT_TLP_UC2_SC1", "").strip(),
    "UC3-SC1": os.getenv("DOA_REPORT_TLP_UC3_SC1", "").strip(),
    "UC3-SC3": os.getenv("DOA_REPORT_TLP_UC3_SC3", "").strip(),
}
_TLP_WARNED: set = set()


def _is_tlp(marking: Dict[str, Any]) -> bool:
    return bool(marking) and str(marking.get("type") or "TLP").upper() == "TLP"


def _report_tlp(alert: Dict[str, Any]) -> Dict[str, Any]:
    """The TLP marking of DOA's report for this run, as OpenCTI holds it
    (fetch_marking_definition), plus "from" (input or setting); {} when none
    applies. With DOA_REPORT_TLP_INHERIT, the input's own TLP, the strictest
    when it has several; only when it carries none, the use case's setting,
    else DOA_REPORT_TLP."""
    if DOA_REPORT_TLP_INHERIT:
        given = [fetch_marking_definition(str((g or {}).get("definition") or "")) for g in alert.get("x_input_tlp") or []]
        given = [m for m in given if _is_tlp(m)]
        if given:
            return {**max(given, key=lambda m: m.get("order") or 0), "from": "input"}
    if _alert_source_is_siem(alert):
        use_case = "UC3-SC1"
    elif alert.get("type") == "opencti_playbook":
        use_case = _alert_ctx(alert).get("use_case") or "UC2-SC1"
    else:
        use_case = ""
    configured = _TLP_BY_USE_CASE.get(use_case) or DOA_REPORT_TLP
    if not configured:
        return {}
    marking = fetch_marking_definition(configured)
    if not marking and configured not in _TLP_WARNED:
        _TLP_WARNED.add(configured)
        logger.warning("OpenCTI copy of the final report: OpenCTI has no marking %s; none set", configured)
    return {**marking, "from": "setting"} if _is_tlp(marking) else {}


def _stamp_marking(bundle: Dict[str, Any], marking: Dict[str, Any]) -> Dict[str, Any]:
    """Put *marking* on an outgoing doa_rm/doa_fa bundle: object_marking_refs on
    its report(s), and the marking definition itself as OpenCTI exports it. A
    no-op without a marking."""
    if not marking or not isinstance(bundle, dict):
        return bundle
    for obj in bundle.get("objects") or []:
        if isinstance(obj, dict) and obj.get("type") == "report":
            refs = list(obj.get("object_marking_refs") or [])
            if marking["standard_id"] not in refs:
                obj["object_marking_refs"] = refs + [marking["standard_id"]]
    stix = marking.get("stix") or {}
    if stix and not any(isinstance(o, dict) and o.get("id") == stix.get("id") for o in bundle.get("objects") or []):
        bundle["objects"] = list(bundle.get("objects") or []) + [copy.deepcopy(stix)]
    return bundle


# Body digest -> task id, for payloads with no id of their own (their task id
# is random, so a retry is recognised by its body).
_webhook_body_runs: Dict[str, str] = {}
_webhook_claim_lock = threading.Lock()


def _webhook_body_digest(body: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


def _claim_webhook_run(task_id: str, body_digest: str = "") -> Tuple[str, str]:
    """Claim the run for a webhook delivery, or name the earlier run it repeats.

    Returns ("accepted", task_id) once the task is marked initiated, else
    ("already_running" or "already_completed", the earlier task id). The check
    and the mark happen under one lock, so two deliveries at once start one run.
    """
    now = time.time()
    with _webhook_claim_lock:
        earlier = _webhook_body_runs.get(body_digest, task_id) if body_digest else task_id
        if earlier in _queued_runs:
            return "already_running", earlier
        existing = task_progress.get(earlier) or {}
        status = existing.get("status")
        age = now - (existing.get("_ts") or 0)
        if status and status not in _WEBHOOK_TERMINAL_STATUSES and age < _WEBHOOK_STALE_RUN_S:
            return "already_running", earlier
        if status in _WEBHOOK_DONE_STATUSES and age < _WEBHOOK_DEDUP_TTL_S:
            return "already_completed", earlier
        update_task_progress(task_id, "initiated", 0, "OpenCTI webhook accepted; starting workflow...")
        if body_digest:
            for digest, tid in list(_webhook_body_runs.items()):
                prior = task_progress.get(tid) or {}
                if not prior or (
                    prior.get("status") in _WEBHOOK_TERMINAL_STATUSES
                    and now - (prior.get("_ts") or 0) >= _WEBHOOK_DEDUP_TTL_S
                ):
                    del _webhook_body_runs[digest]
            _webhook_body_runs[body_digest] = task_id
        return "accepted", task_id


@app.post("/opencti/webhook")
async def opencti_playbook_webhook(request: Request, background_tasks: BackgroundTasks):
    """Receive a webhook from an OpenCTI playbook and trigger DOA workflow.

    Accepts four payload shapes:
      1. OpenCTI playbook notification envelope:
            { "notification": {...}, "content": [{ "events": [{ "instance_id", "message", "data": {...} }] }] }
         The first IPv4-Addr observable found in content[].events[].data is used as the target IP.
      2. Teams Adaptive Card (default OpenCTI playbook template):
            { "type": "message", "attachments": [{"content": {"body": [...]}}], "dataString": {...} }
         instance_id is extracted from the card body URLs, then resolved via OpenCTI API.
      3. STIX bundle:  { "type": "bundle", "objects": [...] }
         The first ipv4-addr SCO value is used as the target IP.
      4. Plain entity notification: { "value": "...", "ip": "...", "name": "...", ... }
    """
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Expected JSON object")

    # Resolving the payload makes blocking OpenCTI calls; a worker thread keeps
    # the event loop, and with it /health, responsive meanwhile.
    return await asyncio.to_thread(_accept_opencti_webhook, body, background_tasks)


def _accept_opencti_webhook(body: Dict[str, Any], background_tasks: BackgroundTasks) -> Dict[str, Any]:
    """The blocking part of opencti_playbook_webhook: resolve the alert the
    payload describes and queue its run."""
    # Extract IP and basic alert fields from the payload
    ip = ""
    title = "OpenCTI Playbook Alert"
    severity = "medium"
    # A payload with no id of its own keeps a random one; the dedup below then
    # matches its retries on the body instead.
    _random_alert_id = str(uuid.uuid4())
    alert_id = str(body.get("id") or body.get("x_opencti_id") or _random_alert_id)
    # CVEs resolved from OpenCTI report objects (Vulnerability nodes in object_refs).
    # Populated in the Shape 1 report-trigger fallback; used to seed SIEM entity lookups
    # so that CVE-based corroboration works even when no IP is present.
    _webhook_rep_cves: list = []
    # Full report STIX bundle (attack-patterns incl. T1190, courses-of-action,
    # vulnerabilities, relationships) resolved from the triggering report so the
    # rich CTI context flows into state["opencti_bundle"] without loss.
    _webhook_report_bundle: dict = {}
    # The triggering report's own fields (author), filled when UC3-SC3 is configured.
    _webhook_report_info: Dict[str, Any] = {}
    # Set when a posted bundle's report is a DOA final report (Shape 3).
    _webhook_report_is_final = False

    # --- Shape 1: OpenCTI playbook notification envelope ---
    if "notification" in body and "content" in body:
        notif = body.get("notification") or {}
        title = str(notif.get("name") or title)
        alert_id = str(notif.get("id") or alert_id)
        candidate_instance_id = ""
        candidate_opencti_id = ""
        for content_item in (body.get("content") or []):
            for event in (content_item.get("events") or []):
                data = event.get("data") or {}
                # Always track the first instance_id and OpenCTI internal id seen.
                # OpenCTI's playbook event data uses 'id' (internal UUID) rather than
                # 'x_opencti_id'; capture whichever is present.
                if not candidate_instance_id:
                    candidate_instance_id = str(event.get("instance_id") or "")
                    candidate_opencti_id = str(
                        data.get("x_opencti_id") or data.get("id") or ""
                    )
                    logger.debug(
                        "Webhook event data keys: %s | instance_id=%s opencti_id=%s",
                        list(data.keys()),
                        candidate_instance_id,
                        candidate_opencti_id,
                    )
                entity_type = str(data.get("entity_type") or data.get("type") or "").lower()
                if "ipv4" in entity_type or entity_type == "ipv4-addr":
                    ip = str(data.get("value") or data.get("observable_value") or "")
                    if ip:
                        alert_id = str(event.get("instance_id") or alert_id)
                        score = data.get("x_opencti_score")
                        if isinstance(score, (int, float)):
                            if score >= 80:
                                severity = "critical"
                            elif score >= 60:
                                severity = "high"
                            elif score >= 40:
                                severity = "medium"
                            else:
                                severity = "low"
                        break
                # Fallback: extract IP from STIX pattern, name, or event message text
                if not ip:
                    for _text in [
                        data.get("observable_value"),
                        data.get("pattern"),
                        data.get("name"),
                        event.get("message"),
                    ]:
                        _m = SIGMA_IP_RE.search(str(_text or ""))
                        if _m:
                            ip = _m.group(0)
                            alert_id = str(event.get("instance_id") or alert_id)
                            break
                if ip:
                    break
            if ip:
                break

        # Fallback: scan notification message / name text for an IP
        if not ip:
            for _text in [notif.get("message"), notif.get("name")]:
                _m = SIGMA_IP_RE.search(str(_text or ""))
                if _m:
                    ip = _m.group(0)
                    break

        # Last-resort: recursive IPv4 scan over the entire payload
        if not ip:
            import re as _re, ipaddress as _ipa
            _IP_RE = _re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
            def _deep_find_ip(node: Any) -> Optional[str]:
                if isinstance(node, str):
                    _fm = _IP_RE.search(node)
                    if _fm:
                        try:
                            _ipa.ip_address(_fm.group(1))
                            return _fm.group(1)
                        except Exception:
                            return None
                    return None
                if isinstance(node, dict):
                    for v in node.values():
                        r = _deep_find_ip(v)
                        if r:
                            return r
                if isinstance(node, list):
                    for v in node:
                        r = _deep_find_ip(v)
                        if r:
                            return r
                return None
            ip = _deep_find_ip(body) or ""

        # OpenCTI API fallback: when payload has no IP (e.g. Indicator/Report trigger),
        # resolve the instance entity and scan its fields for a related IPv4.
        if not ip and candidate_instance_id:
            try:
                from app.services.opencti import get_observable_by_id as _get_obs
                _entity = _get_obs(candidate_instance_id)
                _etype = str(_entity.get("entity_type") or _entity.get("type") or "").lower()
                if "ipv4" in _etype:
                    ip = str(_entity.get("value") or _entity.get("observable_value") or "")
                if not ip and _entity:
                    import json as _json2
                    _m2 = SIGMA_IP_RE.search(_json2.dumps(_entity))
                    if _m2:
                        ip = _m2.group(0)
            except Exception:
                pass

        # Report-trigger fallback: when the instance_id is a Report STIX standard_id
        # (``report--<uuid>``), OpenCTI's StixCyberObservables query returns nothing.
        # Resolve the report's object_refs and use the first IPv4-Addr observable.
        # This unblocks SIEM entity lookups and avoids the watchlist-only / RM-SKIP path.
        if not ip and candidate_instance_id and str(candidate_instance_id).startswith("report--"):
            try:
                from app.services.opencti import get_report_observables_by_standard_id as _get_rep
                _rep = _get_rep(candidate_instance_id, opencti_id=candidate_opencti_id)
                # The report's own name, with or without an IP (not the playbook's).
                if _rep.get("name"):
                    title = str(_rep["name"])
                if _rep.get("first_ip"):
                    ip = str(_rep["first_ip"])
                    logger.info(
                        f"Webhook resolved IP {ip} from report {candidate_instance_id} "
                        f"(ips={len(_rep.get('ips') or [])}, name='{_rep.get('name') or ''}')"
                    )
                # Always capture CVEs from report object_refs for SIEM entity lookups,
                # even when no IP is present.
                _webhook_rep_cves = list(_rep.get("cves") or [])
                if _webhook_rep_cves:
                    logger.info(
                        f"Webhook extracted {len(_webhook_rep_cves)} CVEs from report "
                        f"{candidate_instance_id}: {_webhook_rep_cves}"
                    )
            except Exception as _exc:
                logger.warning(f"Report observable resolution failed for {candidate_instance_id}: {_exc}")

        # Fetch the FULL report STIX bundle whenever the trigger is a report —
        # independent of whether an IP was already resolved — so attack-patterns
        # (incl. T1190), courses-of-action, vulnerabilities and relationships from
        # the original alert flow into the workflow without loss.
        if (candidate_instance_id and str(candidate_instance_id).startswith("report--")) or candidate_opencti_id:
            try:
                # The report's labels decide its use case, and its TLP is kept with
                # DOA_REPORT_TLP_INHERIT; read from this same fetch, and only when
                # UC3-SC3, UC3-SC4 or the inherit is configured.
                _rb = fetch_report_bundle_from_opencti(
                    candidate_instance_id, opencti_id=candidate_opencti_id,
                    **({"report_info": _webhook_report_info}
                       if DOA_UC3_SC3_REPORT_LABELS or DOA_UC3_SC4_REPORT_LABELS or DOA_REPORT_TLP_INHERIT
                       or DOA_RUN_ID_FROM_INPUT_REPORT else {}),
                )
                if isinstance(_rb, dict) and _rb.get("objects"):
                    _webhook_report_bundle = _rb
                    logger.info(
                        f"Webhook fetched full report bundle for {candidate_instance_id}: "
                        f"{len(_rb.get('objects') or [])} objects"
                    )
            except Exception as _rb_exc:
                logger.warning(f"Report bundle fetch failed for {candidate_instance_id}: {_rb_exc}")

        # For non-IP entity triggers (Indicator, Report, etc.) proceed without IP —
        # the workflow enriches via CVE / VAT / GNN even when no IP is present.
        if not ip and candidate_instance_id:
            alert_id = candidate_instance_id

    # --- Shape 2: Teams Adaptive Card (default OpenCTI playbook template) ---
    elif body.get("type") == "message" and body.get("attachments"):
        import re as _re
        data_string = body.get("dataString") or {}
        if isinstance(data_string, str):
            try:
                import json as _json
                data_string = _json.loads(data_string)
            except Exception:
                data_string = {}
        title = str(data_string.get("name") or title)
        alert_id = str(data_string.get("id") or alert_id)

        # Walk all TextBlock items in the card body to collect instance_ids from URLs
        _UUID_RE = _re.compile(r'/dashboard/id/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})', _re.I)
        _REPORT_RE = _re.compile(r'(report--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})', _re.I)
        _IP_RE   = _re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')
        card_body = []
        try:
            card_body = body["attachments"][0]["content"]["body"]
        except (KeyError, IndexError, TypeError):
            pass
        for container in card_body:
            for item in (container.get("items") or []):
                if item.get("type") != "TextBlock":
                    continue
                text = item.get("text") or ""
                # Report-trigger (Adaptive Card): the OpenCTI playbook links to a
                # Report standard_id (report--<uuid>) rather than a bare UUID, so
                # _UUID_RE won't match. Resolve the report's full STIX bundle so
                # attack-patterns (incl. T1190), courses-of-action, vulnerabilities
                # and relationships from the original alert reach the workflow.
                _rm = _REPORT_RE.search(text)
                if _rm and not _webhook_report_bundle:
                    _rid = _rm.group(1)
                    try:
                        from app.services.opencti import (
                            get_report_observables_by_standard_id as _get_rep,
                        )
                        _rep = _get_rep(_rid)
                        if not ip and _rep.get("first_ip"):
                            ip = str(_rep["first_ip"])
                            alert_id = _rep.get("report_id") or _rid
                            if _rep.get("name"):
                                title = str(_rep["name"])
                            logger.info(f"Webhook (card) resolved IP {ip} from report {alert_id}")
                        _webhook_rep_cves = _webhook_rep_cves or list(_rep.get("cves") or [])
                    except Exception as _rep_exc:
                        logger.warning(f"Report observable resolution failed for {_rid}: {_rep_exc}")
                    try:
                        _rb = fetch_report_bundle_from_opencti(_rid)
                        if isinstance(_rb, dict) and _rb.get("objects"):
                            _webhook_report_bundle = _rb
                            if not alert_id or not str(alert_id).startswith("report--"):
                                alert_id = _rid
                            logger.info(
                                f"Webhook (card) fetched full report bundle for {_rid}: "
                                f"{len(_rb.get('objects') or [])} objects"
                            )
                    except Exception as _rb_exc:
                        logger.warning(f"Report bundle fetch failed for {_rid}: {_rb_exc}")
                # Try to resolve via OpenCTI API using instance_id from URL
                m = _UUID_RE.search(text)
                if m:
                    from app.services.opencti import get_observable_by_id as _get_obs
                    entity = _get_obs(m.group(1))
                    etype = str(entity.get("entity_type") or "").lower()
                    if "ipv4" in etype and entity.get("value"):
                        ip = str(entity["value"])
                        alert_id = m.group(1)
                        score = entity.get("x_opencti_score")
                        if isinstance(score, (int, float)):
                            if score >= 80:   severity = "critical"
                            elif score >= 60: severity = "high"
                            elif score >= 40: severity = "medium"
                            else:             severity = "low"
                        break
                    # Report-trigger fallback (Adaptive Card variant): URL points
                    # to a Report; resolve its object_refs and take first IPv4.
                    if not entity:
                        from app.services.opencti import (
                            get_report_observables_by_standard_id as _get_rep,
                        )
                        # Try Report standard_id form first (most OpenCTI playbooks
                        # template the standard_id, not the internal UUID).
                        for _rid_text in (text or "").split():
                            if _rid_text.startswith("report--"):
                                _rid = _rid_text.strip("()[],.")
                                _rep = _get_rep(_rid)
                                if _rep.get("first_ip"):
                                    ip = str(_rep["first_ip"])
                                    alert_id = _rep.get("report_id") or _rid_text
                                    if _rep.get("name"):
                                        title = str(_rep["name"])
                                    logger.info(
                                        f"Webhook (card) resolved IP {ip} from report {alert_id}"
                                    )
                                # Fetch the full report STIX bundle so attack-patterns
                                # (incl. T1190), courses-of-action and vulnerabilities
                                # from the original alert reach the workflow.
                                try:
                                    _rb = fetch_report_bundle_from_opencti(_rid)
                                    if isinstance(_rb, dict) and _rb.get("objects"):
                                        _webhook_report_bundle = _rb
                                        _webhook_rep_cves = _webhook_rep_cves or list(_rep.get("cves") or [])
                                        logger.info(
                                            f"Webhook (card) fetched full report bundle for {_rid}: "
                                            f"{len(_rb.get('objects') or [])} objects"
                                        )
                                except Exception as _rb_exc:
                                    logger.warning(f"Report bundle fetch failed for {_rid}: {_rb_exc}")
                                if ip:
                                    break
                # Fallback: regex IP directly from message text
                if not ip:
                    mip = _IP_RE.search(text)
                    if mip:
                        ip = mip.group(1)
            if ip:
                break

        # --- Shape 2 hardening: walk dataString.content[].events[].data for
        # ipv4-addr (matches Shape 1 structure when nested inside dataString),
        # then fall back to a recursive IP scan over the whole body so any
        # template variant surfaces a usable IP without raising 422.
        if not ip and isinstance(data_string, dict):
            for content in data_string.get("content") or []:
                if not isinstance(content, dict):
                    continue
                for event in content.get("events") or []:
                    if not isinstance(event, dict):
                        continue
                    data = event.get("data") or {}
                    if isinstance(data, dict) and data.get("type") == "ipv4-addr" and data.get("value"):
                        ip = str(data["value"])
                        score = data.get("x_opencti_score")
                        if isinstance(score, (int, float)):
                            if score >= 80:   severity = "critical"
                            elif score >= 60: severity = "high"
                            elif score >= 40: severity = "medium"
                            else:             severity = "low"
                        break
                if ip:
                    break

        if not ip:
            # Last-resort recursive IPv4 regex scan across the entire payload.
            def _deep_find_ip(node: Any) -> Optional[str]:
                if isinstance(node, str):
                    m = _IP_RE.search(node)
                    if m:
                        try:
                            import ipaddress as _ipa
                            _ipa.ip_address(m.group(1))
                            return m.group(1)
                        except Exception:
                            return None
                    return None
                if isinstance(node, dict):
                    for v in node.values():
                        r = _deep_find_ip(v)
                        if r:
                            return r
                if isinstance(node, list):
                    for v in node:
                        r = _deep_find_ip(v)
                        if r:
                            return r
                return None
            _found = _deep_find_ip(body)
            if _found:
                ip = _found

    # --- Shape 3: STIX bundle ---
    elif body.get("type") == "bundle":
        # The webhook body is itself a STIX bundle — forward it so all of its
        # objects (attack-patterns, vulnerabilities, relationships) reach the
        # workflow without loss.
        if body.get("objects"):
            _webhook_report_bundle = body
        # When the bundle contains a report object, resolve the FULL report graph
        # from OpenCTI (attack-patterns incl. T1190, courses-of-action,
        # vulnerabilities, relationships) so the full — not the simple — report is
        # what reaches GNN. Real-data-only: a no-op if OpenCTI can't resolve it.
        _webhook_report_bundle, _webhook_report_is_final = _resolve_full_report(_webhook_report_bundle)
        for obj in body.get("objects") or []:
            if isinstance(obj, dict) and obj.get("type") == "ipv4-addr" and obj.get("value"):
                ip = str(obj["value"])
                break

    # --- Shape 4: Plain entity notification ---
    else:
        ip = str(body.get("value") or body.get("ip") or body.get("observable_value") or "")
        title = str(body.get("name") or body.get("title") or title)
        severity = str(body.get("severity") or body.get("x_opencti_score") or severity)

    if not ip:
        # Allow entity-based (non-IP) notification triggers to proceed —
        # only hard-reject when there is no usable entity context at all.
        _is_entity_trigger = "notification" in body and bool(alert_id)
        if not _is_entity_trigger:
            raise HTTPException(status_code=422, detail="No IP address found in webhook payload")
        logger.warning(f"No IP in OpenCTI webhook payload; processing entity-based trigger {alert_id}")

    _report_name = str(_webhook_report_info.get("name") or "").strip()
    _report_labels = [
        str(l.get("value") if isinstance(l, dict) else l)
        for l in (_webhook_report_info.get("labels") or [])
    ]
    _labelled_uc2 = [l for l in _report_labels if _use_case_label(l) in DOA_UC2_SC1_REPORT_LABELS]
    _labelled_uc3_sc3 = [l for l in _report_labels if _use_case_label(l) in DOA_UC3_SC3_REPORT_LABELS]
    _labelled_uc3_sc4 = [l for l in _report_labels if _use_case_label(l) in DOA_UC3_SC4_REPORT_LABELS]
    # One scenario label runs its scenario; a UC2-SC1 label, several, or none run UC2-SC1.
    _is_uc3_sc3 = bool(_labelled_uc3_sc3) and not _labelled_uc2 and not _labelled_uc3_sc4
    _is_uc3_sc4 = bool(_labelled_uc3_sc4) and not _labelled_uc2 and not _labelled_uc3_sc3
    # The label that picked the use case, as the run's exchange lines show it (x_ucsc_id).
    _ucsc_id = (_labelled_uc3_sc3 if _is_uc3_sc3 else _labelled_uc3_sc4 if _is_uc3_sc4 else _labelled_uc2)[:1]
    if _is_uc3_sc3:
        logger.info(
            "Webhook: report %s ('%s') is labelled UC3-SC3: GNN %s (no VAT or SIEM), "
            "and the enriched report goes back to OpenCTI %s",
            alert_id, _report_name, "and LLM" if DOA_UC3_SC3_LLM else "only, no LLM",
            "and to doa_rm/doa_fa" if DOA_UC3_SC3_RM_FA_HANDOFF else "only (no doa_rm/doa_fa)",
        )
    elif _is_uc3_sc4:
        logger.info(
            "Webhook: report %s ('%s') is labelled UC3-SC4: forwarded to doa_rm as is "
            "(no GNN, VAT, SIEM, LLM or OpenCTI publish)",
            alert_id, _report_name,
        )
    elif (DOA_UC3_SC3_REPORT_LABELS or DOA_UC3_SC4_REPORT_LABELS) and _webhook_report_info:
        _labelled = [uc for uc, hit in (("UC2-SC1", _labelled_uc2), ("UC3-SC3", _labelled_uc3_sc3),
                                        ("UC3-SC4", _labelled_uc3_sc4)) if hit]
        logger.info(
            "Webhook: report %s ('%s') runs as UC2-SC1: %s", alert_id, _report_name,
            f"labelled {' and '.join(_labelled)}" if _labelled else "no use-case label (the default)",
        )

    alert = normalize_alert_input({
        "id": alert_id,
        "type": "opencti_playbook",
        "source": "OpenCTI",
        "severity": severity,
        "ip": ip,
        "title": title,
        "description": f"Triggered by OpenCTI playbook webhook{f' for {ip}' if ip else f': {title}'}",
        "cves": _webhook_rep_cves,
        "context": (
            copy.deepcopy(_UC3_SC3_CONTEXT) if _is_uc3_sc3 else
            copy.deepcopy(_UC3_SC4_CONTEXT) if _is_uc3_sc4 else
            {"enrichment": {"opencti": True, "vat": True, "gnn": True, "siem_recent": True, "siem_entity": True}}
        ),
        **({"x_ucsc_id": _ucsc_id[0]} if _ucsc_id else {}),
        # UC3-SC4 reads the report object itself from OpenCTI by this id.
        **({"opencti_report_id": _webhook_report_info.get("id") or _webhook_report_info.get("standard_id")}
           if _is_uc3_sc4 else {}),
        # The input report's TLP, which DOA's report keeps (DOA_REPORT_TLP_INHERIT).
        **({"x_input_tlp": _webhook_report_info["tlp"]}
           if DOA_REPORT_TLP_INHERIT and not _is_uc3_sc4 and _webhook_report_info.get("tlp") else {}),
        # The run id the report's producer filled in (an x_run_id external reference),
        # for the doa_rm/doa_fa messages (_queue_run_id). Absent: the run as before.
        **({"input_run_id": _webhook_report_info["run_id"]} if _webhook_report_info.get("run_id") else {}),
    })
    # Loop guard on the labels the playbook event itself carries: when the report
    # bundle fetch fails (OpenCTI timeout or 5xx) the bundle check below never runs.
    if _labels_have_marker(_webhook_payload_labels(body)):
        logger.info(
            "Webhook loop guard: the payload of %s carries label '%s' (a DOA-enriched "
            "final report); skipping to prevent GNN re-trigger loop",
            alert_id, DOA_FINAL_REPORT_MARKER_LABEL,
        )
        return {"task_id": f"opencti-webhook-{alert_id}", "status": "skipped_doa_final", "ip": ip}
    # Loop guard: if the triggering report is a DOA-enriched final report (the
    # marker on the report OpenCTI holds, or on the report of a posted bundle), do
    # NOT re-process it: this is the publish→playbook→DOA loop that would re-run
    # GNN. Skip cleanly.
    if _webhook_report_is_final or _bundle_is_doa_final(_webhook_report_bundle):
        logger.info(
            "Webhook loop guard: report %s is a DOA-enriched final report "
            "(label '%s'); skipping to prevent GNN re-trigger loop",
            alert_id, DOA_FINAL_REPORT_MARKER_LABEL,
        )
        return {"task_id": f"opencti-webhook-{alert_id}", "status": "skipped_doa_final", "ip": ip}
    # Attach the full report STIX bundle so the workflow's pre-GNN bundle retains
    # the original alert's attack-patterns (incl. T1190), courses-of-action and
    # vulnerabilities instead of losing them.
    if isinstance(_webhook_report_bundle, dict) and _webhook_report_bundle.get("objects"):
        alert["opencti_bundle"] = _webhook_report_bundle

    task_id = f"opencti-webhook-{alert_id}"
    # Deduplication guard: skip a delivery whose run is still going or finished
    # within the TTL, so OpenCTI's playbook retry does not start a second run.
    _body_digest = _webhook_body_digest(body) if alert_id == _random_alert_id else ""
    _claim, _claimed_task_id = _claim_webhook_run(task_id, _body_digest)
    if _claim != "accepted":
        logger.info(
            "Webhook dedup: task %s %s (status=%s); skipping",
            _claimed_task_id, _claim.replace("_", " "),
            (task_progress.get(_claimed_task_id) or {}).get("status"),
        )
        return {"task_id": _claimed_task_id, "status": _claim, "ip": ip}
    if _is_uc3_sc4:
        background_tasks.add_task(_forward_report_to_rm, alert, task_id)
    else:
        background_tasks.add_task(_run_workflow_in_thread, alert, task_id)
    return {"task_id": task_id, "status": "accepted", "ip": ip}

@app.post("/process_opencti_alert_batch")
async def process_opencti_alert_batch(
    limit: int = Body(default=5), 
    days_back: int = Body(default=1),
    background_tasks: BackgroundTasks = None
):
    """Process multiple recent alerts from OpenCTI."""
    try:
        logger.info(f"Processing batch of OpenCTI alerts (limit: {limit}, days_back: {days_back})")
        
        # Get recent alerts from OpenCTI
        alerts_result = get_alerts_from_opencti(limit=limit, days_back=days_back)
        alerts = alerts_result.get("alerts", [])
        
        if not alerts:
            return {
                "message": "No recent alerts found in OpenCTI",
                "processed_count": 0,
                "alerts_found": 0
            }
        
        # Process each alert
        task_ids = []
        for alert in alerts:
            try:
                alert_context = alert.get("context") if isinstance(alert.get("context"), dict) else {}
                alert["context"] = {
                    **alert_context,
                    "enrichment": {
                        **(alert_context.get("enrichment") if isinstance(alert_context.get("enrichment"), dict) else {}),
                        "opencti": True,
                    },
                }
                normalized_alert = normalize_alert_input(alert)
                task_id = str(uuid.uuid4())
                update_task_progress(
                    task_id, "initiated", 0, f"Processing OpenCTI alert: {alert.get('title', 'Unknown')}"
                )
                
                # Start processing in the background
                background_tasks.add_task(_run_workflow_in_thread, normalized_alert, task_id)
                task_ids.append({
                    "task_id": task_id,
                    "alert_id": alert.get("id"),
                    "alert_title": alert.get("title", "Unknown"),
                    "status_url": f"/task_status/{task_id}"
                })
                
            except Exception as e:
                logger.error(f"Error processing alert {alert.get('id')}: {str(e)}")
                continue
        
        return {
            "message": f"Started processing {len(task_ids)} OpenCTI alerts",
            "processed_count": len(task_ids),
            "alerts_found": len(alerts),
            "tasks": task_ids,
            "batch_status_url": "/tasks?status=initiated"
        }
        
    except Exception as e:
        logger.error(f"Error processing OpenCTI alert batch: {str(e)}")
        raise HTTPException(
            status_code=500, detail=f"Failed to process alert batch: {str(e)}"
        )

@app.get("/tasks")
async def list_tasks(status: Optional[str] = None, limit: int = 100):
    """List all tasks with optional status filtering."""
    filtered_tasks = []
    
    for task_id, progress in list(task_progress.items()):
        if status is None or progress.get("status") == status:
            filtered_tasks.append({
                "task_id": task_id,
                **progress
            })
    
    # Sort by updated_at descending
    sorted_tasks = sorted(
        filtered_tasks, 
        key=lambda x: x.get("updated_at", ""), 
        reverse=True
    )
    
    # Limit results
    limited_tasks = sorted_tasks[:limit]
    
    return {
        "tasks": limited_tasks,
        "total": len(task_progress),
        "filtered_count": len(filtered_tasks),
        "returned_count": len(limited_tasks),
    }


