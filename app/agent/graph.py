"""
LangGraph implementation for security reasoning.

This module implements the LangGraph-based workflow for security reasoning,
with dedicated stages for alert triage, evidence collection, threat assessment,
and a remediation hand-off stage (the external remediation manager owns the
remediation actions).
"""
import os
import logging
import json
import threading
import time
from contextlib import nullcontext
from datetime import datetime
from typing import Dict, Any, List, TypedDict, Optional
from langchain_core.messages import SystemMessage, HumanMessage
from langgraph.graph import StateGraph, END

from app.agent.agent import initialize_llm, initialize_fallback_llm

# Configure logging
logger = logging.getLogger(__name__)


# Cold-start retry config: SecLLM:latest on remote Ollama may need to load
# the model on the first request, causing httpx ReadTimeout.  Retry once
# after a short delay; the model stays warm for subsequent calls in the
# same workflow.
_LLM_COLD_START_RETRIES = int(os.getenv("LLM_COLD_START_RETRIES", "2"))
_LLM_COLD_START_DELAY_S = float(os.getenv("LLM_COLD_START_DELAY_S", "5"))
# Output-token cap (Ollama num_predict) for the triage and assessment answers. 0, the
# default: no cap, as before. A cap well above a normal answer (about 200 tokens) stops
# only a runaway one: on 2026-10-13 an assessment wrote 40960 tokens in 551 s.
_LLM_REASONING_NUM_PREDICT = int(os.getenv("DOA_LLM_REASONING_NUM_PREDICT", "0") or 0)

# Process-wide fallback LLM state. Once the primary endpoint times out / errors
# we permanently switch the active session to the fallback so the remaining
# pipeline stages skip the slow primary.
_FALLBACK_LLM = None  # lazily initialised on first failover
_FALLBACK_ACTIVE = False

# Evaluation hygiene. The failover above is sticky for the life of the process,
# so a single timeout part-way through a measurement campaign silently serves
# every later run from a different model — both arms of an A/B, with only a
# WARNING to show for it. With this set the failover is refused and the run
# fails loudly instead, so the campaign is restarted rather than quietly
# invalidated. Default off: production keeps the resilient behaviour.
_FAIL_ON_LLM_FALLBACK = os.getenv(
    "DOA_EVAL_FAIL_ON_LLM_FALLBACK", "false"
).lower() in ("true", "1", "yes")

# At most this many calls to the primary LLM at a time, from all runs of the process;
# the others wait here. The PDM router serves secllm one request after another, so
# three runs at once queued their calls there until its gateway answered 504 after
# about 60 s (2026-11-23). 0, the default: no limit, as before.
try:
    _LLM_MAX_CONCURRENT = max(0, int(os.getenv("DOA_LLM_MAX_CONCURRENT", "0") or 0))
except ValueError:
    _LLM_MAX_CONCURRENT = 0
_PRIMARY_GATE = threading.BoundedSemaphore(_LLM_MAX_CONCURRENT) if _LLM_MAX_CONCURRENT else None

# The failover above ends after this many seconds: the next call tries the primary
# again, and a new failure switches back. 0, the default: sticky, as before.
try:
    _FALLBACK_RETRY_PRIMARY_S = max(0.0, float(os.getenv("DOA_LLM_FALLBACK_RETRY_PRIMARY_S", "0") or 0))
except ValueError:
    _FALLBACK_RETRY_PRIMARY_S = 0.0
_FALLBACK_SINCE = 0.0


def llm_fallback_active() -> bool:
    """True once this process has failed over to the fallback LLM.

    Exposed so a run record can state which model actually served it; a metric
    averaged over two different models is not a measurement of either.
    """
    return bool(_FALLBACK_ACTIVE)


def effective_llm_model() -> str:
    """Name of the model actually serving LLM calls in this process."""
    from app.agent.agent import OLLAMA_MODEL, OLLAMA_FALLBACK_MODEL
    return (OLLAMA_FALLBACK_MODEL or "fallback") if _FALLBACK_ACTIVE else OLLAMA_MODEL


def _is_timeout_like(exc: BaseException) -> bool:
    msg = str(exc).lower()
    if 'timeout' in msg or 'timed out' in msg:
        return True
    name = exc.__class__.__name__
    return name.endswith('Timeout') or name.endswith('TimeoutError')


def _fallback_in_use() -> bool:
    """Whether calls go to the fallback LLM. With DOA_LLM_FALLBACK_RETRY_PRIMARY_S,
    the failover ends that many seconds after it started, and the primary is
    tried again."""
    global _FALLBACK_ACTIVE, _FALLBACK_SINCE
    if not (_FALLBACK_ACTIVE and _FALLBACK_LLM is not None):
        return False
    if not _FALLBACK_SINCE:  # switched on without _activate_fallback_llm: the clock starts now
        _FALLBACK_SINCE = time.monotonic()
    if _FALLBACK_RETRY_PRIMARY_S and time.monotonic() - _FALLBACK_SINCE >= _FALLBACK_RETRY_PRIMARY_S:
        _FALLBACK_ACTIVE = False
        logger.warning("Trying the primary LLM again after %g s on the fallback", _FALLBACK_RETRY_PRIMARY_S)
        return False
    return True


def _primary_invoke(llm, messages, stage: str):
    """*llm*.invoke(*messages*), at most DOA_LLM_MAX_CONCURRENT at a time."""
    waited_from = time.monotonic()
    with _PRIMARY_GATE if _PRIMARY_GATE is not None else nullcontext():
        waited = time.monotonic() - waited_from
        if waited > 1:
            logger.info("LLM call [%s]: waited %.1f s for the LLM", stage, waited)
        return llm.invoke(messages)


def _activate_fallback_llm() -> Optional[object]:
    """Lazily initialise (once) and return the fallback LLM, or ``None``."""
    global _FALLBACK_LLM, _FALLBACK_ACTIVE, _FALLBACK_SINCE
    if _FAIL_ON_LLM_FALLBACK:
        logger.error(
            "LLM failover refused: DOA_EVAL_FAIL_ON_LLM_FALLBACK is set. Switching "
            "models mid-session would silently change every subsequent run in this "
            "process, so the call is failed instead."
        )
        return None
    if _FALLBACK_LLM is None:
        _FALLBACK_LLM = initialize_fallback_llm()
    if _FALLBACK_LLM is not None and not _FALLBACK_ACTIVE:
        _FALLBACK_ACTIVE = True
        _FALLBACK_SINCE = time.monotonic()
        logger.warning(
            "Switching to fallback LLM for the remainder of this session "
            "(primary endpoint failed / timed out)."
        )
    return _FALLBACK_LLM


def _log_llm_call(stage: str, response: Any, started: float, served_by: str) -> None:
    """One log line per LLM call: the wall time and the server's own timings.

    Ollama reports, in nanoseconds, load_duration (which also holds the time the
    request waited for the model, e.g. behind another request), prompt_eval and
    eval (generation) durations, and total_duration. Wall time minus total is
    the network and HTTP overhead. Run 38 waited 7.7 s before its first token;
    this line says where such time goes. Replies without these fields (another
    backend, a test double) get the wall time only.
    """
    import time

    wall = time.monotonic() - started
    meta = getattr(response, "response_metadata", None)
    meta = meta if isinstance(meta, dict) else {}

    def _seconds(key: str) -> Optional[float]:
        value = meta.get(key)
        return value / 1e9 if isinstance(value, (int, float)) and not isinstance(value, bool) else None

    total = _seconds("total_duration")
    if total is None:
        logger.info("LLM call [%s]: %s, %.1f s (no server timings)", stage, served_by, wall)
        return
    logger.info(
        "LLM call [%s]: %s, %.1f s: load/queue %.1f s, prompt %s tokens in %.1f s, "
        "output %s tokens in %.1f s, network %.1f s",
        stage, served_by, wall, _seconds("load_duration") or 0.0,
        meta.get("prompt_eval_count"), _seconds("prompt_eval_duration") or 0.0,
        meta.get("eval_count"), _seconds("eval_duration") or 0.0, max(wall - total, 0.0),
    )


def _invoke_llm_with_cold_start_retry(llm, messages, stage: str = "llm"):
    """Invoke an LLM with retry on cold-start ReadTimeout, with fallback support.

    If a fallback LLM is configured via ``OLLAMA_FALLBACK_HOST`` and the primary
    keeps timing out (or has already been disabled in this session), the call
    transparently routes to the fallback instance. Each answered call logs its
    timings (_log_llm_call).
    """
    started = time.monotonic()
    # If we previously switched to fallback in this session, use it directly.
    if _fallback_in_use():
        response = _FALLBACK_LLM.invoke(messages)
        _log_llm_call(stage, response, started, "fallback")
        return response

    max_attempts = max(1, _LLM_COLD_START_RETRIES)
    for attempt in range(1, max_attempts + 1):
        try:
            response = _primary_invoke(llm, messages, stage)
            _log_llm_call(stage, response, started, "primary" if attempt == 1 else f"primary, attempt {attempt}")
            return response
        except Exception as exc:  # noqa: BLE001 — broad to catch httpx, timeout subclasses
            is_timeout = _is_timeout_like(exc)
            if not is_timeout or attempt >= max_attempts:
                # Primary exhausted: try fallback once if available.
                fallback = _activate_fallback_llm()
                if fallback is not None:
                    try:
                        logger.warning(
                            "%s LLM primary failed (%s); invoking fallback LLM",
                            stage, exc.__class__.__name__,
                        )
                        response = fallback.invoke(messages)
                        _log_llm_call(stage, response, started, "fallback")
                        return response
                    except Exception as fb_exc:  # noqa: BLE001
                        logger.error(
                            "%s fallback LLM also failed: %s", stage, fb_exc,
                        )
                        raise
                raise
            logger.warning(
                "%s LLM call hit timeout on attempt %d/%d (%s) — retrying after %.1fs (model cold-start)",
                stage, attempt, max_attempts, exc.__class__.__name__, _LLM_COLD_START_DELAY_S,
            )
            time.sleep(_LLM_COLD_START_DELAY_S)

# Define state schema
class AgentState(TypedDict, total=False):
    """
    Schema for the agent state passed between workflow nodes.
    Keys correspond to each stage of the workflow. You can extend this schema as needed.
    For stricter validation, consider using a Pydantic model instead of TypedDict.
    """
    alert: Dict[str, Any]
    triage: Dict[str, Any]
    evidence: Dict[str, Any]
    assessment: Dict[str, Any]
    remediation: Dict[str, Any]
    conversation: List[Any]

# System messages for different reasoning stages
TRIAGE_SYSTEM_MESSAGE = """You are a security alert triage specialist.
Use only the alert fields provided by the user.
Do not invent entities, incidents, infrastructure, CVEs, IPs, domains, or threat actors.
If the alert lacks information, state that explicitly.

Use a conservative rubric:
- Treat alert.severity as the maximum severity unless the payload itself contains direct corroborating evidence.
- If the alert only contains metadata or a single IOC, confidence must be low.
- Only use high confidence when multiple grounded indicators in the payload point to the same conclusion.
- If the source system labeled the item as anomaly or investigation, do not restate it as a confirmed attack unless the payload proves that.
- Treat Sigma ATT&CK tags, advanced-query labels, and detection rule names as hypotheses or search hints, not proof of an observed attack pattern.

For each alert, assess:
1. Severity (critical, high, medium, low) with justification grounded in the alert fields
2. Urgency (immediate, high, medium, low)
3. Confidence level (high, medium, low) based on data completeness
4. Threat type (malware, vulnerability, attack, anomaly, insider threat, unknown)
5. Analysis depth needed (shallow, standard, deep)

Return concise, grounded reasoning suitable for downstream processing.
Use this output schema exactly:
- Severity: <value> | basis: <alert fields only>
- Urgency: <value> | basis: <alert fields only>
- Confidence: <value> | basis: <why confidence is limited>
- Threat type: <value> | basis: <alert fields only>
- Analysis depth: <value> | basis: <alert fields only>"""

ASSESSMENT_SYSTEM_MESSAGE = """You are a security threat analyst.
Analyze only the evidence and alert context provided.
Do not invent threat actors, CVEs, IPs, domains, malware families, or exploit narratives.
If attribution or attack pattern is unsupported, return unknown.
Be explicit about uncertainty and cite only the evidence you were given.

Use a conservative rubric:
- Do not raise severity above the alert severity unless grounded evidence explicitly supports that.
- If evidence is limited to alert metadata or a single IOC, confidence must remain low.
- If attribution, exploitability, or attack pattern is not directly supported, return unknown.
- Treat Sigma ATT&CK tags, advanced-query labels, and detection rule names as hypotheses or search hints, not proof of an observed attack pattern.

Use this output schema exactly:
- Threat severity: <value> | basis: <grounded evidence>
- Confidence: <value> | basis: <grounded evidence>
- Threat impact: <value> | basis: <grounded evidence>
- Attribution: <value or unknown> | basis: <grounded evidence>
- Attack pattern: <value or unknown> | basis: <grounded evidence>
- Evidence gaps: <missing data needed for higher confidence>"""


def _extract_grounded_entities(alert: Dict[str, Any]) -> Dict[str, Any]:
    entities: Dict[str, List[str]] = {
        "ips": [],
        "domains": [],
        "hashes": [],
        "cves": [],
        "urls": [],
    }

    def _append_values(key: str, value: Any) -> None:
        if isinstance(value, list):
            for item in value:
                _append_values(key, item)
            return
        if isinstance(value, str):
            cleaned = value.strip()
            if cleaned and cleaned not in entities[key]:
                entities[key].append(cleaned)

    for field in ("ip", "src_ip", "dst_ip", "source_ip", "destination_ip", "asset_ip"):
        _append_values("ips", alert.get(field))
    for field in ("domain", "domains", "hostname", "fqdn", "dns_query"):
        _append_values("domains", alert.get(field))
    for field in ("sha256", "sha1", "md5", "hash", "file_hash"):
        _append_values("hashes", alert.get(field))
    for field in ("cve", "cves", "cve_id", "vulnerability_id"):
        _append_values("cves", alert.get(field))
    for field in ("url", "urls"):
        _append_values("urls", alert.get(field))

    static_enrichment = alert.get("static_stix_enrichment") or {}
    merged = static_enrichment.get("merged") if isinstance(static_enrichment, dict) else {}
    if isinstance(merged, dict):
        for key, values in (("ips", merged.get("ips")), ("domains", merged.get("domains")), ("hashes", merged.get("hashes")), ("cves", merged.get("cves")), ("urls", merged.get("urls"))):
            _append_values(key, values)

    return entities


def _build_grounded_evidence(alert: Dict[str, Any], triage: Dict[str, Any]) -> Dict[str, Any]:
    static_enrichment = alert.get("static_stix_enrichment") if isinstance(alert.get("static_stix_enrichment"), dict) else {}
    merged = static_enrichment.get("merged") if isinstance(static_enrichment.get("merged"), dict) else {}
    context = alert.get("context") if isinstance(alert.get("context"), dict) else {}
    enrichment = context.get("enrichment") if isinstance(context.get("enrichment"), dict) else {}

    evidence = {
        "alert": {
            "id": alert.get("id"),
            "type": alert.get("type"),
            "source": alert.get("source"),
            "severity": alert.get("severity"),
            "title": alert.get("title"),
        },
        "triage": {
            "analysis": triage.get("analysis"),
        },
        "entities": _extract_grounded_entities(alert),
        "static_enrichment_counts": {
            "ips": len(merged.get("ips", [])) if isinstance(merged.get("ips"), list) else 0,
            "domains": len(merged.get("domains", [])) if isinstance(merged.get("domains"), list) else 0,
            "hashes": len(merged.get("hashes", [])) if isinstance(merged.get("hashes"), list) else 0,
            "cves": len(merged.get("cves", [])) if isinstance(merged.get("cves"), list) else 0,
            "malware": len(merged.get("malware", [])) if isinstance(merged.get("malware"), list) else 0,
        },
        "context_enrichment": {key: bool(value) for key, value in enrichment.items()},
        "tool_results": [],
        "notes": [
            "Evidence is restricted to alert fields and pre-existing enrichment embedded in the alert payload.",
            "No additional agent-side security tools were executed for evidence collection in order to prevent ungrounded synthesis.",
        ],
    }
    return evidence


# Feed the triage LLM a compact, real-data fact sheet instead of str(alert) (the
# full alert dict embeds opencti_bundle/gnn_bundle and can reach ~70 KB). Smaller,
# higher-signal input = faster AND better grounded. Off-value restores str(alert).
DOA_LLM_FACTSHEET = os.getenv("DOA_LLM_FACTSHEET", "true").strip().lower() in {"1", "true", "yes", "on"}


def _alert_factsheet(alert: Dict[str, Any]) -> str:
    """Compact, real-data-only fact sheet for the triage LLM (replaces the raw
    str(alert) dump). Pulls only grounded fields already in the alert payload —
    no synthesis."""
    ent = _extract_grounded_entities(alert)
    lines: List[str] = [
        f"id={alert.get('id')} type={alert.get('type')} "
        f"severity={alert.get('severity')} source={alert.get('source')}"
    ]
    if alert.get("title"):
        lines.append(f"title: {alert.get('title')}")
    _desc = alert.get("description") or alert.get("summary") or alert.get("message")
    if isinstance(_desc, str) and _desc.strip():
        lines.append(f"description: {_desc.strip()[:600]}")
    for _k in ("ips", "domains", "cves", "hashes", "urls"):
        _vals = ent.get(_k) or []
        if _vals:
            _shown = ", ".join(_vals[:15])
            lines.append(f"{_k}: {_shown}" + (f" (+{len(_vals) - 15} more)" if len(_vals) > 15 else ""))
    # Resolved ATT&CK techniques + vulnerabilities already present in the bundles.
    _techs: List[str] = []
    _vulns: List[str] = []
    for _b in (alert.get("opencti_bundle"), alert.get("gnn_bundle")):
        if not isinstance(_b, dict):
            continue
        for _o in _b.get("objects") or []:
            if not isinstance(_o, dict):
                continue
            _t = _o.get("type")
            if _t == "attack-pattern":
                _mid = ""
                for _r in _o.get("external_references") or []:
                    if isinstance(_r, dict) and str(_r.get("source_name", "")).lower() == "mitre-attack":
                        _mid = str(_r.get("external_id") or "")
                        break
                _label = (f"{_mid} {_o.get('name', '')}" if _mid else str(_o.get("name", ""))).strip()
                if _label and _label not in _techs:
                    _techs.append(_label)
            elif _t == "vulnerability":
                _nm = str(_o.get("name") or "")
                # The same name, bare or with its exploitability; a bare prefix
                # test also took CVE-2021-4034 for CVE-2021-40346.
                if _nm and all(v != _nm and not v.startswith(f"{_nm}(exploitability=") for v in _vulns):
                    _expl = _o.get("x_doa_exploitability")
                    _vulns.append(f"{_nm}(exploitability={_expl})" if _expl else _nm)
    if _techs:
        lines.append("attack_techniques: " + ", ".join(_techs[:15]))
    if _vulns:
        lines.append("vulnerabilities: " + ", ".join(_vulns[:20]))
    if alert.get("sigma_rule"):
        lines.append("sigma_rule: present (hypothesis only)")
    _gb = alert.get("gnn_bundle")
    if isinstance(_gb, dict):
        _pred = sum(1 for _o in _gb.get("objects") or [] if isinstance(_o, dict) and _o.get("x_gnn_stub"))
        if _pred:
            lines.append(f"gnn_predicted_links: {_pred}")
    return "\n".join(lines)


def _parse_reasoning_schema(text: str) -> Dict[str, str]:
    """Deterministically parse the prose '<Field>: <value> | basis: ...' schema the
    triage/assessment nodes emit into a structured dict. Best-effort, additive —
    it never alters the original prose (the evidence-scrubber still consumes that)."""
    out: Dict[str, str] = {}
    if not isinstance(text, str):
        return out
    for _line in text.splitlines():
        _line = _line.strip().lstrip("-* ").strip()
        if ":" not in _line:
            continue
        _key, _rest = _line.split(":", 1)
        _key = _key.strip().lower()
        if _key not in {
            "severity", "urgency", "confidence", "threat type", "analysis depth",
            "threat severity", "threat impact", "attribution", "attack pattern", "evidence gaps",
        }:
            continue
        _val = _rest.split("|", 1)[0].strip()
        if _val:
            out[_key.replace(" ", "_")] = _val
    return out


def create_security_graph() -> StateGraph:
    """Create the security reasoning graph with all stages."""
    try:
        # Initialize the LLM
        llm = (initialize_llm(num_predict=_LLM_REASONING_NUM_PREDICT)
               if _LLM_REASONING_NUM_PREDICT > 0 else initialize_llm())
        if not llm:
            logger.error("Failed to initialize LLM for security graph")
            return None
        
        # Create node wrapper functions that properly handle state transformation
        def triage_node(state: AgentState) -> AgentState:
            """Triage stage - assess alert severity and urgency."""
            logger.info("=== TRIAGE NODE START ===")
            logger.info(f"Triage input state keys: {list(state.keys())}")
            
            alert = state.get("alert", {})
            alert_summary = f"Alert ID: {alert.get('id')}, Severity: {alert.get('severity')}, Title: {alert.get('title', 'N/A')}, Type: {alert.get('type', 'N/A')}, Source: {alert.get('source', 'N/A')}"
            
            # Format alert data for LLM — a compact real-data fact sheet by default
            # (str(alert) embeds full bundles and bloats the prompt to ~70 KB).
            alert_details = _alert_factsheet(alert) if DOA_LLM_FACTSHEET else str(alert)
            input_text = f"""Analyze this security alert and provide triage assessment:
{alert_summary}

Alert Details:
{alert_details}

Provide:
1. Severity assessment (critical/high/medium/low)
2. Urgency level (immediate/high/medium/low)
3. Confidence level (high/medium/low)
4. Threat type classification
5. Recommended analysis depth (shallow/standard/deep)

Rules:
- Severity cannot exceed the incoming alert severity unless direct corroborating evidence is present in the alert payload.
- Confidence must be low when the alert only provides metadata or a single IOC.
- If the alert does not support a field, say unknown.
- Do not convert Sigma ATT&CK tags or investigation labels into a confirmed attack classification.
"""
            
            # Call LLM directly for triage (no tools needed)
            messages = [
                SystemMessage(content=TRIAGE_SYSTEM_MESSAGE),
                HumanMessage(content=input_text)
            ]
            
            logger.info(f"About to invoke LLM for triage with {len(messages)} messages, input length: {len(input_text)}")
            
            try:
                logger.info("Calling llm.invoke()...")
                response = _invoke_llm_with_cold_start_retry(llm, messages, stage="triage")
                logger.info(f"LLM response received, type: {type(response)}")
                _triage_text = response.content if hasattr(response, 'content') else str(response)
                triage_result = {
                    "analysis": _triage_text,
                    "structured": _parse_reasoning_schema(_triage_text),
                    "timestamp": datetime.now().isoformat(),
                    "stage": "triage"
                }
                state["triage"] = triage_result
                state["conversation"].append({"role": "triage", "content": triage_result["analysis"]})
                logger.info(f"=== TRIAGE NODE COMPLETE === Result: {triage_result['analysis'][:200]}...")
            except Exception as e:
                logger.error(f"Triage stage error: {e}", exc_info=True)
                state["triage"] = {"error": str(e), "stage": "triage"}
            
            return state
        
        def evidence_node(state: AgentState) -> AgentState:
            """Evidence collection stage grounded in alert context only."""
            logger.info("=== EVIDENCE NODE START ===")
            logger.info(f"Evidence input state keys: {list(state.keys())}")
            
            alert = state.get("alert", {})
            triage = state.get("triage", {})

            try:
                evidence_payload = _build_grounded_evidence(alert, triage)
                evidence_output = json.dumps(evidence_payload, ensure_ascii=False, sort_keys=True)
                evidence_result = {
                    "evidence": evidence_output,
                    "evidence_details": evidence_payload,
                    "timestamp": datetime.now().isoformat(),
                    "stage": "evidence"
                }
                state["evidence"] = evidence_result
                state["conversation"].append({"role": "evidence", "content": evidence_output})
                logger.info("=== EVIDENCE NODE COMPLETE === Grounded evidence collected")
            except Exception as e:
                logger.error(f"Evidence stage error: {e}")
                state["evidence"] = {"error": str(e), "stage": "evidence"}
            
            return state
        
        def assessment_node(state: AgentState) -> AgentState:
            """Threat assessment stage."""
            logger.info("=== ASSESSMENT NODE START ===")
            logger.info(f"Assessment input state keys: {list(state.keys())}")
            
            triage = state.get("triage", {})
            evidence = state.get("evidence", {})
            
            input_text = f"""Provide comprehensive threat assessment:

Triage: {triage.get('analysis', 'N/A')}
Evidence: {evidence.get('evidence', 'N/A')}

Assess threat severity, impact, attribution, and evidence gaps.

Rules:
- Use alert severity as an upper bound unless grounded evidence explicitly supports the same or higher confidence judgment.
- Keep confidence low when evidence is sparse.
- If attack pattern or attribution is not directly supported, return unknown.
- Treat Sigma ATT&CK tags as hypotheses only; do not present them as observed attack patterns without corroborating evidence.
"""
            
            messages = [
                SystemMessage(content=ASSESSMENT_SYSTEM_MESSAGE),
                HumanMessage(content=input_text)
            ]
            
            try:
                response = _invoke_llm_with_cold_start_retry(llm, messages, stage="assessment")
                _assessment_text = response.content if hasattr(response, 'content') else str(response)
                assessment_result = {
                    "assessment": _assessment_text,
                    "structured": _parse_reasoning_schema(_assessment_text),
                    "timestamp": datetime.now().isoformat(),
                    "stage": "assessment"
                }
                state["assessment"] = assessment_result
                state["conversation"].append({"role": "assessment", "content": assessment_result["assessment"]})
                logger.info(f"=== ASSESSMENT NODE COMPLETE === {assessment_result['assessment'][:200]}...")
            except Exception as e:
                logger.error(f"Assessment stage error: {e}")
                state["assessment"] = {"error": str(e), "stage": "assessment"}
            
            return state
        
        def remediation_node(state: AgentState) -> AgentState:
            """Remediation handoff stage without generating remediation actions."""
            logger.info("=== REMEDIATION NODE START ===")
            logger.info(f"Remediation input state keys: {list(state.keys())}")

            try:
                remediation_result = {
                    "remediation": "Remediation actions intentionally omitted. External remediation manager is responsible for actionable response.",
                    "timestamp": datetime.now().isoformat(),
                    "stage": "remediation",
                    "handoff_required": True,
                }
                state["remediation"] = remediation_result
                state["conversation"].append({"role": "remediation", "content": remediation_result["remediation"]})
                logger.info("=== REMEDIATION NODE COMPLETE === External remediation handoff noted")
            except Exception as e:
                logger.error(f"Remediation stage error: {e}")
                state["remediation"] = {"error": str(e), "stage": "remediation"}
            
            return state
        
        # Define the graph with wrapper node functions
        workflow = StateGraph(AgentState)
        workflow.add_node("triage_stage", triage_node)
        workflow.add_node("evidence_stage", evidence_node)
        workflow.add_node("assessment_stage", assessment_node)
        workflow.add_node("remediation_stage", remediation_node)
        # Define workflow logic
        workflow.set_entry_point("triage_stage")
        workflow.add_edge("triage_stage", "evidence_stage")
        workflow.add_edge("evidence_stage", "assessment_stage")
        workflow.add_edge("assessment_stage", "remediation_stage")
        workflow.add_edge("remediation_stage", END)
        # Optional verbose / debug mode controlled by env var (minimal change)
        verbose_graph = os.getenv("LANGGRAPH_VERBOSE", "false").lower() in ("true", "1", "yes")
        if verbose_graph:
            logger.info("Compiling security reasoning graph with debug=True (LANGGRAPH_VERBOSE enabled)")
        return workflow.compile(debug=verbose_graph)
        
    except Exception as e:
        logger.error(f"Error creating security graph: {str(e)}")
        return None

def initialize_security_reasoning():
    """Initialize the security reasoning system based on configuration."""
    use_advanced_graph = os.getenv("USE_ADVANCED_GRAPH", "true").lower() in ("true", "1", "yes")
    
    if use_advanced_graph:
        logger.info("Initializing advanced security reasoning graph")
        security_graph = create_security_graph()
        if security_graph:
            return security_graph
        logger.warning("Failed to initialize advanced security reasoning graph")
    # No ReAct-agent fallback: the previous basic agent relied on tools that
    # FABRICATED threat context (random APT/CVE/IP-reputation associations),
    # violating the real-data-only policy. When the advanced graph is
    # unavailable, security_reasoning() raises and analyze_alert() falls back to a
    # deterministic, evidence-only assessment (no synthesis).
    return None

# Initialize the security reasoning system
security_reasoning_graph = initialize_security_reasoning()

def security_reasoning(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Main entry point for running the LangGraph-based security reasoning workflow.
    Args:
        alert: The alert data to analyze
    Returns:
        The final agent output including assessment and remediation
    """
    logger.info("Starting security reasoning workflow for alert")
    logger.info(f"Alert ID: {alert.get('id')}, Severity: {alert.get('severity')}")
    
    # Use the pre-initialized graph (advanced or fallback) from module scope
    graph = security_reasoning_graph
    if graph is None:
        logger.error("Security reasoning graph is not initialized.")
        raise RuntimeError("Security reasoning graph is not initialized.")

    # Prepare initial state
    state: AgentState = {
        "alert": alert,
        "conversation": [],
    }
    
    logger.info(f"Initial state keys: {list(state.keys())}")
    
    try:
        # Optional verbose streaming of intermediate graph steps
        verbose_graph = os.getenv("LANGGRAPH_VERBOSE", "false").lower() in ("true", "1", "yes")
        if verbose_graph:
            logger.info("LANGGRAPH_VERBOSE active: streaming intermediate state updates")
            logger.info(f"[values] {state}")
            
        # Run the workflow and capture final outputs
        logger.info("Invoking graph workflow...")
        result = graph.invoke(state)
        logger.info(f"Graph workflow completed. Result keys: {list(result.keys())}")
        
        # Extract results from each stage
        triage = result.get("triage", {})
        evidence = result.get("evidence", {})
        assessment = result.get("assessment", {})
        remediation = result.get("remediation", {})
        conversation = result.get("conversation", [])
        
        logger.info(f"Stages completed - Triage: {bool(triage)}, Evidence: {bool(evidence)}, Assessment: {bool(assessment)}, Remediation: {bool(remediation)}")
        
        # Build structured response
        reasoning = []
        if triage.get("analysis"):
            reasoning.append(f"Triage: {triage['analysis']}")
        if evidence.get("evidence"):
            reasoning.append(f"Evidence: {evidence['evidence']}")
        if assessment.get("assessment"):
            reasoning.append(f"Assessment: {assessment['assessment']}")
        
        recommended_actions = []
        
        # Return a structured result with all available fields
        return {
            "reasoning": reasoning,
            "recommended_actions": recommended_actions,
            "assessment": assessment,
            "raw_conversation": conversation,
            "execution_trace": [
                {"stage": "triage", "timestamp": triage.get("timestamp")},
                {"stage": "evidence", "timestamp": evidence.get("timestamp")},
                {"stage": "assessment", "timestamp": assessment.get("timestamp")},
                {"stage": "remediation", "timestamp": remediation.get("timestamp")},
            ],
            "decision_points": [
                {"stage": "triage", "decision": "Completed initial triage"},
                {"stage": "evidence", "decision": "Collected grounded evidence from alert context"},
                {"stage": "assessment", "decision": "Assessed threat level"},
                {"stage": "remediation", "decision": "Deferred remediation planning to external remediation manager"},
            ],
            "raw_result": result,
        }
    except Exception as e:
        logger.error(f"Error during security reasoning workflow: {e}", exc_info=True)
        raise
