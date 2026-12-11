"""
Interface for the security orchestration agent.

This module provides a clean interface to the LangGraph-based security agent,
abstracting away the implementation details and providing a simple API for alert analysis.
"""
import logging
import os
import re
import time
from typing import Dict, Any, List, Optional, Tuple
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage

from app.agent.graph import security_reasoning

# Configure logging
logger = logging.getLogger(__name__)

VALID_SEVERITIES = {"critical", "high", "medium", "low"}
STRICT_EVIDENCE_ONLY = os.getenv("DOA_STRICT_EVIDENCE_ONLY", "true").strip().lower() in {"1", "true", "yes", "on"}


def _normalize_alert_severity(alert: Dict[str, Any]) -> str:
    severity = str(alert.get("severity") or "").strip().lower()
    return severity if severity in VALID_SEVERITIES else "low"


def _build_source_only_analysis(
    alert: Dict[str, Any],
    reasoning_result: Optional[Dict[str, Any]] = None,
    *,
    llm_used: bool,
) -> Dict[str, Any]:
    entity_context = _extract_entity_context(alert)
    total_entities = sum(len(values) for values in entity_context.values() if isinstance(values, list))

    static_enrichment = alert.get("static_stix_enrichment") if isinstance(alert.get("static_stix_enrichment"), dict) else {}
    merged = static_enrichment.get("merged") if isinstance(static_enrichment.get("merged"), dict) else {}
    enrichment_count = sum(len(values) for values in merged.values() if isinstance(values, list))

    confidence = 0.15
    if total_entities >= 2:
        confidence = 0.25
    if enrichment_count >= 3:
        confidence = 0.35
    if total_entities >= 4 and enrichment_count >= 4:
        confidence = 0.45

    confidence_level = "high" if confidence >= 0.7 else "medium" if confidence >= 0.4 else "low"
    severity = _normalize_alert_severity(alert)
    threat_type = str(alert.get("type") or "").strip().lower()
    if threat_type not in {"anomaly", "investigation", "attack", "malware", "vulnerability", "insider threat"}:
        threat_type = "vulnerability" if any(alert.get(field) for field in ["cve", "cves", "cve_id", "vulnerability_id"]) else "unknown"

    analysis = {
        "severity": severity,
        "confidence": round(confidence, 2),
        "threat_type": threat_type,
        "threat_actor": alert.get("threat_actor") or alert.get("actor") or "unknown",
        "attack_vector": _assess_attack_vector(alert, entity_context),
        "impact_scope": _assess_impact_scope(severity),
        "mode": "strict_evidence_only",
        "llm_used": llm_used,
    }

    base_reasoning = [
        "Strict evidence-only mode enabled. LLM reasoning may be used, but assessment fields are derived only from alert fields and grounded source-enrichment counts.",
        f"Severity preserved from alert payload as '{severity}'. Confidence held at {confidence_level} because entity_count={total_entities} and enrichment_count={enrichment_count}.",
    ]
    source_reasoning = reasoning_result.get("reasoning", []) if isinstance(reasoning_result, dict) and isinstance(reasoning_result.get("reasoning"), list) else []
    structured_reasoning = _structure_reasoning([*base_reasoning, *[item for item in source_reasoning if isinstance(item, str)]])

    raw_conversation = []
    if isinstance(reasoning_result, dict) and isinstance(reasoning_result.get("raw_conversation"), list):
        raw_conversation = reasoning_result.get("raw_conversation", [])

    execution_trace = [{"stage": "analysis", "mode": "strict_evidence_only", "llm_used": llm_used}]
    if isinstance(reasoning_result, dict) and isinstance(reasoning_result.get("execution_trace"), list):
        execution_trace = reasoning_result.get("execution_trace", []) + execution_trace

    decision_points = [{"stage": "analysis", "decision": "Used strict evidence-only assessment fields"}]
    if isinstance(reasoning_result, dict) and isinstance(reasoning_result.get("decision_points"), list):
        decision_points = reasoning_result.get("decision_points", []) + decision_points

    evidence_quality = {
        "overall_score": round(confidence, 2),
        "quality_level": confidence_level,
        "evidence_count": total_entities + enrichment_count,
        "reasoning_items": len(structured_reasoning),
        "execution_steps": len(execution_trace),
        "decision_points": len(decision_points),
    }
    if isinstance(reasoning_result, dict):
        try:
            evidence_quality = {
                **_assess_evidence_quality(reasoning_result),
                "overall_score": round(confidence, 2),
                "quality_level": confidence_level,
            }
        except Exception:
            pass

    return {
        "assessment": {
            "analysis": analysis,
            "confidence_metrics": {
                "overall": round(confidence, 2),
                "data_quality": round(min(0.5, 0.1 + enrichment_count * 0.05), 2),
                "entity_coverage": round(min(0.5, 0.1 + total_entities * 0.05), 2),
                "evidence_strength": round(min(0.5, 0.1 + min(enrichment_count, total_entities) * 0.05), 2),
                "confidence_level": confidence_level,
            },
            "entity_analysis": _analyze_entities_with_confidence(entity_context),
            "reasoning": structured_reasoning,
            "recommended_actions": [],
            "raw_conversation": raw_conversation,
            "execution_trace": execution_trace,
            "decision_points": decision_points,
            "evidence_quality": evidence_quality,
            "automation_opportunities": {
                "total_recommendations": 0,
                "automatable_count": 0,
                "automation_percentage": 0.0,
                "high_automation_actions": [],
            },
        }
    }


def _extract_grounded_evidence_snapshot(result: Dict[str, Any]) -> Dict[str, Any]:
    raw_result = result.get("raw_result") if isinstance(result.get("raw_result"), dict) else {}
    evidence = raw_result.get("evidence") if isinstance(raw_result.get("evidence"), dict) else {}
    details = evidence.get("evidence_details") if isinstance(evidence.get("evidence_details"), dict) else {}
    entities = details.get("entities") if isinstance(details.get("entities"), dict) else {}
    enrichment_counts = details.get("static_enrichment_counts") if isinstance(details.get("static_enrichment_counts"), dict) else {}
    return {
        "entities": entities,
        "static_enrichment_counts": enrichment_counts,
    }


def _supports_attack_claims(alert: Dict[str, Any]) -> bool:
    if str(alert.get("type") or "").strip().lower() == "attack":
        return True
    if any(alert.get(field) for field in ["attack_pattern", "attack_patterns", "ttp", "ttps", "mitre_technique", "mitre_attack_id", "threat_actor", "actor"]):
        return True
    return False


def _sanitize_reasoning_text(text: str, alert: Dict[str, Any]) -> str:
    if not isinstance(text, str) or not text.strip():
        return text

    sanitized = text
    alert_type = str(alert.get("type") or "unknown").strip().lower() or "unknown"
    attack_supported = _supports_attack_claims(alert)

    if not attack_supported:
        # "Threat type:" is the label the triage schema asks for now;
        # "Threat type classification:" is the older one. The label is kept.
        sanitized = re.sub(
            r"(Threat type(?: classification)?):\s*attack\s*\|\s*basis:[^\n]*",
            lambda m: f"{m.group(1)}: {alert_type} | basis: The alert is labeled as '{alert_type}'; Sigma ATT&CK tags and rule names are treated as search hypotheses, not confirmed attack evidence.",
            sanitized,
            flags=re.IGNORECASE,
        )
        sanitized = re.sub(
            r"Attack pattern:\s*[^\n]+",
            "Attack pattern: unknown | basis: Sigma ATT&CK tags and rule labels are hypotheses only and are not treated as confirmed observed attack patterns without corroborating evidence.",
            sanitized,
            flags=re.IGNORECASE,
        )
        sanitized = re.sub(
            r"(Threat type(?: classification)?):\s*Attack\b",
            lambda m: f"{m.group(1)}: {alert_type}",
            sanitized,
            flags=re.IGNORECASE,
        )

    sanitized = re.sub(
        r"\bT\d{4}(?:\.\d{3})?\s*\([^\n)]*\)\s+is suggested by the Sigma ATT&CK tag, but without further context, it cannot be confirmed as a known attack pattern\.",
        "unknown | basis: Sigma ATT&CK tags are hypotheses only and do not confirm an observed attack pattern.",
        sanitized,
        flags=re.IGNORECASE,
    )
    sanitized = sanitized.replace(
        "Potential lateral movement (T1046) based on the alert being labeled as an 'investigation' related to an advanced query.",
        "unknown | basis: Investigation labels and Sigma ATT&CK tags are insufficient to confirm an observed attack pattern.",
    )
    return sanitized


def _scrub_reasoning_output(result: Dict[str, Any], alert: Dict[str, Any]) -> Dict[str, Any]:
    scrubbed = dict(result)

    if isinstance(result.get("reasoning"), list):
        scrubbed["reasoning"] = [
            _sanitize_reasoning_text(item, alert) if isinstance(item, str) else item
            for item in result.get("reasoning", [])
        ]

    raw_conversation = []
    for item in result.get("raw_conversation", []) or []:
        if isinstance(item, dict):
            updated = dict(item)
            if isinstance(updated.get("content"), str):
                updated["content"] = _sanitize_reasoning_text(updated["content"], alert)
            raw_conversation.append(updated)
        else:
            raw_conversation.append(item)
    scrubbed["raw_conversation"] = raw_conversation

    raw_result = result.get("raw_result") if isinstance(result.get("raw_result"), dict) else None
    if isinstance(raw_result, dict):
        raw_result_copy = dict(raw_result)
        assessment = raw_result_copy.get("assessment") if isinstance(raw_result_copy.get("assessment"), dict) else None
        if isinstance(assessment, dict) and isinstance(assessment.get("assessment"), str):
            assessment_copy = dict(assessment)
            assessment_copy["assessment"] = _sanitize_reasoning_text(assessment_copy["assessment"], alert)
            raw_result_copy["assessment"] = assessment_copy
        scrubbed["raw_result"] = raw_result_copy

    return scrubbed

# --- LLM analyst narrative (descriptive only; never authors STIX SDOs) -------

def _int_env(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, default)).strip())
    except (TypeError, ValueError):
        return default


# Toggle for the descriptive LLM narrative that is attached to the final report
# as the ``x_doa_llm_analysis`` custom property.  Enabled by default; set
# DOA_LLM_NARRATIVE=false to disable (e.g. when no Ollama endpoint is reachable).
LLM_NARRATIVE_ENABLED = os.getenv("DOA_LLM_NARRATIVE", "true").strip().lower() in {"1", "true", "yes", "on"}
# Hard cap on narrative length so it never bloats the report payload.
_LLM_NARRATIVE_MAX_CHARS = int(os.getenv("DOA_LLM_NARRATIVE_MAX_CHARS", "1200"))
# Most tokens the model may generate for one narrative draft (Ollama
# num_predict). Generation time grows with the tokens written, and the model
# writes 1,300 to 1,400 characters of which the cap above keeps about 1,100, so
# a limit near the cap stops it instead of paying for text that is cut anyway.
# 0 or unset: no limit, the model's own default.
_LLM_NARRATIVE_NUM_PREDICT = _int_env("DOA_LLM_NARRATIVE_NUM_PREDICT", 0)
# A draft the grounding check rejects is written once more, with the reasons; that
# second draft is one more LLM call (about 7 s). false: a rejected first draft means
# no narrative, as two rejected drafts do.
_LLM_NARRATIVE_RETRY = os.getenv("DOA_LLM_NARRATIVE_RETRY", "true").strip().lower() in {"1", "true", "yes", "on"}
# The second draft only when the first took at most this many seconds, so a slow
# LLM cannot double the narrative time; 0: no limit.
try:
    _LLM_NARRATIVE_RETRY_MAX_S = max(0.0, float(os.getenv("DOA_LLM_NARRATIVE_RETRY_MAX_S", "0") or 0))
except ValueError:
    _LLM_NARRATIVE_RETRY_MAX_S = 0.0
# Cap on the copy of the prompt kept with the narrative for later scoring. The
# prompt is the only reference against which "is the narrative faithful to what
# the model was shown" can be answered, and it is otherwise unrecoverable once
# the run's Redis record expires. It is kept in the run record only and is never
# copied into the STIX report.
_LLM_PROMPT_RECORD_MAX_CHARS = int(os.getenv("DOA_LLM_PROMPT_RECORD_MAX_CHARS", "20000"))
# Caps on the alert and GNN fact lines in KEY EVIDENCE FACTS. Every value is
# copied from the inbound bundle or the GNN reply; these only bound how many
# values one line lists and how long it may grow, so a large inbound report
# cannot crowd the prompt. The line cap matches the asset-software line.
_LLM_NARRATIVE_FACT_MAX_ITEMS = _int_env("DOA_LLM_NARRATIVE_FACT_MAX_ITEMS", 10)
_LLM_NARRATIVE_FACT_MAX_CHARS = _int_env("DOA_LLM_NARRATIVE_FACT_MAX_CHARS", 300)
# CVEs only the GNN linked (no alert field or VAT record gives them) are listed as
# a correlation, and what a sentence says they were or could be (exploited,
# vulnerable) is cut: a live UC3-SC1 narrative (2026-10-16) said two such CVEs
# "could have been exploited in this incident". Off (the default): as before.
_LLM_NARRATIVE_GNN_ONLY_CVES = os.getenv("DOA_LLM_NARRATIVE_GNN_ONLY_CVES", "false").strip().lower() in {"1", "true", "yes", "on"}
# UC3-SC3 only: the prompt says the report's own techniques and CVEs come from the
# report, not the GNN, and the check also rejects a sentence that credits the GNN
# with CVEs it did not link. secllm read "Alert ATT&CK technique(s): ..." as the
# GNN's in every draft of the STDC sqli report (2026-11-23). Other use cases, and
# false (the default): as before.
_LLM_NARRATIVE_SOURCES = os.getenv("DOA_LLM_NARRATIVE_SOURCES", "false").strip().lower() in {"1", "true", "yes", "on"}

_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
# An ATT&CK technique id (T1059, T1595.002). The boundaries keep T10599 from
# reading as T1059, and findall takes a sub-technique whole rather than its parent.
_TECHNIQUE_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)

_NARRATIVE_SYSTEM_MESSAGE = (
    "You are a senior security analyst writing a short briefing for a remediation "
    "manager. Use ONLY the descriptions provided by the user (the initial alert "
    "description, the vulnerability-assessment CVE descriptions, the SIEM "
    "evidence descriptions and the key evidence facts). Do NOT invent IP addresses, "
    "CVE IDs, hostnames, malware families, threat actors, or MITRE techniques that "
    "are not present in the supplied text. Do NOT propose remediation steps. Write "
    "3-5 concise sentences that (1) explain what the alert is about, citing its "
    "concrete facts (addresses, accounts, command lines, hashes, techniques, time "
    "window), (2) tie in the relevant vulnerability context, and (3) state what the "
    "SIEM records and the correlation-engine links show, without presenting them as "
    "confirmed malicious activity unless the supplied text says so. If a section "
    "has no information, omit it rather than speculating. When you cite an ATT&CK "
    "technique, give its id with the name exactly as the key evidence facts list it, "
    "and give no name where none is listed. The alert lists objects observed "
    "together; do not state that an account ran or executed a process unless the "
    "facts say so. Credit every finding to the source the facts give for it: the "
    "techniques tagged on the alert's Sigma rule come from the SIEM, the techniques "
    "linked by the GNN correlation engine come from the GNN, and SIEM records are "
    "query matches. If a Sigma rule matched, start with it: name the rule and the "
    "techniques it is tagged with."
)

# Words a technique name may contain in lower case ("Command and Scripting
# Interpreter", "Exploitation for Client Execution").
_TECHNIQUE_NAME_CONNECTORS = frozenset({
    "and", "or", "of", "for", "the", "to", "in", "on", "with", "via", "from", "a", "an", "as", "by",
})
# A name written right after a technique id: "T1046 (Name)", "T1046: Name", "T1046 - Name".
_NAME_AFTER_TECHNIQUE_RE = re.compile(
    r"\b(T\d{4}(?:\.\d{3})?)\b(?:\s*\(\s*([^()]{2,120}?)\s*\)|\s*[:\u2013\u2014]\s*([^\n]{2,120})|\s+-\s+([^\n]{2,120}))",
    re.IGNORECASE,
)
# A name written right before a parenthesised technique id: "Name (T1046)".
_NAME_BEFORE_TECHNIQUE_RE = re.compile(r"([^()\n]{2,160}?)\s*\(\s*(T\d{4}(?:\.\d{3})?)\s*\)", re.IGNORECASE)
# A name written right after an id with only a space: "T1046 Network Service Scanning".
# The name is read ahead without being consumed, so every id of a list
# ("T1190 Exploit Public-Facing Application, T1046 Remote System Discovery") is read.
_NAME_PLAIN_AFTER_TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b[ \t]+(?=([A-Z][^\n]{1,119}))")


# Where a sentence may end: ".", "!" or "?", with any closing quote or bracket,
# followed by whitespace. An IP, a version or a file name has no space after its
# dots, so it never reads as a sentence end.
_SENTENCE_END_RE = re.compile(r"[.!?][\"'”’)\]]*(?=\s)")
# The same sentence end, closing the text.
_TEXT_ENDS_SENTENCE_RE = re.compile(r"[.!?][\"'”’)\]]*$")


def _cap_narrative(text: str, max_chars: int, cut_short: bool = False) -> str:
    """*text* no longer than *max_chars*, for the report.

    Cut after the last complete sentence that fits: run 35's narrative ran to the
    cap and ended mid-sentence ("Various CVEs are also associated with this…").
    When not even the first sentence fits, cut between words and mark the cut,
    never inside an IP, CVE or hash: a split value would read as one the evidence
    does not hold.

    *cut_short*: the model stopped at its token limit (DOA_LLM_NARRATIVE_NUM_PREDICT),
    so the text can end mid-sentence under the cap as well; it is then cut after
    its last complete sentence too.
    """
    if len(text) <= max_chars and not (cut_short and not _TEXT_ENDS_SENTENCE_RE.search(text)):
        return text
    # One character past the cap, so a sentence ending exactly at it is seen.
    ends = [m.end() for m in _SENTENCE_END_RE.finditer(text[: max_chars + 1])]
    if ends:
        return text[: ends[-1]].rstrip()
    if len(text) <= max_chars:
        return text.rstrip() + "…"
    head = text[:max_chars]
    if not text[max_chars].isspace():
        cut = head.rfind(" ")
        head = head[:cut] if cut > 0 else head
    return head.rstrip() + "…"


def _finish_draft(response: Any, max_chars: int) -> Tuple[Optional[str], Dict[str, Any]]:
    """The narrative text of one model reply as the report takes it, and what
    happened to it.

    The content is joined and stripped, then capped by _cap_narrative, which also
    cuts a draft the token limit stopped (Ollama reports done_reason "length").
    The reply's token count and generation time are returned with it: they show
    how fast the LLM server generated, which is most of the narrative's time.
    """
    text = getattr(response, "content", None)
    if isinstance(text, list):  # some chat models return content parts
        text = " ".join(str(part) for part in text)
    if not isinstance(text, str) or not text.strip():
        return None, {}
    text = text.strip()
    meta = getattr(response, "response_metadata", None)
    meta = meta if isinstance(meta, dict) else {}
    # Ollama says done_reason / eval_count; an OpenAI-compatible API (DOA_LLM_PROVIDER=openai)
    # finish_reason / token_usage.completion_tokens.
    usage = meta.get("token_usage") if isinstance(meta.get("token_usage"), dict) else {}
    cut_short = meta.get("done_reason") == "length" or meta.get("finish_reason") == "length"
    capped = _cap_narrative(text, max_chars, cut_short=cut_short)
    eval_ns = meta.get("eval_duration")
    return capped, {
        "chars": len(text),
        "kept": len(capped),
        "cut_short": cut_short,
        "tokens": meta.get("eval_count") if meta.get("eval_count") is not None else usage.get("completion_tokens"),
        "seconds": round(eval_ns / 1e9, 2) if isinstance(eval_ns, (int, float)) and eval_ns > 0 else None,
    }


def _collect_descriptions(items: Any, limit: int = 12) -> List[str]:
    """Collect non-empty ``description`` strings from an arbitrary structure."""
    out: List[str] = []

    def _walk(node: Any) -> None:
        if len(out) >= limit:
            return
        if isinstance(node, dict):
            desc = node.get("description")
            if isinstance(desc, str) and desc.strip():
                text = desc.strip()
                if text not in out:
                    out.append(text)
            for value in node.values():
                _walk(value)
        elif isinstance(node, list):
            for value in node:
                _walk(value)

    _walk(items)
    return out[:limit]


def _alert_text(alert: Dict[str, Any]) -> str:
    """The alert's own text: the first non-empty description, summary, message or title."""
    for field in ("description", "summary", "message", "title"):
        value = alert.get(field) if isinstance(alert, dict) else None
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _cut_between_words(value: str, max_chars: int) -> str:
    """*value* cut at its last space within *max_chars* and marked "…".

    Never inside a word: a cut address or number ("10.10.16.1" for "10.10.16.100")
    shows the model a value the evidence does not hold, and the grounding checks
    would then read it as evidence. A value with no space to cut at is left as
    the mark alone.
    """
    if len(value) <= max_chars:
        return value
    cut = value.rfind(" ", 0, max_chars + 1)
    return (value[:cut].rstrip() if cut > 0 else "") + "…"


def _fact_line(label: str, values: List[Any], sep: str = ", ") -> Optional[str]:
    """``label: v1, v2 (+N more)`` over the distinct non-empty values.

    Values are dropped, never reworded: the line lists at most
    _LLM_NARRATIVE_FACT_MAX_ITEMS of them, stops before it outgrows
    _LLM_NARRATIVE_FACT_MAX_CHARS and says how many it left out. Only a single
    value longer than the whole line is cut, between words, and marked as cut.
    """
    distinct = [v for v in dict.fromkeys(str(v).strip() for v in values if v is not None) if v]
    if not distinct:
        return None
    shown: List[str] = []
    length = len(label) + 2
    for value in distinct[: max(1, _LLM_NARRATIVE_FACT_MAX_ITEMS)]:
        if shown and length + len(sep) + len(value) > _LLM_NARRATIVE_FACT_MAX_CHARS:
            break
        if len(value) > _LLM_NARRATIVE_FACT_MAX_CHARS:
            value = _cut_between_words(value, _LLM_NARRATIVE_FACT_MAX_CHARS)
        shown.append(value)
        length += len(sep) + len(value)
    line = f"{label}: " + sep.join(shown)
    if len(distinct) > len(shown):
        line += f" (+{len(distinct) - len(shown)} more)"
    return line


def _bundle_objects(bundle: Any) -> List[Dict[str, Any]]:
    """The objects of a STIX bundle, each id once. The SIEM partner repeats the
    same SCO under the same id in every observation."""
    if not isinstance(bundle, dict):
        return []
    out: List[Dict[str, Any]] = []
    seen: set = set()
    for obj in bundle.get("objects") or []:
        if not isinstance(obj, dict):
            continue
        obj_id = obj.get("id")
        if obj_id:
            if obj_id in seen:
                continue
            seen.add(obj_id)
        out.append(obj)
    return out


def _leading_technique_id(value: Any) -> str:
    match = _TECHNIQUE_ID_RE.match(str(value or "").strip())
    return match.group(0).upper() if match else ""


def _technique_id_of(obj: Dict[str, Any]) -> str:
    """The ATT&CK id an attack-pattern carries: its mitre-attack reference, its
    x_mitre_id, or a name that leads with the id (the GNN names stubs 'T1059')."""
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and str(ref.get("source_name") or "").strip().lower() == "mitre-attack":
            tid = _leading_technique_id(ref.get("external_id"))
            if tid:
                return tid
    return _leading_technique_id(obj.get("x_mitre_id")) or _leading_technique_id(obj.get("name"))


def _own_technique_name(obj: Dict[str, Any], tid: str) -> str:
    """The technique name an attack-pattern carries itself, or '' when its name is
    only the id (the GNN names stubs 'T1059')."""
    name = str(obj.get("name") or "").strip()
    if _leading_technique_id(name) == tid:
        name = name[len(tid):].strip(" :.-\u2013\u2014")
    return "" if not name or name.upper() == tid else name


def _technique_label(tid: str, names: Dict[str, str]) -> str:
    name = names.get(tid)
    return f"{tid} {name}" if name else tid


def _resolve_technique_names(candidates: Dict[str, str]) -> Dict[str, str]:
    """Technique id -> MITRE name for every id the prompt will list.

    An object's own name is used when it has one. An id-only stub is named from
    DOA's technique catalog, then from OpenCTI's MITRE data: the same
    per-technique lookup the final report makes, so within a run the final
    build is served from the run's query cache. An id no source names stays
    unnamed, and the prompt lists it bare. A live UC3 narrative, given bare ids,
    named T1046 'Command and Scripting Interpreter' and T1190 'Lateral Tool
    Transfer' from the model's memory.
    """
    names = {tid: name for tid, name in candidates.items() if name}
    missing = [tid for tid in candidates if tid not in names]
    if missing:
        try:
            from app.services.stix import SIEM_ATTACK_PATTERN_CATALOG as _catalog
        except Exception:
            _catalog = {}
        for tid in missing:
            if _catalog.get(tid):
                names[tid] = _catalog[tid]
    missing = [tid for tid in candidates if tid not in names]
    if missing:
        try:
            from app.services.opencti import fetch_attack_patterns_by_technique_ids
            found = fetch_attack_patterns_by_technique_ids(missing) or {}
        except Exception as exc:
            logger.debug("Narrative technique names: OpenCTI lookup failed: %s", exc)
            found = {}
        for tid in missing:
            node = found.get(tid) if isinstance(found, dict) else None
            name = _own_technique_name(node, tid) if isinstance(node, dict) else ""
            if name:
                names[tid] = name
    return names


def _narrative_gnn_objects(gnn_context: Any) -> List[Dict[str, Any]]:
    """The attack-patterns and vulnerabilities of the GNN reply that the final
    report admits: DOA output echoed back by OpenCTI is dropped by the report
    builder's own rule."""
    if not isinstance(gnn_context, dict):
        return []
    objects = _bundle_objects(gnn_context.get("gnn_bundle"))
    if not objects:
        return []
    from app.services.stix import _is_doa_self_echo, get_stix_formatted_time

    identity = gnn_context.get("author_identity")
    identity_id = identity.get("id") if isinstance(identity, dict) else None
    now = get_stix_formatted_time()
    return [
        obj for obj in objects
        if obj.get("type") in ("attack-pattern", "vulnerability")
        and not _is_doa_self_echo(obj, identity_id, now)
    ]


def _sigma_rule_techniques(alert: Dict[str, Any]) -> List[str]:
    """ATT&CK technique ids tagged on the alert's Sigma rule: its rule text, or
    the tags the SIEM reports on the observations. The report builder's own rule."""
    from app.services.stix import _extract_attack_techniques_from_sigma

    return _extract_attack_techniques_from_sigma(alert if isinstance(alert, dict) else {})


def _narrative_technique_names(alert: Dict[str, Any], gnn_context: Any) -> Dict[str, str]:
    """Names for the technique ids the prompt lists: the alert's attack-patterns,
    its Sigma rule tags and the GNN reply's attack-patterns."""
    candidates: Dict[str, str] = {}
    alert = alert if isinstance(alert, dict) else {}
    aps = [o for o in _bundle_objects(alert.get("opencti_bundle")) if o.get("type") == "attack-pattern"]
    aps += [o for o in _narrative_gnn_objects(gnn_context) if o.get("type") == "attack-pattern"]
    for ap in aps:
        tid = _technique_id_of(ap)
        if tid and not candidates.get(tid):
            candidates[tid] = _own_technique_name(ap, tid)
    for tid in _sigma_rule_techniques(alert):
        candidates.setdefault(tid, "")
    return _resolve_technique_names(candidates)


def _title_words(text: str) -> List[str]:
    return text.replace(":", " ").replace("/", " ").split()


def _is_title_word(word: str) -> bool:
    return word[:1].isupper() or word[:1].isdigit() or word.lower() in _TECHNIQUE_NAME_CONNECTORS


def _leading_title(text: str) -> str:
    """The title-case phrase at the start of *text* ('Network Service Scanning was
    linked' -> 'Network Service Scanning'), or '' when it starts in lower case."""
    words: List[str] = []
    for word in _title_words(text):
        if not _is_title_word(word.strip(".,;")):
            break
        words.append(word.strip(".,;"))
        if word[-1:] in ".,;":
            break
    while words and words[-1].lower() in _TECHNIQUE_NAME_CONNECTORS:
        words.pop()
    return " ".join(words) if words and words[0][:1].isupper() else ""


def _trailing_title(text: str) -> str:
    """The title-case phrase at the end of *text* ('linked to Network Service
    Scanning' -> 'Network Service Scanning'), or '' when there is none."""
    words: List[str] = []
    for word in reversed(_title_words(text)):
        if word[-1:] in ".,;" or not _is_title_word(word):
            break
        words.insert(0, word)
    while words and words[0].lower() in _TECHNIQUE_NAME_CONNECTORS:
        words.pop(0)
    return " ".join(words) if words and words[0][:1].isupper() else ""


def _name_stems(text: str) -> List[str]:
    """The content words of a technique name, crudely stemmed, so "Applications"
    reads as "Application", "Exploitation" as "Exploit", "Scanning" as "Scan" and
    "Processes" as "Process"."""
    stems: List[str] = []
    for word in re.findall(r"[a-z0-9]+", text.lower()):
        if word in _TECHNIQUE_NAME_CONNECTORS:
            continue
        if len(word) > 4 and word.endswith("ies"):
            word = word[:-3] + "y"
        else:
            for suffix in ("ations", "ation", "ings", "ing", "s"):
                if len(word) > len(suffix) + 2 and word.endswith(suffix) and not word.endswith("ss"):
                    word = word[: -len(suffix)]
                    break
        if len(word) > 3 and word.endswith("e"):
            word = word[:-1]
        if len(word) > 3 and word[-1] == word[-2] and word[-1] not in "aeiou":
            word = word[:-1]
        stems.append(word)
    return stems


def _names_agree(said: str, known: str) -> bool:
    """The narrative's name is the evidence's name, a part of it ('Scanning', 'Unix
    Shell' for 'Command and Scripting Interpreter: Unix Shell'), a plural or
    inflected form of it ('Exploitation of Public-Facing Applications'), or shares
    at least two thirds of its words ('Network Service Discovery', MITRE's current
    name for T1046, against 'Network Service Scanning'). 'Command and Scripting
    Interpreter' for T1046 shares none."""
    a, b = set(_name_stems(said)), set(_name_stems(known))
    if not a or not b:
        return False
    if a <= b or b <= a:
        return True
    return len(a & b) >= max(2, -(-2 * len(b) // 3))


def _mask_names(text: str, masked: Any) -> str:
    """*text* with each of *masked* (e.g. the matched Sigma rule's name) replaced by
    a lower-case placeholder, so no name check reads it as something else."""
    for name in masked or ():
        if isinstance(name, str) and name.strip():
            text = re.sub(re.escape(name.strip()), "the matched rule", text, flags=re.IGNORECASE)
    return text


def _misnamed_techniques(
    narrative: str,
    names: Dict[str, str],
    masked: Any = (),
) -> List[Tuple[str, str, str]]:
    """(id, name the narrative gives, name the evidence gives) for every technique
    the narrative names differently from the evidence. A name given to an id the
    evidence does not name came from the model, not the evidence, and counts too.

    *masked* are names that are not technique names: the matched Sigma rule's. The
    prompt asks the model to name the rule and its techniques, so "The Sigma rule
    Bash Executing Exploit Script (T1059.004)" must not read as T1059.004 being
    called "Bash Executing Exploit Script"."""
    narrative = _mask_names(narrative, masked)
    found: List[Tuple[str, str, str]] = []

    def _check(tid: str, said: str) -> None:
        tid = tid.upper()
        known = names.get(tid) or ""
        if said and not _names_agree(said, known) and (tid, said, known) not in found:
            found.append((tid, said, known))

    for match in _NAME_AFTER_TECHNIQUE_RE.finditer(narrative):
        tid, in_parens, after_colon, after_dash = match.groups()
        if in_parens is not None:
            # "(linked by the GNN)" is a remark, not a name: only a title counts.
            said = in_parens.strip() if _leading_title(in_parens) == " ".join(_title_words(in_parens.strip())) else ""
        else:
            said = _leading_title(after_colon if after_colon is not None else after_dash)
        _check(tid, said)
    for match in _NAME_BEFORE_TECHNIQUE_RE.finditer(narrative):
        said = _trailing_title(match.group(1))
        if said.lower().split(" ", 1)[0] in {"the", "a", "an"}:
            said = said.split(" ", 1)[1] if " " in said else ""
        _check(match.group(2), said)
    # "T1046 Remote System Discovery": the form the facts themselves use ("T1046
    # Network Service Scanning"), so the one a model copies. A single capitalised
    # word after an id ("T1571 SIEM evidence") is not taken for a name.
    for match in _NAME_PLAIN_AFTER_TECHNIQUE_RE.finditer(narrative):
        said = _leading_title(match.group(2))
        if len(said.split()) >= 2:
            _check(match.group(1), said)
    return found


def _drop_guessed_technique_names(narrative: str, names: Dict[str, str], masked: Any = ()) -> Tuple[str, int]:
    """*narrative* without the names it gives to techniques the evidence gives no name
    for ("T1053 (Command and Scripting Interpreter)" becomes "T1053"), and how many
    it dropped. Such a name is the model's guess, and often a wrong one (T1053 is not
    that technique); the id alone is grounded. A name that contradicts one the
    evidence gives is left for the check to reject."""
    dropped = 0
    for tid, said, known in _misnamed_techniques(narrative, names, masked):
        if known or _TECHNIQUE_ID_RE.search(said):
            # A "name" running into the next id ("T1053: Scheduled Task and T1046
            # ...") would take that grounded id with it.
            continue
        ident, name = re.escape(tid), re.escape(said)
        for pattern in (
            rf"\b{ident}\b\s*\(\s*{name}\s*\)",
            rf"{name}\s*\(\s*{ident}\s*\)",
            rf"\b{ident}\b\s*(?:[:\u2013\u2014]|\s-)\s*{name}",
            rf"\b{ident}\b[ \t]+{name}",
        ):
            narrative, count = re.subn(pattern, tid, narrative, flags=re.IGNORECASE)
            dropped += count
    return narrative, dropped


def _cve_id_of(obj: Dict[str, Any]) -> str:
    """The CVE id a vulnerability carries, in its name or its cve reference."""
    candidates = [obj.get("name")] + [
        ref.get("external_id") for ref in (obj.get("external_references") or [])
        if isinstance(ref, dict) and str(ref.get("source_name") or "").strip().lower() == "cve"
    ]
    for value in candidates:
        match = _CVE_ID_RE.search(str(value or ""))
        if match:
            return match.group(0).upper()
    return ""


def _narrative_sources(alert: Any) -> bool:
    """DOA_LLM_NARRATIVE_SOURCES applies to this run: a UC3-SC3 report."""
    context = (alert or {}).get("context") if isinstance(alert, dict) else None
    return _LLM_NARRATIVE_SOURCES and isinstance(context, dict) and context.get("use_case") == "UC3-SC3"


def _alert_level_cves(alert: Dict[str, Any]) -> List[str]:
    values: List[Any] = list(alert.get("cves") or []) if isinstance(alert.get("cves"), list) else []
    values += [alert.get("cve"), alert.get("cve_id")]
    return [str(v).strip().upper() for v in values if isinstance(v, str) and _CVE_ID_RE.fullmatch(v.strip())]


def _gnn_only_cves(alert: Dict[str, Any], vat_context: Any, gnn_context: Any) -> List[str]:
    """The CVEs of the GNN reply that neither the alert nor a VAT record gives: a
    correlation the GNN made, with nothing on this asset behind it."""
    alert = alert if isinstance(alert, dict) else {}
    known = set(_alert_level_cves(alert)) | {
        _cve_id_of(o) for o in _bundle_objects(alert.get("opencti_bundle")) if o.get("type") == "vulnerability"}
    if isinstance(vat_context, dict):
        known |= {str(r.get("cve_id") or r.get("cve") or "").strip().upper()
                  for r in vat_context.get("vulnerability_records") or [] if isinstance(r, dict)}
    cves = [_cve_id_of(o) for o in _narrative_gnn_objects(gnn_context) if o.get("type") == "vulnerability"]
    return [cve for cve in dict.fromkeys(cves) if cve and cve not in known]


def _narrative_alert_facts(
    alert: Dict[str, Any],
    objects: List[Dict[str, Any]],
    names: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Facts copied from the alert and the bundle it arrived with.

    The alert text alone says little: on UC3 it is the fixed 'SIEM-origin STIX
    bundle (no sigma rule)', and a live narrative built from it named none of
    the alert's address, account, command lines or hash. *objects* is
    alert['opencti_bundle'] (UC3: the SIEM partner's process/file telemetry;
    UC2: the inbound detection report). A field that is absent gives no line.
    *names* maps technique ids to their MITRE names (_narrative_technique_names).
    """
    names = names or {}
    by_type: Dict[str, List[Dict[str, Any]]] = {}
    for obj in objects:
        by_type.setdefault(str(obj.get("type") or ""), []).append(obj)
    lines: List[Optional[str]] = []

    def _text(value: Any) -> str:
        return value.strip() if isinstance(value, str) else ""

    reports = by_type.get("report", [])
    report_names = [_text(r.get("name")) for r in reports if _text(r.get("name"))]
    title = _text(alert.get("title"))
    if title and title != _alert_text(alert) and title not in report_names:
        lines.append(_fact_line("Alert title", [title]))
    lines.append(_fact_line("Inbound report", report_names, sep="; "))
    report_labels: List[Any] = [label for r in reports for label in (r.get("labels") or [])]
    bundle = alert.get("opencti_bundle")
    if isinstance(bundle, dict) and isinstance(bundle.get("x_doa_source_report_labels"), list):
        report_labels += bundle["x_doa_source_report_labels"]
    lines.append(_fact_line("Inbound report labels", [_text(label) for label in report_labels]))

    ips = [_text(alert.get("ip"))] + [
        _text(o.get("value")) for t in ("ipv4-addr", "ipv6-addr") for o in by_type.get(t, [])
    ]
    lines.append(_fact_line("Alert IP address(es)", ips))
    accounts = [
        next((_text(o.get(k)) for k in ("account_login", "user_id", "display_name") if _text(o.get(k))), "")
        for o in by_type.get("user-account", [])
    ]
    lines.append(_fact_line("Alert user account(s)", accounts))
    # Run 32's narrative read the bare account line as the one who ran the
    # command, twice, and was dropped for it. When no process names its creator,
    # say so, without an action word the model could echo. Stating only that
    # (runs 34, 35, 37) still left the model writing "executed by the user
    # account", which costs a second draft, so the line now gives the sentence
    # to use.
    if (any(a for a in accounts) and by_type.get("process")
            and not any(p.get("creator_user_ref") for p in by_type.get("process", []))):
        named = [a for a in dict.fromkeys(accounts) if a]
        who = (f"the account {named[0]} was" if len(named) == 1
               else f"the accounts {', '.join(named[:-1])} and {named[-1]} were")
        lines.append(f'Alert account-process link: none stated; say "{who} observed with this activity"')

    processes = by_type.get("process", [])
    # Each command line with the pid(s) that ran it: listed alone, the one bare
    # pid in the alert was read as the command's own (run 31's narrative gave
    # "bash exploit.sh ... id" the pid 3595256; it is 3671548's).
    pids_by_command: Dict[str, List[str]] = {}
    for p in processes:
        command = _text(p.get("command_line"))
        if command:
            pids = pids_by_command.setdefault(command, [])
            if p.get("pid") is not None and str(p["pid"]) not in pids:
                pids.append(str(p["pid"]))
    lines.append(_fact_line("Alert process command line(s)", [
        f'"{c}"' + (f" (pid {', '.join(pids)})" if pids else "") for c, pids in pids_by_command.items()
    ], sep="; "))
    bare: List[str] = []
    for p in processes:
        if _text(p.get("command_line")):
            continue
        name, pid = _text(p.get("name")), p.get("pid")
        if name and pid is not None:
            bare.append(f"{name} (pid {pid})")
        elif name or pid is not None:
            bare.append(name or f"pid {pid}")
    lines.append(_fact_line("Alert process(es) without a command line", bare))

    hashes: List[str] = []
    for f in by_type.get("file", []):
        name = _text(f.get("name"))
        file_hashes = f.get("hashes") if isinstance(f.get("hashes"), dict) else {}
        for algo, digest in file_hashes.items():
            if _text(digest):
                hashes.append(f"{name} ({algo} {_text(digest)})" if name else f"{algo} {_text(digest)}")
    lines.append(_fact_line("Alert file hash(es)", hashes))

    observed = by_type.get("observed-data", [])
    _firsts = [o.get("first_observed") for o in observed if isinstance(o.get("first_observed"), str)]
    _lasts = [o.get("last_observed") for o in observed if isinstance(o.get("last_observed"), str)]
    if _firsts or _lasts:
        # Same-format STIX UTC timestamps (…Z), so lexical order is chronological.
        lines.append(
            f"Alert observation window: {min(_firsts or _lasts)} to {max(_lasts or _firsts)} "
            f"({len(observed)} observed-data object(s))"
        )

    _own = " the inbound report itself lists (not from the GNN correlation engine)" if _narrative_sources(alert) else ""
    lines.append(_fact_line(f"ATT&CK technique(s){_own}" if _own else "Alert ATT&CK technique(s)", [
        _technique_label(_technique_id_of(ap), names) for ap in by_type.get("attack-pattern", [])
        if _technique_id_of(ap)
    ]))
    lines.append(_fact_line("SIEM Sigma rule(s) matched", [
        _text(n) for n in (alert.get("sigma_rule_names") or []) if isinstance(alert.get("sigma_rule_names"), list)
    ]))
    lines.append(_fact_line("ATT&CK technique(s) tagged on the alert's Sigma rule", [
        _technique_label(tid, names) for tid in _sigma_rule_techniques(alert)
    ]))
    lines.append(_fact_line(f"CVE(s){_own}" if _own else "Alert CVE(s)", _alert_level_cves(alert) + [
        _cve_id_of(v) for v in by_type.get("vulnerability", [])
    ]))
    return [line for line in lines if line]


def _narrative_vat_facts(vat_context: Any) -> List[str]:
    """CVEs with CVSS and the asset software inventory, from the VAT records."""
    facts: List[str] = []
    # Real vulnerabilities with CVSS from the VAT records.
    if isinstance(vat_context, dict):
        _vulns: List[str] = []
        for _rec in (vat_context.get("vulnerability_records") or [])[:12]:
            if not isinstance(_rec, dict):
                continue
            _cve = str(_rec.get("cve_id") or _rec.get("cve") or "").strip()
            if not _cve:
                continue
            _cvss = ((_rec.get("severity_metadata") or {}).get("cvss_score")
                     if isinstance(_rec.get("severity_metadata"), dict) else None)
            _vulns.append(f"{_cve}" + (f" (CVSS {_cvss})" if _cvss else ""))
        if _vulns:
            facts.append("Vulnerabilities: " + ", ".join(dict.fromkeys(_vulns)))
        # Real asset software inventory (from VAT x-asset SDOs).
        _sw: List[str] = []
        for _asset in (vat_context.get("vat_asset_objects") or []):
            if not isinstance(_asset, dict):
                continue
            for _s in (_asset.get("x_doa_software") or [])[:20]:
                if isinstance(_s, dict) and _s.get("name"):
                    _sw.append(f"{_s.get('name')} {_s.get('version', '')}".strip())
        if _sw:
            # Whole entries, then how many were left out. Cut at 300 characters,
            # the line showed a version the asset does not run ("ntp 4.2").
            _entries = list(dict.fromkeys(_sw))
            _kept = 1
            while _kept < len(_entries) and len(", ".join(_entries[: _kept + 1])) <= 300:
                _kept += 1
            _line = _cut_between_words(", ".join(_entries[:_kept]), 300)
            if _kept < len(_entries):
                _line += f" (+{len(_entries) - _kept} more)"
            facts.append("Asset software: " + _line)
    return facts


def _narrative_siem_facts(siem_context: Any) -> List[str]:
    """What the SIEM recent-events query returned, stated as what it is.

    The rows are the records the query matched for the asset in its window; none
    of them was assessed as malicious. The fact used to read 'SIEM corroborating
    records: 100', and a live UC3 narrative repeated it as '100 records related to
    the suspicious activity' when they were the asset's connection rows.
    """
    if not isinstance(siem_context, dict):
        return []
    _recent = siem_context.get("recent_events") or {}
    _records = (_recent.get("records") or []) if isinstance(_recent, dict) else []
    if not isinstance(_records, list) or not _records:
        return []
    # Step 2.5 appends the process/file rows it reached from the asset's pods or
    # pids (tagged _lookup_source) to the query's own rows. Counted apart, so the
    # query count stays comparable with the query's total.
    _pivot = sum(1 for r in _records if isinstance(r, dict) and r.get("_lookup_source"))
    _n = len(_records) - _pivot
    asset_ip = siem_context.get("asset_ip")
    if isinstance(asset_ip, str) and asset_ip.strip():
        fact = f"SIEM records returned for asset {asset_ip.strip()} in the query window: {_n}"
    else:
        fact = f"SIEM records returned by the recent-events query: {_n}"
    total = siem_context.get("total")
    if isinstance(total, int) and not isinstance(total, bool) and total >= _n:
        fact += f" of {total} matching"
    details: List[str] = []
    indexes = siem_context.get("indexes") or ",".join(
        s for s in (_recent.get("sources") or []) if isinstance(s, str) and s
    )
    if isinstance(indexes, str) and indexes.strip():
        details.append(f"index {indexes.strip()}")
    window = siem_context.get("window")
    if isinstance(window, (list, tuple)) and len(window) == 2 and all(isinstance(w, str) and w for w in window):
        details.append(f"window {window[0]} to {window[1]}")
    if details:
        fact += " (" + "; ".join(details) + ")"
    if _pivot:
        fact += f", plus {_pivot} process/file row(s) looked up from those records"
    return [fact + "; these are query matches, not records judged malicious"]


def _narrative_gnn_facts(
    gnn_context: Any,
    already_listed: set,
    names: Optional[Dict[str, str]] = None,
    gnn_only: Any = (),
) -> List[str]:
    """Technique ids and CVEs in the correlation engine's reply.

    Read through the report builder's own rule for DOA output echoed back by
    OpenCTI, so the narrative names only what the final report admits. Values
    the alert already supplies are not repeated. *names* maps technique ids to
    their MITRE names (_narrative_technique_names). The CVEs in *gnn_only*
    (_gnn_only_cves) get a line of their own that says what they are.
    """
    names = names or {}
    techniques: List[str] = []
    cves: List[str] = []
    for obj in _narrative_gnn_objects(gnn_context):
        if obj.get("type") == "attack-pattern":
            tid = _technique_id_of(obj)
            if tid and tid not in already_listed:
                techniques.append(_technique_label(tid, names))
        else:
            cve = _cve_id_of(obj)
            if cve and cve not in already_listed:
                cves.append(cve)
    lines = [
        _fact_line("ATT&CK technique(s) linked by the GNN correlation engine", techniques),
        _fact_line("CVE(s) linked by the GNN correlation engine", [c for c in cves if c not in gnn_only]),
        _fact_line("CVE(s) only the GNN correlation engine linked, with no alert field or VAT record behind them "
                   "(a correlation: do not say they were or could have been exploited)",
                   [c for c in cves if c in gnn_only]),
    ]
    return [line for line in lines if line]


def _narrative_fact_groups(
    alert: Dict[str, Any],
    vat_context: Any,
    siem_context: Any,
    gnn_context: Any = None,
    technique_names: Optional[Dict[str, str]] = None,
) -> Dict[str, List[str]]:
    """KEY EVIDENCE FACTS keyed by the source they are copied from, in prompt order.

    *technique_names* is _narrative_technique_names(alert, gnn_context), worked
    out here when not given."""
    alert = alert if isinstance(alert, dict) else {}
    if technique_names is None:
        technique_names = _narrative_technique_names(alert, gnn_context)
    alert_objects = _bundle_objects(alert.get("opencti_bundle"))
    already_listed = set(_alert_level_cves(alert)) | set(_sigma_rule_techniques(alert))
    for obj in alert_objects:
        if obj.get("type") == "attack-pattern":
            already_listed.add(_technique_id_of(obj))
        elif obj.get("type") == "vulnerability":
            already_listed.add(_cve_id_of(obj))
    alert_facts = _narrative_alert_facts(alert, alert_objects, technique_names)
    siem_facts = _narrative_siem_facts(siem_context)
    if not siem_facts and _siem_not_used(alert):
        # A run that queries no SIEM (UC3-SC3) says so outright: its narratives
        # credited the report's techniques to "the SIEM" (2026-10-13). Kept with the
        # alert's facts, so the narrative's sources do not list the SIEM.
        alert_facts = alert_facts + [
            "The SIEM was not queried in this run: no technique, record or detection here comes from the SIEM"]
    return {
        "initial_alert": alert_facts,
        "vat_cve": _narrative_vat_facts(vat_context),
        "siem_evidence": siem_facts,
        "gnn_correlation": _narrative_gnn_facts(
            gnn_context, already_listed, technique_names,
            _gnn_only_cves(alert, vat_context, gnn_context) if _LLM_NARRATIVE_GNN_ONLY_CVES else ()),
    }


def _siem_not_used(alert: Dict[str, Any]) -> bool:
    """The run's enrichment plan queries no SIEM (both SIEM steps off, as for UC3-SC3)."""
    context = alert.get("context") if isinstance(alert.get("context"), dict) else {}
    enrichment = context.get("enrichment") if isinstance(context.get("enrichment"), dict) else {}
    return enrichment.get("siem_recent") is False and enrichment.get("siem_entity") is False


def _narrative_key_facts(
    alert: Dict[str, Any],
    vat_context: Any,
    siem_context: Any,
    gnn_context: Any = None,
) -> List[str]:
    """Build a compact, real-data 'key facts' list to ground the narrative beyond
    free-text descriptions: the alert's own facts, CVEs+CVSS, asset software, the
    SIEM query result and the GNN's technique ids and CVEs. Only values already
    present in the inputs, no synthesis."""
    groups = _narrative_fact_groups(alert, vat_context, siem_context, gnn_context)
    return [fact for facts in groups.values() for fact in facts]


# ── what a narrative may not say ──────────────────────────────────────────────

# The account as the subject of an active verb: "techsupport executed", "the user
# account techsupport executed" (run 30), "the techsupport user initiated". Only a
# few adverbs may sit between them, so "techsupport was observed where exploit.sh
# was executed" (another subject, passive) is not a claim.
_ACTIVE_VERB = (r"(?:executed|executes|ran|runs|launched|launches|invoked|invokes|started|starts|"
                r"issued|issues|owned|owns|initiated|initiates|triggered|triggers)")
_SUBJECT_FILLER = r"(?:(?:then|later|also|first|subsequently|successfully|reportedly|apparently|allegedly|user|account)\s+){0,2}"
_PROGRESSIVE_VERB = r"(?:executing|running|launching|invoking|starting|initiating|triggering)"
# "the execution of exploit.sh by the user account techsupport" (run 31), "started
# by", "run under", "executed from / via".
_ACTION_WORD = r"(?:execut\w*|ran|runs?|running|launch\w*|invok\w*|spawn\w*|start\w*|issu\w*|own\w*|initiat\w*)"
# "... accompanied by the account": the account goes with the event; it did not run it.
_NOT_AGENT_BY = "".join(
    rf"(?<!{w} )" for w in ("accompanied", "followed", "observed", "seen", "listed", "recorded",
                            "associated", "identified", "flagged", "linked", "attributed", "matched")
)
# "run as <account>": "as" only right after the verb, so "matched the same
# observation as the account" is not a claim.
_RUN_AS = r"(?:ran|runs?|running|executed|executes|executing|launched|started)"
# A negation in the same clause, before the verb, makes it the honest wording
# ("does not say whether techsupport ran it", "no evidence that ..."). One in an
# earlier clause or after the verb does not ("The records are not judged
# malicious, but techsupport executed exploit.sh").
_NEGATION_RE = re.compile(r"\b(?:not|no|never|whether|unclear|unknown|without)\b|n't\b", re.IGNORECASE)
_CLAUSE_BREAK_RE = re.compile(r"[,;:]|\bbut\b|\bhowever\b", re.IGNORECASE)
# A file hash, or anything shaped like one (32 hex characters or more: a retyped
# SHA-256 with a digit inserted is 65 long and matches no standard length), or a
# number of five digits or more (a pid, a port, a count): copied from the
# evidence, never recalled or retyped.
_HASH_RE = re.compile(r"\b[0-9a-f]{32,}\b", re.IGNORECASE)
# Not part of a longer number or a dotted value (10.10.16.100), but a sentence's
# full stop after it is fine ("port 30080.").
_LONG_NUMBER_RE = re.compile(r"(?<!\d)(?<!\d\.)\d{5,}(?!\d|\.\d)")
_THOUSANDS_SEPARATOR_RE = re.compile(r"(?<=\d),(?=\d{3}(?!\d))")


_GROUPED_NUMBER_RE = re.compile(r"(?<![\d,])\d{1,3}(?:,\d{3})+(?![\d,])")


def _ungroup_thousands(text: str) -> str:
    """'782,597' read as 782597, so a narrative writing '782,598' for the evidence's
    782597 is caught, and '782,597' for it is not flagged."""
    return _THOUSANDS_SEPARATOR_RE.sub("", text)


def _long_numbers_off_evidence(narrative: str, evidence: str) -> List[str]:
    """The long numbers of *narrative* that the evidence does not hold, reading
    thousands separators on both sides. A comma list is not a number: "ports
    80,443" is fine when the evidence has 80 and 443."""
    known = set(_LONG_NUMBER_RE.findall(evidence)) | set(_LONG_NUMBER_RE.findall(_ungroup_thousands(evidence)))
    evidence_numbers = set(re.findall(r"\d+", evidence))
    as_list = {
        m.group(0).replace(",", "") for m in _GROUPED_NUMBER_RE.finditer(narrative)
        if all(part in evidence_numbers for part in m.group(0).split(","))
    }
    said = set(_LONG_NUMBER_RE.findall(_ungroup_thousands(narrative)))
    return sorted(said - known - as_list)


def _sentences(text: str) -> List[str]:
    return [s for s in re.split(r"(?<=[.!?])\s+|\n+", text or "") if s.strip()]


def _with_parents(tids: set) -> set:
    return set(tids) | {t.split(".", 1)[0] for t in tids}


def _actor_claims(narrative: str, alert: Dict[str, Any]) -> List[str]:
    """The sentences in which the narrative says an alert account ran something,
    when the alert links no process to an account. Run 30's narrative said "the
    user account techsupport executed a Bash script"; the alert only lists the
    two as observed together. The sentence is returned so the retry is told
    exactly what to change.

    An account the alert does name as a process's creator (creator_user_ref) may
    be said to have run it. Sentences that say what is not known are not claims,
    and the matched Sigma rule's name ("Bash Executing Exploit Script") is taken
    out before matching.
    """
    alert = alert or {}
    objects = _bundle_objects(alert.get("opencti_bundle"))
    owners = {o.get("creator_user_ref") for o in objects if o.get("type") == "process" and o.get("creator_user_ref")}
    accounts = {
        str(o.get(k)).strip() for o in objects
        if o.get("type") == "user-account" and o.get("id") not in owners
        for k in ("account_login", "user_id", "display_name") if str(o.get(k) or "").strip()
    }
    # A bare number is a uid, and would match pids and counts.
    accounts = {a for a in accounts if not a.isdigit()}
    rule_names = [str(n) for n in (alert.get("sigma_rule_names") or []) if str(n).strip()]
    # The gap may hold a file name ("exploit.sh") but not a sentence end.
    gap = r"(?:[^.;]|\.(?!\s|$))"

    def _claimed_in(pattern: str, text: str) -> bool:
        # A match counts unless a negation comes before its end, in its clause.
        for m in re.finditer(pattern, text, re.IGNORECASE):
            breaks = [b.end() for b in _CLAUSE_BREAK_RE.finditer(text, 0, m.start())]
            if not _NEGATION_RE.search(text[(breaks[-1] if breaks else 0): m.end()]):
                return True
        return False

    claimed: List[str] = []
    for sentence in _sentences(narrative):
        text = _mask_names(sentence, rule_names)
        for account in sorted(accounts):
            name = re.escape(account)
            quoted = rf"['\"]?{name}\b['\"]?"
            the_account = rf"(?:the\s+)?(?:user\s+)?(?:account\s+)?{quoted}(?:\s+(?:user|account))?"
            patterns = (
                # techsupport executed / the techsupport user initiated
                rf"\b{name}\b['\"]?\s+{_SUBJECT_FILLER}{_ACTIVE_VERB}\b",
                # techsupport is executing / was running
                rf"\b{name}\b['\"]?\s+(?:is|was|were|are)\s+(?:(?:then|also|actively|apparently)\s+)?"
                rf"{_PROGRESSIVE_VERB}\b",
                # techsupport, which ran / the user techsupport that executed
                rf"\b{name}\b['\"]?,?\s+(?:which|who|that)\s+(?:(?:then|later|also|had|has)\s+)?{_ACTIVE_VERB}\b",
                # techsupport, which is tied to pid 3671548, launched exploit.sh
                rf"\b{name}\b['\"]?,\s+(?:which|who|that)\b[^,.;]{{0,80}},\s+{_SUBJECT_FILLER}{_ACTIVE_VERB}\b",
                # techsupport used bash; not "techsupport and root were used as input"
                rf"\b{name}\b['\"]?\s+(?:used|uses)\b",
                # the attacker used the techsupport account to execute exploit.sh
                rf"\b(?:used|uses|using)\s+{the_account}\s+(?:to|for)\s+(?:execut|run|launch|start|invok)\w*",
                # executed by / run under / executed from / executed via the account
                rf"\b{_ACTION_WORD}\b{gap}{{0,80}}?{_NOT_AGENT_BY}\b(?:by|under|from|via)\s+{the_account}",
                # an execution of exploit.sh on 10.10.16.100, using the account
                # techsupport (run 35) / executed through the account
                rf"\b{_ACTION_WORD}\b{gap}{{0,80}}?{_NOT_AGENT_BY}\b(?:using|through)\s+{the_account}",
                # ran with the privileges of techsupport
                rf"\b{_ACTION_WORD}\b{gap}{{0,80}}?\b(?:with|using)\s+(?:the\s+)?(?:privileges|rights|credentials|identity)"
                rf"\s+of\s+{the_account}",
                # launched as the user techsupport
                rf"\b{_RUN_AS}\s+as\s+{the_account}",
                # techsupport's execution / the techsupport account's process
                rf"\b{name}\b(?:\s+(?:user|account))?['’]s\s+(?:execution|run|launch|process|command|script)",
                # techsupport is responsible for
                rf"\b{name}\b['\"]?\s+(?:is|was)\s+responsible\s+for\b",
            )
            if any(_claimed_in(p, text) for p in patterns):
                if sentence.strip() not in claimed:
                    claimed.append(sentence.strip())
                break
    return claimed


def _alert_credited(sentence: str, alert_tids: set, source_words: str, id_re: Any = _TECHNIQUE_ID_RE) -> set:
    """The alert's own techniques that *sentence* credits to the alert or its
    inbound report.

    A technique goes with its clause or, when that clause names no source, with
    the nearest clause before it that names one (the first after it when none
    comes before). Only a clause that names the alert or a report and nothing in
    *source_words* (the SIEM's and the GNN's words) credits the alert: "The SIEM
    returned 5 records, and the inbound report lists T1190" does; "The SIEM
    records show T1190, which the inbound report also lists" does not."""
    clauses = _CLAUSE_BREAK_RE.split(sentence)
    owners = [
        "other" if re.search(source_words, clause, re.IGNORECASE)
        else "alert" if re.search(r"\balert\b|\breport\b", clause, re.IGNORECASE)
        else ""
        for clause in clauses
    ]
    credited: set = set()
    for i, clause in enumerate(clauses):
        owner = next((o for o in reversed(owners[: i + 1]) if o), "") or next((o for o in owners[i + 1:] if o), "")
        if owner == "alert":
            credited |= {m.upper() for m in id_re.findall(clause)}
    return credited & (_with_parents(alert_tids) if id_re is _TECHNIQUE_ID_RE else set(alert_tids))


_GNN_WORDS = r"\bGNN\b|\bcorrelation\s+(?:engine|analysis|model|graph|component|service)\b|\bcorrelated\s+by\b"


def _misattributed_cves(narrative: str, gnn_cves: set, alert_cves: set, masked: Any = ()) -> List[str]:
    """Sentences that credit the GNN with CVEs its reply does not hold
    (DOA_LLM_NARRATIVE_SOURCES). A UC3-SC3 draft said "The GNN correlation engine
    linked the alert to four CVEs" and named the report's own four. A CVE the
    sentence credits to the alert or its report (_alert_credited) is not the GNN's."""
    siem_words = r"\bSIEM\b|\bSigma\b"
    problems: List[str] = []
    for sentence in _sentences(_mask_names(narrative, masked)):
        cves = {m.upper() for m in _CVE_ID_RE.findall(sentence)}
        if not cves or not re.search(_GNN_WORDS, sentence, re.IGNORECASE) or re.search(siem_words, sentence, re.IGNORECASE):
            continue
        own = _alert_credited(sentence, alert_cves, f"{siem_words}|{_GNN_WORDS}", _CVE_ID_RE)
        wrong = cves - gnn_cves - own
        if wrong:
            problems.append(f"credits {', '.join(sorted(wrong))} to the GNN correlation engine, which did not link them")
    return problems


def _misattributed_techniques(
    narrative: str,
    sigma_tids: set,
    gnn_tids: set,
    masked: Any = (),
    alert_tids: Any = (),
) -> List[str]:
    """Sentences that credit a technique to the SIEM or the GNN when the facts give
    it to the other. Run 30's narrative said "The SIEM records show a correlation
    with ... T1190, T1046, T1119": all of them came from the GNN.

    *masked* (the alert title, e.g. "SIEM Alert - 10.10.16.100", and the matched
    rule's name) is not a source: quoting the title does not credit the SIEM. The
    GNN is also named by "the correlation analysis" or "correlated by" ("a
    correlation with", run 30's words for the SIEM records, is not). When the SIEM
    matched a Sigma rule, "rule" names it ("the detection rule ... maps to T1190").

    *alert_tids* are the alert's own techniques (its inbound report's
    attack-patterns). One the sentence credits to the alert (_alert_credited) is
    not read as credited to the SIEM or the GNN named elsewhere in it."""
    siem_words = r"\bSIEM\b|\bSigma\b" + (r"|\brules?\b" if sigma_tids else "")
    gnn_words = _GNN_WORDS
    problems: List[str] = []
    for sentence in _sentences(_mask_names(narrative, masked)):
        tids = {m.upper() for m in _TECHNIQUE_ID_RE.findall(sentence)}
        if not tids:
            continue
        says_siem = bool(re.search(siem_words, sentence, re.IGNORECASE))
        says_gnn = bool(re.search(gnn_words, sentence, re.IGNORECASE))
        own = _alert_credited(sentence, set(alert_tids), f"{siem_words}|{gnn_words}") if alert_tids else set()
        if says_siem and not says_gnn:
            wrong = tids - _with_parents(sigma_tids) - own
            if wrong:
                problems.append(
                    f"credits {', '.join(sorted(wrong))} to the SIEM; the facts give the SIEM only "
                    f"{', '.join(sorted(sigma_tids)) or 'no technique'}")
        elif says_gnn and not says_siem:
            wrong = tids - _with_parents(gnn_tids) - own
            if wrong:
                problems.append(f"credits {', '.join(sorted(wrong))} to the GNN correlation engine, which did not link them")
    return problems


# What a sentence may not say of a CVE only the GNN linked. "exploit.sh" is a file name.
_CVE_CLAIM_RE = re.compile(r"\b(?:exploit(?:s|ed|ing|ation|able)?|vulnerable)\b(?!\.\w)", re.IGNORECASE)


def _drop_gnn_cve_claims(narrative: str, cves: Any, masked: Any = ()) -> Tuple[str, int]:
    """*narrative* without what it says the GNN-only *cves* were or could be, and how
    many sentences that changed. A claim in a clause after the CVE is cut at that
    clause ("... linked the alert to CVE-A, potentially indicating vulnerabilities
    that could have been exploited." keeps "... linked the alert to CVE-A."); a
    sentence that makes the claim in the CVE's own clause is dropped. Rule names
    and the alert title (*masked*) are not claims."""
    cves = [c for c in cves or () if c]
    if not cves or not narrative:
        return narrative, 0
    cve_re = re.compile("|".join(re.escape(c) for c in cves), re.IGNORECASE)
    pieces: List[str] = []
    changed, start = 0, 0
    for end in [m.end() for m in _SENTENCE_END_RE.finditer(narrative)] + [len(narrative)]:
        sentence, start = narrative[start:end], end
        probe = sentence
        for name in masked:
            if isinstance(name, str) and name.strip():
                probe = re.sub(re.escape(name.strip()), lambda m: " " * len(m.group(0)), probe, flags=re.IGNORECASE)
        mentions = list(cve_re.finditer(probe))
        kept = sentence
        for claim in _CVE_CLAIM_RE.finditer(probe) if mentions else ():
            before = [m.end() for m in mentions if m.end() <= claim.start()]
            after = [m.start() for m in mentions if m.start() >= claim.end()]
            if before:
                cut = _CLAUSE_BREAK_RE.search(probe, before[-1], claim.start())
                kept = sentence[:cut.start()].rstrip() + "." if cut else ""
            elif after and not _CLAUSE_BREAK_RE.search(probe, claim.end(), after[0]):
                kept = ""
            else:
                continue
            break
        changed += kept != sentence
        pieces.append(kept)
    return ("".join(pieces).strip(), changed) if changed else (narrative, 0)


def _narrative_problems(
    narrative: str,
    user_content: str,
    technique_names: Dict[str, str],
    alert: Dict[str, Any],
    gnn_context: Any,
) -> List[str]:
    """Every reason *narrative* cannot go into the report; empty when it can."""
    problems: List[str] = []
    # Small local models sometimes inject CVE ids from their training data (e.g.
    # CVE-2019-19781 / Citrix) that are NOT in the supplied evidence. Such a
    # fabricated correlation would mislead the Remediation Manager.
    _ungrounded = {m.upper() for m in _CVE_ID_RE.findall(narrative)} - {m.upper() for m in _CVE_ID_RE.findall(user_content)}
    if _ungrounded:
        problems.append(f"references ungrounded CVE(s) {', '.join(sorted(_ungrounded))} not present in evidence")
    # Same rule for IPv4 addresses.
    _ungrounded_ips = set(_IPV4_RE.findall(narrative)) - set(_IPV4_RE.findall(user_content))
    if _ungrounded_ips:
        problems.append(f"references ungrounded IP(s) {', '.join(sorted(_ungrounded_ips))} not present in evidence")
    # And for ATT&CK technique ids. The parent of a supplied sub-technique (T1595
    # for T1595.002) generalises what the model was shown and is allowed; a
    # sub-technique of a supplied parent is a narrower claim and is not.
    _allowed = _with_parents({m.upper() for m in _TECHNIQUE_ID_RE.findall(user_content)})
    _ungrounded_tids = {m.upper() for m in _TECHNIQUE_ID_RE.findall(narrative)} - _allowed
    if _ungrounded_tids:
        problems.append(
            f"references ungrounded MITRE technique(s) {', '.join(sorted(_ungrounded_tids))} not present in evidence")
    # Hashes and long numbers (pids, ports) are copied, not retyped: run 31's
    # narrative gave the alert's SHA-256 with a digit inserted (bc59445f... for
    # bc5945f...), a value that belongs to no file.
    # A shortened hash ("bc5945feb8bd26203ebfafea5ce1878b...") is fine: it is the
    # start of the real one.
    _evidence_hashes = set(_HASH_RE.findall(user_content.lower()))
    _bad_hashes = sorted(
        h for h in {h.lower() for h in _HASH_RE.findall(narrative)}
        if h not in _evidence_hashes and not any(e.startswith(h) for e in _evidence_hashes)
    )
    if _bad_hashes:
        problems.append(
            f"gives hash(es) not in the evidence: {', '.join(_bad_hashes)}"
            + (f"; the evidence has {', '.join(sorted(_evidence_hashes))}" if _evidence_hashes else ""))
    _bad_numbers = _long_numbers_off_evidence(narrative, user_content)
    if _bad_numbers:
        problems.append(f"gives number(s) not in the evidence: {', '.join(_bad_numbers[:5])}")
    _alert_title = (alert or {}).get("title") if isinstance((alert or {}).get("title"), str) else ""
    # A grounded id under the wrong name misleads just as much: a live UC3
    # narrative called T1046 'Command and Scripting Interpreter' and T1071 'User
    # Account Discovery'. The names come from the evidence or not at all.
    _misnamed = _misnamed_techniques(
        narrative, technique_names, list((alert or {}).get("sigma_rule_names") or []) + [_alert_title])
    if _misnamed:
        problems.append("names technique(s) differently from the evidence: " + "; ".join(
            f"{tid} as '{said}' (evidence: " + (f"'{known}')" if known else "no name)")
            for tid, said, known in _misnamed))
    for _sentence in _actor_claims(narrative, alert):
        problems.append(
            f"says an account ran or executed a process (\"{_sentence}\"); the alert only lists the "
            "account and the processes as observed together")
    sigma_tids = set(_sigma_rule_techniques(alert))
    gnn_tids = {
        _technique_id_of(o) for o in _narrative_gnn_objects(gnn_context)
        if o.get("type") == "attack-pattern" and _technique_id_of(o)
    }
    alert_tids = {
        _technique_id_of(o) for o in _bundle_objects((alert or {}).get("opencti_bundle"))
        if o.get("type") == "attack-pattern" and _technique_id_of(o)
    }
    problems += _misattributed_techniques(
        narrative, sigma_tids, gnn_tids, [_alert_title] + list((alert or {}).get("sigma_rule_names") or []),
        alert_tids)
    if _narrative_sources(alert):
        _gnn_cves = {_cve_id_of(o) for o in _narrative_gnn_objects(gnn_context)
                     if o.get("type") == "vulnerability" and _cve_id_of(o)}
        _alert_cves = set(_alert_level_cves(alert)) | {
            _cve_id_of(o) for o in _bundle_objects((alert or {}).get("opencti_bundle"))
            if o.get("type") == "vulnerability" and _cve_id_of(o)}
        problems += _misattributed_cves(narrative, _gnn_cves, _alert_cves, [_alert_title])
    rule_names = [str(n).strip() for n in ((alert or {}).get("sigma_rule_names") or []) if str(n).strip()]
    if rule_names and not any(n.lower() in narrative.lower() for n in rule_names) and not (
        sigma_tids & {m.upper() for m in _TECHNIQUE_ID_RE.findall(narrative)}
    ):
        problems.append(f"does not mention the matched Sigma rule ({'; '.join(rule_names)}) or its techniques")
    return problems


def _without_guessed_names(
    narrative: str,
    problems: List[str],
    user_content: str,
    technique_names: Dict[str, str],
    alert: Dict[str, Any],
    gnn_context: Any,
) -> Tuple[str, List[str]]:
    """A rejected draft whose only fault is a name it gave to a technique the evidence
    names nowhere: kept with those names dropped (the id stays). Anything else still
    wrong after that: the draft and its *problems* as they were."""
    _title = (alert or {}).get("title") if isinstance((alert or {}).get("title"), str) else ""
    stripped, dropped = _drop_guessed_technique_names(
        narrative, technique_names, list((alert or {}).get("sigma_rule_names") or []) + [_title])
    if not dropped or _narrative_problems(stripped, user_content, technique_names, alert, gnn_context):
        return narrative, problems
    logger.info("LLM narrative kept after dropping %d technique name(s) the evidence does not give", dropped)
    return stripped, []


# ── the report description DOA writes to OpenCTI ──────────────────────────────
#
# The final report's description is assembled by the report builder from fixed
# sentences. The copy DOA writes to OpenCTI is rewritten by the same LLM for a
# human reader, and carries the SIEM's run id. The rewrite may only rephrase: it
# is kept only when every identifier, address, CVE, technique id, number and the
# run id of the original is still there and nothing new was added. Otherwise the
# original text (with the run id) is used. The RM and FA messages keep the
# builder's text.

LLM_REPORT_DESCRIPTION_ENABLED = os.getenv("DOA_LLM_REPORT_DESCRIPTION", "true").strip().lower() in {"1", "true", "yes", "on"}
# The OpenCTI publish waits for the rewrite at most this long, then uses the
# original text. The LLM client's own timeout (OLLAMA_TIMEOUT) is minutes.
_LLM_DESCRIPTION_TIMEOUT_S = _int_env("DOA_LLM_DESCRIPTION_TIMEOUT_S", 20)

_DESCRIPTION_SYSTEM_MESSAGE = (
    "You edit the description of a threat-intelligence report so that an analyst can "
    "read it easily. Rewrite the text you are given as clear, well-organised prose; "
    "short paragraphs or a short list are fine. Keep every fact and write every "
    "identifier, IP address, CVE, ATT&CK technique id, count, score, time and the SIEM "
    "run id exactly as given. Add nothing: no new facts, names, techniques, numbers, "
    "assessments or advice. Do not use headings. Return only the rewritten description."
)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")
_STIX_ID_RE = re.compile(r"\b[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_NUMBER_RE = re.compile(r"\d+(?:\.\d+)?")
# The marker of a numbered list item: "1. " or "2) " at the start of a line.
_LIST_MARKER_RE = re.compile(r"^[ \t]*(\d{1,2})[.)][ \t]+", re.MULTILINE)
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)


def _with_run_id(description: str, run_id: Any) -> str:
    text = (description or "").strip()
    if run_id in (None, ""):
        return text
    line = f"SIEM run id: {run_id}."
    return f"{text} {line}" if text else line


_NUMBER_WORDS = {
    word: str(value) for value, word in enumerate(
        "zero one two three four five six seven eight nine ten eleven twelve".split())
}
_NUMBER_WORD_RE = re.compile(r"\b(" + "|".join(_NUMBER_WORDS) + r")\b", re.IGNORECASE)
# A change of value: "from 55 to 80", "to 80 from 55", "55 to 80".
_CHANGE_VALUE = r"[\w.%]+"
_FROM_TO_RE = re.compile(rf"\bfrom\s+({_CHANGE_VALUE})\s+to\s+({_CHANGE_VALUE})", re.IGNORECASE)
_TO_FROM_RE = re.compile(rf"\bto\s+({_CHANGE_VALUE})\s+from\s+({_CHANGE_VALUE})", re.IGNORECASE)
_NUMBER_TO_NUMBER_RE = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?%?)\s+to\s+(\d+(?:\.\d+)?%?)(?![\w.]|\.\d)")
# Wording that judges or advises. The builder's text states what the sources
# hold; a rewrite may not add a verdict or an instruction it does not carry.
_ASSESSMENT_WORDS = (
    r"confirm\w*", r"malicious\w*", r"isolat\w*", r"immediate\w*", r"recommend\w*", r"should",
    r"must", r"simulat\w*", r"synthetic", r"fake", r"urgent\w*",
)


def _run_id_value_re(run_id: Any) -> "re.Pattern[str]":
    """The run id as a whole value: digits that merely contain it ("130" for run
    id "30") do not match."""
    return re.compile(rf"(?<![\w.-]){re.escape(str(run_id))}(?![\w-]|\.\w)")


def _without_run_id(text: str, run_id: Any) -> str:
    """*text* without the run id sentence DOA appends and, for an id that is not
    a plain number, without the id as a whole value. A plain-number id (4711) is
    left alone elsewhere: "4711 records" is a count that must still be checked."""
    if run_id in (None, ""):
        return text
    rid = re.escape(str(run_id))
    text = re.sub(rf"SIEM run id:\s*{rid}\.?", " ", text, flags=re.IGNORECASE)
    if str(run_id).strip().isdigit():
        return text
    return _run_id_value_re(run_id).sub(" ", text)


def _run_id_kept(original: str, rewritten: str, run_id: Any) -> bool:
    """The rewrite names the run id at least as often as the original does."""
    value = _run_id_value_re(run_id)
    return len(value.findall(rewritten)) >= max(1, len(value.findall(original)))


def _plain_numbers(text: str, run_id: Any) -> List[float]:
    """The numbers of *text* in order, leaving out the digits inside identifiers
    (STIX ids, hashes, IPs, CVE and technique ids, the run id), which are checked
    as whole values, and the markers of a numbered list, which state nothing: the
    prompt allows "a short list", and "1." to "3." read as three added numbers.
    Only markers that number from 1 in steps of 1 are left out, so a "5." that
    starts a line is still read as a number. "three" counts as 3."""
    markers = [int(m.group(1)) for m in _LIST_MARKER_RE.finditer(text)]
    if markers and all(n == 1 or n == prev + 1 for prev, n in zip([0] + markers, markers)):
        text = _LIST_MARKER_RE.sub(" ", text)
    text = _without_run_id(text, run_id)
    for pattern in (_STIX_ID_RE, _HASH_RE, _IPV4_RE, _CVE_ID_RE, _TECHNIQUE_ID_RE):
        text = pattern.sub(" ", text)
    text = _NUMBER_WORD_RE.sub(lambda m: _NUMBER_WORDS[m.group(1).lower()], text)
    return [float(n) for n in _NUMBER_RE.findall(text)]


def _value_changes(text: str, run_id: Any) -> set:
    """The (old, new) pairs *text* states: "from 55 to 80" and "to 80 from 55" both
    give ('55', '80')."""
    text = _NUMBER_WORD_RE.sub(lambda m: _NUMBER_WORDS[m.group(1).lower()], _without_run_id(text, run_id))
    pairs = {(a.lower().rstrip("."), b.lower().rstrip(".")) for a, b in _FROM_TO_RE.findall(text)}
    pairs |= {(b.lower().rstrip("."), a.lower().rstrip(".")) for a, b in _TO_FROM_RE.findall(text)}
    pairs |= {(a.rstrip("."), b.rstrip(".")) for a, b in _NUMBER_TO_NUMBER_RE.findall(text)}
    return {(a, b) for a, b in pairs if a and b and a != b}


def _description_rewrite_problems(original: str, rewritten: str, run_id: Any) -> List[str]:
    """Why *rewritten* cannot replace *original*; empty when it can.

    Every identifier (IP, CVE, technique, STIX id, hash) must be kept and none
    added, the numbers must be the same numbers, and no change of value may be
    turned round: "confidence from 38 to 80" rewritten as "from 80 to 38" keeps the
    same numbers and says the opposite. Wording that judges or advises
    ("malicious", "should isolate") must already be in the original. A rejected
    rewrite costs nothing: the builder's own text is written instead."""
    from collections import Counter

    problems: List[str] = []
    if not rewritten.strip():
        return ["empty rewrite"]
    if len(rewritten) > 3 * max(len(original), 200):
        problems.append("rewrite is more than three times longer")
    for label, pattern in (("IP", _IPV4_RE), ("CVE", _CVE_ID_RE), ("technique", _TECHNIQUE_ID_RE),
                           ("STIX id", _STIX_ID_RE), ("hash", _HASH_RE), ("UUID", _UUID_RE)):
        before = {m.upper() for m in pattern.findall(original)}
        after = {m.upper() for m in pattern.findall(rewritten)}
        if before - after:
            problems.append(f"{label}(s) dropped: {', '.join(sorted(before - after))}")
        if after - before:
            problems.append(f"{label}(s) added: {', '.join(sorted(after - before))}")
    numbers_before = _plain_numbers(original, run_id)
    numbers_after = _plain_numbers(rewritten, run_id)
    dropped = Counter(numbers_before) - Counter(numbers_after)
    added = Counter(numbers_after) - Counter(numbers_before)
    if dropped:
        problems.append(f"number(s) dropped: {', '.join(f'{n:g}' for n in sorted(dropped.elements())[:5])}")
    if added:
        problems.append(f"number(s) added: {', '.join(f'{n:g}' for n in sorted(added.elements())[:5])}")
    changes_before = _value_changes(original, run_id)
    swapped = sorted((a, b) for a, b in _value_changes(rewritten, run_id)
                     if (b, a) in changes_before and (a, b) not in changes_before)
    if swapped:
        problems.append(
            "change(s) of value turned round: " + ", ".join(f"{b} to {a} written as {a} to {b}" for a, b in swapped))
    added_wording = sorted({
        m.group(0).lower() for word in _ASSESSMENT_WORDS
        for m in re.finditer(rf"\b{word}\b", rewritten, re.IGNORECASE)
        if not re.search(rf"\b{word}\b", original, re.IGNORECASE)
    })
    if added_wording:
        problems.append(f"assessment wording added: {', '.join(added_wording)}")
    if run_id not in (None, "") and not _run_id_kept(original, rewritten, run_id):
        problems.append("run id not kept verbatim")
    return problems


def rewrite_report_description(description: str, *, run_id: Any = None) -> Dict[str, Any]:
    """The report description for OpenCTI: rewritten by the LLM for readability,
    with the SIEM run id, or DOA's own text with the run id when the rewrite is
    off, fails, times out or changes a fact.

    Returns ``{"description": str, "rewritten_by": "llm" | "doa", "reason": str | None}``.
    """
    original = _with_run_id(description, run_id)
    result: Dict[str, Any] = {"description": original, "rewritten_by": "doa", "reason": None}
    if not original:
        result["reason"] = "no description"
        return result
    if not LLM_REPORT_DESCRIPTION_ENABLED:
        result["reason"] = "DOA_LLM_REPORT_DESCRIPTION is off"
        return result

    from app.services.run_logging import current_task_id, use_task_id

    _task_id = current_task_id()

    def _call() -> Any:
        from app.agent import graph as _graph
        from app.agent.agent import initialize_llm

        # One attempt with the rewrite's own deadline: the HTTP client gives up
        # when the caller does, so no abandoned worker keeps the LLM busy. No
        # cold-start retry, and no switch to the fallback model on its account.
        with use_task_id(_task_id):
            messages = [SystemMessage(content=_DESCRIPTION_SYSTEM_MESSAGE), HumanMessage(content=original)]
            started = time.monotonic()
            if _graph._fallback_in_use():
                response = _graph._FALLBACK_LLM.invoke(messages)
                _graph._log_llm_call("description", response, started, "fallback")
                return response
            llm = initialize_llm(timeout=max(1, _LLM_DESCRIPTION_TIMEOUT_S))
            if llm is None:
                return None
            response = llm.invoke(messages)
            _graph._log_llm_call("description", response, started, "primary")
            return response

    import concurrent.futures

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        response = pool.submit(_call).result(timeout=max(1, _LLM_DESCRIPTION_TIMEOUT_S))
    except concurrent.futures.TimeoutError:
        result["reason"] = f"no LLM reply within {_LLM_DESCRIPTION_TIMEOUT_S}s"
        logger.warning("Report description kept as built: %s", result["reason"])
        return result
    except Exception as exc:
        result["reason"] = f"LLM call failed: {exc.__class__.__name__}"
        logger.warning("Report description kept as built: %s", result["reason"])
        return result
    finally:
        pool.shutdown(wait=False)

    text = getattr(response, "content", None) if response is not None else None
    if isinstance(text, list):
        text = " ".join(str(part) for part in text)
    rewritten = text.strip() if isinstance(text, str) else ""
    problems = _description_rewrite_problems(original, rewritten, run_id)
    if problems:
        result["reason"] = "rewrite rejected: " + "; ".join(problems)
        logger.warning("Report description kept as built: %s", result["reason"])
        return result
    logger.info("Report description for OpenCTI rewritten by the LLM (%d -> %d chars)", len(original), len(rewritten))
    return {"description": rewritten, "rewritten_by": "llm", "reason": None}


def generate_analyst_narrative(
    alert: Dict[str, Any],
    *,
    vat_context: Any = None,
    siem_context: Any = None,
    gnn_context: Any = None,
) -> Optional[Dict[str, Any]]:
    """Produce a short, descriptive LLM narrative for the final report.

    The narrative is purely descriptive context for the remediation/forensics
    teams. It NEVER becomes a STIX SDO and never alters deterministic assessment
    fields, so it is compatible with ``STRICT_EVIDENCE_ONLY``. Returns ``None``
    when disabled or when no LLM/descriptions are available, so callers can
    skip attaching it without error.

    ``gnn_context`` is optional: ``{"gnn_bundle": <the GNN reply>,
    "author_identity": <DOA's identity>}``. When given, the technique ids and
    CVEs the final report admits from the reply join the key facts.
    """
    if not LLM_NARRATIVE_ENABLED:
        return None

    alert_desc = _alert_text(alert)

    vat_descriptions = _collect_descriptions(vat_context)
    siem_descriptions = _collect_descriptions(siem_context)

    # Real-data key facts (the alert's own facts, CVEs+CVSS, asset software, the
    # SIEM query result, the GNN's techniques and CVEs) so the narrative is
    # grounded in the structured evidence, not only free-text descriptions.
    technique_names = _narrative_technique_names(alert, gnn_context)
    fact_groups = _narrative_fact_groups(alert, vat_context, siem_context, gnn_context, technique_names)
    key_facts = [fact for facts in fact_groups.values() for fact in facts]

    if not (alert_desc or vat_descriptions or siem_descriptions or key_facts):
        logger.info("LLM narrative skipped: no alert/VAT/SIEM descriptions available")
        return None

    sections: List[str] = []
    if alert_desc:
        sections.append(f"INITIAL ALERT DESCRIPTION:\n{alert_desc}")
    if vat_descriptions:
        joined = "\n".join(f"- {d}" for d in vat_descriptions)
        sections.append(f"VULNERABILITY (VAT) DESCRIPTIONS:\n{joined}")
    if siem_descriptions:
        joined = "\n".join(f"- {d}" for d in siem_descriptions)
        sections.append(f"SIEM EVIDENCE DESCRIPTIONS:\n{joined}")
    if key_facts:
        sections.append("KEY EVIDENCE FACTS:\n" + "\n".join(f"- {f}" for f in key_facts))
    user_content = "\n\n".join(sections)

    try:
        from app.agent.agent import initialize_llm
        from app.agent.graph import _invoke_llm_with_cold_start_retry

        llm = (initialize_llm(num_predict=_LLM_NARRATIVE_NUM_PREDICT)
               if _LLM_NARRATIVE_NUM_PREDICT > 0 else initialize_llm())
        if llm is None:
            logger.info("LLM narrative skipped: no LLM endpoint available")
            return None

        messages = [
            SystemMessage(content=_NARRATIVE_SYSTEM_MESSAGE),
            HumanMessage(content=user_content),
        ]
        _gnn_only = _gnn_only_cves(alert, vat_context, gnn_context) if _LLM_NARRATIVE_GNN_ONLY_CVES else []
        _not_claims = list((alert or {}).get("sigma_rule_names") or []) + [(alert or {}).get("title")]

        def _draft(msgs: List[Any]) -> Optional[str]:
            response = _invoke_llm_with_cold_start_retry(llm, msgs, stage="narrative")
            capped, info = _finish_draft(response, _LLM_NARRATIVE_MAX_CHARS)
            if capped is None:
                return None
            capped, _cut = _drop_gnn_cve_claims(capped, _gnn_only, _not_claims)
            if _cut:
                logger.info("LLM narrative: cut what %d sentence(s) said the GNN-only CVE(s) %s were",
                            _cut, ", ".join(_gnn_only))
            if not capped:
                return None
            if info.get("tokens") and info.get("seconds"):
                logger.info(
                    "LLM narrative draft: %d tokens in %.1f s (%.1f tokens/s)",
                    info["tokens"], info["seconds"], info["tokens"] / info["seconds"],
                )
            if info["cut_short"]:
                logger.info(
                    "LLM narrative stopped at the %d-token limit (%d chars): kept %d chars%s",
                    _LLM_NARRATIVE_NUM_PREDICT, info["chars"], info["kept"],
                    ", cut between words" if capped.endswith("…") else ", up to its last complete sentence",
                )
            elif info["kept"] != info["chars"]:
                logger.info(
                    "LLM narrative over %d chars (%d): kept %d chars%s",
                    _LLM_NARRATIVE_MAX_CHARS, info["chars"], info["kept"],
                    ", cut between words" if capped.endswith("…") else ", up to its last complete sentence",
                )
            return capped

        _first_started = time.monotonic()
        narrative = _draft(messages)
        _first_s = time.monotonic() - _first_started
        if narrative is None:
            logger.info("LLM narrative skipped: empty model response")
            return None

        # ── Anti-hallucination grounding check (real-data only) ───────────────
        # A draft that names anything the evidence does not, or says what the
        # evidence does not, gets one retry with the reasons; a second failing
        # draft means no narrative, never an ungrounded one.
        problems = _narrative_problems(narrative, user_content, technique_names, alert, gnn_context)
        if problems:
            narrative, problems = _without_guessed_names(
                narrative, problems, user_content, technique_names, alert, gnn_context)
        if problems:
            for problem in problems:
                logger.warning("LLM narrative rejected: %s", problem)
            if not _LLM_NARRATIVE_RETRY:
                logger.info("LLM narrative left out: no second draft (DOA_LLM_NARRATIVE_RETRY=false)")
                return None
            if _LLM_NARRATIVE_RETRY_MAX_S > 0 and _first_s > _LLM_NARRATIVE_RETRY_MAX_S:
                logger.info(
                    "LLM narrative left out: first draft took %.1f s (over the %g s limit for a second draft)",
                    _first_s, _LLM_NARRATIVE_RETRY_MAX_S,
                )
                return None
            retry = messages + [
                AIMessage(content=narrative),
                HumanMessage(content=(
                    "Your draft was rejected because it "
                    + "; it ".join(problems)
                    + ". Write the briefing again from the facts above, following every rule, "
                    "and fix exactly these points."
                )),
            ]
            narrative = _draft(retry)
            problems = (
                _narrative_problems(narrative, user_content, technique_names, alert, gnn_context)
                if narrative is not None else ["gave an empty response"]
            )
            if problems and narrative is not None:
                narrative, problems = _without_guessed_names(
                    narrative, problems, user_content, technique_names, alert, gnn_context)
            if problems:
                for problem in problems:
                    logger.warning("LLM narrative rejected after a retry: %s", problem)
                return None
            logger.info("LLM narrative accepted on retry")

        sources: List[str] = []
        if alert_desc or fact_groups["initial_alert"]:
            sources.append("initial_alert")
        if vat_descriptions:
            sources.append("vat_cve")
        if siem_descriptions:
            sources.append("siem_evidence")
        # key_facts is injected into the prompt above but was never reflected
        # here, so a narrative grounded in real SIEM volume and CVE metrics still
        # reported `sources: ["initial_alert"]`. A live UC3 narrative cited "140
        # records" (100 connections + 40 pod-pivot rows) while claiming the alert
        # was its only source. SIEM rows carry no `description` field, so
        # siem_descriptions is empty even when the evidence is substantial —
        # key_facts is the only signal that it reached the model. Only the VAT and
        # SIEM facts are read here: the alert's own facts can say "SIEM" or "CVE"
        # (its title, its CVEs) without any VAT or SIEM record behind them.
        # Each group is its own source: read for "cve", a VAT group whose only
        # fact was the asset software line left vat_cve out.
        for _source in ("vat_cve", "siem_evidence"):
            if fact_groups[_source] and _source not in sources:
                sources.append(_source)
        if fact_groups["gnn_correlation"]:
            sources.append("gnn_correlation")

        logger.info(
            "LLM analyst narrative generated (%d chars) from sources: %s",
            len(narrative), ", ".join(sources),
        )
        # Keep the exact input alongside the output. Scoring the narrative for
        # faithfulness needs the text the model actually saw, not the bundle it
        # never saw; without this the reference is gone when the run record
        # expires. Consumed by the run record only — `x_doa_llm_analysis` copies
        # three named keys, so none of this reaches the STIX report.
        try:
            from app.agent.graph import effective_llm_model, llm_fallback_active
            _model, _fellback = effective_llm_model(), llm_fallback_active()
        except Exception:  # noqa: BLE001 — provenance is best-effort
            _model, _fellback = "", False
        return {
            "narrative": narrative,
            "sources": sources,
            "generated_by": "llm",
            "evidence_only": STRICT_EVIDENCE_ONLY,
            "prompt": {
                "system": _NARRATIVE_SYSTEM_MESSAGE,
                "user": user_content[:_LLM_PROMPT_RECORD_MAX_CHARS],
                "user_chars": len(user_content),
                "truncated": len(user_content) > _LLM_PROMPT_RECORD_MAX_CHARS,
            },
            "model": _model,
            "fallback_active": _fellback,
            # Recorded only when a token limit was applied, so an evaluation that
            # regenerates the narrative can apply the same one.
            **({"num_predict": _LLM_NARRATIVE_NUM_PREDICT} if _LLM_NARRATIVE_NUM_PREDICT > 0 else {}),
        }
    except Exception as exc:  # noqa: BLE001 — narrative is best-effort
        logger.warning("LLM analyst narrative generation failed (non-fatal): %s", exc)
        return None


def analyze_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Analyze a security alert using the agent, ensuring structured output with explicit reasoning.
    
    Args:
        alert: Dictionary containing alert data
        
    Returns:
        Analysis results including threat assessment and remediation with confidence scoring
    """
    try:
        if STRICT_EVIDENCE_ONLY:
            logger.info("Strict evidence-only mode enabled - using LLM for reasoning only")
            try:
                reasoning_result = security_reasoning(alert)
                if isinstance(reasoning_result, dict):
                    scrubbed_result = _scrub_reasoning_output(reasoning_result, alert)
                    return _build_source_only_analysis(alert, scrubbed_result, llm_used=True)
            except Exception as exc:
                logger.warning("Strict evidence-only reasoning failed, falling back to deterministic assessment: %s", exc)
            return _build_source_only_analysis(alert, llm_used=False)

        entity_context = _extract_entity_context(alert)

        # Call the enhanced agent workflow. security_reasoning returns a dict or
        # raises; a failure lands in the fallback below.
        result = security_reasoning(alert)
        scrubbed_result = _scrub_reasoning_output(result, alert)
        assessment = _build_structured_assessment(scrubbed_result, alert, entity_context)
        return {"assessment": assessment}

    except Exception as e:
        logger.error(f"Agent analysis error: {str(e)}")
        return {
            "assessment": {
                "error": str(e), 
                "analysis": _create_fallback_analysis(alert),
                "reasoning": [f"Analysis failed: {str(e)}"],
                "recommended_actions": [],
                "confidence": {"overall": 0.1, "data_quality": "poor", "evidence_strength": "insufficient"}
            }
        }

def _extract_entity_context(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Extract and categorize entities from the alert for context-aware analysis."""
    entities = {
        "network_indicators": [],
        "file_indicators": [],
        "vulnerability_indicators": [],
        "threat_actor_indicators": [],
        "infrastructure_indicators": []
    }
    
    # Extract network indicators
    for field in ["ip", "src_ip", "dst_ip", "remote_ip"]:
        if field in alert and alert[field]:
            entities["network_indicators"].append({"type": "ip", "value": alert[field], "field": field})
    
    for field in ["domain", "hostname", "fqdn"]:
        if field in alert and alert[field]:
            entities["network_indicators"].append({"type": "domain", "value": alert[field], "field": field})
    
    # Extract file indicators
    for field in ["hash", "md5", "sha1", "sha256", "filename"]:
        if field in alert and alert[field]:
            entities["file_indicators"].append({"type": field, "value": alert[field], "field": field})
    
    # Extract vulnerability indicators
    for field in ["cve", "vulnerability_id", "cve_id"]:
        if field in alert and alert[field]:
            entities["vulnerability_indicators"].append({"type": "cve", "value": alert[field], "field": field})
    
    # Extract threat actor indicators
    for field in ["threat_actor", "actor", "group", "campaign"]:
        if field in alert and alert[field]:
            entities["threat_actor_indicators"].append({"type": "threat_actor", "value": alert[field], "field": field})
    
    return entities

def _build_structured_assessment(result: Dict[str, Any], alert: Dict[str, Any], entity_context: Dict[str, Any]) -> Dict[str, Any]:
    """Build a structured assessment from agent results with enhanced confidence metrics."""
    
    # Extract base assessment
    base_assessment = result.get("assessment", {})
    
    # Calculate enhanced confidence metrics
    confidence_metrics = _calculate_confidence_metrics(result, alert, entity_context)
    
    # Extract and structure reasoning
    structured_reasoning = _structure_reasoning(result.get("reasoning", []))
    
    # Extract and prioritize recommendations
    prioritized_actions: List[Dict[str, Any]] = []
    
    # Determine overall severity with confidence
    severity_assessment = _assess_severity_with_confidence(result, alert, entity_context)
    
    return {
        "analysis": {
            "severity": severity_assessment["severity"],
            "confidence": confidence_metrics["overall"],
            "threat_type": _extract_threat_type(result, alert),
            "threat_actor": _extract_threat_actor(result, alert),
            "attack_vector": _assess_attack_vector(alert, entity_context),
            "impact_scope": _assess_impact_scope(severity_assessment["severity"])
        },
        "confidence_metrics": confidence_metrics,
        "entity_analysis": _analyze_entities_with_confidence(entity_context),
        "reasoning": structured_reasoning,
        "recommended_actions": [],
        "raw_conversation": result.get("raw_conversation", []),
        "execution_trace": result.get("execution_trace", []),
        "decision_points": result.get("decision_points", []),
        "evidence_quality": _assess_evidence_quality(result),
        "automation_opportunities": _identify_automation_opportunities([])
    }

def _calculate_confidence_metrics(result: Dict[str, Any], alert: Dict[str, Any], entity_context: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate comprehensive confidence metrics for the analysis."""
    grounded = _extract_grounded_evidence_snapshot(result)
    total_entities = sum(len(values) for values in grounded["entities"].values() if isinstance(values, list))
    enrichment_total = sum(int(value) for value in grounded["static_enrichment_counts"].values() if isinstance(value, int))

    data_quality = 0.2
    if enrichment_total >= 3:
        data_quality = 0.35

    entity_coverage = 0.15
    if total_entities >= 2:
        entity_coverage = 0.25
    if total_entities >= 4:
        entity_coverage = 0.35

    evidence_strength = 0.15
    if enrichment_total >= 2:
        evidence_strength = 0.25

    overall_confidence = min(0.6, (data_quality * 0.4 + entity_coverage * 0.3 + evidence_strength * 0.3))
    
    return {
        "overall": round(overall_confidence, 2),
        "data_quality": round(data_quality, 2),
        "entity_coverage": round(entity_coverage, 2),
        "evidence_strength": round(evidence_strength, 2),
        "confidence_level": "high" if overall_confidence >= 0.7 else "medium" if overall_confidence >= 0.4 else "low"
    }

def _structure_reasoning(reasoning_list: List[str]) -> List[Dict[str, Any]]:
    """Structure reasoning into categorized insights."""
    structured = []
    
    for i, reason in enumerate(reasoning_list):
        if isinstance(reason, str):
            structured.append({
                "step": i + 1,
                "reasoning": reason,
                "category": _categorize_reasoning(reason),
                "confidence": _assess_reasoning_confidence(reason)
            })
    
    return structured

def _categorize_reasoning(reasoning: str) -> str:
    """Categorize reasoning by type."""
    reasoning_lower = reasoning.lower()
    
    if any(term in reasoning_lower for term in ["malware", "virus", "trojan"]):
        return "malware_analysis"
    elif any(term in reasoning_lower for term in ["ip", "address", "network"]):
        return "network_analysis"  
    elif any(term in reasoning_lower for term in ["vulnerability", "cve", "exploit"]):
        return "vulnerability_analysis"
    elif any(term in reasoning_lower for term in ["actor", "campaign", "attribution"]):
        return "threat_actor_analysis"
    else:
        return "general_analysis"

def _assess_reasoning_confidence(reasoning: str) -> str:
    """Assess confidence level of individual reasoning items."""
    confidence_indicators = ["confirmed", "verified", "strong evidence", "multiple sources"]
    uncertainty_indicators = ["possible", "potential", "may be", "unclear", "cannot be confirmed", "unknown", "insufficient", "hypotheses only"]
    
    reasoning_lower = reasoning.lower()

    if any(indicator in reasoning_lower for indicator in ["confidence: low", "attack pattern: unknown", "threat type classification: investigation", "threat impact: unknown"]):
        return "low"
    
    if any(indicator in reasoning_lower for indicator in confidence_indicators):
        return "high"
    elif any(indicator in reasoning_lower for indicator in uncertainty_indicators):
        return "low"
    else:
        return "medium"

def _assess_severity_with_confidence(result: Dict[str, Any], alert: Dict[str, Any], entity_context: Dict[str, Any]) -> Dict[str, Any]:
    """Assess severity with confidence metrics."""
    base_severity = _normalize_alert_severity(alert)
    confidence_metrics = _calculate_confidence_metrics(result, alert, entity_context)
    confidence = confidence_metrics["overall"]
    confidence_level = confidence_metrics["confidence_level"]
    grounded = _extract_grounded_evidence_snapshot(result)
    total_entities = sum(len(values) for values in grounded["entities"].values() if isinstance(values, list))
    evidence_items = sum(int(value) for value in grounded["static_enrichment_counts"].values() if isinstance(value, int))
    
    return {
        "severity": base_severity,
        "confidence": round(confidence, 2),
        "confidence_level": confidence_level,
        "evidence_count": evidence_items,
        "entity_count": total_entities
    }

def _extract_threat_type(result: Dict[str, Any], alert: Dict[str, Any]) -> str:
    """Extract or determine threat type."""
    threat_type = result.get("assessment", {}).get("analysis", {}).get("threat_type")
    if isinstance(threat_type, str) and threat_type.strip():
        return threat_type.strip().lower()
    alert_type = str(alert.get("type") or "").strip().lower()
    if alert_type in {"anomaly", "investigation", "attack", "malware", "vulnerability", "insider threat"}:
        return alert_type
    if alert.get("cve") or alert.get("cves") or alert.get("vulnerability_id"):
        return "vulnerability"
    return "unknown"

def _extract_threat_actor(result: Dict[str, Any], alert: Dict[str, Any]) -> Optional[str]:
    """Extract threat actor if available."""
    return alert.get("threat_actor") or alert.get("actor") or "unknown"

def _assess_attack_vector(alert: Dict[str, Any], entity_context: Dict[str, Any]) -> str:
    """Assess the primary attack vector."""
    if entity_context["vulnerability_indicators"]:
        return "vulnerability_exploitation"
    elif entity_context["file_indicators"]:
        return "file_based"
    elif entity_context["network_indicators"] and any(alert.get(field) for field in ["url", "domain", "hostname", "fqdn"]):
        return "network"
    else:
        return "unknown"

def _assess_impact_scope(severity: str) -> str:
    """Assess potential impact scope."""
    scope_map = {
        "critical": "organization_wide",
        "high": "department_level", 
        "medium": "system_level",
        "low": "limited"
    }
    return scope_map.get(severity, "limited")

def _analyze_entities_with_confidence(entity_context: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze entities with confidence assessment."""
    entity_analysis = {}

    for category, entities in entity_context.items():
        if entities:
            entity_analysis[category] = []
            for entity in entities:
                entity_analysis[category].append({
                    "entity": entity,
                    "confidence": _assess_entity_confidence(entity),
                    "threat_level": _assess_entity_threat_level(entity),
                    "analysis": _get_entity_specific_analysis(entity)
                })
    
    return entity_analysis

def _assess_entity_confidence(entity: Dict[str, Any]) -> float:
    """Assess confidence in entity analysis."""
    entity_type = entity.get("type", "unknown")
    
    confidence_map = {
        "ip": 0.35,
        "domain": 0.35,
        "cve": 0.45,
        "threat_actor": 0.25,
        "hash": 0.4
    }
    
    return confidence_map.get(entity_type, 0.2)

def _assess_entity_threat_level(entity: Dict[str, Any]) -> str:
    """Assess threat level for individual entities."""
    entity_type = entity.get("type", "unknown")
    
    if entity_type == "cve":
        return "medium"
    elif entity_type in ["ip", "domain", "hash"]:
        return "unknown"
    else:
        return "low"

def _get_entity_specific_analysis(entity: Dict[str, Any]) -> str:
    """Get entity-specific analysis summary."""
    entity_type = entity.get("type", "unknown")
    entity_value = entity.get("value", "unknown")
    
    return f"{entity_type.upper()} {entity_value} is present in alert context and requires corroboration before stronger conclusions are made"

def _assess_evidence_quality(result: Dict[str, Any]) -> Dict[str, Any]:
    """Assess the quality of evidence in the analysis."""
    grounded = _extract_grounded_evidence_snapshot(result)
    reasoning_count = len(result.get("reasoning", []))
    execution_trace_count = len(result.get("execution_trace", []))
    decision_points_count = len(result.get("decision_points", []))
    entity_count = sum(len(values) for values in grounded["entities"].values() if isinstance(values, list))
    enrichment_count = sum(int(value) for value in grounded["static_enrichment_counts"].values() if isinstance(value, int))

    total_evidence = entity_count + enrichment_count

    quality_score = 0.2
    if total_evidence >= 2:
        quality_score = 0.3
    if total_evidence >= 4:
        quality_score = 0.45
    quality_level = "high" if quality_score >= 0.7 else "medium" if quality_score >= 0.4 else "low"
    
    return {
        "overall_score": round(quality_score, 2),
        "quality_level": quality_level,
        "evidence_count": total_evidence,
        "reasoning_items": reasoning_count,
        "execution_steps": execution_trace_count,
        "decision_points": decision_points_count
    }

def _identify_automation_opportunities(recommendations: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Identify automation opportunities in recommendations."""
    automatable = [rec for rec in recommendations if rec.get("automation_potential") == "high"]
    
    return {
        "total_recommendations": len(recommendations),
        "automatable_count": len(automatable),
        "automation_percentage": round(len(automatable) / max(len(recommendations), 1) * 100, 1),
        "high_automation_actions": [rec["action"] for rec in automatable]
    }

def _create_fallback_analysis(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Create fallback analysis when main analysis fails."""
    return {
        "severity": "medium",
        "confidence": 0.2,
        "threat_type": "unknown",
        "threat_actor": None,
        "attack_vector": "unknown",
        "impact_scope": "limited",
        "fallback": True,
        "alert_summary": f"Alert analysis failed - basic triage shows {len(alert)} alert fields"
    }
