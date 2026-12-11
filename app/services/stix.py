"""
STIX 2.1 Generation Service - Preserves Input Data Only.

This service generates STIX 2.1 bundles containing ONLY objects from input sources:
- Original IOCs from inputs (observables: files, domains, IPs, etc.)
- Existing threat actors, campaigns, attack patterns (if found in inputs)
- Existing relationships (if found in inputs)
- Basic indicators derived from IOCs (created from observables)
- Minimal required STIX objects (identity, report)

NO AI-GENERATED CONTENT:
- No LLM-generated threat actors, campaigns, or attack patterns
- No AI-inferred relationships
- No risk scoring or AI enrichment
- Only preserves what exists in OpenCTI and GNN bundles

QUALITY IMPROVEMENTS:
1. Removes revoked/deprecated indicators
2. Enforces one indicator per observable with deterministic UUIDs
3. Normalizes created_by_ref across entire bundle
4. Removes GNN prediction reports (IOC-only policy)
5. Validates all relationships reference existing objects
6. Standardizes naming conventions
7. Strips non-essential OpenCTI metadata (x_opencti_*, large label sets)
8. Deterministic UUID generation for reproducible outputs
9. Enforces STIX 2.1 relationship type compliance
"""
from datetime import datetime, timezone
from typing import Dict, Any, Callable, List, Set, Tuple, Optional
from stix2 import (
    Identity,
    Indicator,
    ObservedData,
    Report,
)
import contextvars
import copy
import ipaddress
import json
import logging
import os
import re
import uuid
import hashlib

logger = logging.getLogger(__name__)


def _strict_evidence_only_enabled() -> bool:
    return str(os.getenv("DOA_STRICT_EVIDENCE_ONLY", "true")).strip().lower() in {"1", "true", "yes", "on"}


def _to_stix_dict(obj: Any) -> Dict[str, Any]:
    """Convert a stix2 object (or dict-like) into a plain dict.

    Note: `stix2` objects' `serialize()` commonly returns a JSON string, not a dict.
    """
    if isinstance(obj, dict):
        return obj

    to_dict = getattr(obj, "to_dict", None)
    if callable(to_dict):
        result = to_dict()
        if isinstance(result, dict):
            return result

    serialize = getattr(obj, "serialize", None)
    if callable(serialize):
        serialized = serialize()
        if isinstance(serialized, dict):
            return serialized
        if isinstance(serialized, str):
            parsed = json.loads(serialized)
            if isinstance(parsed, dict):
                return parsed

    if hasattr(obj, "get") and callable(getattr(obj, "get", None)):
        # Some STIX objects act dict-like; try to materialize via keys.
        try:
            return {k: obj.get(k) for k in obj.keys()}  # type: ignore[attr-defined]
        except Exception:
            pass

    raise TypeError(f"Unsupported STIX object type for dict conversion: {type(obj)!r}")

# UUID namespaces for deterministic generation
NAMESPACE_OBSERVABLE = uuid.UUID('550e8400-e29b-41d4-a716-446655440000')  # Observable namespace
NAMESPACE_INDICATOR = uuid.UUID('550e8400-e29b-41d4-a716-446655440001')   # Indicator namespace
NAMESPACE_ATTACK_PATTERN = uuid.UUID('550e8400-e29b-41d4-a716-446655440002')
NAMESPACE_RELATIONSHIP = uuid.UUID('550e8400-e29b-41d4-a716-446655440004')
NAMESPACE_IDENTITY = uuid.UUID('550e8400-e29b-41d4-a716-446655440005')
NAMESPACE_REPORT = uuid.UUID('550e8400-e29b-41d4-a716-446655440007')
NAMESPACE_BUNDLE = uuid.UUID('550e8400-e29b-41d4-a716-446655440008')
NAMESPACE_INTRUSION_SET = uuid.UUID('550e8400-e29b-41d4-a716-446655440009')
NAMESPACE_INFRASTRUCTURE = uuid.UUID('550e8400-e29b-41d4-a716-44665544000a')
NAMESPACE_COURSE_OF_ACTION = uuid.UUID('550e8400-e29b-41d4-a716-44665544000b')

# When true, DOA publishes its report under a stable DOA-OWNED report id (derived
# from the inbound report id / alert id) instead of REUSING the inbound detection
# report's id. This keeps the detection module's own report untouched while the
# pre-GNN and final builds still share ONE id (so the final upserts/replaces the
# pre-GNN report). Default OFF: reusing the inbound id is what currently triggers
# GNN via the OpenCTI playbook, so enabling this requires the playbook to trigger
# GNN on the DOA report. See DOA_REPORT_OWN_ID in .env.example.
DOA_REPORT_OWN_ID = os.getenv("DOA_REPORT_OWN_ID", "false").strip().lower() in {"1", "true", "yes", "on"}


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


# Bind each observed-data to the infrastructure it actually evidences, by testing
# whether it references that endpoint's IP in its own object_refs. Off => both the
# asset and the attacker edge are emitted for every observation, which asserts
# that each one is simultaneously victim-side and adversary-side telemetry.
DOA_OBS_INFRA_ROLE_SCOPED = os.getenv(
    "DOA_OBS_INFRA_ROLE_SCOPED", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Restrict the course-of-action technique rename to cases where it can be correct:
# the CoA mitigates exactly one technique, and it does not already carry an
# authored MITRE mitigation id. Off => the previous behaviour, which picks an
# arbitrary member of the mitigated-technique set and can leave a CoA's name and
# body describing two different remediations.
DOA_COA_RENAME_STRICT = os.getenv(
    "DOA_COA_RENAME_STRICT", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Keep at most this many process SCOs. Raise to retain more of an alert's
# process tree; the selection is quality-ordered (see _process_evidence_rank), so
# lowering it drops bare-pid stubs before it drops command-line evidence.
DOA_SIEM_MAX_PROCESS_SCOS = _int_env("DOA_SIEM_MAX_PROCESS_SCOS", 5)

# Qualify the `vulnerability --related-to--> asset` claim by what backs it, and
# stamp x_doa_assertion_basis on the edge so the Remediation Manager can sort
# scan-confirmed findings above inferred ones. Off => every vulnerability is
# asserted "present on the compromised internal asset" regardless of evidence,
# which a live run did for 44 CVEs while VAT returned nothing for both IPs.
# The edge itself is always emitted; only the wording and the stamp change.
DOA_VULN_ASSET_ASSERTION_BASIS = os.getenv(
    "DOA_VULN_ASSET_ASSERTION_BASIS", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Require a source to have actually produced something before it counts towards
# the evidence-driven confidence score. A live run counted VAT as one of four
# corroborating sources purely because "VAT/OpenCTI source" appeared on a
# provenance stamp, while VAT had returned an empty placeholder for every IP.
# Source breadth drives the score the RM ranks on, so a hollow source inflates it.
DOA_EVIDENCE_REQUIRES_CONTRIBUTION = os.getenv(
    "DOA_EVIDENCE_REQUIRES_CONTRIBUTION", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Bind a catalog course-of-action to the technique / CVE it was actually fetched
# for, instead of to every attack-pattern and vulnerability in the bundle. The
# unscoped form is a cross-product: a live run turned 45 OpenCTI CoA/technique
# pairs into 143 mitigates edges (11 CoAs x 13 APs), leaving the Remediation
# Manager with one antivirus CoA asserted to mitigate all nine techniques,
# including scanning, proxying and exploitation.
DOA_COA_MITIGATES_PER_TECHNIQUE = os.getenv(
    "DOA_COA_MITIGATES_PER_TECHNIQUE", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# Bind catalog course-of-action SDOs to the asset they apply to. The
# infrastructure SRO pass builds `course-of-action --mitigates--> asset` from the
# CoA list as it stands BEFORE the catalog pass runs, so every catalog CoA was
# invisible to it and live runs shipped coa->asset=0: the Remediation Manager was
# told what to do and never which host to do it on. The triple is already in
# RM_KEEP_RELATIONSHIPS, so these edges reach the RM once they exist.
DOA_COA_ASSET_BACKFILL = os.getenv(
    "DOA_COA_ASSET_BACKFILL", "true"
).strip().lower() in {"1", "true", "yes", "on"}

# How many "type:id" pairs the Stage 1 filter names in its summary log line.
# Bounded so a large GNN bundle cannot emit a multi-kilobyte log line, but the
# overflow count is always reported so a truncated list never reads as complete.
_FILTER_DETAIL_LOG_LIMIT = _int_env("DOA_FILTER_DETAIL_LOG_LIMIT", 40)


# Shrink the STIX bundles published to the doa_rm / doa_fa RabbitMQ queues so the
# broker does not truncate oversized messages. This drops bulky MITRE reference
# fields and caps long free-text descriptions WITHOUT removing any object or
# relationship (the graph stays intact; only verbose prose is trimmed). Applied
# only to the RabbitMQ payloads — the OpenCTI publish keeps the full bundle.
DOA_SLIM_RABBITMQ_BUNDLE = os.getenv("DOA_SLIM_RABBITMQ_BUNDLE", "true").strip().lower() in {"1", "true", "yes", "on"}
# In the same RabbitMQ copy, drop each "doa-provenance" external reference that
# only repeats a value of the object's x_doa_provenance list (about 6% of a doa_rm
# message). A reference whose value the list lacks is kept, so nothing is lost and
# no possible echo is promoted into the list. Off keeps both records as built.
DOA_SLIM_FOLD_PROVENANCE_REFS = os.getenv("DOA_SLIM_FOLD_PROVENANCE_REFS", "true").strip().lower() in {"1", "true", "yes", "on"}
DOA_STIX_FIELD_DESC_MAX = _int_env("DOA_STIX_FIELD_DESC_MAX", 600)
DOA_STIX_REPORT_DESC_MAX = _int_env("DOA_STIX_REPORT_DESC_MAX", 6000)

# Pure MITRE reference text — large, and not needed by the RM/FA remediation /
# forensic consumers (they have the attack-pattern id + name + canonical URL).
_TRANSPORT_DROP_FIELDS = ('x_mitre_detection', 'x_mitre_platforms')
# Object types whose free-text ``description`` is capped for transport.
_TRANSPORT_DESC_TYPES = {
    'attack-pattern', 'course-of-action', 'malware', 'intrusion-set',
    'threat-actor', 'infrastructure', 'tool', 'campaign',
}


def _transport_trim_text(text: Any, limit: int) -> Any:
    """Cap free text at ``limit`` on a sentence/word boundary (no ellipsis, which
    downstream RM treats as a data-quality flag). Returns the input unchanged when
    already within the cap, so callers can detect 'no change' by identity."""
    if not isinstance(text, str) or limit <= 0 or len(text) <= limit:
        return text
    head = text[:limit]
    cut = head.rfind('. ')
    if cut >= int(limit * 0.6):
        return head[: cut + 1].rstrip()
    cut = head.rfind(' ')
    return (head[:cut] if cut > 0 else head).rstrip()


def drop_id_named_attack_patterns(bundle: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """For the copy of the final report DOA writes to OpenCTI: leave out every
    attack-pattern whose name is only its technique id ("T1112"), the
    relationships that touch it, and their places in the report's object_refs.

    OpenCTI keys an attack-pattern on its MITRE id, so a pushed "T1112" merged
    into MITRE's own "Modify Registry" and renamed it. By 2026-09-23, 21 MITRE
    techniques in the shared OpenCTI carried their bare id as name this way
    (updated 09-18 and 09-23 with DOA's pushes). The RM and FA messages keep
    these objects; only the OpenCTI copy goes without them.

    Returns (a deep copy of *bundle* without them, their technique ids).
    """
    if not isinstance(bundle, dict):
        return bundle, []
    out = copy.deepcopy(bundle)
    objects = [o for o in (out.get('objects') or []) if isinstance(o, dict)]
    dropped: Dict[str, str] = {}
    for obj in objects:
        name = str(obj.get('name') or '').strip()
        if obj.get('type') == 'attack-pattern' and obj.get('id') and TECHNIQUE_ID_RE.fullmatch(name):
            dropped[obj['id']] = name.upper()
    if not dropped:
        return out, []
    gone = set(dropped)
    for obj in objects:
        if obj.get('type') == 'relationship' and (
            obj.get('source_ref') in dropped or obj.get('target_ref') in dropped
        ):
            gone.add(obj.get('id'))
    out['objects'] = [o for o in objects if o.get('id') not in gone]
    for obj in out['objects']:
        if obj.get('type') == 'report' and isinstance(obj.get('object_refs'), list):
            obj['object_refs'] = [ref for ref in obj['object_refs'] if ref not in gone]
    return out, sorted(set(dropped.values()))


def _is_repeated_provenance_ref(ref: Any, listed: Set[str]) -> bool:
    """True for a "doa-provenance" external reference that only repeats a value
    already in the object's x_doa_provenance list: the builder's own record, with
    nothing but the value and its standard "Source provenance: X." description."""
    if not isinstance(ref, dict) or ref.get('source_name') != 'doa-provenance':
        return False
    value = ref.get('external_id')
    if not isinstance(value, str) or not value.strip() or value.strip() not in listed:
        return False
    if set(ref) - {'source_name', 'external_id', 'description'}:
        return False
    return ref.get('description') in (None, '', f'Source provenance: {value}.')


def _drop_repeated_provenance_refs(obj: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """A copy of *obj* without the "doa-provenance" external references that
    repeat its x_doa_provenance list, or None when there are none.

    The builder records provenance twice: the ``x_doa_provenance`` list and one
    "doa-provenance" external reference per value. Only exact repeats go. A
    reference whose value the list lacks is kept as it is: after a merge, or when
    DOA's own earlier push is read back from OpenCTI, the references can hold
    values the list does not, and the builder deliberately treats those as
    possible echoes rather than as its own record (see _is_gnn_object). Every
    value either record held is still present, in the record it was in. Other
    external references are untouched; an emptied ``external_references`` is
    dropped. The input is not modified.
    """
    refs = obj.get('external_references')
    listed_raw = obj.get('x_doa_provenance')
    if not isinstance(refs, list) or not isinstance(listed_raw, list):
        return None
    listed = {p.strip() for p in listed_raw if isinstance(p, str) and p.strip()}
    kept = [r for r in refs if not _is_repeated_provenance_ref(r, listed)]
    if len(kept) == len(refs):
        return None
    out = dict(obj)
    if kept:
        out['external_references'] = kept
    else:
        out.pop('external_references', None)
    return out


def slim_bundle_for_transport(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Reduce a STIX bundle's serialized size for RabbitMQ publication without
    dropping any object or relationship. Removes bulky MITRE reference fields,
    caps long descriptions and, with ``DOA_SLIM_FOLD_PROVENANCE_REFS``, drops the
    "doa-provenance" external references that repeat ``x_doa_provenance``
    (_drop_repeated_provenance_refs). Gated by ``DOA_SLIM_RABBITMQ_BUNDLE``;
    returns the bundle unchanged when disabled."""
    if not DOA_SLIM_RABBITMQ_BUNDLE or not isinstance(bundle, dict):
        return bundle
    objects = bundle.get('objects')
    if not isinstance(objects, list):
        return bundle
    new_objects: List[Dict[str, Any]] = []
    for obj in objects:
        if not isinstance(obj, dict):
            new_objects.append(obj)
            continue
        slim = obj
        changed = False
        if DOA_SLIM_FOLD_PROVENANCE_REFS:
            deduped = _drop_repeated_provenance_refs(obj)
            if deduped is not None:
                slim = deduped
                changed = True
        if any(field in obj for field in _TRANSPORT_DROP_FIELDS):
            slim = dict(slim)
            changed = True
            for field in _TRANSPORT_DROP_FIELDS:
                slim.pop(field, None)
        otype = obj.get('type')
        if otype == 'report':
            trimmed = _transport_trim_text(obj.get('description'), DOA_STIX_REPORT_DESC_MAX)
            if trimmed is not obj.get('description'):
                if not changed:
                    slim = dict(slim)
                    changed = True
                slim['description'] = trimmed
        elif otype in _TRANSPORT_DESC_TYPES:
            trimmed = _transport_trim_text(obj.get('description'), DOA_STIX_FIELD_DESC_MAX)
            if trimmed is not obj.get('description'):
                if not changed:
                    slim = dict(slim)
                    changed = True
                slim['description'] = trimmed
        new_objects.append(slim)
    out = dict(bundle)
    out['objects'] = new_objects
    return out

# An ATT&CK tag: "attack.t1059.004", or a bare technique id that stands on its own
# ("T1059" in a reference URL). Without the boundary, "--port1337" read as T1337.
SIGMA_ATTACK_TAG_RE = re.compile(
    r"(?:attack\.|mitre\.attack\.|(?<![a-z0-9]))(t\d{4}(?:\.\d{3})?)(?!\d)", re.IGNORECASE
)

# Canonical shape of a MITRE ATT&CK technique id (``T1059`` / ``T1071.004``),
# used by the technique-id recovery path. Other call sites in this module still
# inline the same pattern for their own matching modes (findall with word
# boundaries, case-sensitive fullmatch).
TECHNIQUE_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE)

# The name DOA gives its own attacker and asset infrastructure SDOs
# (_build_attacker_asset_infrastructure): "Attacker <ip>", "Asset <ip> (<pod label>)".
_DOA_ROLE_NAME_RE = re.compile(r"^(?:Attacker|Asset) \d{1,3}(?:\.\d{1,3}){3}\b")

SIEM_ATTACK_PATTERN_CATALOG = {
    "T1046": "Network Service Scanning",
    "T1071": "Application Layer Protocol",
    "T1071.001": "Web Protocols",
    "T1071.004": "DNS",
    "T1110": "Brute Force",
    "T1110.001": "Password Guessing",
    "T1110.002": "Password Cracking",
    "T1110.003": "Password Spraying",
    "T1110.004": "Credential Stuffing",
    "T1190": "Exploit Public-Facing Application",
    "T1571": "Non-Standard Port",
    "T1021": "Remote Services",
    "T1078": "Valid Accounts",
    "T1133": "External Remote Services",
    "T1595": "Active Scanning",
    "T1203": "Exploitation for Client Execution",
}

SIGMA_TECHNIQUE_KEYWORDS = {
    "T1046": ("scan", "scanner", "portscan", "recon", "sweep", "service discovery", "nmap", "masscan"),
    "T1071.001": ("http", "https", "web", "url", "uri", "user-agent", "c2", "curl", "wget"),
    "T1071.004": ("dns", "fqdn", "domain", "resolver", "dga", "nslookup", "dig"),
    "T1190": ("cve-", "exploit", "rce", "public-facing", "vulnerability", "metasploit"),
    "T1021": ("ssh", "rdp", "vnc", "remote", "smb", "winrm", "telnet", "plink"),
    "T1078": ("login", "logon", "auth", "credential", "valid account", "brute", "hydra", "medusa"),
    "T1110": ("brute", "brute-force", "brute_force", "hydra", "medusa", "password guessing", "password spraying", "credential stuffing", "failed login", "login failure", "401"),
    "T1133": ("vpn", "remote access", "external service", "citrix", "gateway", "openvpn", "wireguard"),
    "T1595": ("active scan", "probe", "fingerprint", "enumerate", "nmap", "zmap"),
    "T1203": ("client exploit", "browser exploit", "office exploit", "macro", "msfvenom"),
}

# NOTE: Static MITRE catalogs (MITRE_KILL_CHAIN_PHASES, MITRE_TECHNIQUE_COA_CATALOG,
# MITRE_CVE_COA_CATALOG) were removed in favour of dynamic OpenCTI lookups via
# the MITRE ATT&CK connector and operator-curated vulnerability/CoA records.
# DOA never embeds vendor-advisory text or technique mitigations locally; if
# OpenCTI has no record for a given technique/CVE, the corresponding CoA SDO
# is simply omitted (logged as a coverage gap for operator follow-up).


# CVE → use-case identifier map, for the pre-GNN report only (the GNN's input is
# kept as it was).  Used when ``alert.use_case`` /
# ``context.use_case`` is missing and the alert id doesn't follow the
# ``ucXscY`` pattern (e.g. UC3-SC1 which is dispatched via /process).
CVE_USE_CASE_MAP: Dict[str, str] = {
    "CVE-2021-42013": "UC3-SC1",
    "CVE-2024-56836": "UC3-SC4",
}

COMMON_APPLICATION_PORTS = {53, 80, 123, 443, 445, 465, 587, 853, 993, 995, 1433, 1521, 3306, 3389, 5432, 8080, 8443}

# Ports a Kubernetes cluster uses for its own traffic (kubernetes.io "Ports and
# Protocols": API server 6443, etcd 2379-2380, kubelet 10250/10255, kube-proxy
# 10256, controller-manager 10257, scheduler 10259; Calico BGP 179 and Typha
# 5473; VXLAN 4789 and Flannel 8472). Seeing one is not evidence of T1571.
KUBERNETES_CLUSTER_PORTS = {179, 2379, 2380, 4789, 5473, 6443, 8472, 10250, 10255, 10256, 10257, 10259}
# From here up: the Kubernetes NodePort range (30000-32767) and the ephemeral
# ranges the client side of a connection draws from (Linux 32768-60999, IANA
# 49152-65535). A client's own port says nothing about the service it reached.
CLUSTER_OR_EPHEMERAL_PORT_FLOOR = 30000

REPORT_OBJECT_LIMITS = {
    'indicator': 10,
    'domain-name': 8,
    'ipv4-addr': 8,
    'ipv6-addr': 6,
    'url': 8,
    'email-addr': 5,
    'file': 8,
    # Vulnerabilities can legitimately be numerous (full OpenCTI report + GNN
    # correlation output).  Default keeps the report readable; raise
    # DOA_VULNERABILITY_LIMIT to retain the complete set when required.
    'vulnerability': int(os.getenv('DOA_VULNERABILITY_LIMIT', '20')),
    'malware': 8,
    'software': 5,
    'threat-actor': 8,
    'attack-pattern': 10,
    'campaign': 5,
    'tool': 5,
    'intrusion-set': 5,
    'location': 3,
    'observed-data': 10,
    'network-traffic': 10,
    'process': DOA_SIEM_MAX_PROCESS_SCOS,
    'course-of-action': 10,
    'infrastructure': 5,
    'user-account': 10,
}

# Maximum CPE entries per vulnerability object.
# NVD can return dozens of CPE match strings; the RM only needs the
# most representative ones to identify affected products.
MAX_VULNERABILITY_CPES = 5

OBJECT_PRIORITY = {
    'threat-actor': 0,
    'attack-pattern': 1,
    'malware': 2,
    'campaign': 4,
    'intrusion-set': 5,
    'tool': 6,
    'vulnerability': 7,
    'indicator': 8,
    'domain-name': 9,
    'ipv4-addr': 10,
    'ipv6-addr': 11,
    'url': 12,
    'email-addr': 13,
    'file': 14,
    'software': 15,
    'observed-data': 16,
    'location': 17,
}

# Keep EVERY GNN finding (correlation-engine output) in the final bundle: GNN
# objects bypass the per-type REPORT_OBJECT_LIMITS cap and the vuln allow-list, and
# GNN relationships are preferred when filling the relationship budget. Real GNN
# data only — set false to subject GNN output to the same caps as other sources.
DOA_GNN_KEEP_ALL = os.getenv("DOA_GNN_KEEP_ALL", "true").strip().lower() in {"1", "true", "yes", "on"}

# Recover an attack-pattern's ATT&CK technique id from the object itself (x_mitre_id,
# an id-leading name such as "T1059 Command and Scripting Interpreter", or a known
# catalogue technique name) instead of dropping the object in validate_stix_objects.
# The correlation engine emits techniques in exactly those shapes, so without this the
# build discards real, correctly-identified techniques over a formatting difference.
# Real data only: every branch reads a value already present on the object.
DOA_RECOVER_ATTACK_PATTERN_IDS = os.getenv("DOA_RECOVER_ATTACK_PATTERN_IDS", "true").strip().lower() in {"1", "true", "yes", "on"}

# App-attack words (_detect_app_attack_signal) must start a word in the pre-GNN build
# too, as they already do in the final build. Substring matching read "rce" inside
# "Brute Force", "source" and "resources" as remote code execution and put T1190, an
# RCE mitigation and T1190 -> CVE edges into the bundle the GNN receives (2026-10-13:
# 14 of 31 Detection Module runs). Off (the default): the pre-GNN build as before.
DOA_APP_ATTACK_WHOLE_WORDS = os.getenv("DOA_APP_ATTACK_WHOLE_WORDS", "false").strip().lower() in {"1", "true", "yes", "on"}

# An indicator whose pattern compares nothing but empty strings adds no app-attack
# words. STDC's host reports carry a "sqli Traffic Indicator" of
# [network-traffic:src_ref.value = '' AND network-traffic:dst_ref.value = ''], and its
# name alone put T1190 SQL Injection, a SQL injection mitigation and T1190 -> CVE edges
# into Shellcode and reconnaissance reports, pre-GNN and final (2026-10-19). The
# indicator itself stays in the report. Off (the default): as before.
DOA_APP_ATTACK_SKIP_EMPTY_INDICATORS = os.getenv("DOA_APP_ATTACK_SKIP_EMPTY_INDICATORS", "false").strip().lower() in {"1", "true", "yes", "on"}

# Final build: the GNN's copy of a technique or mitigation DOA itself put into this
# run's pre-GNN bundle (pre_gnn_derived_markers) is DOA's own inference returned, not a
# GNN prediction. The GNN echoes it under its own id with no DOA fields, so the final
# report called it 'GNN source' (2026-10-13: T1190). Off (the default): as before.
DOA_GNN_DROP_PRE_GNN_ECHO = os.getenv("DOA_GNN_DROP_PRE_GNN_ECHO", "false").strip().lower() in {"1", "true", "yes", "on"}

# The actionable mitigation DOA writes for a detector's placeholder ("Mitigation for No
# Mitigation Found") is an object of its own, under DOA's id. Rewritten in place under
# the input's id, DOA's push renamed that shared OpenCTI object for every report that
# uses it (2026-10-13). Both builds. Off (the default): rewritten in place as before.
DOA_COA_REWRITE_OWN_ID = os.getenv("DOA_COA_REWRITE_OWN_ID", "false").strip().lower() in {"1", "true", "yes", "on"}

# Final build: every valid object and relationship of the input report stays in the
# final report. Those DOA's selection leaves out (per-type limits, the vulnerability
# allow-list, the mitigation relevance filter, orphan pruning, a type with no report
# slot) are carried back, marked x_doa_carried_input, without counting towards the
# report's labels, confidence, severity or description; doa_rm and doa_fa leave them
# out. The KPI review found 154 input objects missing (2026-10-13). Off (the default):
# as before; the input_report_coverage ledger is kept either way.
DOA_KEEP_INPUT_OBJECTS = os.getenv("DOA_KEEP_INPUT_OBJECTS", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3 final build: a GNN ipv4-addr / ipv6-addr with no value, whose name is its IP,
# takes that IP as its value. STIX 2.1 requires the value (2026-10-20: 74 GNN IPs in 30
# saved runs had none); the GNN sends them under the STIX id of that IP. Not UC2-SC1 or
# UC3-SC1, whose doa_rm feeds the RM's WAF rule. Off (the default): as before.
DOA_GNN_IP_VALUE_FROM_NAME = os.getenv("DOA_GNN_IP_VALUE_FROM_NAME", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3, with DOA_KEEP_INPUT_OBJECTS: an input relationship whose end was merged into
# a kept object (the detector's "Mitigation for Execution Prevention (M1038)" into
# DOA's copy of the same name) is carried with that end pointing at the kept object, as
# Stage 2 repoints DOA's own merges (2026-10-20: 8 such edges left out in 4 runs). Off
# (the default): as before.
DOA_CARRY_MERGED_END_RELATIONSHIPS = os.getenv("DOA_CARRY_MERGED_END_RELATIONSHIPS", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3, with DOA_KEEP_INPUT_OBJECTS: the input's MITRE FiGHT techniques (FGT1499.504),
# which have no ATT&CK id and are left out of DOA's selection, are carried as received,
# with their edges. They stay out of the 10-technique cap and of doa_rm/doa_fa. Off (the
# default): as before.
DOA_CARRY_FIGHT_TECHNIQUES = os.getenv("DOA_CARRY_FIGHT_TECHNIQUES", "false").strip().lower() in {"1", "true", "yes", "on"}
_FIGHT_ID_RE = re.compile(r"FGT\d{4}(?:\.\d{3})?", re.IGNORECASE)

# UC3-SC3 final build: of the GNN's reply DOA keeps only its marked predictions (edges with
# x_gnn_prediction), the objects they join and the reply's report. The rest is the GNN's
# context, which DOA's report carried as 'GNN source' (2026-10-20: 8 to 393 objects per reply
# around its 2 predictions, among them other scenarios' techniques). A reply with no marked
# prediction is kept whole. Off (the default): as before.
DOA_GNN_PREDICTIONS_ONLY = os.getenv("DOA_GNN_PREDICTIONS_ONLY", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3 final build: a GNN prediction edge is labelled 'gnn-predicted', its score becomes
# its STIX confidence, and score and rank stay as x_doa_gnn_score / x_doa_gnn_rank (DOA strips
# the GNN's own x_gnn_ fields). Off (the default): as before.
DOA_GNN_MARK_PREDICTIONS = os.getenv("DOA_GNN_MARK_PREDICTIONS", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3 final build, with DOA_GNN_PREDICTIONS_ONLY: of the GNN's marked predictions DOA keeps
# only those that start from an object of the detector's own report (a technique or mitigation
# it names). 2026-10-20: dos-rudy's two predictions started from T1070, which that report does
# not hold, and both were wrong. Off (the default): as before.
DOA_GNN_ANCHORED_PREDICTIONS = os.getenv("DOA_GNN_ANCHORED_PREDICTIONS", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3 final build: an object or edge the GNN's reply brings gets created and modified
# precise to the millisecond, as STIX 2.1 requires of every SDO and SRO. A missing one becomes
# the build's time (the GNN's predicted CVEs are stubs with neither); a present one keeps its
# time (the GNN writes its edges' to the second). 2026-10-22: these were the 4 objects that
# failed STIX 2.1 validation in each report with predictions. Off (the default): as before.
DOA_GNN_STIX_TIMESTAMPS = os.getenv("DOA_GNN_STIX_TIMESTAMPS", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3 final build: the OpenCTI mitigation lookup leaves out a course of action that
# carries the name of one DOA writes itself (APP_ATTACK_COA_OVERRIDES). It is DOA's own text
# written over a catalogue entry: 2026-10-22, OpenCTI's MITRE M1051 held DOA's "SQL Injection
# Mitigation" name and M1037's edges, and came back as the mitigation of T1498.001 in the DoS
# and shellcode reports. Off (the default): as before.
DOA_COA_SKIP_OWN_NAMES = os.getenv("DOA_COA_SKIP_OWN_NAMES", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC3 final build: a CVE of the alert whose IP has no observed-data is linked to that IP
# as related-to, as every other report links its CVEs, not as "CVE targets IP" (a vulnerability
# targets nothing; STIX 2.1 defines no such relationship). 2026-10-22: the DoS report's three
# CVEs. The pre-GNN report keeps 'targets'. Off (the default): as before.
DOA_CVE_IP_RELATED_TO = os.getenv("DOA_CVE_IP_RELATED_TO", "false").strip().lower() in {"1", "true", "yes", "on"}

# Final build: the OpenCTI mitigation lookup also ignores 'mitigates' edges authored
# by these identities (names or ids, comma-separated), as it ignores DOA's own. The
# Remediation Manager links its WAF playbook to each run's CVEs, so DOA got its earlier
# playbooks back as mitigations and sent them to the RM again (2026-10-16: five
# copies). Empty (the default): DOA's own identity only, as before.
DOA_COA_EXCLUDE_AUTHORS = tuple(a.strip() for a in os.getenv("DOA_COA_EXCLUDE_AUTHORS", "").split(",") if a.strip())

# UC3-SC1 final build: when the SIEM lineage of the alert process holds no request
# socket to the target, the host the process ran on (the alert's own address) is the
# attacker IP. Without it the RM's WAF playbook has no subject (2026-10-14: curl to a
# pod that no longer answered left no socket, and the RM found no feasible playbook).
# A run with a request socket keeps the address the target saw. Off (the default):
# no attacker IP without a request socket, as before.
DOA_LINEAGE_HOST_AS_ATTACKER = os.getenv("DOA_LINEAGE_HOST_AS_ATTACKER", "false").strip().lower() in {"1", "true", "yes", "on"}

# UC3-SC1 final build: when the SIEM gave no lineage of the alert process at all (the SIEM
# failed, or holds no row of it), the host the process ran on (the alert's own address) is
# still the attacker, as a lineage shows it (16 Oct: Attacker 10.10.16.100, the pod exploit.sh
# ran on; Asset 10.20.28.97, its target), not the asset. 2026-11-17: the SIEM answered 503
# and the report named the attacker's pod as the asset to protect. The target stays unknown:
# only the SIEM rows hold it. Off (the default): the alert's address is the asset, as before.
DOA_ALERT_HOST_AS_ATTACKER_WITHOUT_LINEAGE = os.getenv(
    "DOA_ALERT_HOST_AS_ATTACKER_WITHOUT_LINEAGE", "false").strip().lower() in {"1", "true", "yes", "on"}
# With the alert's host as the attacker for want of a lineage (above), no other address in
# the bundle is the target: the SIEM rows around the host are its routine traffic. 2026-11-17:
# 10.10.16.100 was the master node, and the ipv4 fallback made 10.10.32.100, a node talking to
# its API server, the asset the attacker targeted. On: only the alert's own objects can give
# the asset, so it stays unknown. Off (the default): the first other ipv4-addr, as before.
DOA_ASSET_NOT_FROM_SIEM_PEERS = os.getenv(
    "DOA_ASSET_NOT_FROM_SIEM_PEERS", "false").strip().lower() in {"1", "true", "yes", "on"}
# doa_rm keeps the techniques the SIEM rule that raised the alert names (its observed-data's
# x_sigma_tags) as the alert's own, not background SIEM noise. They were kept only for
# targeting the asset, so with no asset known (no lineage) T1059/T1059.004 and their CoAs
# left doa_rm (2026-11-17 14:18), which the RM's filters look for. Off (the default): as before.
DOA_RM_KEEP_ALERT_TECHNIQUES = os.getenv(
    "DOA_RM_KEEP_ALERT_TECHNIQUES", "false").strip().lower() in {"1", "true", "yes", "on"}

# Drop DOA's own output from an earlier run when it comes back inside the GNN
# bundle. DOA publishes to OpenCTI and the correlation engine reads that graph,
# so without this each run re-admits the previous run's objects as fresh
# correlation and the bundle grows by self-confirmation. Only objects that are
# BOTH DOA-authored AND created before the current run are dropped, so genuine
# OpenCTI knowledge-base content is untouched.
DOA_GNN_DROP_SELF_ECHO = os.getenv("DOA_GNN_DROP_SELF_ECHO", "true").strip().lower() in {"1", "true", "yes", "on"}

# Raise report confidence / prioritisation when MULTIPLE independent real sources
# (OpenCTI, VAT, SIEM, GNN) corroborate the same alert — cross-source agreement is
# the strongest real signal. Monotonic: it only raises above the CVSS/SIEM floors,
# never lowers them. Set false to keep the prior deterministic values.
DOA_EVIDENCE_DRIVEN_CONFIDENCE = os.getenv("DOA_EVIDENCE_DRIVEN_CONFIDENCE", "true").strip().lower() in {"1", "true", "yes", "on"}

# Emit real-join corroboration relationships (asset + hash only): link a SIEM
# process/file SCO to an OpenCTI indicator sharing the same SHA-256, and SIEM
# observed-data to the asset infrastructure SDO it was observed on. Additive SROs
# only — no inferred causation. Set false to disable.
DOA_CORROBORATION_SROS = os.getenv("DOA_CORROBORATION_SROS", "true").strip().lower() in {"1", "true", "yes", "on"}

# Never let the DOA-enriched report read as LESS certain than the inbound detection
# report. The detection module already asserted the alert is real (its own
# confidence); DOA enriches that assertion, it does not second-guess it. So floor
# the final report confidence at the inbound detection report's confidence
# (monotonic max with the CVSS/SIEM/evidence floors). Prevents the enriched report
# from showing e.g. 40 when detection emitted 99 because DOA's secondary
# corroboration sources happened to be empty this run. Set false to let DOA's own
# computed confidence stand on its own (prior behaviour).
DOA_PRESERVE_INBOUND_CONFIDENCE = os.getenv("DOA_PRESERVE_INBOUND_CONFIDENCE", "true").strip().lower() in {"1", "true", "yes", "on"}

MAX_RELATIONSHIPS = _int_env("DOA_MAX_RELATIONSHIPS", 150)

# Relationship-type priority for compaction: lower = kept first.
# 'uses' and 'targets' carry the core TTP→vuln and actor→TTP
# mappings. 'mitigates' (CoA→vuln) is kept at priority 2 so the RM
# receives actionable remediation links. 'exploits' (AP→vuln) is at
# priority 3 — critical for RM to know which CVEs are exploitable.
# 'indicates' (observed-data/indicator evidence) is kept at priority 5
# so direct semantic links are always included first.
RELATIONSHIP_TYPE_PRIORITY = {
    'uses': 0,
    'targets': 1,
    'mitigates': 2,
    'exploits': 3,
    'consists-of': 3,
    'attributed-to': 4,
    'indicates': 5,
    'delivers': 6,
    'hosts': 7,
    'related-to': 8,
}

TOP_LEVEL_FIELD_ORDER = {
    'bundle': ('type', 'id', 'objects'),
    'identity': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'identity_class', 'roles', 'sectors', 'contact_information', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'report': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'report_types', 'published', 'object_refs', 'labels', 'external_references', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'relationship': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'relationship_type', 'description', 'source_ref', 'target_ref', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'observed-data': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'first_observed', 'last_observed', 'number_observed', 'objects', 'object_refs', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'vulnerability': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'attack-pattern': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'aliases', 'kill_chain_phases', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'threat-actor': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'threat_actor_types', 'aliases', 'first_seen', 'last_seen', 'roles', 'goals', 'sophistication', 'resource_level', 'primary_motivation', 'secondary_motivations', 'personal_motivations', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'malware': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'malware_types', 'is_family', 'aliases', 'kill_chain_phases', 'first_seen', 'last_seen', 'operating_system_refs', 'architecture_execution_envs', 'implementation_languages', 'capabilities', 'sample_refs', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'infrastructure': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'infrastructure_types', 'aliases', 'first_seen', 'last_seen', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'indicator': ('type', 'spec_version', 'id', 'created_by_ref', 'created', 'modified', 'name', 'description', 'indicator_types', 'pattern', 'pattern_type', 'pattern_version', 'valid_from', 'valid_until', 'kill_chain_phases', 'external_references', 'labels', 'object_marking_refs', 'granular_markings', 'confidence', 'lang', 'revoked'),
    'ipv4-addr': ('type', 'spec_version', 'id', 'value', 'defanged'),
    'ipv6-addr': ('type', 'spec_version', 'id', 'value', 'defanged'),
    'domain-name': ('type', 'spec_version', 'id', 'value', 'resolves_to_refs', 'defanged'),
    'url': ('type', 'spec_version', 'id', 'value', 'defanged'),
    'email-addr': ('type', 'spec_version', 'id', 'value', 'display_name', 'belongs_to_ref', 'defanged'),
    'file': ('type', 'spec_version', 'id', 'hashes', 'size', 'name', 'name_enc', 'magic_number_hex', 'mime_type', 'ctime', 'mtime', 'atime', 'parent_directory_ref', 'contains_refs', 'content_ref', 'defanged'),
}

OBJECT_TYPE_ORDER = {
    'identity': 0,
    'vulnerability': 1,
    'attack-pattern': 2,
    'threat-actor': 3,
    'malware': 4,
    'indicator': 5,
    'domain-name': 6,
    'ipv4-addr': 7,
    'ipv6-addr': 8,
    'url': 9,
    'email-addr': 10,
    'file': 11,
    'observed-data': 12,
    'infrastructure': 13,
    'user-account': 14,
    'relationship': 15,
    'report': 16,
}

# STIX 2.1 Cyber Observable Objects — these MUST NOT carry spec_version.
STIX_SCO_TYPES = {
    'ipv4-addr', 'ipv6-addr', 'domain-name', 'file', 'url', 'email-addr',
    'email-message', 'artifact', 'autonomous-system', 'directory',
    'mac-addr', 'mutex', 'network-traffic', 'process', 'software',
    'user-account', 'windows-registry-key', 'x509-certificate',
}

ALLOWED_EVIDENCE_OBJECT_TYPES = {
    'file', 'domain-name', 'ipv4-addr', 'ipv6-addr', 'url', 'email-addr',
    'vulnerability', 'malware', 'observed-data', 'indicator', 'attack-pattern',
    'software', 'threat-actor', 'course-of-action', 'infrastructure', 'user-account',
    # Process and network-traffic SCOs are first-class telemetry evidence that
    # arrive directly inside SIEM/SCAR alert bundles (e.g. the exploit.sh
    # command-lines and the netflow src/dst of the triggering connection).
    # They are referenced by the alert's observed-data object_refs, so they are
    # genuinely alert-connected real data — keep them rather than dropping them
    # under STRICT_EVIDENCE_ONLY.
    'process', 'network-traffic',
    # Sighting SDOs from CTI sources (e.g. UC3-SC3 OpenCTI bundle) confirm
    # an indicator was observed in telemetry.  Keep them so the report
    # builder can emit a `siem-confirmed` label.
    'sighting',
}

PROVENANCE_ANNOTATABLE_TYPES = {
    'vulnerability', 'observed-data', 'attack-pattern', 'threat-actor', 'intrusion-set',
    'malware', 'indicator', 'software', 'course-of-action', 'sighting',
}

ATTACK_PATTERN_CHAIN_PRIORITY = {
    'T1190': 0,
    'T1046': 1,
    'T1071.001': 2,
    'T1071.004': 3,
    'T1571': 4,
    'T1021': 5,
    'T1078': 6,
    'T1133': 7,
    'T1595': 8,
    'T1203': 9,
}

def get_stix_formatted_time():
    return datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')


def _normalize_stix_time_value(value: Any, fallback: str) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')

    if isinstance(value, str) and value.strip():
        raw = value.strip()
        try:
            parsed = datetime.fromisoformat(raw.replace('Z', '+00:00'))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
        except Exception:
            return fallback

    return fallback

def _generate_deterministic_uuid(namespace: uuid.UUID, seed: str, obj_type: str) -> str:
    """
    Generate deterministic UUID for reproducible STIX IDs.
    
    Uses UUID5 (SHA1-based) for stable, reproducible identifiers.
    
    Args:
        namespace: UUID namespace
        seed: Seed value (observable value, hash, etc.)
        obj_type: STIX object type
        
    Returns:
        STIX ID format: "type--uuid"
    """
    # Combine seed and type for uniqueness
    full_seed = f"{obj_type}:{seed}"
    generated_uuid = uuid.uuid5(namespace, full_seed)
    return f"{obj_type}--{generated_uuid}"

def _filter_reason(obj: Dict[str, Any], protected_ids: Optional[Set[str]] = None) -> Optional[str]:
    """Return WHY an object would be filtered, or None to keep it.

    Filters revoked indicators (legacy metadata), GNN prediction reports (IOC-only
    policy) and objects missing critical fields. Gives the reason so the Stage 1
    summary can name the branch. Knowing an object vanished is not actionable; knowing it was
    dropped as ``indicator-missing-required-fields`` is, and the live runs showed
    both use cases losing evidence here with no way to tell why.
    """
    obj_type = obj.get('type')

    # Filter: Remove revoked indicators (unless protected by GNN references)
    if obj_type == 'indicator' and obj.get('revoked') is True:
        # NOTE: In this project, some upstream bundles mark indicators as revoked
        # while downstream bundles (e.g., predicted_report.json) still reference them.
        # We keep revoked indicators if they are referenced by the predicted bundle.
        obj_id = obj.get('id')
        if protected_ids and obj_id in protected_ids:
            logger.debug(f"Keeping revoked indicator because it is referenced: {obj_id}")
            return None
        logger.debug(f"Filtering revoked indicator: {obj_id}")
        return "revoked-indicator"

    # Filter: Remove GNN prediction reports
    if obj_type == 'report':
        # Check if this is a GNN-generated report (heuristic)
        name = obj.get('name', '').lower()
        description = obj.get('description', '').lower()
        if any(keyword in name + description for keyword in ['gnn', 'correlation', 'predicted', 'graph neural']):
            logger.debug(f"Filtering GNN report: {obj.get('id')}")
            return "gnn-report"

    # Filter: Drop objects missing required fields for STIX validity.
    # This is important when upstream systems produce partial STIX objects.
    if obj_type == 'indicator':
        _missing = [f for f in ('pattern', 'pattern_type', 'valid_from') if not obj.get(f)]
        if _missing:
            logger.debug(f"Filtering invalid indicator missing required fields: {obj.get('id')}")
            return f"indicator-missing:{'+'.join(_missing)}"
    if obj_type == 'observed-data':
        # observed-data requires first_observed, last_observed, number_observed, and objects or object_refs.
        _missing = [f for f in ('first_observed', 'last_observed') if not obj.get(f)]
        if obj.get('number_observed') is None:
            _missing.append('number_observed')
        if _missing:
            logger.debug(f"Filtering invalid observed-data missing required fields: {obj.get('id')}")
            return f"observed-data-missing:{'+'.join(_missing)}"
        if obj.get('objects') in (None, {}, []) and obj.get('object_refs') in (None, [], ()):
            logger.debug(f"Filtering invalid observed-data with empty/missing objects: {obj.get('id')}")
            return "observed-data-no-object-refs"

    return None

def _strip_opencti_metadata(obj: Dict[str, Any]) -> Dict[str, Any]:
    """
    Trim excessive label sets for minimal STIX. Both callers pass the result
    to _strip_custom_properties, which removes the x_opencti_* fields.
    
    Args:
        obj: STIX object (dict)
        
    Returns:
        Cleaned object
    """
    if not isinstance(obj, dict):
        return obj
    
    cleaned = dict(obj)

    # Trim excessive labels (keep only security-relevant ones)
    if 'labels' in cleaned and isinstance(cleaned['labels'], list):
        # Keep only first 5 most important labels
        original_labels = cleaned['labels']
        if len(original_labels) > 5:
            logger.debug(f"Trimming {len(original_labels)} labels to 5 for object {cleaned.get('id')}")
            # Prioritize certain labels. Relevance/derivation tags (potential,
            # vat-derived, trigger, gnn-predicted) are kept so RM/FA can always
            # distinguish derived/predicted findings from confirmed ones.
            priority = [
                'malicious-activity', 'malware', 'exploit', 'backdoor', 'vulnerability',
                'trigger', 'potential', 'vat-derived', 'gnn-predicted',
            ]
            kept_labels = [l for l in original_labels if l in priority][:5]
            if len(kept_labels) < 5:
                kept_labels.extend([l for l in original_labels if l not in kept_labels][:5-len(kept_labels)])
            cleaned['labels'] = kept_labels[:5]
    
    return cleaned


def _strip_custom_properties(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Strip STIX custom properties (x_*) for strict STIX 2.1 parsing.

    Preserves DOA enrichment properties (x_doa_*) that carry real NVD severity
    and SIEM evidence data needed by downstream GNN and RM consumers.
    Strips platform metadata like x_opencti_* and other non-DOA custom props.
    """
    if not isinstance(obj, dict):
        return obj

    # DOA enrichment properties to preserve
    _DOA_PRESERVE_PREFIXES = ('x_doa_',)

    cleaned = dict(obj)
    for key in list(cleaned.keys()):
        if key.startswith('x_') or key.startswith('x-'):
            if any(key.startswith(prefix) for prefix in _DOA_PRESERVE_PREFIXES):
                continue
            cleaned.pop(key, None)

    _EXTENSION_PRESERVE_KEYS = {'x-metrics'}  # VAT severity extensions

    extensions = cleaned.get('extensions')
    if isinstance(extensions, dict):
        sanitized_extensions = {
            key: value
            for key, value in extensions.items()
            if key in _EXTENSION_PRESERVE_KEYS
            or not (str(key).startswith('x_') or str(key).startswith('x-'))
            or any(str(key).startswith(prefix) for prefix in _DOA_PRESERVE_PREFIXES)
        }
        if sanitized_extensions:
            cleaned['extensions'] = sanitized_extensions
        else:
            cleaned.pop('extensions', None)
    return cleaned


def _mitre_attack_url(technique_id: str) -> Optional[str]:
    """Return the canonical attack.mitre.org URL for a MITRE ATT&CK technique id.

    Examples:
        T1190     -> https://attack.mitre.org/techniques/T1190/
        T1071.004 -> https://attack.mitre.org/techniques/T1071/004/
    """
    if not technique_id or not isinstance(technique_id, str):
        return None
    tid = technique_id.strip().upper()
    if not tid.startswith('T'):
        return None
    if '.' in tid:
        base, sub = tid.split('.', 1)
        return f"https://attack.mitre.org/techniques/{base}/{sub}/"
    return f"https://attack.mitre.org/techniques/{tid}/"


def _technique_id_from_text(value: Any) -> str:
    """Return the ATT&CK technique id *value* denotes, or ''.

    Accepts the id on its own (``T1059``, ``t1071.004``) and the common
    ``"T1059 Command and Scripting Interpreter"`` form the correlation engine
    emits, where the id leads the display name.

    The id must END at a word boundary. Without that, ``T10599`` would silently
    truncate to ``T1059`` and assert a real technique the object never named.
    """
    text = str(value or '').strip()
    if not text:
        return ''
    match = TECHNIQUE_ID_RE.match(text)
    if not match:
        return ''
    remainder = text[match.end():]
    if remainder and (remainder[0].isalnum() or remainder[0] == '.'):
        return ''
    return match.group(0).upper()


# Reverse of SIEM_ATTACK_PATTERN_CATALOG: technique *name* -> technique id.
# Lets an attack-pattern that arrived carrying only a catalogue display name
# ("Non-Standard Port") be resolved back to its id without inventing anything.
#
# Single-token names are excluded. The catalogue abbreviates some sub-technique
# names (T1071.004 is really "Application Layer Protocol: DNS"), and a bare
# "DNS" is far too generic to assert a specific technique from.
_TECHNIQUE_ID_BY_NAME = {
    name.strip().lower(): tid
    for tid, name in SIEM_ATTACK_PATTERN_CATALOG.items()
    if len(name.strip().split()) > 1
}


def recover_technique_id(obj: Dict[str, Any]) -> str:
    """Best-effort recovery of an attack-pattern's ATT&CK id from what it already carries.

    Looked up in descending order of authority:

    1. an existing ``mitre-attack`` external reference,
    2. the ``x_mitre_id`` custom property,
    3. the ``name``, when the id leads it,
    4. the ``name``, when it matches a known catalogue technique name.

    Returns '' when the object carries no technique id in any form.  Nothing is
    fabricated: every branch reads a value already present on the object.
    """
    if not isinstance(obj, dict):
        return ''

    # An existing mitre-attack reference may carry a MITIGATION id (M####) on a
    # mislabelled object, so it only counts when it is technique-shaped.
    existing = _extract_attack_pattern_technique_id(obj)
    if existing and TECHNIQUE_ID_RE.fullmatch(existing):
        return existing.upper()

    from_property = _technique_id_from_text(obj.get('x_mitre_id'))
    if from_property:
        return from_property

    name = obj.get('name')
    from_name = _technique_id_from_text(name)
    if from_name:
        return from_name

    return _TECHNIQUE_ID_BY_NAME.get(str(name or '').strip().lower(), '')


def pre_gnn_derived_markers(pre_gnn_bundles: List[Any], input_ids: Set[str]) -> Dict[str, List[str]]:
    """What DOA itself added to this run's pre-GNN bundle(s), which the GNN received:
    the technique ids of attack-patterns under DOA's own id for their technique
    (_make_attack_pattern) and the ids of DOA's own mitigations (doa-coa-rewrite,
    doa-app-attack-augment). Input objects are left out. Empty when
    DOA_GNN_DROP_PRE_GNN_ECHO is off."""
    if not DOA_GNN_DROP_PRE_GNN_ECHO:
        return {}
    technique_ids: Set[str] = set()
    object_ids: Set[str] = set()
    for bundle in pre_gnn_bundles or []:
        for obj in (bundle.get('objects') if isinstance(bundle, dict) else None) or []:
            if not isinstance(obj, dict) or obj.get('id') in input_ids:
                continue
            if obj.get('type') == 'attack-pattern':
                tid = (recover_technique_id(obj) or '').upper()
                if tid and obj.get('id') == _generate_deterministic_uuid(NAMESPACE_ATTACK_PATTERN, tid, 'attack-pattern'):
                    technique_ids.add(tid)
            elif obj.get('type') == 'course-of-action' and {'doa-coa-rewrite', 'doa-app-attack-augment'} & set(
                    obj.get('x_doa_provenance') or []):
                object_ids.add(str(obj.get('id')))
    if not (technique_ids or object_ids):
        return {}
    return {'technique_ids': sorted(technique_ids), 'object_ids': sorted(object_ids)}


def _has_attack_technique_id(obj: Dict[str, Any]) -> bool:
    """The attack-pattern carries an ATT&CK technique id, or one recover_technique_id
    finds: the ones build-time validation (validate_stix_objects) keeps."""
    has_mitre = any(
        isinstance(e, dict)
        and 'mitre' in str(e.get('source_name') or '').lower()
        and str(e.get('external_id') or '').upper().startswith('T')
        for e in obj.get('external_references') or []
    )
    return has_mitre or bool(DOA_RECOVER_ATTACK_PATTERN_IDS and recover_technique_id(obj))


def _enrich_external_references_with_mitre_url(refs: Any) -> Any:
    """Mutate-safe: return a list of refs with mitre-attack entries having url filled in."""
    if not isinstance(refs, list):
        return refs
    out: List[Any] = []
    for ref in refs:
        if not isinstance(ref, dict):
            out.append(ref)
            continue
        if str(ref.get('source_name') or '').lower() == 'mitre-attack' and not ref.get('url'):
            url = _mitre_attack_url(str(ref.get('external_id') or ''))
            if url:
                ref = dict(ref)
                ref['url'] = url
        out.append(ref)
    return out


def _compact_object_for_rm(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Compact an individual STIX object for Remediation-Manager consumption.

    * vulnerability: cap x_doa_cpes to MAX_VULNERABILITY_CPES entries.
    * relationship: drop description (the final build first copies its
      provenance into x_doa_provenance, see _stamp_relationship_provenance).
    * course-of-action: truncate verbose patch-management essays to 280 chars.
    * attack-pattern: ensure mitre-attack external_references carry the
      canonical attack.mitre.org URL.
    """
    if not isinstance(obj, dict):
        return obj
    obj_type = obj.get('type')

    # Drop bare custom ``extensions`` (e.g. legacy x-metrics): STIX 2.1 requires
    # a matching extension-definition, which the DOA output does not carry, so an
    # unqualified extensions block is non-compliant and OpenCTI-unsafe.
    if isinstance(obj.get('extensions'), dict):
        obj = dict(obj)
        obj.pop('extensions', None)

    if obj_type == 'attack-pattern':
        refs = obj.get('external_references')
        if isinstance(refs, list) and any(
            isinstance(r, dict) and str(r.get('source_name') or '').lower() == 'mitre-attack' and not r.get('url')
            for r in refs
        ):
            obj = dict(obj)
            obj['external_references'] = _enrich_external_references_with_mitre_url(refs)

    elif obj_type == 'course-of-action':
        desc = obj.get('description')
        if isinstance(desc, str) and len(desc) > 1000:
            # Sentence-boundary trim: prefer a clean sentence break under the cap;
            # don't append an ellipsis (downstream RM was treating ' [\u2026]' as a
            # data-quality flag).
            head = desc[:1000]
            cut = head.rfind('. ')
            if cut >= 600:
                trunc = head[: cut + 1]
            else:
                trunc = head
            obj = dict(obj)
            obj['description'] = trunc.rstrip()

    if obj_type == 'vulnerability':
        cpes = obj.get('x_doa_cpes')
        if isinstance(cpes, list):
            # Deduplicate by URI before capping
            seen_uris: set = set()
            unique: list = []
            for c in cpes:
                uri = c.get('uri', '') if isinstance(c, dict) else ''
                if uri and uri not in seen_uris:
                    seen_uris.add(uri)
                    unique.append(c)
                elif not uri:
                    unique.append(c)
            if len(unique) != len(cpes) or len(unique) > MAX_VULNERABILITY_CPES:
                obj = dict(obj)
                obj['x_doa_cpes'] = unique[:MAX_VULNERABILITY_CPES]

    elif obj_type == 'observed-data':
        siem = obj.get('x_doa_siem')
        if isinstance(siem, dict) and 'sample' in siem:
            obj = dict(obj)
            obj['x_doa_siem'] = {k: v for k, v in siem.items() if k != 'sample'}

    elif obj_type == 'relationship':
        desc = obj.get('description')
        if isinstance(desc, str) and desc:
            obj = dict(obj)
            obj.pop('description', None)

    return obj


def _normalize_object_name(obj: Dict[str, Any], *, keep_source_file_names: bool = False) -> Dict[str, Any]:
    """
    Normalize naming conventions across STIX objects.
    
    Standardizes:
    - File names: "File SHA256: <hash>"
    - Domain names: "Domain: <value>"
    - Malware names: "Malware: <family>"
    
    Args:
        obj: STIX object (dict)
        keep_source_file_names: final build only. A file SCO keeps the name
            its source gave it, or none: STIX ``file.name`` is the file's name
            on disk, and "File SHA256: <prefix>..." is a label DOA made up,
            not something any source reported.
        
    Returns:
        Object with normalized name
    """
    obj_type = obj.get('type')
    
    # Make a copy to avoid modifying original during iteration
    normalized = dict(obj)
    
    if obj_type == 'file' and not keep_source_file_names:
        hashes = normalized.get('hashes', {})
        sha256 = hashes.get('SHA-256')
        if sha256:
            normalized['name'] = f"File SHA256: {sha256[:32]}..." if len(sha256) > 32 else f"File SHA256: {sha256}"
    
    elif obj_type == 'domain-name':
        value = normalized.get('value')
        if value:
            normalized['name'] = f"Domain: {value}"
    
    elif obj_type == 'malware':
        name_val = normalized.get('name')
        if name_val and not name_val.startswith('Malware: '):
            normalized['name'] = f"Malware: {name_val}"
    
    elif obj_type == 'vulnerability':
        name_val = normalized.get('name')
        if name_val and not name_val.startswith('CVE: '):
            # Ensure proper CVE format
            if not name_val.startswith('CVE-'):
                normalized['name'] = f"CVE: {name_val}"

    return normalized

def _normalize_timestamp_string(value: Any) -> Any:
    """Normalize timestamp strings to a format accepted by `stix2`.

    The upstream data sometimes uses explicit UTC offsets (e.g. `+00:00`).
    Some `stix2` versions are stricter and prefer the canonical `Z` suffix.
    """
    if not isinstance(value, str):
        return value

    if value.endswith('+00:00') or value.endswith('-00:00'):
        return value[:-6] + 'Z'

    return value

def _normalize_stix_timestamps(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize common STIX timestamp fields in a STIX object dict."""
    normalized = dict(obj)

    for key in (
        'created',
        'modified',
        'first_observed',
        'last_observed',
        'valid_from',
        'valid_until',
        'published',
    ):
        if key in normalized:
            normalized[key] = _normalize_timestamp_string(normalized.get(key))

    return normalized

def _deduplicate_objects(
    objects: List[Dict[str, Any]],
    *,
    keep_source_file_names: bool = False,
    protected_ids: Optional[Set[str]] = None,
    split_techniques: bool = False,
    merged_ids_out: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """
    Deduplicate and clean STIX objects using multi-stage filtering.
    
    Stage 1: Filter (remove revoked, GNN reports, etc.)
    Stage 2: Deduplicate (merge objects with same canonical ID)
    Stage 3: One-per-observable (enforce one indicator per observable)
    Stage 4: Clean metadata (strip x_opencti_*, normalize names)
    
    Args:
        objects: List of STIX objects (dicts or STIX2 objects)
        keep_source_file_names: final build only, see _normalize_object_name.
        protected_ids: revoked indicators the GNN reply references; kept.
        split_techniques: final build only. MITRE reuses a name across
            techniques (T1087.001 and T1136.001 are both "Local Account"), so a
            same-name attack-pattern group that carries more than one technique
            id is merged per technique id, not into one object.
        merged_ids_out: final build only. Receives {merged-away id: kept id}
            for every same-name attack-pattern / course-of-action merge, so the
            caller can point the merged-away copy's relationships at the object
            that was kept.
                
    Returns:
        Deduplicated, cleaned list of objects
    """
    # Stage 1: Filter objects
    logger.info(f"Stage 1: Filtering {len(objects)} objects...")
    filtered = []
    filtered_count = 0
    _filtered_detail: List[str] = []

    for obj in objects:
        obj_type = obj.get('type') if hasattr(obj, 'get') else getattr(obj, 'type', 'unknown')
        obj_id = obj.get('id') if hasattr(obj, 'get') else getattr(obj, 'id', 'unknown')
        
        _reason = _filter_reason(obj, protected_ids)
        if _reason is not None:
            filtered_count += 1
            logger.debug(f"Filtered object: type={obj_type}, id={obj_id}")
            _filtered_detail.append(f"{obj_type}:{obj_id} [{_reason}]")
        else:
            filtered.append(obj)

    if filtered_count > 0:
        logger.info(f"Stage 1: Filtered {filtered_count} objects (revoked, GNN reports, etc.)")
        # Name what was dropped. Every branch of _filter_reason logs at
        # DEBUG and deployments run at INFO, so without this line an object
        # disappearing between the pre-GNN and final bundle is unattributable
        # and costs a full redeploy cycle to diagnose.
        logger.info(
            "Stage 1 filtered objects: %s",
            ", ".join(_filtered_detail[:_FILTER_DETAIL_LOG_LIMIT])
            + (f" (+{len(_filtered_detail) - _FILTER_DETAIL_LOG_LIMIT} more)"
               if len(_filtered_detail) > _FILTER_DETAIL_LOG_LIMIT else ""),
        )
    
    # Stage 2: Deduplicate by canonical ID
    logger.info(f"Stage 2: Deduplicating {len(filtered)} objects...")
    canonical_id_map = {}
    
    for obj in filtered:
        obj_type = obj.get('type') if hasattr(obj, 'get') else getattr(obj, 'type', 'unknown')
        opencti_id = obj.get('x_opencti_id') if hasattr(obj, 'get') else getattr(obj, 'x_opencti_id', None)
        obj_id = obj.get('id') if hasattr(obj, 'get') else getattr(obj, 'id', None)
        obj_name = str((obj.get('name') if hasattr(obj, 'get') else getattr(obj, 'name', '')) or '').strip()
        
        # Determine canonical ID for deduplication
        canonical_id = None
        
        if opencti_id:
            canonical_id = opencti_id
        elif obj_type == 'vulnerability' and obj_name:
            canonical_id = f"vulnerability:{obj_name.upper()}"
        elif obj_type in ('attack-pattern', 'course-of-action') and obj_name:
            # Merge same-named APs / CoAs originating from different sources
            # (e.g. GNN fallback "Update Software" + OpenCTI report "Update Software").
            # Provenance from each source is preserved by _merge_objects.
            canonical_id = f"{obj_type}:{obj_name.lower()}"
        elif obj_type == 'observed-data':
            signature = _observed_data_signature(obj)
            if signature:
                canonical_id = f"observed:{signature}"
        elif obj_id and '--' in obj_id:
            # Extract UUID from STIX ID
            canonical_id = obj_id.split('--', 1)[1]
        
        if canonical_id:
            if canonical_id not in canonical_id_map:
                canonical_id_map[canonical_id] = []
            canonical_id_map[canonical_id].append(obj)
        else:
            # No way to deduplicate, use unique key
            unique_key = f"_unique_{id(obj)}"
            canonical_id_map[unique_key] = [obj]
    
    if split_techniques:
        # Final build: a same-name attack-pattern group with more than one
        # technique id is merged per technique id; a copy without one stays on
        # its own. Group order is kept.
        _split_map: Dict[str, List[Any]] = {}
        for _key, _objs in canonical_id_map.items():
            if len(_objs) > 1 and str(_key).startswith('attack-pattern:'):
                _tids = [_extract_attack_pattern_technique_id(_to_stix_dict(o)) for o in _objs]
                if len(set(_tids) - {''}) > 1:
                    for o, _tid in zip(_objs, _tids):
                        _split_map.setdefault(f"{_key}:{_tid}" if _tid else f"_unique_{id(o)}", []).append(o)
                    continue
            _split_map[_key] = _objs
        canonical_id_map = _split_map

    # Choose best version of each canonical ID
    deduplicated = []
    duplicate_count = 0
    
    for canonical_id, objs in canonical_id_map.items():
        if len(objs) > 1:
            duplicate_count += len(objs) - 1
            merged_obj = _merge_objects(objs)
            obj_type = merged_obj.get('type') if hasattr(merged_obj, 'get') else getattr(merged_obj, 'type', 'unknown')
            obj_id = merged_obj.get('id') if hasattr(merged_obj, 'get') else getattr(merged_obj, 'id', 'unknown')
            logger.info(f"Deduplicated {len(objs)} objects → merged into: type={obj_type}, id={obj_id}")
            if merged_ids_out is not None and str(canonical_id).startswith(('attack-pattern:', 'course-of-action:')):
                # Final build: a technique or mitigation merged away by name has
                # no object of its own any more; record where its relationships
                # must point.
                for o in objs:
                    _oid = o.get('id') if hasattr(o, 'get') else getattr(o, 'id', None)
                    if _oid and str(_oid) != str(obj_id):
                        merged_ids_out[str(_oid)] = str(obj_id)
            deduplicated.append(merged_obj)
        else:
            deduplicated.append(objs[0])
    
    if duplicate_count > 0:
        logger.info(f"Stage 2: Removed {duplicate_count} duplicate object(s)")
    
    # Stage 3: Enforce one indicator per observable (deterministic)
    logger.info(f"Stage 3: Enforcing one indicator per observable...")
    seen_observables = {}  # Maps observable → indicator
    cleaned = []
    duplicate_indicators = 0
    
    for obj in deduplicated:
        obj_type = obj.get('type') if hasattr(obj, 'get') else getattr(obj, 'type', 'unknown')
        
        if obj_type == 'indicator':
            # Extract canonical observable from indicator pattern
            pattern = obj.get('pattern') if hasattr(obj, 'get') else getattr(obj, 'pattern', '')
            canonical_obs = pattern  # Use pattern as canonical key
            
            if canonical_obs in seen_observables:
                # Duplicate indicator for same observable
                duplicate_indicators += 1
                logger.debug(f"Skipping duplicate indicator: {obj_type}")
            else:
                seen_observables[canonical_obs] = obj
                cleaned.append(obj)
        else:
            cleaned.append(obj)
    
    if duplicate_indicators > 0:
        logger.info(f"Stage 3: Removed {duplicate_indicators} duplicate indicator(s)")
    
    # Stage 4: Clean metadata and normalize
    logger.info(f"Stage 4: Cleaning metadata and normalizing...")
    final = []
    
    for obj in cleaned:
        obj_dict = _to_stix_dict(obj)
        
        # Strip OpenCTI metadata
        obj_dict = _strip_opencti_metadata(obj_dict)

        # Strip custom properties (x_*) to keep strict STIX validators happy
        obj_dict = _strip_custom_properties(obj_dict)
        
        # Normalize names
        obj_dict = _normalize_object_name(obj_dict, keep_source_file_names=keep_source_file_names)

        # Normalize timestamp strings to keep Bundle() validation happy
        obj_dict = _normalize_stix_timestamps(obj_dict)

        # STIX 2.1: SCOs must NOT carry spec_version (only SDOs/SROs do)
        if obj_dict.get('type') in STIX_SCO_TYPES:
            obj_dict.pop('spec_version', None)
        
        final.append(obj_dict)
    
    logger.info(f"Stage 4: Cleaned and normalized {len(final)} objects")
    logger.info(f"Deduplication complete: {len(objects)} → {len(final)} objects")
    
    return final

def _score_object_completeness(obj: Dict[str, Any]) -> int:
    """
    Score an object's completeness to choose best version when deduplicating.
    Higher score = more complete object.
    """
    score = 0
    
    # Handle both dict and STIX objects
    if hasattr(obj, 'get'):
        # Dict access
        # Prefer objects with longer pattern (more detection logic)
        pattern = obj.get('pattern', '')
        if pattern:
            score += len(pattern) // 10  # +1 per 10 chars
        
        # Prefer objects with description
        if obj.get('description'):
            score += 5
        
        # Prefer objects with more labels
        labels = obj.get('labels', [])
        if labels:
            score += len(labels)
        
        # Prefer objects with confidence score
        if obj.get('confidence'):
            score += 10
        
        # Prefer objects with x_opencti_score
        if obj.get('x_opencti_score'):
            score += 10
        
        # Count total fields
        score += len(obj.keys())
    else:
        # STIX object access
        if hasattr(obj, 'pattern'):
            score += len(obj.pattern) // 10
        if hasattr(obj, 'description') and obj.description:
            score += 5
        if hasattr(obj, 'labels') and obj.labels:
            score += len(obj.labels)
        if hasattr(obj, 'confidence'):
            score += 10
    
    return score


def _observed_data_signature(obj: Dict[str, Any]) -> Optional[str]:
    obj_dict = _to_stix_dict(obj)
    if obj_dict.get('type') != 'observed-data':
        return None

    sco_objects = obj_dict.get('objects')
    if isinstance(sco_objects, dict) and sco_objects:
        normalized_entries = []
        for sco in sco_objects.values():
            if not isinstance(sco, dict):
                continue
            normalized = {
                key: value
                for key, value in sco.items()
                if key not in {'id', 'spec_version'} and not str(key).startswith('x_')
            }
            normalized_entries.append(normalized)

        if normalized_entries:
            normalized_entries.sort(key=lambda entry: json.dumps(entry, sort_keys=True))
            return hashlib.sha256(json.dumps(normalized_entries, sort_keys=True).encode('utf-8')).hexdigest()

    # STIX 2.1 object_refs style: derive signature from IOC metadata
    object_refs = obj_dict.get('object_refs')
    if isinstance(object_refs, list) and object_refs:
        siem_meta = obj_dict.get('x_doa_siem') or {}
        ioc_type = siem_meta.get('ioc_type', '')
        ioc_value = siem_meta.get('ioc_value', '')
        if ioc_type and ioc_value:
            normalized_entries = [{'type': _ioc_type_to_sco(ioc_type), 'value': ioc_value}]
            return hashlib.sha256(json.dumps(normalized_entries, sort_keys=True).encode('utf-8')).hexdigest()
        # Fallback: use sorted object_refs as signature
        sorted_refs = sorted(str(r) for r in object_refs)
        return hashlib.sha256(json.dumps(sorted_refs).encode('utf-8')).hexdigest()

    return None


def _ioc_type_to_sco(ioc_type: str) -> str:
    """Map SIEM IOC type to STIX SCO type for signature matching."""
    return {'ip': 'ipv4-addr', 'domain': 'domain-name', 'hash': 'file', 'cve': 'vulnerability'}.get(ioc_type, ioc_type)


def _merge_objects(objs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge multiple STIX object dicts representing the same entity.

    We keep a single object ID but merge key fields where safe:
    - Union of `labels`, `object_marking_refs`, `external_references`
    - Prefer non-empty values
    - For `revoked`: set to False if any source says False
    """
    if not objs:
        return {}

    # Convert any STIX objects to dicts.
    dicts: List[Dict[str, Any]] = []
    for o in objs:
        dicts.append(_to_stix_dict(o))

    base = max(dicts, key=_score_object_completeness)
    merged = dict(base)

    # revoked: prefer False if any object is explicitly not revoked
    revoked_values = [d.get('revoked') for d in dicts if 'revoked' in d]
    if revoked_values:
        merged['revoked'] = all(bool(v) for v in revoked_values)

    def _merge_list_field(field: str) -> None:
        values: List[Any] = []
        for d in dicts:
            v = d.get(field)
            if isinstance(v, list):
                values.extend(v)
        if values:
            # Preserve order while de-duping; dict items (e.g. kill_chain_phases)
            # are serialized to a canonical JSON string as the hashable key.
            seen_keys: set = set()
            deduped: List[Any] = []
            for item in values:
                key = json.dumps(item, sort_keys=True) if isinstance(item, dict) else item
                if key not in seen_keys:
                    seen_keys.add(key)
                    deduped.append(item)
            merged[field] = deduped

    _merge_list_field('labels')
    _merge_list_field('object_marking_refs')
    _merge_list_field('kill_chain_phases')

    # external_references: de-dupe by (source_name,url,external_id)
    ext_refs: List[Dict[str, Any]] = []
    seen_ext: Set[Tuple[str, str, str]] = set()
    for d in dicts:
        refs = d.get('external_references')
        if not isinstance(refs, list):
            continue
        for r in refs:
            if not isinstance(r, dict):
                continue
            key = (str(r.get('source_name') or ''), str(r.get('url') or ''), str(r.get('external_id') or ''))
            if key in seen_ext:
                continue
            seen_ext.add(key)
            ext_refs.append(r)
    if ext_refs:
        merged['external_references'] = ext_refs

    # Merge scalar fields by preferring non-empty values.
    for d in dicts:
        for k, v in d.items():
            if k in ('id', 'type', 'spec_version'):
                continue
            if k not in merged or merged.get(k) in (None, '', [], {}):
                merged[k] = v

    # If patterns differ, prefer the longest non-empty pattern.
    if merged.get('type') == 'indicator':
        patterns = [d.get('pattern') for d in dicts if d.get('pattern')]
        if patterns:
            merged['pattern'] = max(patterns, key=len)

    if merged.get('type') == 'observed-data':
        first_values = [d.get('first_observed') for d in dicts if d.get('first_observed')]
        last_values = [d.get('last_observed') for d in dicts if d.get('last_observed')]
        observation_counts = [d.get('number_observed') for d in dicts if isinstance(d.get('number_observed'), int)]
        object_maps = [d.get('objects') for d in dicts if isinstance(d.get('objects'), dict) and d.get('objects')]
        object_ref_lists = [d.get('object_refs') for d in dicts if isinstance(d.get('object_refs'), list) and d.get('object_refs')]

        if first_values:
            merged['first_observed'] = min(first_values)
        if last_values:
            merged['last_observed'] = max(last_values)
        if observation_counts:
            merged['number_observed'] = max(observation_counts)

        # object_refs (STIX 2.1) and objects (STIX 2.0) are mutually exclusive.
        # Prefer object_refs when available.
        if object_ref_lists:
            all_refs = []
            for refs in object_ref_lists:
                all_refs.extend(refs)
            merged['object_refs'] = list(dict.fromkeys(all_refs))
            merged.pop('objects', None)
        elif object_maps:
            merged['objects'] = max(object_maps, key=lambda item: len(item.keys()))
            merged.pop('object_refs', None)

    return merged


def _build_opencti_id_map(opencti_bundle: Dict[str, Any]) -> Dict[str, str]:
    """Build mapping from OpenCTI internal IDs to exported STIX IDs.

    OpenCTI exports objects with a STIX `id` but also includes `x_opencti_id`.
    Some downstream bundles incorrectly use `indicator--{x_opencti_id}` as the STIX id.
    """
    id_map: Dict[str, str] = {}
    if not opencti_bundle or 'objects' not in opencti_bundle:
        return id_map

    for obj in opencti_bundle.get('objects', []):
        if not isinstance(obj, dict):
            continue
        stix_id = obj.get('id')
        obj_type = obj.get('type')
        opencti_id = obj.get('x_opencti_id')
        if not stix_id or not opencti_id:
            continue

        # raw UUID mapping
        id_map[str(opencti_id)] = str(stix_id)
        # typed mapping (common mismatch: indicator--{x_opencti_id})
        if obj_type:
            id_map[f"{obj_type}--{opencti_id}"] = str(stix_id)

    return id_map


def _rewrite_refs_in_object(obj: Dict[str, Any], id_map: Dict[str, str]) -> Dict[str, Any]:
    """Rewrite reference fields in a STIX object using id_map."""
    rewritten = dict(obj)

    def _rewrite_value(v: Any) -> Any:
        if isinstance(v, str):
            if v in id_map:
                return id_map[v]
            # If we have a raw UUID mapping and v is typed, also try UUID suffix.
            if '--' in v:
                suffix = v.split('--', 1)[1]
                if suffix in id_map:
                    return id_map[suffix]
            return v
        if isinstance(v, list):
            return [_rewrite_value(x) for x in v]
        return v

    # Rewrite the object id itself
    if 'id' in rewritten:
        rewritten['id'] = _rewrite_value(rewritten['id'])

    # Common reference fields
    for field in (
        'created_by_ref',
        'source_ref',
        'target_ref',
        'sighting_of_ref',
        'where_sighted_refs',
        'object_refs',
    ):
        if field in rewritten:
            rewritten[field] = _rewrite_value(rewritten[field])

    return rewritten


def _normalize_gnn_bundle_ids(opencti_bundle: Dict[str, Any], gnn_bundle: Dict[str, Any]) -> Tuple[Dict[str, Any], Set[str]]:
    """Normalize IDs inside the predicted/GNN bundle to match OpenCTI-exported STIX IDs.

    Returns (normalized_gnn_bundle, protected_ids).
    protected_ids contains any IDs referenced by the predicted bundle after normalization.
    """
    if not gnn_bundle or 'objects' not in gnn_bundle:
        return gnn_bundle or {}, set()

    id_map = _build_opencti_id_map(opencti_bundle or {})
    # Reverse map: STIX id -> OpenCTI internal UUID
    reverse_opencti: Dict[str, str] = {}
    if opencti_bundle and isinstance(opencti_bundle, dict):
        for o in opencti_bundle.get('objects', []) or []:
            if not isinstance(o, dict):
                continue
            stix_id = o.get('id')
            opencti_id = o.get('x_opencti_id')
            if stix_id and opencti_id:
                reverse_opencti[str(stix_id)] = str(opencti_id)
    protected: Set[str] = set()

    normalized_objects: List[Dict[str, Any]] = []
    for obj in gnn_bundle.get('objects', []):
        if not isinstance(obj, dict):
            continue
        rewritten = _rewrite_refs_in_object(obj, id_map)
        # Preserve OpenCTI internal ID when we can infer it after normalization.
        # This enables Stage-2 dedup (which prefers x_opencti_id) to merge objects across sources.
        if 'x_opencti_id' not in rewritten:
            rid = rewritten.get('id')
            if isinstance(rid, str) and rid in reverse_opencti:
                rewritten['x_opencti_id'] = reverse_opencti[rid]
        normalized_objects.append(rewritten)

        # Collect protected ids and refs
        for k in ('id', 'source_ref', 'target_ref'):
            v = rewritten.get(k)
            if isinstance(v, str):
                protected.add(v)
        obj_refs = rewritten.get('object_refs')
        if isinstance(obj_refs, list):
            for r in obj_refs:
                if isinstance(r, str):
                    protected.add(r)

    normalized = dict(gnn_bundle)
    normalized['objects'] = normalized_objects
    return normalized, protected


def _build_author_identity(author_identity: Optional[Dict[str, Any]], timestamp: str) -> Dict[str, Any]:
    configured = author_identity if isinstance(author_identity, dict) else {}
    identity_name = str(configured.get('name') or 'DOA').strip() or 'DOA'
    identity_id = str(configured.get('id') or _generate_deterministic_uuid(NAMESPACE_IDENTITY, identity_name.lower(), 'identity'))
    identity_class = str(configured.get('identity_class') or 'organization')

    return {
        'type': 'identity',
        'spec_version': '2.1',
        'id': identity_id,
        'identity_class': identity_class,
        'name': identity_name,
        'description': str(configured.get('description') or 'Distributed Orchestration and Automation'),
        'created': _normalize_stix_time_value(configured.get('created'), timestamp),
        'modified': _normalize_stix_time_value(configured.get('modified'), timestamp),
    }


def _iter_source_reports(*bundles: Dict[str, Any]) -> List[Dict[str, Any]]:
    reports: List[Dict[str, Any]] = []
    for bundle in bundles:
        if not isinstance(bundle, dict):
            continue
        for obj in bundle.get('objects', []) or []:
            if isinstance(obj, dict) and obj.get('type') == 'report':
                reports.append(obj)
    return reports


def _dedupe_preserve_order(values: List[str]) -> List[str]:
    return list(dict.fromkeys([value for value in values if isinstance(value, str) and value]))


def _extract_alert_focus_ips(alert: Dict[str, Any]) -> List[str]:
    raw_values: List[str] = []
    # Scalar trigger fields + alert-supplied list fields (`ips`, `additional_ips`)
    # let secondary IPs (e.g. the `dst` of a TDC netflow anomaly) be honoured as
    # trigger IPs so their ipv4-addr SCO survives the alert-relevance filter and
    # downstream SCOs (network-traffic.dst_ref) do not end up as dangling refs.
    for field in ('trigger_ip', 'asset_ip', 'ip', 'dst_ip', 'src_ip',
                  'ips', 'additional_ips', 'related_ips'):
        value = alert.get(field)
        if isinstance(value, str) and value.strip():
            raw_values.append(value.strip())
        elif isinstance(value, list):
            raw_values.extend(str(item).strip() for item in value if str(item).strip())

    normalized: List[str] = []
    for value in raw_values:
        try:
            normalized.append(str(ipaddress.ip_address(value)))
        except ValueError:
            continue
    return _dedupe_preserve_order(normalized)


def _extract_alert_focus_cves(alert: Dict[str, Any]) -> List[str]:
    raw_values: List[str] = []
    for field in ('trigger_cve', 'cve', 'cve_id', 'vulnerability_id'):
        value = alert.get(field)
        if isinstance(value, str) and value.strip():
            raw_values.append(value.strip())
    cves = alert.get('cves')
    if isinstance(cves, list):
        raw_values.extend(str(item).strip() for item in cves if str(item).strip())

    # CVEs surfaced by sigma/static enrichment are alert-derived and should
    # be honoured as trigger CVEs (used by tests and by the SIEM ingress
    # path that merges Sigma rule references into ``static_stix_enrichment``).
    merged = ((alert.get('static_stix_enrichment') or {}).get('merged') or {}) if isinstance(alert, dict) else {}
    if isinstance(merged, dict):
        merged_cves = merged.get('cves')
        if isinstance(merged_cves, list):
            raw_values.extend(str(item).strip() for item in merged_cves if str(item).strip())

    normalized: List[str] = []
    for value in raw_values:
        candidate = value.upper()
        if re.fullmatch(r'CVE-\d{4}-\d{4,}', candidate):
            normalized.append(candidate)
    return _dedupe_preserve_order(normalized)


def _extract_alert_focus_hashes(alert: Dict[str, Any]) -> List[str]:
    raw_values: List[str] = []
    for field in ('sha256', 'sha1', 'md5', 'hash', 'file_hash'):
        value = alert.get(field)
        if isinstance(value, str) and value.strip():
            raw_values.append(value.strip())

    file_hashes = alert.get('file_hashes')
    if isinstance(file_hashes, dict):
        for field in ('sha256', 'sha1', 'md5'):
            value = file_hashes.get(field)
            if isinstance(value, list):
                raw_values.extend(str(item).strip() for item in value if str(item).strip())
            elif isinstance(value, str) and value.strip():
                raw_values.append(value.strip())

    merged = ((alert.get('static_stix_enrichment') or {}).get('merged') or {}) if isinstance(alert, dict) else {}
    if isinstance(merged, dict):
        raw_values.extend(str(item).strip() for item in merged.get('hashes', []) if str(item).strip())

    normalized: List[str] = []
    for value in raw_values:
        candidate = value.lower()
        if re.fullmatch(r'[a-f0-9]{64}', candidate) or re.fullmatch(r'[a-f0-9]{40}', candidate) or re.fullmatch(r'[a-f0-9]{32}', candidate):
            normalized.append(candidate)
    return _dedupe_preserve_order(normalized)


def _find_top_level_ip_id(objects: List[Dict[str, Any]], ip_value: str) -> Optional[str]:
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get('type') == 'ipv4-addr' and obj.get('value') == ip_value and isinstance(obj.get('id'), str):
            return obj['id']
    return None


def _find_vulnerability_id(objects: List[Dict[str, Any]], cve_value: str) -> Optional[str]:
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get('type') == 'vulnerability' and str(obj.get('name') or '').upper() == cve_value and isinstance(obj.get('id'), str):
            return obj['id']
    return None


def _find_file_id_by_hash(objects: List[Dict[str, Any]], hash_value: str) -> Optional[str]:
    for obj in objects:
        if not isinstance(obj, dict) or obj.get('type') != 'file' or not isinstance(obj.get('id'), str):
            continue
        hashes = obj.get('hashes') if isinstance(obj.get('hashes'), dict) else {}
        for existing_hash in hashes.values():
            if isinstance(existing_hash, str) and existing_hash.lower() == hash_value.lower():
                return obj['id']
    return None


def _build_file_object_from_hash(hash_value: str) -> Dict[str, Any]:
    normalized = hash_value.lower()
    hashes: Dict[str, str]
    if len(normalized) == 64:
        hashes = {'SHA-256': normalized}
    elif len(normalized) == 40:
        hashes = {'SHA-1': normalized}
    else:
        hashes = {'MD5': normalized}
    file_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, normalized, 'file')
    return {
        'type': 'file',
        'id': file_id,
        'hashes': hashes,
        'name': f"File {next(iter(hashes.keys()))}: {normalized[:32]}..." if len(normalized) > 32 else f"File {next(iter(hashes.keys()))}: {normalized}",
    }


def _find_observed_data_ids_for_ip(objects: List[Dict[str, Any]], ip_value: str) -> List[str]:
    """Return IDs of observed-data objects that reference *ip_value*.

    Supports both STIX 2.0 (embedded ``objects`` dict) and STIX 2.1
    (``object_refs`` list of IDs) observed-data representations.
    """
    observed_ids: List[str] = []
    # Build id->object map for resolving STIX 2.1 object_refs.
    obj_by_id: Dict[str, Dict[str, Any]] = {
        o['id']: o for o in objects if isinstance(o, dict) and isinstance(o.get('id'), str)
    }
    for obj in objects:
        if not isinstance(obj, dict) or obj.get('type') != 'observed-data' or not isinstance(obj.get('id'), str):
            continue
        # STIX 2.0 style: embedded objects dict
        embedded_objects = obj.get('objects')
        if isinstance(embedded_objects, dict):
            if any(
                isinstance(sco, dict)
                and sco.get('type') == 'ipv4-addr'
                and sco.get('value') == ip_value
                for sco in embedded_objects.values()
            ):
                observed_ids.append(obj['id'])
                continue
        # STIX 2.1 style: object_refs list of IDs
        object_refs = obj.get('object_refs')
        if isinstance(object_refs, list):
            for ref_id in object_refs:
                if not isinstance(ref_id, str):
                    continue
                ref_obj = obj_by_id.get(ref_id)
                if (
                    isinstance(ref_obj, dict)
                    and ref_obj.get('type') == 'ipv4-addr'
                    and ref_obj.get('value') == ip_value
                ):
                    observed_ids.append(obj['id'])
                    break
    return observed_ids


def _build_alert_context_objects(
    alert: Dict[str, Any],
    existing_objects: List[Dict[str, Any]],
    created_by_ref: str,
    timestamp: str,
    cve_ip_related_to: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Set[str]]:
    """``cve_ip_related_to`` (DOA_CVE_IP_RELATED_TO): a CVE whose IP has no observed-data is
    linked to it as related-to, not 'targets'."""
    trigger_ips = _extract_alert_focus_ips(alert)
    trigger_cves = _extract_alert_focus_cves(alert)
    trigger_hashes = _extract_alert_focus_hashes(alert)
    if not trigger_ips and not trigger_cves and not trigger_hashes:
        return [], [], set()

    synthesized_objects: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    preferred_ids: Set[str] = set()

    ip_ids: Dict[str, str] = {}
    for ip_value in trigger_ips:
        existing_id = _find_top_level_ip_id(existing_objects + synthesized_objects, ip_value)
        if existing_id:
            ip_ids[ip_value] = existing_id
            preferred_ids.add(existing_id)
            continue

        ip_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, ip_value, 'ipv4-addr')
        synthesized_objects.append(
            {
                'type': 'ipv4-addr',
                'id': ip_id,
                'value': ip_value,
            }
        )
        ip_ids[ip_value] = ip_id
        preferred_ids.add(ip_id)

    vulnerability_ids: Dict[str, str] = {}
    for cve_value in trigger_cves:
        existing_id = _find_vulnerability_id(existing_objects + synthesized_objects, cve_value)
        if existing_id:
            vulnerability_ids[cve_value] = existing_id
            preferred_ids.add(existing_id)
            continue

        vulnerability_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, cve_value, 'vulnerability')
        synthesized_objects.append(
            {
                'type': 'vulnerability',
                'spec_version': '2.1',
                'id': vulnerability_id,
                'created': timestamp,
                'modified': timestamp,
                'created_by_ref': created_by_ref,
                'name': cve_value,
            }
        )
        vulnerability_ids[cve_value] = vulnerability_id
        preferred_ids.add(vulnerability_id)

    for hash_value in trigger_hashes:
        existing_id = _find_file_id_by_hash(existing_objects + synthesized_objects, hash_value)
        if existing_id:
            preferred_ids.add(existing_id)
            continue

        synthesized_file = _build_file_object_from_hash(hash_value)
        synthesized_objects.append(synthesized_file)
        preferred_ids.add(synthesized_file['id'])

    # IP is already referenced in observed-data.object_refs — no explicit
    # observed-data → ipv4-addr SRO needed; the SCO membership is enough.

    for cve_value, vulnerability_id in vulnerability_ids.items():
        # Use observed-data as the hub: observed-data --indicates--> vulnerability.
        # This keeps the IP accessible via observed-data.object_refs and lets
        # consumers iterate observed-data objects to reach both the network
        # observables and the vulnerabilities through a single hub object.
        # Fall back to direct vulnerability→ipv4-addr only when no observed-data
        # exists for this IP (rare; currently neither UC fires this path).
        for ip_value, ip_id in ip_ids.items():
            observed_ids_for_ip = [
                oid for oid in (
                    _find_observed_data_ids_for_ip(existing_objects + synthesized_objects, ip_value)
                )
            ]
            if observed_ids_for_ip:
                for observed_id in observed_ids_for_ip:
                    relationships.append(
                        _make_relationship(
                            observed_id,
                            vulnerability_id,
                            'related-to',
                            f'{observed_id}:{vulnerability_id}:related-to:alert-focus',
                            timestamp,
                            description=(
                                f'Network observation on {ip_value} is related to vulnerability '
                                f'{cve_value} present on the observed asset.'
                            ),
                            created_by_ref=created_by_ref,
                        )
                    )
            elif cve_ip_related_to:
                relationships.append(
                    _make_relationship(
                        vulnerability_id,
                        ip_id,
                        'related-to',
                        f'{vulnerability_id}:{ip_id}:related-to:alert-focus',
                        timestamp,
                        description=(
                            f'Vulnerability {cve_value} is related to the asset at {ip_value} '
                            f'per alert context.'
                        ),
                        created_by_ref=created_by_ref,
                    )
                )
            else:
                # No observed-data for this IP yet; preserve direct vulnerability→ipv4-addr
                # link as a fallback so the vulnerability is not orphaned.
                relationships.append(
                    _make_relationship(
                        vulnerability_id,
                        ip_id,
                        'targets',
                        f'{vulnerability_id}:{ip_id}:targets:alert-focus',
                        timestamp,
                        description=(
                            f'Vulnerability {cve_value} targets the asset at {ip_value} '
                            f'per alert context.'
                        ),
                        created_by_ref=created_by_ref,
                    )
                )

    return synthesized_objects, relationships, preferred_ids



def _build_allowed_vulnerability_names(alert: Dict[str, Any]) -> Set[str]:
    # Strict alert-relevance: only CVEs explicitly named at the TOP LEVEL of
    # the alert payload (alert.cves / alert.trigger_cve / alert.cve / alert.cve_id /
    # alert.vulnerability_id) are admitted to the final remediation bundle.
    # We deliberately ignore ``static_stix_enrichment.merged.cves`` here because
    # that field gets pre-populated from GNN/VAT host scans and would re-admit
    # every CVE on the box.  Generic VAT host-scan findings unrelated to the
    # actual attack are excluded — they remain available in
    # ``merged_cti.vulnerability_records`` for informational consumers, but
    # do not pollute the RM/FA bundle with patch noise.
    raw_values: List[str] = []
    if isinstance(alert, dict):
        for field in ('trigger_cve', 'cve', 'cve_id', 'vulnerability_id'):
            value = alert.get(field)
            if isinstance(value, str) and value.strip():
                raw_values.append(value.strip())
        cves = alert.get('cves')
        if isinstance(cves, list):
            raw_values.extend(str(item).strip() for item in cves if str(item).strip())
    allowed: Set[str] = set()
    for value in raw_values:
        candidate = value.upper()
        if re.fullmatch(r'CVE-\d{4}-\d{4,}', candidate):
            allowed.add(candidate)
    return allowed


def _vat_only_cves(alert: Dict[str, Any]) -> Set[str]:
    """CVEs in the alert's merged enrichment that only the VAT scan reported.

    The VAT stage (app/main.py _apply_vat_enrichment) adds every CVE the scan
    found on the asset to ``static_stix_enrichment.merged.cves`` and lists them
    under ``sources['vat']``. A CVE that no other source lists and that the
    alert does not name at its top level is a host-scan finding, not an alert
    CVE.
    """
    enrichment = alert.get('static_stix_enrichment') if isinstance(alert, dict) else None
    sources = enrichment.get('sources') if isinstance(enrichment, dict) else None
    if not isinstance(sources, dict):
        return set()

    def _source_cves(source: Any) -> Set[str]:
        iocs = source.get('iocs') if isinstance(source, dict) else None
        values = iocs.get('cves') if isinstance(iocs, dict) else None
        if not isinstance(values, list):
            return set()
        return {str(value).strip().upper() for value in values if str(value).strip()}

    vat_cves = _source_cves(sources.get('vat'))
    if not vat_cves:
        return set()
    named = _build_allowed_vulnerability_names(alert)
    for source_name, source in sources.items():
        if source_name != 'vat':
            named |= _source_cves(source)
    return vat_cves - named


def _annotate_object_provenance(obj: Dict[str, Any], provenance: str, any_type: bool = False) -> Dict[str, Any]:
    """*obj* with *provenance* in x_doa_provenance and a doa-provenance reference.
    *any_type*: a type outside PROVENANCE_ANNOTATABLE_TYPES is tagged too, a cyber
    observable with x_doa_provenance only (STIX gives SCOs no external_references)."""
    obj_dict = _to_stix_dict(obj)
    annotated = dict(obj_dict)
    otype = str(annotated.get('type') or '')
    if otype not in PROVENANCE_ANNOTATABLE_TYPES and not any_type:
        return annotated

    # Top-level custom provenance field for easier downstream consumption.
    existing = annotated.get('x_doa_provenance') or []
    if isinstance(existing, str):
        existing = [existing]
    if provenance not in existing:
        existing.append(provenance)
    annotated['x_doa_provenance'] = existing
    if otype not in PROVENANCE_ANNOTATABLE_TYPES and otype in _VALIDATOR_SCO_TYPES:
        return annotated

    external_references = [
        dict(ref)
        for ref in (annotated.get('external_references') or [])
        if isinstance(ref, dict)
    ]

    exists = any(
        ref.get('source_name') == 'doa-provenance' and ref.get('external_id') == provenance
        for ref in external_references
    )
    if not exists:
        external_references.append(
            {
                'source_name': 'doa-provenance',
                'external_id': provenance,
                'description': f'Source provenance: {provenance}.',
            }
        )
    annotated['external_references'] = external_references
    return annotated


def _annotate_objects_provenance(objects: List[Dict[str, Any]], provenance: str) -> List[Dict[str, Any]]:
    return [_annotate_object_provenance(obj, provenance) for obj in objects if isinstance(obj, dict)]


def _relabel_object_provenance(obj: Dict[str, Any], old: str, new: str) -> Dict[str, Any]:
    """Return a copy of *obj* whose provenance *old* reads *new*, in both
    x_doa_provenance and the ``doa-provenance`` external references.

    Builds new lists rather than editing the object's own: those lists can be
    shared with the workflow state (see _annotate_object_provenance), so an
    in-place edit would leak into the next build. Returns *obj* itself when it
    does not carry *old*."""
    if not isinstance(obj, dict):
        return obj
    prov = obj.get('x_doa_provenance') or []
    if isinstance(prov, str):
        prov = [prov]
    refs = [ref for ref in (obj.get('external_references') or []) if isinstance(ref, dict)]
    ref_has_old = any(
        ref.get('source_name') == 'doa-provenance' and ref.get('external_id') == old
        for ref in refs
    )
    if old not in prov and not ref_has_old:
        return obj
    new_prov: List[str] = []
    for value in prov:
        value = new if value == old else value
        if value not in new_prov:
            new_prov.append(value)
    new_refs: List[Dict[str, Any]] = []
    seen_prov_refs: Set[str] = set()
    for ref in refs:
        if ref.get('source_name') == 'doa-provenance':
            value = str(ref.get('external_id') or '')
            if value == old:
                value = new
                ref = {
                    'source_name': 'doa-provenance',
                    'external_id': new,
                    'description': f'Source provenance: {new}.',
                }
            if value in seen_prov_refs:
                continue
            seen_prov_refs.add(value)
        new_refs.append(dict(ref))
    relabelled = dict(obj)
    if prov:
        relabelled['x_doa_provenance'] = new_prov
    if 'external_references' in obj:
        relabelled['external_references'] = new_refs
    return relabelled


def _strip_provenance_refs(refs: List[Any]) -> List[Dict[str, Any]]:
    """Drop ``doa-provenance`` external references.

    They are DOA's own stamps. On an object read back from OpenCTI they are an
    echo of an earlier DOA push, not something the source asserted."""
    return [
        ref for ref in (refs or [])
        if isinstance(ref, dict) and ref.get('source_name') != 'doa-provenance'
    ]


def _own_identity_keys(
    author_identity: Dict[str, Any],
    configured_identity: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Every handle under which DOA's own identity can appear in OpenCTI.

    The configured identity carries the OpenCTI standard id when DOA resolved
    itself by name at startup, and the built one falls back to a deterministic
    id otherwise. OpenCTI may still hold DOA under a different id from an older
    push, so the name is included as well."""
    keys: List[str] = []
    for identity in (author_identity, configured_identity):
        if not isinstance(identity, dict):
            continue
        for field in ('id', 'name'):
            value = str(identity.get(field) or '').strip()
            if value and value not in keys:
                keys.append(value)
    return keys


# Provenance of the course-of-action catalog lookups (_emit_catalog_course_of_action).
# A catalog entry is fetched BECAUSE a technique or CVE is already in the bundle,
# so it is context for that finding, not an independent source corroborating it.
_CATALOG_CONTEXT_PROVENANCE = frozenset({
    'OpenCTI MITRE Mitigation',
    'OpenCTI Vulnerability Mitigation',
})


def _alert_source_is_siem(alert: Dict[str, Any]) -> bool:
    """True when the alert came from the SIEM partner (UC3). Same source test
    the report labelling uses for 'siem-triggered'."""
    return str((alert or {}).get('source') or '').strip().lower() in ('siem', 'sigma')


def _alert_is_uc3sc3(alert: Dict[str, Any]) -> bool:
    """True for a UC3-SC3 run: the detector's report from OpenCTI, enriched by the GNN
    and published back to OpenCTI only (no doa_rm, no doa_fa)."""
    context = (alert or {}).get('context')
    return isinstance(context, dict) and context.get('use_case') == 'UC3-SC3'


def _gnn_predictions_only(gnn_bundle: Dict[str, Any], known_ids: Any = (), anchor_ids: Any = None) -> Dict[str, Any]:
    """DOA_GNN_PREDICTIONS_ONLY: *gnn_bundle* with its marked predictions (x_gnn_prediction
    edges) whose two ends the reply or *known_ids* (the input, DOA's pre-GNN objects) hold,
    the objects they join and its report and identity; unchanged when it marks none. With
    *anchor_ids* (DOA_GNN_ANCHORED_PREDICTIONS: the detector's report), a prediction must also
    start from one of them."""
    objects = [o for o in (gnn_bundle or {}).get('objects') or [] if isinstance(o, dict)]
    predictions = [o for o in objects if o.get('type') == 'relationship' and o.get('x_gnn_prediction')]
    if not predictions:
        return gnn_bundle
    held = {str(o.get('id')) for o in objects} | {str(i) for i in known_ids or ()}
    placed = [o for o in predictions if str(o.get('source_ref')) in held and str(o.get('target_ref')) in held]
    anchored = placed if anchor_ids is None else [o for o in placed if str(o.get('source_ref')) in {str(i) for i in anchor_ids}]
    keep = {str(o.get('id')) for o in anchored} | {str(o.get(k)) for o in anchored for k in ('source_ref', 'target_ref')}
    kept = [o for o in objects if str(o.get('id')) in keep or o.get('type') in ('report', 'identity')]
    logger.info("GNN reply: kept %d of %d prediction(s)%s%s and %d object(s) they join; left out %d context object(s)",
                len(anchored), len(predictions),
                " (the others name an object neither the reply nor the report holds)" if len(placed) < len(predictions) else "",
                f" ({len(placed) - len(anchored)} start from an object the detector's report does not hold)"
                if len(anchored) < len(placed) else "",
                sum(1 for o in kept if o.get('type') not in ('relationship', 'report', 'identity')), len(objects) - len(kept))
    return {**gnn_bundle, 'objects': kept}


def _marked_gnn_prediction(rel: Dict[str, Any]) -> Dict[str, Any]:
    """DOA_GNN_MARK_PREDICTIONS: a copy of a GNN prediction edge labelled 'gnn-predicted', its
    score as STIX confidence (0-100), score and rank kept as x_doa_gnn_score / x_doa_gnn_rank."""
    rel = {**rel, 'labels': list(dict.fromkeys(list(rel.get('labels') or []) + ['gnn-predicted']))}
    score = rel.get('x_gnn_score')
    if isinstance(score, (int, float)) and not isinstance(score, bool) and 0 <= score <= 1:
        rel['confidence'] = int(round(score * 100))
        rel['x_doa_gnn_score'] = round(float(score), 4)
    if isinstance(rel.get('x_gnn_rank'), int) and not isinstance(rel.get('x_gnn_rank'), bool):
        rel['x_doa_gnn_rank'] = rel['x_gnn_rank']
    return rel


def _stix_ms_time(value: Any) -> Optional[str]:
    """*value*, a timestamp with any UTC offset, in UTC to the millisecond; None when it is not one."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'


def _gnn_object_with_stix_times(obj: Dict[str, Any], build_time: str) -> Dict[str, Any]:
    """DOA_GNN_STIX_TIMESTAMPS: a copy of a GNN SDO or SRO with created and modified precise to
    the millisecond. A present one keeps its time; a missing one is the other, else *build_time*;
    modified is never before created. An observable has neither and is returned as it is."""
    if obj.get('type') in STIX_SCO_TYPES:
        return obj
    created = _stix_ms_time(obj.get('created'))
    modified = _stix_ms_time(obj.get('modified'))
    created = created or modified or _stix_ms_time(build_time) or build_time
    return {**obj, 'created': created, 'modified': max(modified or created, created)}


def _ip_value_from_name(objects: List[Any]) -> List[Any]:
    """DOA_GNN_IP_VALUE_FROM_NAME: *objects* with each ipv4-addr / ipv6-addr that has
    no value but a name holding an IP of its type given that IP as value, in a copy
    without the name (not a property of either type)."""
    out: List[Any] = []
    fixed = 0
    for obj in objects:
        if isinstance(obj, dict) and obj.get('type') in ('ipv4-addr', 'ipv6-addr') and not obj.get('value'):
            name = str(obj.get('name') or '').strip()
            try:
                version = ipaddress.ip_address(name).version
            except ValueError:
                version = 0
            if version == (4 if obj['type'] == 'ipv4-addr' else 6):
                obj = {**{k: v for k, v in obj.items() if k != 'name'}, 'value': name}
                fixed += 1
        out.append(obj)
    if fixed:
        logger.info("Gave %d IP object(s) with no value the IP their name holds", fixed)
    return out


# Object types that carry value-bearing properties (the keys define identity in
# STIX 2.1).  Used by ``validate_stix_objects`` to detect empty SCO stubs.
_VALIDATOR_SCO_VALUE_KEYS: Set[str] = {
    'value', 'src_ref', 'dst_ref', 'src_port', 'dst_port', 'protocols',
    'path', 'name', 'hashes', 'url', 'address_family', 'mac_addr',
    'subject', 'issuer', 'serial_number', 'pid', 'command_line',
    'account_login', 'user_id', 'display_name',
}
_VALIDATOR_SCO_TYPES: Set[str] = {
    'network-traffic', 'ipv4-addr', 'ipv6-addr', 'url', 'domain-name',
    'file', 'process', 'user-account', 'email-addr', 'mac-addr',
    'x509-certificate', 'directory', 'mutex', 'autonomous-system',
    'software', 'windows-registry-key',
}


def validate_stix_objects(
    objects: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    """Build-time integrity validator for STIX objects.

    Drops objects that would otherwise confuse downstream consumers (RM/FA):

    1. STIX-id ↔ type prefix mismatch (e.g. a course-of-action serialised
       with ``type='attack-pattern'``).
    2. ``attack-pattern`` SDOs that carry no MITRE technique id (no
       external_reference with source_name ``mitre-attack`` and an external
       id beginning with ``T``).  These usually come from a GNN fallback
       that returned a mitigation name (e.g. ``Update Software``) instead of
       a real ATT&CK technique.
    3. Empty SCO stubs — observable types declared without any
       value-bearing property.  They cannot be matched or acted on.

    Returns ``(kept_objects, dropped_ids)``.  The caller is responsible for
    pruning relationships whose endpoints are in ``dropped_ids``.
    """
    kept: List[Dict[str, Any]] = []
    dropped: Set[str] = set()
    recovered_ids: List[str] = []
    for obj in objects or []:
        if not isinstance(obj, dict):
            kept.append(obj)
            continue
        oid = obj.get('id') or ''
        otype = obj.get('type')
        # 1. type-vs-id prefix mismatch
        if isinstance(oid, str) and '--' in oid:
            prefix = oid.split('--', 1)[0]
            if prefix and otype and prefix != otype:
                logger.warning(
                    "Dropping object with type/id mismatch: type=%s id=%s",
                    otype, oid,
                )
                if oid:
                    dropped.add(oid)
                continue
        # 2. bogus attack-pattern with no MITRE technique id
        if otype == 'attack-pattern':
            exts = obj.get('external_references') or []
            has_mitre = any(
                isinstance(e, dict)
                and 'mitre' in str(e.get('source_name') or '').lower()
                and str(e.get('external_id') or '').upper().startswith('T')
                for e in exts
            )
            if not has_mitre and DOA_RECOVER_ATTACK_PATTERN_IDS:
                # The technique id is often already on the object, just not as a
                # mitre-attack external reference. Materialise the reference from
                # what is there rather than discarding a real technique.
                recovered = recover_technique_id(obj)
                if recovered:
                    already_referenced = any(
                        isinstance(e, dict)
                        and str(e.get('source_name') or '').lower() == 'mitre-attack'
                        and str(e.get('external_id') or '').upper() == recovered
                        for e in exts
                    )
                    if not already_referenced:
                        url = _mitre_attack_url(recovered)
                        refs = list(exts)
                        refs.append({
                            'source_name': 'mitre-attack',
                            'external_id': recovered,
                            # STIX 2.1 types external-reference.url as a string,
                            # so omit it rather than emitting null.
                            **({'url': url} if url else {}),
                        })
                        obj['external_references'] = refs
                    obj.setdefault('x_mitre_id', recovered)
                    catalog_name = SIEM_ATTACK_PATTERN_CATALOG.get(recovered)
                    if catalog_name and str(obj.get('name') or '').strip().upper() == recovered:
                        # The name was nothing but the id: promote it to the
                        # readable catalogue name, keeping the id in the
                        # reference. A descriptive name is left alone, so a
                        # SIEM-specific qualifier is never discarded.
                        obj['name'] = catalog_name
                    recovered_ids.append(recovered)
                    has_mitre = True
            if not has_mitre:
                logger.warning(
                    "Dropping attack-pattern without MITRE technique id: name=%r id=%s",
                    obj.get('name'), oid,
                )
                if oid:
                    dropped.add(oid)
                continue
        # 3. empty SCO stub
        if otype in _VALIDATOR_SCO_TYPES:
            value_keys_present = set(obj.keys()) & _VALIDATOR_SCO_VALUE_KEYS
            if not value_keys_present:
                logger.warning(
                    "Dropping empty SCO stub: type=%s id=%s",
                    otype, oid,
                )
                if oid:
                    dropped.add(oid)
                continue
        kept.append(obj)
    if recovered_ids:
        logger.info(
            "Recovered MITRE technique id for %d attack-pattern(s) that would otherwise "
            "have been dropped: %s",
            len(recovered_ids), ', '.join(sorted(set(recovered_ids))),
        )
    if dropped:
        logger.info("Build-time validation dropped %d malformed object(s)", len(dropped))
    return kept, dropped


def sanitize_external_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and prune an externally-supplied STIX bundle prior to forwarding.

    Used by the router path (``/process_proactive``) where the bundle is
    forwarded verbatim and we cannot rely on the build-time validators that
    run inside :func:`generate_stix_bundle`.

    Drops malformed objects via :func:`validate_stix_objects` and removes
    relationships whose endpoints reference dropped ids.
    """
    if not isinstance(bundle, dict) or bundle.get('type') != 'bundle':
        return bundle if isinstance(bundle, dict) else {}
    src_objects = list(bundle.get('objects') or [])
    non_rel = [o for o in src_objects if isinstance(o, dict) and o.get('type') != 'relationship']
    relationships = [o for o in src_objects if isinstance(o, dict) and o.get('type') == 'relationship']
    validated, dropped = validate_stix_objects(non_rel)
    if dropped:
        relationships = [
            r for r in relationships
            if r.get('source_ref') not in dropped and r.get('target_ref') not in dropped
        ]
    out = dict(bundle)
    out['objects'] = validated + relationships
    return out


def _annotate_existing_trigger_objects(
    objects: List[Dict[str, Any]],
    alert: Dict[str, Any],
    *,
    final_build: bool = False,
) -> List[Dict[str, Any]]:
    trigger_cves = set(_extract_alert_focus_cves(alert))
    trigger_ips = set(_extract_alert_focus_ips(alert))
    trigger_hashes = set(_extract_alert_focus_hashes(alert))
    if not (trigger_cves or trigger_ips or trigger_hashes):
        return objects
    if final_build:
        # Final build: a CVE only the VAT scan of the asset reported is a
        # host-scan finding, not an alert CVE (_vat_only_cves). Its
        # vulnerability keeps the VAT stamp and gets no 'Alert context' one.
        trigger_cves -= _vat_only_cves(alert)

    # SCO types whose presence in the alert-supplied STIX bundle is the
    # primary evidence of the attack.  Annotating them with 'Alert context'
    # ensures the RM projection's real-provenance filter keeps them.
    _alert_sco_types = {
        'ipv4-addr', 'ipv6-addr', 'domain-name', 'url',
        'user-account', 'file', 'process', 'network-traffic',
        'observed-data', 'indicator', 'sighting',
    }

    annotated: List[Dict[str, Any]] = []
    for obj in objects:
        if not isinstance(obj, dict):
            annotated.append(obj)
            continue
        ot = obj.get('type')
        if ot == 'vulnerability' and str(obj.get('name') or '').upper() in trigger_cves:
            annotated.append(_annotate_object_provenance(obj, 'Alert context'))
        elif ot in _alert_sco_types and not (
            # Final build: what the GNN or the SIEM returned is not the alert's own.
            final_build and {'GNN source', 'SIEM evidence'} & set(obj.get('x_doa_provenance') or [])
        ):
            # Alert-supplied SCOs/observed-data/indicator/sighting are
            # first-party evidence of the alert; tag them so the RM
            # projection's provenance filter retains them.
            annotated.append(_annotate_object_provenance(obj, 'Alert context'))
        else:
            annotated.append(obj)
    return annotated


def _extract_object_provenance(obj: Dict[str, Any]) -> List[str]:
    provenance: List[str] = []
    for ref in (obj.get('external_references') or []):
        if not isinstance(ref, dict):
            continue
        if ref.get('source_name') != 'doa-provenance':
            continue
        value = str(ref.get('external_id') or '').strip()
        if value and value not in provenance:
            provenance.append(value)
    return provenance


def _extract_relationship_provenance(rel: Dict[str, Any]) -> List[str]:
    description = str(rel.get('description') or '').strip()
    if not description.startswith('Provenance: '):
        return []
    prefix_body, _, _ = description.partition('.')
    values = []
    for item in re.split(r'[,;]', prefix_body.replace('Provenance:', '', 1)):
        value = item.strip()
        if value and value not in values:
            values.append(value)
    return values


# Provenance of a relationship DOA assembled itself from objects already in the
# bundle (e.g. every indicator 'indicates' every attack-pattern, every
# attack-pattern 'targets' the alert IP), as opposed to one read from OpenCTI,
# VAT, the SIEM or the GNN.
_DOA_INFERENCE_PROVENANCE = 'DOA inference'


def _relationship_provenance_by_triple(
    relationships: List[Any],
) -> Dict[Tuple[str, str, str], List[str]]:
    """Recorded provenance of every (source, target, type) triple in
    *relationships*, from ``x_doa_provenance`` or the description prefix.

    _select_relationships keeps one relationship per triple and breaks ties by
    id, so a source's edge can lose to DOA's own copy of the same assertion (the
    UC2 detection report's indicator 'indicates' attack-pattern edge does)."""
    by_triple: Dict[Tuple[str, str, str], List[str]] = {}
    for rel in relationships or []:
        if not isinstance(rel, dict):
            continue
        prov = rel.get('x_doa_provenance') or []
        if isinstance(prov, str):
            prov = [prov]
        prov = [str(p).strip() for p in prov if p] or _extract_relationship_provenance(rel)
        if not prov:
            continue
        key = (
            str(rel.get('source_ref') or ''),
            str(rel.get('target_ref') or ''),
            str(rel.get('relationship_type') or ''),
        )
        values = by_triple.setdefault(key, [])
        for value in prov:
            if value not in values:
                values.append(value)
    return by_triple


def _stamp_relationship_provenance(
    rel: Dict[str, Any],
    provenance_by_triple: Optional[Dict[Tuple[str, str, str], List[str]]] = None,
) -> Dict[str, Any]:
    """Final build only: return *rel* with its source in ``x_doa_provenance``.

    Most relationships record their source only in the ``Provenance: ...``
    description prefix, and the RM compaction drops relationship descriptions.
    The prefix is copied into ``x_doa_provenance`` first, which the RM and FA
    projections keep. An edge with no recorded source of its own takes the
    source of a dropped relationship asserting the same triple
    (*provenance_by_triple*, see _relationship_provenance_by_triple); failing
    that it was assembled by DOA and is stamped ``['DOA inference']``. An edge
    that already carries ``x_doa_provenance`` is returned unchanged; the input
    is never mutated.
    """
    if not isinstance(rel, dict) or rel.get('type') != 'relationship':
        return rel
    if rel.get('x_doa_provenance'):
        return rel
    stamped = dict(rel)
    _triple = (
        str(rel.get('source_ref') or ''),
        str(rel.get('target_ref') or ''),
        str(rel.get('relationship_type') or ''),
    )
    stamped['x_doa_provenance'] = (
        _extract_relationship_provenance(rel)
        or list((provenance_by_triple or {}).get(_triple) or [])
        or [_DOA_INFERENCE_PROVENANCE]
    )
    return stamped


def _format_source_summary(selected_objects: List[Dict[str, Any]], selected_relationships: List[Dict[str, Any]]) -> str:
    summary: Dict[str, Dict[str, int]] = {}

    for obj in selected_objects:
        if not isinstance(obj, dict):
            continue
        obj_type = str(obj.get('type') or '')
        for provenance in _extract_object_provenance(obj):
            bucket = summary.setdefault(provenance, {})
            bucket[obj_type] = bucket.get(obj_type, 0) + 1

    for rel in selected_relationships:
        if not isinstance(rel, dict):
            continue
        for provenance in _extract_relationship_provenance(rel):
            bucket = summary.setdefault(provenance, {})
            bucket['relationship'] = bucket.get('relationship', 0) + 1

    if not summary:
        return ''

    parts: List[str] = []
    for provenance in sorted(summary.keys()):
        type_counts = summary[provenance]
        formatted_types = ', '.join(
            f"{obj_type}:{type_counts[obj_type]}"
            for obj_type in sorted(type_counts.keys())
        )
        parts.append(f"{provenance}[{formatted_types}]")

    return f"Source summary: {'; '.join(parts)}."


def _object_display_value(obj: Dict[str, Any]) -> str:
    for key in ('name', 'value', 'relationship_type', 'description'):
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return ''


def _canonical_object_sort_key(obj: Dict[str, Any]) -> Tuple[int, str, str, str, str]:
    return (
        OBJECT_TYPE_ORDER.get(str(obj.get('type') or ''), 99),
        _object_display_value(obj),
        str(obj.get('name') or '').lower(),
        str(obj.get('value') or '').lower(),
        str(obj.get('id') or ''),
    )


# Custom list fields whose element ORDER is semantically meaningful and must be
# preserved verbatim by the canonicalizer (which otherwise alphabetically sorts
# every all-string list for deterministic output).  x_doa_relay_path encodes the
# ordered ingestion/handoff route (e.g. SIEM -> CTI -> DOA -> ReM); sorting it
# would corrupt the path into CTI,DOA,ReM,SIEM.
_ORDER_SIGNIFICANT_LIST_FIELDS = frozenset({'x_doa_relay_path'})


def _canonicalize_stix_value(value: Any) -> Any:
    if isinstance(value, list):
        normalized = [_canonicalize_stix_value(item) for item in value]
        if all(isinstance(item, str) for item in normalized):
            return sorted(normalized)
        return normalized

    if not isinstance(value, dict):
        return value

    obj_type = str(value.get('type') or 'bundle')

    # STIX 2.1: SCOs must NOT carry spec_version (only SDOs/SROs).
    # The stix2 library's Bundle.serialize() may re-add it, so strip here.
    if obj_type in STIX_SCO_TYPES:
        value = {k: v for k, v in value.items() if k != 'spec_version'}

    ordered: Dict[str, Any] = {}
    preferred_keys = TOP_LEVEL_FIELD_ORDER.get(obj_type, ())
    remaining_keys = sorted(key for key in value.keys() if key not in preferred_keys)

    for key in list(preferred_keys) + remaining_keys:
        if key not in value:
            continue
        current = value[key]
        if key == 'objects' and obj_type == 'bundle' and isinstance(current, list):
            ordered[key] = [
                _canonicalize_stix_value(item)
                for item in sorted(
                    (item for item in current if isinstance(item, dict)),
                    key=_canonical_object_sort_key,
                )
            ]
            continue
        if key in _ORDER_SIGNIFICANT_LIST_FIELDS and isinstance(current, list):
            # Sequence-significant custom fields (e.g. x_doa_relay_path describes
            # the ordered ingestion route SIEM->CTI->DOA->ReM).  Preserve order
            # and only de-duplicate; never alphabetically sort.
            ordered[key] = _dedupe_preserve_order([str(item) for item in current])
            continue
        if key in {'object_refs', 'report_types', 'labels'} and isinstance(current, list):
            ordered[key] = sorted(str(item) for item in current)
            continue
        if key == 'external_references' and isinstance(current, list):
            normalized_refs = [
                _canonicalize_stix_value(item)
                for item in current
                if isinstance(item, dict)
            ]
            ordered[key] = sorted(
                normalized_refs,
                key=lambda item: (
                    str(item.get('source_name') or ''),
                    str(item.get('external_id') or ''),
                    str(item.get('description') or ''),
                ),
            )
            continue
        if key == 'objects' and obj_type == 'observed-data' and isinstance(current, dict):
            normalized_embedded = [
                _canonicalize_stix_value(item)
                for item in current.values()
                if isinstance(item, dict)
            ]
            normalized_embedded.sort(key=_canonical_object_sort_key)
            ordered[key] = {str(index): item for index, item in enumerate(normalized_embedded)}
            continue
        ordered[key] = _canonicalize_stix_value(current)

    return ordered


def _normalize_for_stable_id(value: Any) -> Any:
    if isinstance(value, list):
        normalized = [_normalize_for_stable_id(item) for item in value]
        if all(isinstance(item, str) for item in normalized):
            return sorted(normalized)
        return normalized

    if not isinstance(value, dict):
        return value

    volatile_keys = {'created', 'modified', 'published'}
    normalized: Dict[str, Any] = {}
    for key in sorted(value.keys()):
        if key in volatile_keys:
            continue
        normalized[key] = _normalize_for_stable_id(value[key])
    return normalized


def _build_deterministic_report_id(
    report_context: Dict[str, Any],
    report_description: str,
    object_refs: List[str],
) -> str:
    seed_payload = {
        'name': report_context.get('name') or '',
        'description': report_description or '',
        'report_types': sorted(str(item) for item in (report_context.get('report_types') or [])),
        'labels': sorted(str(item) for item in (report_context.get('labels') or [])),
        'object_refs': sorted(str(item) for item in object_refs if item),
    }
    return _generate_deterministic_uuid(
        NAMESPACE_REPORT,
        json.dumps(seed_payload, sort_keys=True, separators=(',', ':')),
        'report',
    )


def _build_deterministic_bundle_id(objects: List[Dict[str, Any]]) -> str:
    seed_payload = [
        _normalize_for_stable_id(_canonicalize_stix_value(obj))
        for obj in sorted(
            (obj for obj in objects if isinstance(obj, dict)),
            key=_canonical_object_sort_key,
        )
    ]
    return _generate_deterministic_uuid(
        NAMESPACE_BUNDLE,
        json.dumps(seed_payload, sort_keys=True, separators=(',', ':')),
        'bundle',
    )


def _has_provenance_value(values: List[str], target: str) -> bool:
    return any(value == target for value in values)


def _is_doa_self_echo(
    obj: Dict[str, Any],
    own_identity_id: Optional[str],
    run_timestamp: Optional[str],
) -> bool:
    """True when *obj* is DOA's own output coming back to us through OpenCTI.

    DOA publishes its bundles into OpenCTI, and the correlation engine reads that
    same graph, so without this check each build re-admits DOA's earlier output
    as if it were fresh correlation. Objects then accumulate and appear to
    corroborate themselves.

    An object qualifies only when BOTH hold:

    * it is DOA-authored — created_by_ref is our own identity, or it carries an
      ``x_doa_`` custom property, which nothing but DOA writes; and
    * it was created strictly before ``run_timestamp``, which is the start of
      the CURRENT BUILD. Note that the final build starts after the pre-GNN
      bundle was published, so this run's own pre-GNN objects also qualify —
      that is intended, since they are already present from the alert path and
      re-admitting them from the GNN response would double count them.

    The authorship condition is what keeps genuine knowledge-base content safe:
    a real OpenCTI technique from 2023 also predates the build, but it is not
    DOA-authored, so it is never matched here.
    """
    if not DOA_GNN_DROP_SELF_ECHO or not isinstance(obj, dict):
        return False

    authored_by_doa = bool(own_identity_id) and obj.get('created_by_ref') == own_identity_id
    if not authored_by_doa:
        authored_by_doa = any(
            isinstance(key, str) and key.startswith('x_doa_') for key in obj
        )
    if not authored_by_doa:
        return False

    created = obj.get('created')
    if not isinstance(created, str) or not isinstance(run_timestamp, str):
        # Undated DOA-authored content cannot be placed in time; keep it rather
        # than risk discarding something from this run.
        return False
    # Both are STIX UTC timestamps (…Z), so lexical order is chronological.
    return created < run_timestamp


def _is_gnn_object(obj: Dict[str, Any], *, ignore_provenance_refs: bool = False) -> bool:
    """True when an object/relationship is real GNN correlation-engine output —
    by stub marker, label, or 'GNN source' provenance.

    ``ignore_provenance_refs`` skips the ``doa-provenance`` external reference
    check. Those references travel with an object into OpenCTI and come back
    on later lookups (DOA's pushes merged them into MITRE mitigations), so they
    can mark an object this run's engine never returned. The stub marker, the
    label and the ``x_doa_provenance`` stamp are set by the build itself."""
    if not isinstance(obj, dict):
        return False
    if obj.get('x_gnn_stub'):
        return True
    labels = obj.get('labels')
    if isinstance(labels, list) and 'gnn-predicted' in labels:
        return True
    # Direct custom prop (GNN-origin SDOs carry x_doa_provenance=['GNN source'])
    # as well as the external_references-encoded provenance.
    _direct = obj.get('x_doa_provenance')
    if isinstance(_direct, str) and _direct == 'GNN source':
        return True
    if isinstance(_direct, list) and 'GNN source' in _direct:
        return True
    if ignore_provenance_refs:
        return False
    return _has_provenance_value(_extract_object_provenance(obj), 'GNN source')


def _name_gnn_attack_patterns(
    objects: List[Dict[str, Any]],
    opencti_nodes: Dict[str, Any],
    timestamp: str,
) -> List[Dict[str, Any]]:
    """Final build only: give this run's GNN attack-pattern stubs what DOA
    gives every object it authors.

    * A name that is only the technique id ("T1059") becomes the MITRE name
      OpenCTI holds for it, and a missing description becomes OpenCTI's.
      *opencti_nodes* is the result of fetch_attack_patterns_by_technique_ids
      (technique id -> node). No node, or a node named by the id alone, leaves
      the id name as it is: nothing is invented.
    * A missing ``created`` / ``modified`` is set to the build *timestamp*.

    A rename that would give two attack-patterns the same name is skipped,
    because the RM projection collapses same-name objects and would drop one.
    Only copies are changed; the input objects are left alone.
    """
    names_in_use = {
        str(o.get('name') or '').strip().lower()
        for o in objects
        if isinstance(o, dict) and o.get('type') == 'attack-pattern'
    }
    out: List[Dict[str, Any]] = []
    renamed: List[str] = []
    kept_id_name: List[str] = []
    described: List[str] = []
    for obj in objects:
        if (
            not isinstance(obj, dict)
            or obj.get('type') != 'attack-pattern'
            or not _is_gnn_object(obj, ignore_provenance_refs=True)
        ):
            out.append(obj)
            continue
        named = dict(obj)
        tid = str(obj.get('name') or '').strip().upper()
        if TECHNIQUE_ID_RE.fullmatch(tid):
            node = (opencti_nodes or {}).get(tid)
            node = node if isinstance(node, dict) else {}
            mitre_name = str(node.get('name') or '').strip()
            if (
                mitre_name
                and not TECHNIQUE_ID_RE.fullmatch(mitre_name)
                and mitre_name.lower() not in names_in_use
            ):
                named['name'] = mitre_name
                names_in_use.add(mitre_name.lower())
                description = str(node.get('description') or '').strip()
                if description and not str(obj.get('description') or '').strip():
                    named['description'] = description
                renamed.append(f'{tid} -> {mitre_name}')
            else:
                kept_id_name.append(tid)
        if not str(named.get('description') or '').strip():
            # A technique named before this pass (e.g. from DOA's catalog) still
            # has no description: take OpenCTI's MITRE one for its technique id.
            _tid = (tid if TECHNIQUE_ID_RE.fullmatch(tid) else '') or _extract_attack_pattern_technique_id(obj) \
                or str(obj.get('x_mitre_id') or '').strip().upper()
            _node = (opencti_nodes or {}).get(_tid)
            _desc = str(_node.get('description') or '').strip() if isinstance(_node, dict) else ''
            if _desc:
                named['description'] = _desc
                described.append(_tid)
        # A stub that carries only 'modified' takes it as 'created' too, so
        # created never ends up later than modified.
        if not named.get('created'):
            named['created'] = named.get('modified') or timestamp
        if not named.get('modified'):
            named['modified'] = timestamp
        out.append(named if named != obj else obj)
    if renamed:
        logger.info(
            "GNN attack-patterns named from OpenCTI (MITRE): %s", ', '.join(renamed),
        )
    if kept_id_name:
        logger.info(
            "GNN attack-patterns kept their id name (no MITRE name from OpenCTI, "
            "or the name is already in use): %s", ', '.join(kept_id_name),
        )
    if described:
        logger.info(
            "GNN attack-patterns given OpenCTI's MITRE description: %s", ', '.join(described),
        )
    return out


def _extract_attack_pattern_technique_id(obj: Dict[str, Any]) -> str:
    for ref in (obj.get('external_references') or []):
        if not isinstance(ref, dict):
            continue
        if str(ref.get('source_name') or '').lower() != 'mitre-attack':
            continue
        technique_id = str(ref.get('external_id') or '').strip().upper()
        if technique_id:
            return technique_id
    return ''


def _prune_gnn_ttp_context(
    objects: List[Dict[str, Any]],
    relationships: List[Dict[str, Any]],
    alert: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    objects_by_id = {
        str(obj.get('id')): obj
        for obj in objects
        if isinstance(obj, dict) and obj.get('id')
    }
    vulnerability_ids = {
        str(obj.get('id'))
        for obj in objects
        if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
    }
    sigma_techniques = set(_extract_attack_techniques_from_sigma(alert))

    gnn_uses_relationships = []
    for rel in relationships:
        if not isinstance(rel, dict):
            continue
        if rel.get('relationship_type') != 'uses':
            continue
        if not _has_provenance_value(_extract_relationship_provenance(rel), 'GNN source'):
            continue
        source_ref = str(rel.get('source_ref') or '')
        target_ref = str(rel.get('target_ref') or '')
        source_obj = objects_by_id.get(source_ref)
        target_obj = objects_by_id.get(target_ref)
        if not source_obj or not target_obj:
            continue
        if source_obj.get('type') != 'threat-actor' or target_obj.get('type') != 'attack-pattern':
            continue
        if not _has_provenance_value(_extract_object_provenance(source_obj), 'GNN source'):
            continue
        if not _has_provenance_value(_extract_object_provenance(target_obj), 'GNN source'):
            continue
        gnn_uses_relationships.append(rel)

    if len(gnn_uses_relationships) <= 1:
        return objects, relationships

    actor_target_counts: Dict[str, int] = {}
    attack_target_counts: Dict[str, int] = {}
    for rel in relationships:
        if not isinstance(rel, dict) or rel.get('relationship_type') != 'targets':
            continue
        source_ref = str(rel.get('source_ref') or '')
        target_ref = str(rel.get('target_ref') or '')
        if target_ref not in vulnerability_ids:
            continue
        source_obj = objects_by_id.get(source_ref)
        if not source_obj:
            continue
        if source_obj.get('type') == 'threat-actor':
            actor_target_counts[source_ref] = actor_target_counts.get(source_ref, 0) + 1
        elif source_obj.get('type') == 'attack-pattern':
            attack_target_counts[source_ref] = attack_target_counts.get(source_ref, 0) + 1

    def _chain_rank(rel: Dict[str, Any]) -> Tuple[int, int, int, int, int, str, str, str]:
        actor_id = str(rel.get('source_ref') or '')
        attack_pattern_id = str(rel.get('target_ref') or '')
        attack_pattern = objects_by_id.get(attack_pattern_id, {})
        technique_id = _extract_attack_pattern_technique_id(attack_pattern)
        explicit_sigma_rank = 0 if technique_id and technique_id in sigma_techniques else 1
        exploitation_rank = 0 if vulnerability_ids and technique_id == 'T1190' else 1
        support_count = attack_target_counts.get(attack_pattern_id, 0) + actor_target_counts.get(actor_id, 0)
        technique_priority = ATTACK_PATTERN_CHAIN_PRIORITY.get(technique_id, 99)
        return (
            explicit_sigma_rank,
            exploitation_rank,
            -support_count,
            technique_priority,
            -len(_extract_relationship_provenance(rel)),
            str(attack_pattern.get('name') or ''),
            actor_id,
            attack_pattern_id,
        )

    strongest_relationship = min(gnn_uses_relationships, key=_chain_rank)
    keep_ids = {
        str(strongest_relationship.get('source_ref') or ''),
        str(strongest_relationship.get('target_ref') or ''),
    }

    removed_ids = {
        str(obj.get('id'))
        for obj in objects
        if isinstance(obj, dict)
        and obj.get('id')
        and obj.get('type') in {'attack-pattern', 'threat-actor'}
        and _has_provenance_value(_extract_object_provenance(obj), 'GNN source')
        and str(obj.get('id')) not in keep_ids
    }
    if not removed_ids:
        return objects, relationships

    pruned_objects = [
        obj for obj in objects
        if not (isinstance(obj, dict) and str(obj.get('id') or '') in removed_ids)
    ]
    pruned_relationships = [
        rel for rel in relationships
        if not (
            isinstance(rel, dict)
            and (
                str(rel.get('source_ref') or '') in removed_ids
                or str(rel.get('target_ref') or '') in removed_ids
            )
        )
    ]
    return pruned_objects, pruned_relationships


def _annotate_relationship_provenance(rel: Dict[str, Any], provenance: str) -> Dict[str, Any]:
    rel_dict = _to_stix_dict(rel)
    annotated = dict(rel_dict)
    existing_description = str(annotated.get('description') or '').strip()
    existing_provenance: List[str] = []
    remaining_description = existing_description

    while remaining_description.startswith('Provenance: '):
        prefix_body, separator, tail = remaining_description.partition('.')
        if not separator:
            break
        raw_values = prefix_body.replace('Provenance:', '', 1)
        for item in re.split(r'[,;]', raw_values):
            value = item.strip()
            if value and value not in existing_provenance:
                existing_provenance.append(value)
        remaining_description = tail.strip()

    if provenance not in existing_provenance:
        existing_provenance.append(provenance)

    prefix = f"Provenance: {', '.join(existing_provenance)}."
    annotated['description'] = f"{prefix} {remaining_description}".strip() if remaining_description else prefix
    return annotated


def _annotate_relationships(relationships: List[Dict[str, Any]], provenance: str) -> List[Dict[str, Any]]:
    return [_annotate_relationship_provenance(rel, provenance) for rel in relationships if isinstance(rel, dict)]


def _build_report_context(
    opencti_bundle: Dict[str, Any],
    gnn_bundle: Dict[str, Any],
    alert: Dict[str, Any],
    analysis_result: Dict[str, Any],
    timestamp: str,
    *,
    final_build: bool = False,
) -> Dict[str, Any]:
    """Name, description, labels and ReM scoring of the DOA report.

    ``final_build`` (final report only) also returns ``_siem_floor_raised``:
    ``{field: (before, after)}`` for each of confidence / severity the
    SIEM-triggered floor raised, so the report can say so.
    """
    reports = _iter_source_reports(opencti_bundle, gnn_bundle)
    preferred_refs: List[str] = []
    labels: List[str] = []
    source_name = ''

    # Report-id reuse: the FINAL DOA report should carry the SAME id as the
    # inbound alert so partners can find it in OpenCTI under the original id.
    # Resolution order (most authoritative first):
    #   1. Explicit alert override (alert.report_id / context.source_report_id).
    #   2. The first report--* object in the INBOUND alert bundle
    #      (opencti_bundle for UC2 OpenCTI-report triggers and UC3 siem_doa STIX
    #      bundles; we deliberately do NOT trust gnn_bundle here because the
    #      correlation engine may attach its own synthetic report id).
    # Falls back to a deterministic id when none is available.
    source_report_id = ''
    _ctx = alert.get('context') if isinstance(alert.get('context'), dict) else {}
    for _cand in (
        alert.get('report_id'),
        alert.get('source_report_id'),
        _ctx.get('source_report_id'),
        _ctx.get('report_id'),
    ):
        if isinstance(_cand, str) and _cand.strip().startswith('report--'):
            source_report_id = _cand.strip()
            break
    if not source_report_id:
        for _inbound_report in _iter_source_reports(opencti_bundle):
            _rid = _inbound_report.get('id')
            if isinstance(_rid, str) and _rid.startswith('report--'):
                source_report_id = _rid
                break

    for report in reports:
        for ref in report.get('object_refs', []) or []:
            if not isinstance(ref, str) or ref in preferred_refs:
                continue
            # Do NOT promote vulnerability--* ids referenced by an upstream
            # Report SDO.  Upstream bundles (notably OpenCTI exports) often
            # cite dozens of CVEs in a Report's object_refs that are unrelated
            # to the current alert focus; honouring them here would smuggle
            # those CVEs past the alert-corroborated vulnerability allow-list
            # in _compact_non_relationship_objects (see doa_stix_v2.json
            # reviewer feedback: 14 unrelated CVEs in the final bundle).
            if ref.startswith('vulnerability--'):
                continue
            preferred_refs.append(ref)
        for label in report.get('labels', []) or []:
            # Final report: 'siem-triggered' is this run's own verdict (below), not
            # copied from a source report: the GNN reply echoes the pre-GNN report.
            if isinstance(label, str) and label not in labels and not (final_build and label == 'siem-triggered'):
                labels.append(label)
        if not source_name and isinstance(report.get('name'), str):
            source_name = report.get('name', '').strip()

    alert_focus = str(
        alert.get('title')
        or alert.get('name')
        or alert.get('domain')
        or alert.get('hostname')
        or alert.get('fqdn')
        or alert.get('ip')
        or alert.get('dst_ip')
        or alert.get('src_ip')
        or alert.get('id')
        or 'alert'
    ).strip()
    # If alert_focus is a raw STIX bundle/object ID, it's not meaningful as a title.
    # Use the source_name from upstream reports or the use-case context instead.
    _STIX_ID_PREFIXES = ('bundle--', 'report--', 'identity--')
    if any(alert_focus.startswith(p) for p in _STIX_ID_PREFIXES):
        # Try to extract a better focus from fixture bundle objects
        _ctx = alert.get('context') if isinstance(alert.get('context'), dict) else {}
        _uc = _ctx.get('use_case') or _ctx.get('scenario') or ''
        if source_name:
            alert_focus = source_name
        elif _uc:
            alert_focus = str(_uc).strip()
        else:
            # Fall back to indicator/vulnerability/attack-pattern name in the bundle
            for _obj in (alert.get('objects') or []):
                if isinstance(_obj, dict) and _obj.get('type') == 'indicator' and _obj.get('name'):
                    alert_focus = str(_obj['name']).strip()
                    break
                if isinstance(_obj, dict) and _obj.get('type') == 'vulnerability' and _obj.get('name'):
                    alert_focus = str(_obj['name']).strip()
                    break
            else:
                alert_focus = ''
    trigger_ips = _extract_alert_focus_ips(alert)
    # Strict alert-relevance: the report description and name list only the
    # CVEs explicitly named at the TOP LEVEL of the alert (matches
    # ``_build_allowed_vulnerability_names``).  We intentionally exclude
    # CVEs surfaced via ``static_stix_enrichment.merged.cves`` because that
    # field gets pre-populated from VAT/GNN host scans and would re-introduce
    # patch-noise CVEs unrelated to the actual attack.
    trigger_cves: List[str] = []
    if isinstance(alert, dict):
        _raw: List[str] = []
        for _f in ('trigger_cve', 'cve', 'cve_id', 'vulnerability_id'):
            _v = alert.get(_f)
            if isinstance(_v, str) and _v.strip():
                _raw.append(_v.strip())
        _cves = alert.get('cves')
        if isinstance(_cves, list):
            _raw.extend(str(_i).strip() for _i in _cves if str(_i).strip())
        for _v in _raw:
            _c = _v.upper()
            if re.fullmatch(r'CVE-\d{4}-\d{4,}', _c):
                trigger_cves.append(_c)
        trigger_cves = _dedupe_preserve_order(trigger_cves)
    # Keep report name clean (use_case + focus only); detailed trigger IPs / CVEs
    # live in description_parts below so the name stays scannable.
    report_name = alert_focus if alert_focus else (source_name or f"alert - {timestamp}")
    description_parts = [
        f"Alert-centric report generated by DOA for {alert_focus or 'alert'} using only real data from the involved sources.",
    ]
    if alert.get('id'):
        description_parts.append(f"Alert id: {alert.get('id')}.")
    if alert.get('source'):
        description_parts.append(f"Alert source: {alert.get('source')}.")
    if trigger_ips:
        description_parts.append(f"Trigger IPs: {', '.join(trigger_ips)}.")
    if trigger_cves:
        description_parts.append(f"Trigger CVEs: {', '.join(trigger_cves)}.")
    description_parts.append("GNN evidence objects and relationships are included only when returned by the correlation engine from involved source data.")

    if isinstance(alert.get('source'), str) and alert.get('source').strip():
        labels.append(str(alert.get('source')).strip().lower())
    if isinstance(alert.get('type'), str) and alert.get('type').strip():
        labels.append(str(alert.get('type')).strip().lower())
    # Enrichment-source labels — added based on what actually contributed to this bundle.
    _gnn_has_objects = isinstance(gnn_bundle, dict) and bool(gnn_bundle.get('objects'))
    if _gnn_has_objects:
        labels.append('gnn-enriched')
    # SIEM evidence: any SIEM-provenanced SCO or observed-data in either input bundle
    _SIEM_EV_TYPES = {'observed-data', 'network-traffic', 'ipv4-addr', 'ipv6-addr',
                      'domain-name', 'url', 'file', 'process', 'user-account'}
    _siem_present = False
    for _ib in (opencti_bundle, gnn_bundle):
        if not isinstance(_ib, dict):
            continue
        for _io in (_ib.get('objects') or []):
            if not isinstance(_io, dict):
                continue
            if _io.get('type') not in _SIEM_EV_TYPES:
                continue
            _prov = _io.get('x_doa_provenance') or []
            if isinstance(_prov, str):
                _prov = [_prov]
            # A bare network-traffic object is the detector's netflow (STDC, FL
            # client), not the SIEM: in the final report it no longer makes the
            # report 'siem-triggered' nor raises the SIEM floor. The pre-GNN
            # report keeps the rule (the GNN step is unchanged).
            if 'SIEM evidence' in _prov or (_io.get('type') == 'network-traffic' and not final_build):
                _siem_present = True
                break
        if _siem_present:
            break
    # Also detect SIEM sources from alert fields
    if not _siem_present and alert.get('source') in ('siem', 'sigma'):
        _siem_present = True
    if _siem_present:
        labels.append('siem-triggered')

    # --- Compute ReM-readiness report metadata ---------------------------
    # CVSS sweep: take the max numeric base score across vulnerabilities in
    # either input bundle.  Used to derive severity and prioritisation.
    # Checks multiple field names because the score may live under any of:
    #   - x_doa_cvss_score (DOA-stamped post VAT/CTI merge)
    #   - x_opencti_cvss_v3_base_score (raw OpenCTI export)
    #   - cvss_v3_base_score / base_score / cvss_score (raw bundles)
    # Also reads x_doa_severity_metadata.cvss_score and x_doa_cvss_severity
    # so an upstream "CRITICAL" tag always lifts severity even when the
    # numeric score isn't propagated.
    _CVSS_FIELD_CANDIDATES = (
        'x_doa_cvss_score', 'cvss_v3_base_score', 'base_score', 'cvss_score',
        'x_opencti_cvss_v3_base_score', 'x_opencti_base_score',
    )
    _CVSS_SEV_RANK = {'CRITICAL': 9.5, 'HIGH': 7.5, 'MEDIUM': 5.0, 'LOW': 2.5, 'NONE': 0.0}
    max_cvss = 0.0
    for _b in (opencti_bundle, gnn_bundle):
        if not isinstance(_b, dict):
            continue
        for _o in (_b.get('objects') or []):
            if not isinstance(_o, dict) or _o.get('type') != 'vulnerability':
                continue
            for _f in _CVSS_FIELD_CANDIDATES:
                try:
                    _v = float(_o.get(_f) or 0)
                except (TypeError, ValueError):
                    _v = 0.0
                if _v > max_cvss:
                    max_cvss = _v
            # x_doa_severity_metadata.cvss_score fallback
            _meta = _o.get('x_doa_severity_metadata')
            if isinstance(_meta, dict):
                try:
                    _v = float(_meta.get('cvss_score') or 0)
                except (TypeError, ValueError):
                    _v = 0.0
                if _v > max_cvss:
                    max_cvss = _v
            # x_doa_cvss_severity textual tag — lifts max_cvss to bucket floor
            _sev_tag = str(_o.get('x_doa_cvss_severity') or '').strip().upper()
            if _sev_tag in _CVSS_SEV_RANK:
                _v = _CVSS_SEV_RANK[_sev_tag]
                if _v > max_cvss:
                    max_cvss = _v

    if max_cvss >= 9.0:
        sev_label = 'critical'
    elif max_cvss >= 7.0:
        sev_label = 'high'
    elif max_cvss >= 4.0:
        sev_label = 'medium'
    elif max_cvss > 0:
        sev_label = 'low'
    else:
        sev_label = str(alert.get('severity') or 'medium').lower()
        if sev_label not in ('critical', 'high', 'medium', 'low'):
            sev_label = 'medium'

    sev_rank = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}.get(sev_label, 2)

    # GNN confidence (0-1) if available.
    gnn_conf = 0.0
    if isinstance(analysis_result, dict):
        try:
            gnn_conf = float(
                (analysis_result.get('confidence_score')
                 or analysis_result.get('confidence')
                 or analysis_result.get('assessment', {}).get('confidence', 0)
                 or 0)
            )
        except (TypeError, ValueError):
            gnn_conf = 0.0
        if gnn_conf > 1.0:
            gnn_conf = gnn_conf / 100.0

    # Severity/confidence derivation policy:
    #   - CVSS ≥ 7.0  OR  GNN confidence ≥ 0.6 → high-evidence path, NO dilution
    #   - Otherwise (self-reported severity only) cap at 0.75 to avoid
    #     false-precision 100% confidence scores.
    _sev_base = sev_rank / 4.0
    _high_evidence = (max_cvss >= 7.0) or (gnn_conf >= 0.6)
    if not _high_evidence and max_cvss == 0.0 and gnn_conf == 0.0:
        _sev_base = _sev_base * 0.75

    # Prioritisation: highest of CVSS-normalised, GNN confidence, sev_base.
    prioritisation = round(
        max(max_cvss / 10.0 if max_cvss else 0.0, gnn_conf, _sev_base),
        3,
    )

    # Report-level confidence (0-100).  For high-evidence alerts, CVSS sets a
    # floor so a CVSS 9.8 confirmed alert always reports ≥98 confidence
    # regardless of GNN graph metrics.
    _conf_components = [gnn_conf, _sev_base]
    if max_cvss > 0:
        _conf_components.append(min(1.0, max_cvss / 10.0))
    confidence = int(round(max(_conf_components) * 100))
    if confidence > 100:
        confidence = 100

    # SIEM-triggered floor: any confirmed SIEM-triggered detection (sigma
    # rule fired, alert.source in {siem,sigma}, or report carries the
    # 'siem-triggered' label) gets a confidence floor of 80, a
    # prioritisation floor of 0.80, and a minimum severity of 'high'.
    # Rationale: ReM ranks alerts by confidence/prioritisation, and a
    # confirmed SIEM detection on a production endpoint should never sit
    # below low-confidence proactive signals just because the GNN graph
    # density was sparse for this alert.
    _siem_floor_raised: Dict[str, Tuple[Any, Any]] = {}
    if _siem_present:
        _floor_applied = []
        if confidence < 80:
            _floor_applied.append(f"confidence {confidence}->80")
            _before = confidence
            confidence = 80
            _siem_floor_raised['confidence'] = (_before, confidence)
        if prioritisation < 0.80:
            _floor_applied.append(f"prioritisation {prioritisation}->0.80")
            prioritisation = 0.80
        if sev_rank < 3:  # 3 == 'high'
            _floor_applied.append(f"severity {sev_label}->high")
            _before = sev_label
            sev_label = 'high'
            sev_rank = 3
            _siem_floor_raised['severity'] = (_before, sev_label)
        if _floor_applied:
            # Say so. Without this the report ships 'high' while the LLM logged
            # 'medium' four times and nothing explains the gap, which reads as a
            # bug rather than the documented policy it is.
            logger.info(
                "SIEM-triggered floor applied: %s (a confirmed SIEM detection is "
                "not ranked below proactive signals)", ", ".join(_floor_applied),
            )

    # Use case identifier from alert context (set by use-case runner / router).
    ctx = alert.get('context') if isinstance(alert.get('context'), dict) else {}
    use_case = (
        ctx.get('use_case')
        or ctx.get('scenario')
        or alert.get('use_case')
        or alert.get('scenario')
        or ''
    )
    use_case = str(use_case).strip() if use_case else ''
    # Fallback: derive from alert id prefix (e.g. "uc3sc1-..." → "UC3-SC1").
    if not use_case:
        _aid = str(alert.get('id') or '').lower()
        _m = re.match(r'^uc(\d+)sc(\d+)', _aid)
        if _m:
            use_case = f"UC{_m.group(1)}-SC{_m.group(2)}"
    # Tertiary fallback: derive from CVE → UC map (covers /process flows where
    # the alert id is a bundle UUID, e.g. UC3-SC1). Pre-GNN report only: the
    # final report takes the use case from how the alert came in
    # (_run_use_case), not from a fixed CVE table.
    if not use_case and trigger_cves and not final_build:
        for _cve in trigger_cves:
            _mapped = CVE_USE_CASE_MAP.get(_cve.upper())
            if _mapped:
                use_case = _mapped
                break

    # Loopback / RFC1918 data-quality note for trigger IPs.
    data_quality_note = ''
    if trigger_ips and (alert.get('source') in ('siem', 'sigma') or alert.get('type', '').lower().endswith('alert')):
        for _ip in trigger_ips:
            try:
                _addr = ipaddress.ip_address(_ip)
                if _addr.is_loopback or _addr.is_private:
                    data_quality_note = (
                        f"Trigger IP {_ip} is non-routable ({'loopback' if _addr.is_loopback else 'RFC1918'}); "
                        "evidence reflects an on-host observation."
                    )
                    break
            except (ValueError, TypeError):
                continue

    context = {
        'name': report_name,
        'description': ' '.join(description_parts).strip(),
        'labels': _dedupe_preserve_order(labels)[:15],
        'preferred_refs': preferred_refs,
        'source_report_id': source_report_id,
        'report_types': ['internal-report', 'threat-report'],
        'confidence': confidence,
        'x_doa_prioritisation_score': prioritisation,
        'x_doa_severity': sev_label,
        'x_doa_use_case': use_case,
        # UC3-SC3's enriched report goes back to OpenCTI only (no doa_rm/doa_fa).
        'x_doa_destination': 'OpenCTI' if use_case == 'UC3-SC3' else 'Remediation Manager',
        'x_doa_data_quality_note': data_quality_note,
    }
    if final_build:
        # Internal only: read by generate_stix_bundle, never copied to the report.
        context['_siem_floor_raised'] = _siem_floor_raised
    return context


# What a `vulnerability --related-to--> asset` edge is entitled to claim, by the
# strength of the evidence behind that vulnerability. Every tier still gets the
# edge; only the wording and the stamped basis differ.
_VULN_ASSET_LEGACY_DESCRIPTION = 'Vulnerability is present on the compromised internal asset.'
_VULN_ASSET_DESCRIPTIONS = {
    'scan-confirmed': (
        'Vulnerability is present on the compromised internal asset '
        '(confirmed by a vulnerability scan of this asset).'
    ),
    'alert-asserted': (
        'Vulnerability is associated with the compromised internal asset by the '
        'triggering alert; not confirmed by a scan of this asset.'
    ),
    'correlation-only': (
        'Vulnerability is associated with the compromised internal asset by '
        'correlation-engine inference; not confirmed by a scan of this asset.'
    ),
}


def _vulnerability_assertion_basis(obj: Optional[Dict[str, Any]]) -> str:
    """Classify what actually backs a vulnerability's link to the asset.

    ``scan-confirmed`` means VAT scanned THIS asset and reported this CVE.
    ``alert-asserted`` means the triggering alert or its CTI report named it.
    ``correlation-only`` means nothing observed it here: it is model output or a
    CVE derived from another CVE's text.

    Reads only properties the pipeline already stamps, so no new source is
    consulted and nothing is inferred beyond what provenance already records.
    """
    if not isinstance(obj, dict):
        return 'correlation-only'

    relevance = str(obj.get('x_doa_vat_relevance') or '').strip().lower()
    if relevance == 'asset-scan':
        return 'scan-confirmed'

    labels = {str(l).strip().lower() for l in (obj.get('labels') or [])}
    provenance = {str(p).strip().lower() for p in (obj.get('x_doa_provenance') or [])}

    # Model output and text-derived CVEs are never evidence of presence.
    if 'gnn-predicted' in labels or 'vat-derived' in labels or 'potential' in labels:
        return 'correlation-only'
    if provenance and provenance <= {'gnn source'}:
        return 'correlation-only'

    if relevance == 'trigger' or 'trigger' in labels:
        return 'alert-asserted'
    if any('alert context' in p or 'vat/opencti source' in p for p in provenance):
        return 'alert-asserted'

    return 'correlation-only'


def _process_evidence_rank(obj: Dict[str, Any]) -> int:
    """Rank a process SCO by how much evidence it actually carries, 0 = most.

    A process with a command line tells an analyst what ran; a bare ``{pid: N}``
    placeholder tells them nothing and exists only to be referenced. When the
    per-type cap bites, the placeholders should go first.
    """
    if str(obj.get('command_line') or '').strip():
        return 0
    if obj.get('name') or obj.get('binary_ref') or obj.get('image_ref'):
        return 1
    return 2


def _object_sort_key(obj: Dict[str, Any], preferred_ids: Set[str]) -> Tuple:
    obj_id = str(obj.get('id') or '')
    obj_type = str(obj.get('type') or '')
    confidence = int(obj.get('confidence') or 0) if isinstance(obj.get('confidence'), (int, float)) else 0
    # Deprioritize vulnerabilities with no description (hollow shells)
    no_desc_penalty = 1 if (obj_type == 'vulnerability' and not obj.get('description') and obj_id not in preferred_ids) else 0
    # Prefer higher-CVSS vulnerabilities when cutting to limit
    cvss = float(obj.get('x_doa_cvss_score') or 0) if isinstance(obj.get('x_doa_cvss_score'), (int, float)) else 0.0
    # VAT relevance ordering so the per-type cap keeps the most relevant first:
    # the alert trigger CVE, then observed asset-scan findings, then derived
    # potential CVEs. Only meaningful for vulnerabilities; neutral elsewhere.
    _relevance_rank = {'trigger': 0, 'asset-scan': 2, 'potential': 3}.get(
        str(obj.get('x_doa_vat_relevance') or ''), 1
    )
    # GNN findings sort ahead of other same-type objects so they survive the
    # per-type cap even when DOA_GNN_KEEP_ALL is off.
    _gnn_rank = 0 if _is_gnn_object(obj) else 1
    # Substance beats stubs within a type. The per-type cap truncates in list
    # order, so without this a bare `{pid: 743673}` placeholder can evict a
    # process carrying `bash exploit.sh targets.txt /bin/sh id` purely on id
    # ordering — which is exactly what a live UC3 run shipped.
    _evidence_rank = _process_evidence_rank(obj) if obj_type == 'process' else 0
    return (
        0 if obj_id in preferred_ids else 1,
        no_desc_penalty,
        OBJECT_PRIORITY.get(obj_type, 99),
        _relevance_rank,
        _gnn_rank,
        _evidence_rank,
        -cvss,
        -confidence,
        obj_id,
    )


def _sco_value_key(obj: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """Canonical (type, value) identity of an SCO, or None when it has none.

    Module level so the value-dedup pass and the final build's per-type
    compaction cap agree on what "the same object" means. They must: compaction
    runs FIRST, so if it counted raw objects while dedup counted values,
    duplicates would evict real evidence before the pass written to merge them
    ever ran.
    """
    otype = str(obj.get('type') or '')
    if otype in ('ipv4-addr', 'ipv6-addr', 'domain-name', 'url', 'email-addr'):
        val = obj.get('value')
        if isinstance(val, str) and val:
            return (otype, val.lower())
    if otype == 'file':
        hashes = obj.get('hashes') or {}
        if isinstance(hashes, dict):
            for k in ('SHA-256', 'SHA-1', 'MD5'):
                v = hashes.get(k)
                if isinstance(v, str) and v:
                    return (otype, f'{k}={v.lower()}')
        name = obj.get('name')
        if isinstance(name, str) and name:
            return (otype, f'name={name.lower()}')
    if otype == 'user-account':
        uid = obj.get('user_id') or ''
        login = obj.get('account_login') or ''
        if uid or login:
            return (otype, f'{str(uid).lower()}|{str(login).lower()}')
    if otype == 'process':
        # Alert bundles repeat the parent process once per child observation:
        # a live UC3 alert carried the SAME bare pid 743673 four times under
        # four different ids. Unmerged they consume four of the five process
        # slots and evict command-line evidence.
        #
        # Keyed on pid AND command_line so genuinely distinct processes that
        # happen to share a recycled pid are never merged.
        pid = obj.get('pid')
        cmd = str(obj.get('command_line') or '').strip().lower()
        if pid is not None:
            return (otype, f'{pid}|{cmd}')
    return None


def _compact_non_relationship_objects(
    objects: List[Dict[str, Any]],
    preferred_ids: Set[str],
    allowed_vulnerability_names: Optional[Set[str]],
    *,
    distinct_value_budget: bool = False,
) -> List[Dict[str, Any]]:
    """Select the non-relationship objects the report keeps, per-type capped
    by REPORT_OBJECT_LIMITS.

    ``distinct_value_budget`` (final build only) spends each per-type budget
    on distinct SCO values (see _sco_value_key) instead of raw objects. Left
    False, every object costs one slot, as before.
    """
    selected: List[Dict[str, Any]] = []
    per_type_counts: Dict[str, int] = {}
    _seen_values: Set[Tuple[str, str]] = set()
    _gnn_kept = 0

    for obj in sorted(objects, key=lambda item: _object_sort_key(item, preferred_ids)):
        obj_type = str(obj.get('type') or '')
        if obj_type in {'identity', 'report', 'relationship'}:
            continue
        # Real GNN correlation output is retained in full (no allow-list / cap).
        _is_gnn = DOA_GNN_KEEP_ALL and _is_gnn_object(obj)
        if obj_type == 'vulnerability':
            # Strict alert-relevance: admit only vulnerabilities whose CVE name
            # is in the alert-corroborated allow-list (trigger CVEs + VAT/SIEM
            # evidence-backed CVEs) OR whose object id was explicitly marked
            # ``preferred`` by an enrichment source (VAT, OpenCTI CTI lookup,
            # alert context).  An EMPTY allow-list means deny-all (the alert
            # had no CVE evidence linkage, so generic host-hygiene VAT scan
            # findings unrelated to the actual attack are excluded from the
            # final remediation bundle).  Pass ``None`` to disable the filter
            # entirely.
            if allowed_vulnerability_names is not None:
                name = str(obj.get('name') or '').upper()
                # VAT-derived "potential" vulnerabilities are always admitted —
                # they are explicitly labeled and represent related CVEs the
                # scanner referenced; they bypass the strict alert-relevance
                # allow-list (robust even if provenance annotation is skipped).
                _is_potential = 'potential' in (obj.get('labels') or [])
                # Strict alert-relevance: only admit vulnerabilities whose CVE
                # name is in the alert-derived allow-list.  ``preferred_ids`` is
                # deliberately ignored here because VAT host-scan findings end
                # up in the preferred set but are unrelated to the actual
                # attack — admitting them re-introduces remediation noise.
                if not _is_potential and not _is_gnn and name not in allowed_vulnerability_names:
                    continue
        if obj_type == 'software':
            obj = _fix_software_name(obj)
        limit = REPORT_OBJECT_LIMITS.get(obj_type)
        if limit is None and not _is_gnn:
            continue
        # Final build: the per-type budget is spent on DISTINCT values, not raw
        # objects. A duplicate of something already kept costs nothing, because
        # _dedupe_scos_by_value merges it a few passes later anyway.
        #
        # Counting raw objects instead is a real evidence loss: a live UC3
        # alert repeated the same bare parent pid once per observation, the cap
        # kept one copy, and _prune_dangling_refs then stripped the other three
        # ids from three of the four observed-data.
        _value_key = _sco_value_key(obj) if distinct_value_budget else None
        _already_kept = _value_key is not None and _value_key in _seen_values
        # GNN findings bypass the per-type cap so every correlation result reaches
        # the final output; other sources stay bounded for readability.
        if (not _is_gnn and not _already_kept
                and limit is not None and per_type_counts.get(obj_type, 0) >= limit):
            continue
        # GNN findings are extra — they don't consume the non-GNN per-type budget.
        if _is_gnn:
            _gnn_kept += 1
        elif not _already_kept:
            per_type_counts[obj_type] = per_type_counts.get(obj_type, 0) + 1
        if _value_key is not None:
            _seen_values.add(_value_key)
        selected.append(obj)

    if _gnn_kept:
        logger.info("GNN findings retained in compaction: %d (bypassed per-type caps)", _gnn_kept)
    return selected


def _fix_software_name(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Replace generic protocol names (http, ssh, ssl) with real product names."""
    name = str(obj.get('name') or '').lower()
    if name not in ('http', 'https', 'ssh', 'ssl', 'tls', 'ftp', 'smtp'):
        return obj
    vendor = str(obj.get('vendor') or '')
    if vendor:
        obj = dict(obj)
        obj['name'] = vendor
        return obj
    cpe = str(obj.get('cpe') or '')
    if cpe:
        parts = cpe.split(':')
        if len(parts) >= 5 and parts[4]:
            obj = dict(obj)
            obj['name'] = parts[4]
            return obj
    return obj


# Object types pruned when they have no relationship (only useful when connected).
_PRUNABLE_TYPES = {'software', 'observed-data', 'ipv4-addr', 'network-traffic', 'url', 'user-account'}


def _dedupe_scos_by_value(
    objects: List[Dict[str, Any]],
    relationships: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Merge SCO duplicates that share the same canonical value but differ in id.

    Some upstream sources (SCAR/SIEM, internal helpers) emit ipv4-addr / url /
    user-account objects for the same observable with different UUIDs (one
    UUIDv5 deterministic, another randomly seeded).  Stage-2 ID-based dedup
    cannot merge those.  This pass selects a canonical id per value, rewrites
    every ``*_ref`` / ``*_refs`` (including ``object_refs``) on remaining
    objects and on relationships, then drops the redundant SCO instances.
    """
    if not isinstance(objects, list):
        return objects, relationships

    # value-key per SCO type, shared with the final build's compaction cap
    _val_key = _sco_value_key

    # group by (type, value)
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        key = _val_key(obj)
        if key is None:
            continue
        groups.setdefault(key, []).append(obj)

    # Build incoming ref count (used to pick canonical id) ---------------
    incoming: Dict[str, int] = {}
    def _bump(refid: Any) -> None:
        if isinstance(refid, str) and refid:
            incoming[refid] = incoming.get(refid, 0) + 1
    for rel in relationships or []:
        if isinstance(rel, dict):
            _bump(rel.get('source_ref'))
            _bump(rel.get('target_ref'))
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        for k, v in obj.items():
            if not isinstance(k, str):
                continue
            if k.endswith('_ref') and isinstance(v, str):
                _bump(v)
            elif k.endswith('_refs') and isinstance(v, list):
                for x in v:
                    _bump(x)

    rewrite_map: Dict[str, str] = {}
    drop_ids: Set[str] = set()
    merged_count = 0
    for key, group in groups.items():
        if len(group) < 2:
            continue
        # canonical: most-referenced; tie-breaker lexicographically smallest id
        ranked = sorted(
            group,
            key=lambda o: (-incoming.get(str(o.get('id') or ''), 0), str(o.get('id') or '')),
        )
        canon_id = str(ranked[0].get('id') or '')
        if not canon_id:
            continue
        for dup in ranked[1:]:
            dup_id = str(dup.get('id') or '')
            if not dup_id or dup_id == canon_id:
                continue
            rewrite_map[dup_id] = canon_id
            drop_ids.add(dup_id)
            merged_count += 1
        # merge fields (non-destructive): if duplicate has resolves_to_refs / belongs_to_ref / extra value, copy onto canon
        canon_obj = ranked[0]
        for dup in ranked[1:]:
            for fk, fv in dup.items():
                if fk in ('id', 'type', 'spec_version'):
                    continue
                if fk not in canon_obj or canon_obj.get(fk) in (None, '', [], {}):
                    canon_obj[fk] = fv

    if not rewrite_map:
        return objects, relationships

    def _rewrite_str(v: Any) -> Any:
        return rewrite_map.get(v, v) if isinstance(v, str) else v

    def _rewrite_obj(o: Dict[str, Any]) -> Dict[str, Any]:
        mutated: Optional[Dict[str, Any]] = None
        for k, v in list(o.items()):
            if not isinstance(k, str):
                continue
            if k.endswith('_ref') and isinstance(v, str) and v in rewrite_map:
                mutated = mutated or dict(o)
                mutated[k] = rewrite_map[v]
            elif k.endswith('_refs') and isinstance(v, list):
                new_list = [_rewrite_str(x) for x in v]
                # dedup preserving order
                seen: Set[str] = set()
                deduped: List[Any] = []
                for x in new_list:
                    if isinstance(x, str):
                        if x in seen:
                            continue
                        seen.add(x)
                    deduped.append(x)
                if deduped != v:
                    mutated = mutated or dict(o)
                    mutated[k] = deduped
        return mutated if mutated is not None else o

    kept_objs: List[Dict[str, Any]] = []
    for obj in objects:
        if isinstance(obj, dict) and str(obj.get('id') or '') in drop_ids:
            continue
        if isinstance(obj, dict):
            kept_objs.append(_rewrite_obj(obj))
        else:
            kept_objs.append(obj)
    kept_rels: List[Dict[str, Any]] = []
    seen_rel_keys: Set[Tuple[str, str, str]] = set()
    for rel in relationships or []:
        if not isinstance(rel, dict):
            kept_rels.append(rel)
            continue
        r = _rewrite_obj(rel)
        # drop relationships that collapsed to self-loops after rewrite
        if r.get('source_ref') and r.get('source_ref') == r.get('target_ref'):
            continue
        tup = (str(r.get('source_ref') or ''), str(r.get('target_ref') or ''), str(r.get('relationship_type') or ''))
        if tup in seen_rel_keys:
            continue
        seen_rel_keys.add(tup)
        kept_rels.append(r)
    if merged_count:
        logger.info("SCO value-dedup: merged %d duplicate SCO(s) by canonical value", merged_count)
    return kept_objs, kept_rels


def _dedupe_observed_data_by_refs(
    objects: List[Dict[str, Any]],
    relationships: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Collapse observed-data instances that share the same object_refs signature.

    Two observed-data SDOs that point at the same set of SCOs (same
    ``object_refs``, same ``created_by_ref``) describe the same observation
    and are functionally duplicate.  This pass picks the canonical id
    (lexicographically smallest), rewrites every reference to the duplicates
    across remaining objects and relationships, drops self-loop / duplicate
    relationships, and removes the duplicate observed-data SDOs.
    """
    if not isinstance(objects, list):
        return objects, relationships
    groups: Dict[Tuple[str, Tuple[str, ...]], List[Dict[str, Any]]] = {}
    for obj in objects:
        if not isinstance(obj, dict) or obj.get('type') != 'observed-data':
            continue
        refs = obj.get('object_refs')
        if not isinstance(refs, list) or not refs:
            continue
        cbr = str(obj.get('created_by_ref') or '')
        sig = (cbr, tuple(sorted(str(r) for r in refs if isinstance(r, str))))
        groups.setdefault(sig, []).append(obj)

    rewrite_map: Dict[str, str] = {}
    drop_ids: Set[str] = set()
    for sig, group in groups.items():
        if len(group) < 2:
            continue
        ranked = sorted(group, key=lambda o: str(o.get('id') or ''))
        canon_id = str(ranked[0].get('id') or '')
        if not canon_id:
            continue
        canon_obj = ranked[0]
        for dup in ranked[1:]:
            dup_id = str(dup.get('id') or '')
            if not dup_id or dup_id == canon_id:
                continue
            rewrite_map[dup_id] = canon_id
            drop_ids.add(dup_id)
            # merge number_observed (max) and first/last_observed (min/max)
            try:
                canon_obj['number_observed'] = int(canon_obj.get('number_observed') or 0) + int(dup.get('number_observed') or 0)
            except Exception:
                pass
            fo_c = canon_obj.get('first_observed'); fo_d = dup.get('first_observed')
            if isinstance(fo_d, str) and (not isinstance(fo_c, str) or fo_d < fo_c):
                canon_obj['first_observed'] = fo_d
            lo_c = canon_obj.get('last_observed'); lo_d = dup.get('last_observed')
            if isinstance(lo_d, str) and (not isinstance(lo_c, str) or lo_d > lo_c):
                canon_obj['last_observed'] = lo_d

    if not rewrite_map:
        return objects, relationships

    def _rew(v: Any) -> Any:
        return rewrite_map.get(v, v) if isinstance(v, str) else v

    def _rewrite_obj(o: Dict[str, Any]) -> Dict[str, Any]:
        mutated: Optional[Dict[str, Any]] = None
        for k, v in list(o.items()):
            if not isinstance(k, str):
                continue
            if k.endswith('_ref') and isinstance(v, str) and v in rewrite_map:
                mutated = mutated or dict(o)
                mutated[k] = rewrite_map[v]
            elif k.endswith('_refs') and isinstance(v, list):
                new_list = [_rew(x) for x in v]
                seen: Set[str] = set()
                deduped: List[Any] = []
                for x in new_list:
                    if isinstance(x, str):
                        if x in seen:
                            continue
                        seen.add(x)
                    deduped.append(x)
                if deduped != v:
                    mutated = mutated or dict(o)
                    mutated[k] = deduped
        return mutated if mutated is not None else o

    kept_objs: List[Dict[str, Any]] = []
    for obj in objects:
        if isinstance(obj, dict) and str(obj.get('id') or '') in drop_ids:
            continue
        kept_objs.append(_rewrite_obj(obj) if isinstance(obj, dict) else obj)
    kept_rels: List[Dict[str, Any]] = []
    seen_rel_keys: Set[Tuple[str, str, str]] = set()
    for rel in relationships or []:
        if not isinstance(rel, dict):
            kept_rels.append(rel)
            continue
        r = _rewrite_obj(rel)
        if r.get('source_ref') and r.get('source_ref') == r.get('target_ref'):
            continue
        tup = (str(r.get('source_ref') or ''), str(r.get('target_ref') or ''), str(r.get('relationship_type') or ''))
        if tup in seen_rel_keys:
            continue
        seen_rel_keys.add(tup)
        kept_rels.append(r)
    logger.info("observed-data dedup: merged %d duplicate observed-data SDO(s) by object_refs signature", len(drop_ids))
    return kept_objs, kept_rels



def _prune_dangling_refs(
    objects: List[Dict[str, Any]],
    relationships: List[Dict[str, Any]],
    default_identity_id: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Final-pass STIX-2.1 hygiene: drop dangling refs.

    * ``observed-data.object_refs`` is filtered to existing IDs; if no refs
      remain the observed-data object itself is dropped.
    * SCOs that carry single ``*_ref`` fields (e.g. ``network-traffic.src_ref``
      / ``dst_ref``, ``email-message.from_ref``) are cleaned: a dangling
      ``*_ref`` field is removed.  The SCO is dropped only when every required
      ref is missing (``network-traffic`` requires at least one of
      ``src_ref``/``dst_ref``).
    * SDO/SCO ``*_refs`` list fields are filtered to surviving IDs.
    * Relationships whose source_ref or target_ref no longer resolves to a
      surviving object are dropped.
    * ``report.object_refs`` is rewritten to surviving IDs only.
    * When *default_identity_id* is provided, any ``created_by_ref`` on
      objects or relationships that points to a non-existent identity is
      remapped to *default_identity_id* (fixing legacy bundles that carry a
      stale SCAR-pipeline identity reference).

    Returns ``(kept_objects, kept_relationships)``.
    """
    if not isinstance(objects, list):
        return objects, relationships
    existing_ids: Set[str] = {
        str(o.get('id'))
        for o in objects
        if isinstance(o, dict) and o.get('id')
    }

    # Remap any dangling ``created_by_ref`` BEFORE the dangling-relationship
    # sweep so newly-remapped relationships are not dropped on a technicality.
    # NOTE: ``default_identity_id`` may legitimately not be in ``existing_ids``
    # yet at this stage (the author identity is prepended to the bundle after
    # this pruning runs); we still remap to it because it will be present in
    # the final bundle.
    if default_identity_id:
        valid_identity_ids = {iid for iid in existing_ids if iid.startswith('identity--')}
        valid_identity_ids.add(default_identity_id)

        def _remap_cbr(obj: Dict[str, Any]) -> None:
            cbr = obj.get('created_by_ref')
            if isinstance(cbr, str) and cbr and cbr != default_identity_id and cbr not in valid_identity_ids:
                obj['created_by_ref'] = default_identity_id
        for obj in objects:
            if isinstance(obj, dict):
                _remap_cbr(obj)
        if isinstance(relationships, list):
            for rel in relationships:
                if isinstance(rel, dict):
                    _remap_cbr(rel)

    # Iterate until stable: dropping an SCO may strip a referenced ipv4-addr
    # but ipv4-addr cannot itself dangle here (no ref fields), so a single
    # pass is sufficient.
    cleaned_objects: List[Dict[str, Any]] = []
    dropped_obs = 0
    dropped_sco_dangling = 0
    for obj in objects:
        if not isinstance(obj, dict):
            cleaned_objects.append(obj)
            continue
        otype = str(obj.get('type') or '')
        if otype == 'observed-data':
            refs = obj.get('object_refs')
            # Drop observed-data with no refs at all (empty list or missing)
            if not isinstance(refs, list) or not refs:
                dropped_obs += 1
                existing_ids.discard(str(obj.get('id') or ''))
                continue
            kept_refs = [r for r in refs if isinstance(r, str) and r in existing_ids]
            if not kept_refs:
                dropped_obs += 1
                existing_ids.discard(str(obj.get('id') or ''))
                continue
            if len(kept_refs) != len(refs):
                obj = dict(obj)
                obj['object_refs'] = kept_refs
            # Also strip dangling created_by_ref on observed-data so the final
            # bundle has zero dangling refs of any kind.
            cbr = obj.get('created_by_ref')
            if isinstance(cbr, str) and cbr and cbr not in existing_ids:
                obj = dict(obj)
                obj.pop('created_by_ref', None)
            cleaned_objects.append(obj)
            continue

        # Generic SCO/SDO ref hygiene (skip relationship + report; report is
        # rebuilt downstream from surviving object_refs anyway).
        if otype in {'relationship', 'report'}:
            cleaned_objects.append(obj)
            continue

        mutated: Optional[Dict[str, Any]] = None
        for key in list(obj.keys()):
            if not isinstance(key, str):
                continue
            if key.endswith('_ref'):
                val = obj.get(key)
                if isinstance(val, str) and val and val not in existing_ids:
                    # Dangling ref (including created_by_ref → identity that
                    # was compacted out): strip the field rather than leaving
                    # an orphan ref behind.
                    mutated = mutated or dict(obj)
                    mutated.pop(key, None)
            elif key.endswith('_refs'):
                val = obj.get(key)
                if isinstance(val, list):
                    kept = [r for r in val if isinstance(r, str) and r in existing_ids]
                    if len(kept) != len(val):
                        mutated = mutated or dict(obj)
                        if kept:
                            mutated[key] = kept
                        else:
                            mutated.pop(key, None)

        final_obj = mutated if mutated is not None else obj
        if otype == 'network-traffic':
            if not final_obj.get('src_ref') and not final_obj.get('dst_ref'):
                dropped_sco_dangling += 1
                existing_ids.discard(str(final_obj.get('id') or ''))
                continue
        cleaned_objects.append(final_obj)
    if dropped_obs:
        logger.info(
            "Dropped %d observed-data object(s) with only dangling object_refs",
            dropped_obs,
        )
    if dropped_sco_dangling:
        logger.info(
            "Dropped %d SCO(s) (network-traffic) with all dangling required refs",
            dropped_sco_dangling,
        )

    cleaned_rels: List[Dict[str, Any]] = []
    dropped_rels = 0
    for rel in relationships or []:
        if not isinstance(rel, dict):
            cleaned_rels.append(rel)
            continue
        sref = str(rel.get('source_ref') or '')
        tref = str(rel.get('target_ref') or '')
        if sref and tref and sref in existing_ids and tref in existing_ids:
            cleaned_rels.append(rel)
        else:
            dropped_rels += 1
    if dropped_rels:
        logger.info("Dropped %d relationship(s) with dangling source/target_ref", dropped_rels)

    return cleaned_objects, cleaned_rels


def _prune_orphan_objects(
    objects: List[Dict[str, Any]],
    relationships: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Remove objects of prunable types that are not connected to anything.

    "Connected" means the object id appears as ``source_ref`` / ``target_ref``
    of a surviving relationship **or** is referenced by any other object's
    ``*_ref`` / ``*_refs`` field (covering SCO embedded refs such as
    ``network-traffic.src_ref`` → ``ipv4-addr``, and ``observed-data.object_refs``).
    """
    connected: Set[str] = set()
    for rel in relationships:
        connected.add(str(rel.get('source_ref') or ''))
        connected.add(str(rel.get('target_ref') or ''))
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        oid_self = str(obj.get('id') or '')
        for key, val in obj.items():
            if not isinstance(key, str):
                continue
            if key.endswith('_ref') and isinstance(val, str) and val and val != oid_self:
                connected.add(val)
            elif key.endswith('_refs') and isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and item and item != oid_self:
                        connected.add(item)

    kept: List[Dict[str, Any]] = []
    pruned = 0
    for obj in objects:
        otype = str(obj.get('type') or '')
        oid = str(obj.get('id') or '')
        if otype in _PRUNABLE_TYPES and oid not in connected:
            pruned += 1
            continue
        kept.append(obj)
    if pruned:
        logger.info(f"Pruned {pruned} orphan object(s) with no relationships or ref-links")
    return kept


def _build_corroboration_sros(
    objects: List[Dict[str, Any]],
    created_by_ref: str,
    timestamp: str,
) -> List[Dict[str, Any]]:
    """Real-join corroboration relationships (asset + hash only — no inferred
    causation):
      * hash: objects that share a SHA-256 (e.g. a SIEM process/file SCO and an
        OpenCTI indicator referencing the same binary) → ``related-to``.
      * asset: SIEM observed-data ↔ the single asset infrastructure SDO (the SIEM
        query targeted that asset) → ``related-to``.
    Returns new relationship dicts; empty when nothing corroborates."""
    sros: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()

    def _add(src: str, tgt: str, desc: str, seed: str) -> None:
        if not src or not tgt or src == tgt:
            return
        key = tuple(sorted((src, tgt)))
        if key in seen:
            return
        seen.add(key)
        rel = _make_relationship(src, tgt, 'related-to', seed, timestamp, description=desc, created_by_ref=created_by_ref)
        rel['x_doa_provenance'] = ['DOA corroboration']
        sros.append(rel)

    # ── hash join ──────────────────────────────────────────────────────────
    _sha_re = re.compile(r"\b([a-fA-F0-9]{64})\b")
    by_hash: Dict[str, List[str]] = {}
    for o in objects:
        if not isinstance(o, dict) or not o.get('id'):
            continue
        hv_set: Set[str] = set()
        h = o.get('hashes')
        if isinstance(h, dict):
            for k, v in h.items():
                if str(k).upper().replace('_', '-') in ('SHA-256', 'SHA256') and isinstance(v, str) and len(v) == 64:
                    hv_set.add(v.lower())
        for fld in ('x_doa_exe_sha256', 'sha256'):
            v = o.get(fld)
            if isinstance(v, str) and len(v) == 64:
                hv_set.add(v.lower())
        if o.get('type') == 'indicator' and isinstance(o.get('pattern'), str):
            for m in _sha_re.findall(o['pattern']):
                hv_set.add(m.lower())
        for hv in hv_set:
            by_hash.setdefault(hv, []).append(o['id'])
    for hv, ids in by_hash.items():
        uniq = list(dict.fromkeys(ids))
        if len(uniq) >= 2:
            anchor = uniq[0]
            for other in uniq[1:]:
                _add(anchor, other, f"Corroboration: shares file SHA-256 {hv}", f"corro:hash:{hv}:{anchor}:{other}")

    # ── asset join (only when exactly one asset infrastructure SDO) ─────────
    asset_ids = [
        o.get('id') for o in objects
        if isinstance(o, dict) and o.get('type') == 'infrastructure'
        and str(o.get('name') or '').lower().startswith('asset')
    ]
    if len(asset_ids) == 1:
        asset_id = asset_ids[0]
        for o in objects:
            if (isinstance(o, dict) and o.get('type') == 'observed-data'
                    and str(o.get('x_doa_siem_source') or '').startswith('siem')):
                _add(asset_id, o.get('id'), "Corroboration: SIEM evidence observed on this asset",
                     f"corro:asset:{asset_id}:{o.get('id')}")
    return sros


def _select_relationships(relationships: List[Dict[str, Any]], object_ids: Set[str], preferred_ids: Set[str]) -> List[Dict[str, Any]]:
    selected: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    seen_tuples: Set[Tuple[str, str, str]] = set()  # (source, target, type) dedup

    def _rel_key(rel: Dict[str, Any]) -> Tuple[int, int, int, str]:
        source_ref = str(rel.get('source_ref') or '')
        target_ref = str(rel.get('target_ref') or '')
        # preferred-linked first, then real GNN relationships, then the rest — so
        # GNN correlation edges survive the MAX_RELATIONSHIPS budget.
        if source_ref in preferred_ids or target_ref in preferred_ids:
            priority = 0
        elif _is_gnn_object(rel):
            priority = 1
        else:
            priority = 2
        confidence = int(rel.get('confidence') or 0) if isinstance(rel.get('confidence'), (int, float)) else 0
        rel_type = str(rel.get('relationship_type') or '')
        type_priority = RELATIONSHIP_TYPE_PRIORITY.get(rel_type, 6)
        return (priority, type_priority, -confidence, str(rel.get('id') or ''))

    def _valid(rel: Dict[str, Any]) -> bool:
        src = rel.get('source_ref')
        tgt = rel.get('target_ref')
        rid = rel.get('id')
        rtype = str(rel.get('relationship_type') or '')
        tup = (str(src or ''), str(tgt or ''), rtype)
        return bool(src and tgt and rid and src in object_ids and tgt in object_ids and rid not in seen and tup not in seen_tuples)

    def _add(rel: Dict[str, Any]) -> None:
        rel_dict = _normalize_stix_timestamps(_strip_custom_properties(_strip_opencti_metadata(_to_stix_dict(rel))))
        selected.append(rel_dict)
        seen.add(str(rel.get('id') or ''))
        src = str(rel.get('source_ref') or '')
        tgt = str(rel.get('target_ref') or '')
        rtype = str(rel.get('relationship_type') or '')
        seen_tuples.add((src, tgt, rtype))

    sorted_rels = sorted(relationships, key=_rel_key)

    # Reserve slots for mitigates, distributing across CoAs round-robin.
    mitigates_rels = [r for r in sorted_rels if r.get('relationship_type') == 'mitigates' and _valid(r)]
    MITIGATES_RESERVE = min(10, len(mitigates_rels))
    if mitigates_rels:
        # Round-robin across source CoAs so every CoA gets at least one slot
        by_coa: Dict[str, List[Dict[str, Any]]] = {}
        for rel in mitigates_rels:
            coa = str(rel.get('source_ref') or '')
            by_coa.setdefault(coa, []).append(rel)
        added = 0
        coa_keys = list(by_coa.keys())
        idx = 0
        while added < MITIGATES_RESERVE and coa_keys:
            coa = coa_keys[idx % len(coa_keys)]
            if by_coa[coa]:
                _add(by_coa[coa].pop(0))
                added += 1
            else:
                coa_keys.remove(coa)
            idx += 1

    # Fill remaining slots with priority-sorted non-mitigates (and overflow mitigates).
    for rel in sorted_rels:
        if len(selected) >= MAX_RELATIONSHIPS:
            break
        if not _valid(rel):
            continue
        _add(rel)

    # Safety net: guarantee every object ID has at least one relationship so no
    # vulnerability / attack-pattern / threat-actor / SCO ends up orphaned after
    # the relationship cap is reached.
    connected_ids: Set[str] = set()
    for rel in selected:
        connected_ids.add(str(rel.get('source_ref') or ''))
        connected_ids.add(str(rel.get('target_ref') or ''))
    orphan_ids = object_ids - connected_ids
    for rel in sorted_rels:
        if not orphan_ids:
            break
        if not _valid(rel):
            continue
        src = str(rel.get('source_ref') or '')
        tgt = str(rel.get('target_ref') or '')
        if src in orphan_ids or tgt in orphan_ids:
            _add(rel)
            orphan_ids.discard(src)
            orphan_ids.discard(tgt)

    return selected


def _build_infrastructure_from_vat_assets(
    vat_asset_objects: List[Dict[str, Any]],
    alert_ip: str,
    created_by_ref: str,
    timestamp: str,
) -> Optional[Dict[str, Any]]:
    """Convert a VAT x-asset record into a STIX 2.1 infrastructure SDO.

    Scans ``vat_asset_objects`` for an x-asset whose ``ip`` matches ``alert_ip``.
    Returns a populated ``infrastructure`` SDO if found, ``None`` otherwise.
    Real VAT scan data (OS name, MAC address) is preserved as ``x_doa_*``
    custom properties for downstream consumers (RM, FA).
    """
    if not vat_asset_objects or not alert_ip:
        return None
    asset = next(
        (o for o in vat_asset_objects
         if isinstance(o, dict) and o.get('type') == 'x-asset' and str(o.get('ip', '')) == alert_ip),
        None,
    )
    if not asset:
        # Also try partial match (e.g., only the last octet differs due to NAT)
        asset = next(
            (o for o in vat_asset_objects if isinstance(o, dict) and o.get('type') == 'x-asset'),
            None,
        )
    if not asset:
        return None

    infra_id = _generate_deterministic_uuid(NAMESPACE_INFRASTRUCTURE, f"{alert_ip}:infrastructure", 'infrastructure')
    os_name = str(asset.get('os-name') or asset.get('os_name') or '').strip()
    mac_addr = str(asset.get('mac') or asset.get('mac_address') or '').strip()
    # Real software inventory + product families attached upstream from the VAT
    # `software` SDOs (those SCOs are stripped from the final bundle, so this is
    # where the data survives for the RM/FA).
    software_inv = asset.get('x_doa_software') if isinstance(asset.get('x_doa_software'), list) else []
    product_families = asset.get('x_doa_product_families') if isinstance(asset.get('x_doa_product_families'), list) else []

    desc_parts = [f'Target asset identified by VAT vulnerability scan. IP: {alert_ip}.']
    if os_name:
        desc_parts.append(f'OS: {os_name}.')
    if mac_addr:
        desc_parts.append(f'MAC: {mac_addr}.')
    if software_inv:
        _sw_names = [
            (str(s.get('name') or '') + (f" {s.get('version')}" if s.get('version') else '')).strip()
            for s in software_inv if isinstance(s, dict) and s.get('name')
        ]
        _sw_names = [n for n in _sw_names if n]
        if _sw_names:
            _shown = ', '.join(_sw_names[:10])
            _more = f" (+{len(_sw_names) - 10} more)" if len(_sw_names) > 10 else ''
            desc_parts.append(f'Running software: {_shown}{_more}.')

    infra_sdo: Dict[str, Any] = {
        'type': 'infrastructure',
        'spec_version': '2.1',
        'id': infra_id,
        'created_by_ref': created_by_ref,
        'created': timestamp,
        'modified': timestamp,
        'name': f'Asset {alert_ip}',
        'description': ' '.join(desc_parts),
        'infrastructure_types': ['hosting-victim-local-network-segment'],
    }
    if os_name:
        infra_sdo['x_doa_os'] = os_name
    if mac_addr:
        infra_sdo['x_doa_mac'] = mac_addr
    if software_inv:
        infra_sdo['x_doa_software'] = software_inv
    if product_families:
        infra_sdo['x_doa_product_families'] = product_families
    return infra_sdo


def _build_infrastructure_from_siem_hosts(
    recent_events: Dict[str, Any],
    excluded_ip: str,
    created_by_ref: str,
    timestamp: str,
    max_hosts: int = 5,
) -> List[Dict[str, Any]]:
    """Build STIX infrastructure SDOs from real SIEM telemetry agent hosts.

    Scans ``recent_events['records']`` for unique ``host`` values reported by
    the Collector agent (carrying real ``os``, ``architecture``, ``agentId``,
    ``agentVersion`` fields).  These represent administrative-domain hosts
    that observed the attack — distinct from the alert-target host built from
    VAT scan data.

    The returned SDOs use ``infrastructure_types=['observation-point']`` to
    distinguish them from the target host (``hosting-victim-...``).  All data
    is taken verbatim from real SIEM records — no synthesis.

    Args:
        recent_events: Dict containing ``records`` list from SIEM.
        excluded_ip: Alert IP — hosts whose record is the alert IP are skipped
            (they are already represented as the VAT/target infrastructure).
        created_by_ref: STIX identity ref for ``created_by_ref``.
        timestamp: STIX-formatted ``created``/``modified`` timestamp.
        max_hosts: Cap on number of host SDOs to emit.

    Returns:
        List of infrastructure SDOs (possibly empty).
    """
    if not isinstance(recent_events, dict):
        return []
    records = recent_events.get('records')
    if not isinstance(records, list) or not records:
        return []

    seen: Dict[str, Dict[str, Any]] = {}
    for row in records:
        if not isinstance(row, dict):
            continue
        host = str(row.get('host') or '').strip()
        if not host:
            continue
        # Skip records whose source/destination is the alert IP itself — those
        # represent the target host, not the observation host.  We use the
        # SIEM agent's hostname (typically distinct from the target IP).
        if host == excluded_ip:
            continue
        if host in seen:
            continue
        info = {
            'host': host,
            'os': str(row.get('os') or '').strip(),
            'arch': str(row.get('architecture') or '').strip(),
            'agent_id': str(row.get('agentId') or '').strip(),
            'agent_version': str(row.get('agentVersion') or '').strip(),
        }
        seen[host] = info
        if len(seen) >= max_hosts:
            break

    infra_objs: List[Dict[str, Any]] = []
    for host, info in seen.items():
        infra_id = _generate_deterministic_uuid(
            NAMESPACE_INFRASTRUCTURE,
            f"siem-host:{host}:{info.get('agent_id') or ''}",
            'infrastructure',
        )
        desc_parts = [f"SIEM telemetry source host '{host}' (Collector agent)."]
        if info.get('os'):
            desc_parts.append(f"OS: {info['os']}.")
        if info.get('arch'):
            desc_parts.append(f"Arch: {info['arch']}.")
        if info.get('agent_id'):
            desc_parts.append(f"Agent: {info['agent_id']}.")
        infra: Dict[str, Any] = {
            'type': 'infrastructure',
            'spec_version': '2.1',
            'id': infra_id,
            'created_by_ref': created_by_ref,
            'created': timestamp,
            'modified': timestamp,
            'name': f'SIEM host {host}',
            'description': ' '.join(desc_parts),
            'infrastructure_types': ['observation-point'],
        }
        if info.get('os'):
            infra['x_doa_os'] = info['os']
        if info.get('arch'):
            infra['x_doa_arch'] = info['arch']
        if info.get('agent_id'):
            infra['x_doa_agent_id'] = info['agent_id']
        if info.get('agent_version'):
            infra['x_doa_agent_version'] = info['agent_version']
        infra_objs.append(infra)
    return infra_objs


# Timestamp fields of a SIEM record, in the order _siem_recent_to_stix reads them.
_SIEM_ROW_TIME_FIELDS = ('_time', '@timestamp', 'timestamp', 'time', 'event_time', 'created_at')


def _attacker_source_description(
    attacker_ip: str,
    asset_ip: str,
    basis: Optional[Tuple[str, str]],
    existing_objects: List[Dict[str, Any]],
    object_origins: Optional[Dict[str, str]],
    siem_records: Optional[List[Any]],
) -> str:
    """Final build only: the 'Attacker <ip>' description, stating where the IP
    really came from.

    *basis* is what _build_attacker_asset_infrastructure picked the IP from:
    ``('alert-field', field)`` or ``('object', object id)``. *object_origins*
    maps an object id to the input that produced it (``alert``, ``opencti``,
    ``gnn`` or ``siem``), recorded by generate_stix_bundle as it collects
    them. Provenance stamps are not used: network-traffic never receives one.
    For a SIEM connection record the index and observation window are read
    from the records themselves (*siem_records*).
    """
    suffix = f'Source IP: {attacker_ip}.'
    kind, ref = basis if basis else ('', '')
    if kind == 'alert-field':
        return f'Adversary endpoint named by the alert itself (its {ref} field). {suffix}'
    obj = next(
        (o for o in existing_objects if isinstance(o, dict) and ref and o.get('id') == ref),
        {},
    )
    otype = str(obj.get('type') or 'object')
    origin = (object_origins or {}).get(ref, '')
    if origin == 'siem' and otype == 'network-traffic':
        rows = [
            r for r in (siem_records or [])
            if isinstance(r, dict)
            and str(r.get('laddr_ip') or r.get('src_ip') or '').strip() == attacker_ip
        ]
        text = 'Adversary endpoint taken from SIEM connection records retrieved for the alert'
        if not rows:
            return f'{text}. {suffix}'
        text += f': source address of {len(rows)} record(s)'
        if asset_ip and all(
            str(r.get('raddr_ip') or r.get('dst_ip') or '').strip() == asset_ip for r in rows
        ):
            text += f' to asset {asset_ip}'
        indexes = sorted({str(r.get('_index') or r.get('index') or '').strip() for r in rows} - {''})
        if indexes:
            text += f" in {', '.join(indexes)}"
        times = sorted(
            str(next((r.get(f) for f in _SIEM_ROW_TIME_FIELDS if r.get(f)), '') or '')
            for r in rows
        )
        times = [t for t in times if t]
        if times:
            text += f', observed {times[0]}' + (f' to {times[-1]}' if times[-1] != times[0] else '')
        return f'{text}. {suffix}'
    if origin == 'alert':
        return f'Adversary endpoint observed in alert evidence ({otype}). {suffix}'
    if origin == 'gnn':
        return f'Adversary endpoint taken from the correlation engine (GNN) reply ({otype}). {suffix}'
    if origin == 'siem':
        return f'Adversary endpoint taken from SIEM evidence retrieved for the alert ({otype}). {suffix}'
    if origin == 'opencti':
        return f'Adversary endpoint taken from OpenCTI/VAT data retrieved for the alert ({otype}). {suffix}'
    return f'Adversary endpoint taken from {otype} evidence in the bundle. {suffix}'


def _build_attacker_asset_infrastructure(
    alert: Dict[str, Any],
    existing_objects: List[Dict[str, Any]],
    vat_asset_objects: List[Dict[str, Any]],
    created_by_ref: str,
    timestamp: str,
    *,
    final_build: bool = False,
    object_origins: Optional[Dict[str, str]] = None,
    siem_records: Optional[List[Any]] = None,
    lineage_missing: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Emit Attacker and Asset Infrastructure SDOs plus their SROs.

    Two distinct infrastructure SDOs are produced when the alert evidence
    discriminates source (attacker) from destination (asset/target):

    * Attacker: ``infrastructure_types=['command-and-control']``,
      ``x_doa_role='attacker'`` — represents the adversary endpoint linked
      to its IPv4 SCO via a ``consists-of`` SRO.
    * Asset/target: ``infrastructure_types=['hosting-target']``,
      ``x_doa_role='target'`` — the compromised internal host/pod.
      Carries Kubernetes pod label (when known) under
      ``x_doa_k8s_labels['app.kubernetes.io/name']`` plus VAT-derived
      ``x_doa_os`` / ``x_doa_mac`` when a matching VAT x-asset exists.

    Resolution order for attacker/asset IPs:
      1. Explicit hints on any ``observed-data`` SDO:
         ``x_doa_attacker_ip`` / ``x_doa_asset_ip``.
      2. Explicit fields on the ``alert`` dict:
         ``attacker_ip`` / ``asset_ip`` / ``src_ip`` / ``dst_ip``.
      3. Final build of a SIEM alert: the alert's own address (``ip``) is the
         asset, and SIEM connection records give neither role (see below).
      4. URL host: any IPv4 found in a ``url`` SCO value → asset.
         Remaining IPv4 SCOs → attacker.

    Returns ``(attacker_infra | None, asset_infra | None, sros, extra_scos)``.
    ``extra_scos`` holds any newly-synthesised ipv4-addr SCOs (e.g. a node/host
    address surfaced only by SIEM enrichment).  The caller is responsible for
    appending the SDOs, SROs, and extra SCOs and adding their IDs to the
    report's ``object_refs``.

    ``final_build`` (final report only) makes the attacker description state
    where the IP came from, using ``object_origins`` and ``siem_records`` (see
    _attacker_source_description). Which IP is picked, and every object and
    edge built from it, do not change.
    """
    # Reject non-host / unspecified addresses (0.0.0.0, ::, broadcast, loopback):
    # SIEM connection records frequently carry 0.0.0.0 (unbound/listening socket),
    # which must never be emitted as an attacker/asset infrastructure IP.
    def _usable_host_ip(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except (ValueError, TypeError):
            return False
        return not (addr.is_unspecified or addr.is_loopback or addr.is_multicast
                    or addr.is_reserved or str(addr) == '255.255.255.255')

    # ─── Gather hints from observed-data SDOs and the alert dict ──────────
    attacker_ip: str = ''
    asset_ip: str = ''
    pod_label: str = ''
    service_name: str = ''
    product_name: str = ''
    host_name: str = ''
    # What the attacker IP was taken from, for the final build's description:
    # ('alert-field', field) or ('object', object id).
    attacker_basis: Optional[Tuple[str, str]] = None
    # Addresses a SIEM lineage observed-data names as the host the attack ran on
    # or the session it came from: the attacker's side, never the asset.
    attacker_side: Set[str] = set()

    for obj in existing_objects:
        if not isinstance(obj, dict) or obj.get('type') != 'observed-data':
            continue
        attacker_side |= {str(obj.get(k) or '').strip() for k in ('x_doa_attacker_host_ip', 'x_doa_attacker_origin_ip')}
        if not attacker_ip:
            attacker_ip = str(obj.get('x_doa_attacker_ip') or '').strip()
            if attacker_ip:
                attacker_basis = ('object', str(obj.get('id') or ''))
        if not asset_ip:
            asset_ip = str(obj.get('x_doa_asset_ip') or '').strip()
        if not pod_label:
            pod_label = str(obj.get('x_doa_asset_pod_label') or '').strip()
        details = obj.get('x_raw_details') if isinstance(obj.get('x_raw_details'), dict) else {}
        if not service_name:
            service_name = str(details.get('service') or '').strip()
        if not product_name:
            product_name = str(details.get('product') or '').strip()
        if not host_name:
            host_name = str(details.get('request_host') or details.get('host') or '').strip()

    if not attacker_ip:
        for field in ('attacker_ip', 'src_ip'):
            v = alert.get(field) if isinstance(alert, dict) else None
            if isinstance(v, str) and v.strip():
                attacker_ip = v.strip()
                attacker_basis = ('alert-field', field)
                break
    if not asset_ip:
        # Only EXPLICIT directional fields here.  The generic 'ip' / 'trigger_ip'
        # field is intentionally excluded: for a netflow anomaly it carries the
        # SOURCE (attacker) endpoint, so consuming it as the asset before the
        # network-traffic src/dst direction is derived would mislabel the
        # attacker IP as the victim asset.  It is handled as a late fallback.
        for field in ('asset_ip', 'dst_ip'):
            v = alert.get(field) if isinstance(alert, dict) else None
            if isinstance(v, str) and v.strip():
                asset_ip = v.strip()
                break

    # A SIEM alert names the host its rule matched on, so in the final report
    # that host is the asset. The SIEM connection records fetched afterwards are
    # query matches around it, and a record's local and remote addresses say
    # which end of a socket the collector saw, not who attacked whom: run 35 took
    # the alert's own pod as the attacker and a peer as the "compromised" asset,
    # and bound the courses of action to that peer. So for a SIEM alert only the
    # alert's own objects give a role; SIEM records (and any other source's
    # traffic records) give none. Provenance cannot tell them apart, since
    # network-traffic carries none, so the final build's origin map is used.
    # The pre-GNN build is left as it was.
    siem_alert_final = final_build and _alert_source_is_siem(alert)

    def _gives_role(obj: Dict[str, Any]) -> bool:
        if not siem_alert_final:
            return True
        return (object_origins or {}).get(str(obj.get('id') or '')) == 'alert'

    # DOA_ALERT_HOST_AS_ATTACKER_WITHOUT_LINEAGE: no SIEM lineage of the alert process
    # (lineage_missing), so the alert's own address is the attacker, not the asset.
    alert_host_attacker = False
    if siem_alert_final and lineage_missing and DOA_ALERT_HOST_AS_ATTACKER_WITHOUT_LINEAGE and not attacker_ip:
        _own_ip = str(alert.get('ip') or '').strip() if isinstance(alert, dict) else ''
        if _usable_host_ip(_own_ip):
            attacker_ip = _own_ip
            attacker_basis = ('alert-field', 'ip')
            attacker_side.add(_own_ip)
            alert_host_attacker = True

    if siem_alert_final and not asset_ip:
        _own_ip = str(alert.get('ip') or '').strip() if isinstance(alert, dict) else ''
        if _usable_host_ip(_own_ip) and _own_ip not in attacker_side:
            asset_ip = _own_ip

    # Network-traffic / indicator-pattern direction derivation.
    # Netflow evidence encodes direction: src_ref = adversary endpoint,
    # dst_ref = victim/target.  When explicit attacker/asset hints are absent
    # this prevents the source (attacker) IP from being mislabelled as the
    # asset (the previous single-IP fallback picked the first ipv4-addr SCO,
    # which for a netflow anomaly is the attacker).  Real-data only.
    def _ipv4_value_for_ref(ref_id: str) -> str:
        for o in existing_objects:
            if isinstance(o, dict) and o.get('id') == ref_id and o.get('type') == 'ipv4-addr':
                return str(o.get('value') or '').strip()
        return ''

    if not attacker_ip or not asset_ip:
        # Two-pass scan: first use input-bundle network-traffic (no SIEM provenance tag),
        # then fall back to SIEM-derived objects.  This prevents SIEM connection records
        # (which may reflect unrelated cluster traffic) from overriding the alert's own
        # netflow direction when an explicit src/dst relationship exists in the bundle.
        for _nt_pass in range(2):
            for obj in existing_objects:
                if not isinstance(obj, dict) or obj.get('type') != 'network-traffic':
                    continue
                if not _gives_role(obj):
                    continue  # a SIEM alert's final build: the alert's own objects only
                _prov = obj.get('x_doa_provenance') or []
                _is_siem_nt = 'SIEM evidence' in _prov
                if _nt_pass == 0 and _is_siem_nt:
                    continue  # first pass: input-bundle network-traffic only
                if _nt_pass == 1 and not _is_siem_nt:
                    continue  # second pass: SIEM-derived fallback only
                src_v = _ipv4_value_for_ref(str(obj.get('src_ref') or ''))
                dst_v = _ipv4_value_for_ref(str(obj.get('dst_ref') or ''))
                if siem_alert_final and src_v == asset_ip:
                    continue  # the alert's own host is not its attacker
                if not attacker_ip and _usable_host_ip(src_v):
                    attacker_ip = src_v
                    attacker_basis = ('object', str(obj.get('id') or ''))
                if not asset_ip and _usable_host_ip(dst_v):
                    asset_ip = dst_v
                if attacker_ip and asset_ip:
                    break
            if attacker_ip and asset_ip:
                break

    if not attacker_ip or not asset_ip:
        # Parse STIX indicator patterns of the form
        #   [network-traffic:src_ref.value = 'A' AND network-traffic:dst_ref.value = 'B']
        for obj in existing_objects:
            if not isinstance(obj, dict) or obj.get('type') != 'indicator':
                continue
            if not _gives_role(obj):
                continue
            pat = str(obj.get('pattern') or '')
            if 'network-traffic' not in pat:
                continue
            _sm = re.search(r"src_ref\.value\s*=\s*'([^']+)'", pat)
            _dm = re.search(r"dst_ref\.value\s*=\s*'([^']+)'", pat)
            if not attacker_ip and _sm:
                attacker_ip = _sm.group(1).strip()
                attacker_basis = ('object', str(obj.get('id') or ''))
            if not asset_ip and _dm:
                asset_ip = _dm.group(1).strip()
            if attacker_ip and asset_ip:
                break

    # URL-host fallback: if asset still unknown, scan url SCOs for an IPv4
    if not asset_ip:
        for obj in existing_objects:
            if not isinstance(obj, dict) or obj.get('type') != 'url':
                continue
            url_val = str(obj.get('value') or '')
            m = re.search(r'://([0-9]{1,3}(?:\.[0-9]{1,3}){3})', url_val)
            if m:
                try:
                    asset_ip = str(ipaddress.ip_address(m.group(1)))
                    break
                except ValueError:
                    continue

    # IPv4 SCO fallback: use ipv4-addr SCOs when no IP was resolved from alert
    # fields or URL hosts. Covers UC2-SC1 where the OpenCTI indicator bundle
    # carries the target host as an ipv4-addr SCO but the alert dict has no
    # dst_ip/asset_ip (the detection report omitted the target IP field).
    if not asset_ip:
        for obj in existing_objects:
            if not isinstance(obj, dict) or obj.get('type') != 'ipv4-addr':
                continue
            if alert_host_attacker and DOA_ASSET_NOT_FROM_SIEM_PEERS and not _gives_role(obj):
                continue  # a SIEM peer of the attacker's host is not its target
            val = str(obj.get('value') or '').strip()
            if val and val != attacker_ip and _usable_host_ip(val):
                asset_ip = val
                break

    # Generic single-host fallback: a non-directional alert 'ip' / 'trigger_ip'
    # is consumed ONLY here — after all direction-bearing evidence above
    # (network-traffic src/dst, indicator pattern, URL host, ipv4 SCO).  This
    # ensures a netflow SOURCE IP is never mislabelled as the asset once the
    # real destination is known.  When no direction exists at all it maps to the
    # asset (the historical single-host default).  Real-data only.
    if not asset_ip:
        for field in ('ip', 'trigger_ip'):
            v = alert.get(field) if isinstance(alert, dict) else None
            v = v.strip() if isinstance(v, str) else ''
            if v and v != attacker_ip:
                asset_ip = v
                break

    # Validate — reject unspecified/non-host addresses (0.0.0.0, ::, broadcast,
    # loopback) so they are never emitted as attacker/asset infrastructure.
    if not _usable_host_ip(attacker_ip):
        attacker_ip = ''
    if not _usable_host_ip(asset_ip):
        asset_ip = ''

    if not attacker_ip and not asset_ip:
        return None, None, [], []

    # ─── Collect ALL victim-side asset IPs (pod + node/host) ──────────────
    # A single Kubernetes workload is frequently identified by TWO distinct
    # real addresses: the CNI pod-overlay IP (e.g. 10.244.x.x, surfaced by the
    # netflow alert) AND the node/host or service IP (e.g. 10.5.x.x, surfaced
    # by SIEM enrichment as `x_doa_asset_ip` / `request_host`).  We keep BOTH
    # as labelled observables, each linked to the asset infrastructure, so the
    # Remediation Manager can pivot on either address.  Only REAL addresses
    # taken from the alert / SIEM evidence are emitted (no synthesis).
    asset_ip_candidates: List[str] = []

    def _add_asset_candidate(ip: str) -> None:
        ip = str(ip or '').strip()
        if not _usable_host_ip(ip):
            return
        if ip == attacker_ip or ip in attacker_side:
            return
        if ip not in asset_ip_candidates:
            asset_ip_candidates.append(ip)

    _add_asset_candidate(asset_ip)
    for obj in existing_objects:
        if not isinstance(obj, dict) or obj.get('type') != 'observed-data':
            continue
        _add_asset_candidate(obj.get('x_doa_asset_ip'))
        _add_asset_candidate(obj.get('x_doa_node_ip'))
        _add_asset_candidate(obj.get('x_doa_asset_node_ip'))
        details = obj.get('x_raw_details') if isinstance(obj.get('x_raw_details'), dict) else {}
        _add_asset_candidate(details.get('request_host'))
        _add_asset_candidate(details.get('host'))
        _add_asset_candidate(details.get('node_ip'))
        _add_asset_candidate(details.get('host_ip'))
    if isinstance(alert, dict):
        for field in ('asset_ip', 'ip', 'dst_ip', 'trigger_ip', 'node_ip',
                      'host_ip', 'pod_ip', 'request_host'):
            _add_asset_candidate(alert.get(field))

    # Pod-CIDR heuristic (configurable) to label each address pod vs node/host.
    # Default Flannel overlay 10.244.0.0/16; override via DOA_POD_CIDR.
    _pod_cidrs: List[Any] = []
    for _cidr in str(os.getenv('DOA_POD_CIDR', '10.244.0.0/16')).split(','):
        _cidr = _cidr.strip()
        if not _cidr:
            continue
        try:
            _pod_cidrs.append(ipaddress.ip_network(_cidr, strict=False))
        except ValueError:
            continue

    def _ip_role(ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return 'asset'
        for net in _pod_cidrs:
            if addr in net:
                return 'asset-pod'
        return 'asset-node'

    # ─── Locate IPv4 SCO IDs in existing_objects ──────────────────────────
    def _ipv4_id(ip: str) -> Optional[str]:
        if not ip:
            return None
        return _find_top_level_ip_id(existing_objects, ip)

    attacker_ipv4_id = _ipv4_id(attacker_ip)

    # ─── Build SDOs ──────────────────────────────────────────────────────
    sros: List[Dict[str, Any]] = []
    extra_scos: List[Dict[str, Any]] = []
    attacker_infra: Optional[Dict[str, Any]] = None
    asset_infra: Optional[Dict[str, Any]] = None

    if attacker_ip:
        attacker_id = _generate_deterministic_uuid(
            NAMESPACE_INFRASTRUCTURE,
            f"{attacker_ip}:attacker-infrastructure",
            'infrastructure',
        )
        attacker_infra = {
            'type': 'infrastructure',
            'spec_version': '2.1',
            'id': attacker_id,
            'created_by_ref': created_by_ref,
            'created': timestamp,
            'modified': timestamp,
            'name': f'Attacker {attacker_ip}',
            # Final build: say where the IP really came from. For an alert other
            # than the SIEM's it can come from SIEM connection records.
            'description': (
                _attacker_source_description(
                    attacker_ip, asset_ip, attacker_basis, existing_objects,
                    object_origins, siem_records,
                )
                if final_build else
                f'Adversary endpoint observed in alert evidence. Source IP: {attacker_ip}.'
            ),
            'infrastructure_types': ['command-and-control'],
            'x_doa_role': 'attacker',
            'x_doa_attacker_ip': attacker_ip,
        }
        if attacker_ipv4_id:
            for _o in existing_objects:
                if isinstance(_o, dict) and _o.get('id') == attacker_ipv4_id:
                    _o.setdefault('x_doa_ip_role', 'attacker')
                    break
            sros.append(_make_relationship(
                source_ref=attacker_id,
                target_ref=attacker_ipv4_id,
                relationship_type='consists-of',
                seed=f"{attacker_id}:{attacker_ipv4_id}:consists-of:attacker-ip",
                timestamp=timestamp,
                description=f'Attacker infrastructure is identified by IPv4 address {attacker_ip}.',
                created_by_ref=created_by_ref,
            ))

    if asset_ip:
        # Enrich from VAT x-asset record if available
        os_name = ''
        mac_addr = ''
        if vat_asset_objects:
            vat_match = next(
                (o for o in vat_asset_objects
                 if isinstance(o, dict)
                 and o.get('type') == 'x-asset'
                 and str(o.get('ip', '')) == asset_ip),
                None,
            )
            if vat_match:
                os_name = str(vat_match.get('os-name') or vat_match.get('os_name') or '').strip()
                mac_addr = str(vat_match.get('mac') or vat_match.get('mac_address') or '').strip()

        asset_id = _generate_deterministic_uuid(
            NAMESPACE_INFRASTRUCTURE,
            f"{asset_ip}:asset-infrastructure",
            'infrastructure',
        )
        # Classify every collected victim-side address as pod vs node/host so
        # the RM sees BOTH identities of the same workload, each labelled.
        _pod_ips = [ip for ip in asset_ip_candidates if _ip_role(ip) == 'asset-pod']
        _node_ips = [ip for ip in asset_ip_candidates if _ip_role(ip) == 'asset-node']

        desc_parts = [f'Compromised internal asset observed in alert evidence. Asset IP: {asset_ip}.']
        if _pod_ips:
            desc_parts.append(f"Pod IP(s): {', '.join(_pod_ips)}.")
        if _node_ips:
            desc_parts.append(f"Node/host IP(s): {', '.join(_node_ips)}.")
        if pod_label:
            desc_parts.append(f'Kubernetes pod: {pod_label}.')
        if service_name:
            desc_parts.append(f'Service: {service_name}.')
        if product_name:
            desc_parts.append(f'Product: {product_name}.')
        if os_name:
            desc_parts.append(f'OS: {os_name}.')
        if mac_addr:
            desc_parts.append(f'MAC: {mac_addr}.')
        asset_name = f'Asset {asset_ip}'
        if pod_label:
            asset_name = f'Asset {asset_ip} ({pod_label})'

        asset_infra = {
            'type': 'infrastructure',
            'spec_version': '2.1',
            'id': asset_id,
            'created_by_ref': created_by_ref,
            'created': timestamp,
            'modified': timestamp,
            'name': asset_name,
            'description': ' '.join(desc_parts),
            'infrastructure_types': ['hosting-target'],
            'x_doa_role': 'target',
            'x_doa_asset_ip': asset_ip,
        }
        if _pod_ips:
            asset_infra['x_doa_pod_ip'] = _pod_ips[0]
            asset_infra['x_doa_pod_ips'] = _pod_ips
        if _node_ips:
            asset_infra['x_doa_node_ip'] = _node_ips[0]
            asset_infra['x_doa_node_ips'] = _node_ips
        if pod_label:
            asset_infra['x_doa_pod_label'] = pod_label
            asset_infra['x_doa_k8s_labels'] = {'app.kubernetes.io/name': pod_label}
        if service_name:
            asset_infra['x_doa_service'] = service_name
        if product_name:
            asset_infra['x_doa_product'] = product_name
        if host_name:
            asset_infra['x_doa_hostname'] = host_name
        if os_name:
            asset_infra['x_doa_os'] = os_name
        if mac_addr:
            asset_infra['x_doa_mac'] = mac_addr

        # Link EVERY victim-side address (pod + node/host) to the asset
        # infrastructure via `consists-of`, ensuring each address exists as a
        # labelled ipv4-addr SCO.  Both addresses therefore connect to the
        # attack subgraph (attacker --targets--> asset, AP --targets--> asset).
        for _cand_ip in asset_ip_candidates:
            _role = _ip_role(_cand_ip)
            _sco_id = _find_top_level_ip_id(existing_objects, _cand_ip)
            if not _sco_id:
                _sco_id = _generate_deterministic_uuid(
                    NAMESPACE_OBSERVABLE, _cand_ip, 'ipv4-addr'
                )
                extra_scos.append({
                    'type': 'ipv4-addr',
                    'spec_version': '2.1',
                    'id': _sco_id,
                    'value': _cand_ip,
                    'x_doa_ip_role': _role,
                })
            else:
                for _o in existing_objects:
                    if isinstance(_o, dict) and _o.get('id') == _sco_id:
                        _o.setdefault('x_doa_ip_role', _role)
                        break
            sros.append(_make_relationship(
                source_ref=asset_id,
                target_ref=_sco_id,
                relationship_type='consists-of',
                seed=f"{asset_id}:{_sco_id}:consists-of:asset-ip",
                timestamp=timestamp,
                description=f'Asset infrastructure is identified by IPv4 address {_cand_ip} ({_role}).',
                created_by_ref=created_by_ref,
            ))

    # NOTE: Evidence-binding SROs (observed-data → infra, indicator → infra,
    # attack-pattern → infra, vulnerability → infra, course-of-action → infra,
    # attacker_infra → asset_infra) are emitted in the late-stage
    # `Infrastructure SDO SROs` block of `generate_stix_bundle`, AFTER
    # `selected_objects` is stable.  Emitting them here results in dangling
    # source/target refs because intermediate dedup/compaction stages rewrite
    # or drop observed-data / indicator IDs.  We keep here only the
    # `consists-of` SROs from each infra to its IPv4 SCO because those IDs
    # are deterministic UUIDv5 over the IP value and survive every dedup.

    return attacker_infra, asset_infra, sros, extra_scos


def _run_use_case(alert: Dict[str, Any]) -> str:
    """The run's use case from how its alert came in: the context's own, else a
    SIEM alert is UC3-SC1 and a report from the OpenCTI playbook is UC2-SC1."""
    if not isinstance(alert, dict):
        return ''
    ctx = alert.get('context') if isinstance(alert.get('context'), dict) else {}
    if ctx.get('use_case'):
        return str(ctx['use_case'])
    if str(alert.get('source') or '').lower() in ('siem', 'sigma', 'wazuh', 'elastic'):
        return 'UC3-SC1'
    if str(alert.get('type') or '').lower() == 'opencti_playbook':
        return 'UC2-SC1'
    return ''


# STIX 2.1 indicator-type-ov.
_STIX_INDICATOR_TYPES = ('anomalous-activity', 'anonymization', 'benign', 'compromised',
                         'malicious-activity', 'attribution', 'unknown')

# CVSS fields of OpenCTI's vulnerabilities, newest scheme first:
# (vector, base score, base severity, version when the vector has no prefix).
_OPENCTI_CVSS_SCHEMES = (
    ('x_opencti_cvss_vector_string', 'x_opencti_cvss_base_score', 'x_opencti_cvss_base_severity', ''),
    ('x_opencti_cvss_v4_vector_string', 'x_opencti_cvss_v4_base_score', 'x_opencti_cvss_v4_base_severity', '4.0'),
    ('x_opencti_cvss_v2_vector_string', 'x_opencti_cvss_v2_base_score', '', '2.0'),
)


def _align_final_with_rm_reference(objects: List[Dict[str, Any]], alert: Dict[str, Any],
                                   vuln_scores: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
    """Add the fields of the reference UC3-SC1 message to the Remediation
    Manager (docs/helpers/1009) next to the final bundle's own, only from data
    the bundle already holds plus OpenCTI's own CVSS values. A field already
    set (from the alert or VAT) is kept. Called for the final build only: the
    pre-GNN bundle the GNN receives never passes here.

    *vuln_scores*: OpenCTI's CVE values, read by the workflow before the timed
    build (fetch_vulnerability_scores); None reads them here."""
    report = next((o for o in objects if o.get('type') == 'report'), None)
    # The use case of every run, not only UC3-SC3.
    if report is not None and not report.get('x_doa_use_case'):
        use_case = _run_use_case(alert)
        if use_case:
            report['x_doa_use_case'] = use_case

    infra = [o for o in objects if o.get('type') == 'infrastructure']
    attacker_ip = next((str(o['x_doa_attacker_ip']) for o in infra
                        if o.get('x_doa_role') == 'attacker' and o.get('x_doa_attacker_ip')), '')
    asset = next((o for o in infra if o.get('x_doa_role') == 'target' and o.get('x_doa_asset_ip')), None)
    asset_ip = str(asset['x_doa_asset_ip']) if asset else ''
    # The asset's pod, from SIEM rows of the same pod IP (_siem_k8s_context).
    if asset is not None and not asset.get('x_doa_pod_label'):
        pod = next((o for o in objects if o.get('x_doa_k8s_pod') and str(o.get('x_doa_k8s_pod_ip') or '') == asset_ip),
                   None)
        if pod is not None:
            asset['x_doa_pod_label'] = pod['x_doa_k8s_pod']
            asset.setdefault('x_doa_k8s_labels', {'app.kubernetes.io/name': pod['x_doa_k8s_pod']})
            if pod.get('x_doa_k8s_service'):
                asset.setdefault('x_doa_service', pod['x_doa_k8s_service'])

    # Observed-data: the attacker and asset it shows, and the SIEM lookup behind it.
    ip_by_id = {o['id']: str(o.get('value')) for o in objects if o.get('type') == 'ipv4-addr' and o.get('id')}
    pod_label = str((asset or {}).get('x_doa_pod_label') or '')
    for od in (o for o in objects if o.get('type') == 'observed-data'):
        ips = [ip_by_id[r] for r in od.get('object_refs') or [] if r in ip_by_id]
        if attacker_ip and attacker_ip in ips:
            od.setdefault('x_doa_attacker_ip', attacker_ip)
        if asset_ip and asset_ip in ips:
            od.setdefault('x_doa_asset_ip', asset_ip)
            if pod_label:
                od.setdefault('x_doa_asset_pod_label', pod_label)
        if od.get('x_doa_siem_source') and not od.get('x_doa_siem') and ips:
            # Rows came back, so the SIEM answered the lookup (HTTP 200).
            od['x_doa_siem'] = {'ioc_type': 'ip', 'ioc_value': ips[0], 'query': None,
                                'meta': {'status': 200, 'source': od['x_doa_siem_source']}}

    # The SIEM's own Sigma fields back on the alert's observed-data: dedup keeps
    # only x_doa_ custom fields, and the Remediation Manager matches x_sigma_tags.
    alert_bundle = alert.get('opencti_bundle') if isinstance(alert, dict) and isinstance(
        alert.get('opencti_bundle'), dict) else {}
    sigma = {o.get('id'): {k: v for k, v in o.items() if k.startswith('x_sigma_')}
             for o in alert_bundle.get('objects') or [] if isinstance(o, dict) and o.get('type') == 'observed-data'}
    for od in (o for o in objects if o.get('type') == 'observed-data'):
        for key, value in (sigma.get(od.get('id')) or {}).items():
            od.setdefault(key, value)

    # STIX indicator_types: the indicator's own labels that name a STIX
    # indicator type, else malicious-activity for DOA's own detection indicators.
    doa_id = (report or {}).get('created_by_ref')
    for ind in (o for o in objects if o.get('type') == 'indicator'):
        if ind.get('indicator_types'):
            continue
        named = [l for l in ind.get('labels') or [] if l in _STIX_INDICATOR_TYPES]
        if named:
            ind['indicator_types'] = named
        elif doa_id and ind.get('created_by_ref') == doa_id:
            ind['indicator_types'] = ['malicious-activity']

    # CVSS vector, version, score and severity, the CWE ids and whether CISA
    # lists the CVE as known exploited (KEV), from OpenCTI.
    vulns = [o for o in objects if o.get('type') == 'vulnerability'
             and str(o.get('name') or '').upper().startswith('CVE-')
             and not (o.get('x_doa_cvss_vector') and o.get('x_doa_cwe_ids') and o.get('x_doa_cisa_kev'))]
    if not vulns:
        return
    scores = vuln_scores
    if scores is None:
        try:
            from app.services.opencti import fetch_vulnerability_scores
            scores = fetch_vulnerability_scores([str(v['name']) for v in vulns][:50])
        except Exception as exc:  # noqa: BLE001
            logger.debug("OpenCTI CVSS values skipped: %s", exc)
            return
    for vuln in vulns:
        found = scores.get(str(vuln['name']).upper()) or {}
        for vector_key, score_key, severity_key, version in _OPENCTI_CVSS_SCHEMES:
            if not (found.get(vector_key) or found.get(score_key) is not None):
                continue
            vector = str(found.get(vector_key) or '')
            prefix = re.match(r'CVSS:(\d+(?:\.\d+)?)/', vector)
            if vector:
                vuln.setdefault('x_doa_cvss_vector', vector)
                if prefix or version:
                    vuln.setdefault('x_doa_cvss_version', prefix.group(1) if prefix else version)
            if found.get(score_key) is not None:
                vuln.setdefault('x_doa_cvss_score', found[score_key])
            if severity_key and found.get(severity_key):
                vuln.setdefault('x_doa_cvss_severity', str(found[severity_key]).upper())
            break
        cwes = list(dict.fromkeys(c.upper() for c in re.findall(r'CWE-\d+', str(found.get('x_opencti_cwe') or ''), re.I)))
        if cwes and not vuln.get('x_doa_cwe_ids'):
            vuln['x_doa_cwe_ids'] = cwes
        # Only a "listed" answer is a fact: OpenCTI's false can mean "not checked".
        if found.get('x_opencti_cisa_kev') is True:
            vuln['x_doa_cisa_kev'] = True


# Reasons the final build leaves an input object out that say nothing against the
# object itself: with DOA_KEEP_INPUT_OBJECTS such an object is carried back.
_COVERAGE_CARRIED_REASONS = frozenset({
    'per-type limit', 'vulnerability allow-list', 'no report slot for its type',
    'mitigation relevance filter', 'not connected to any kept object',
})


def _coverage_keys(obj: Dict[str, Any]) -> List[Any]:
    """What makes two objects the same finding for the coverage ledger: the
    pattern of an indicator, the value of an SCO, the refs of an observed-data,
    the technique id of an attack-pattern, the name of any other named object."""
    keys: List[Any] = []
    if obj.get('type') == 'indicator' and obj.get('pattern'):
        keys.append(('indicator', str(obj['pattern'])))
    value_key = _sco_value_key(obj)
    if value_key:
        keys.append(value_key)
    if obj.get('type') == 'observed-data' and _observed_data_signature(obj):
        keys.append(('observed-data', _observed_data_signature(obj)))
    technique_id = recover_technique_id(obj) if obj.get('type') == 'attack-pattern' else ''
    if technique_id:
        keys.append(('attack-pattern', technique_id.upper()))
    elif obj.get('name') and obj.get('type') not in STIX_SCO_TYPES:
        keys.append((obj.get('type'), str(obj['name']).strip().lower()))
    return keys


def _input_report_coverage(
    input_bundle: Any,
    final_objects: List[Dict[str, Any]],
    snapshots: List[Tuple[str, Set[str]]],
    *,
    merged_ids: Dict[str, str],
    replaced_ids: Dict[str, str],
    protected_ids: Set[str],
    own_identity_keys: List[str],
    allowed_vulnerability_names: Optional[Set[str]],
    validation_dropped: Set[str],
) -> Dict[str, Any]:
    """Final build: what became of each object and relationship of the input
    report (*input_bundle*, the alert's bundle as received). One entry per item
    the final report does not hold under its own id, with the reason.

    *snapshots* are the object (and, for 'relationships', relationship) ids
    after each selection stage of generate_stix_bundle, in order; an object's
    reason comes from the first stage after which it was gone. DOA's own output
    from an earlier run (created by DOA) is counted, not listed."""
    final_by_id = {str(o.get('id')): o for o in final_objects if isinstance(o, dict) and o.get('id')}
    final_by_key: Dict[Any, str] = {}
    triples: Dict[Tuple[str, str, str], str] = {}
    for oid, obj in final_by_id.items():
        if obj.get('type') == 'relationship':
            triples.setdefault((str(obj.get('source_ref')), str(obj.get('target_ref')),
                                str(obj.get('relationship_type'))), oid)
        else:
            for key in _coverage_keys(obj):
                final_by_key.setdefault(key, oid)
    stages = [(label, ids) for label, ids in snapshots if label != 'relationships']
    selected_rel_ids = next((ids for label, ids in snapshots if label == 'relationships'), set())
    before_relationships = next((ids for label, ids in snapshots if label == 'selection'), set())

    def _object_reason(obj: Dict[str, Any]) -> Tuple[str, Optional[str]]:
        oid, otype = str(obj.get('id')), str(obj.get('type') or '')
        if oid in replaced_ids:
            return "replaced by DOA's own mitigation", replaced_ids[oid]
        kept = merged_ids.get(oid)
        for _hop in range(5):  # the kept copy may itself have been merged later
            kept = merged_ids.get(kept, kept) if kept else kept
        if kept and kept in final_by_id:
            return 'merged into a kept object', kept
        if otype not in ALLOWED_EVIDENCE_OBJECT_TYPES:
            return 'type not used in DOA reports', None
        same = next((final_by_key[k] for k in _coverage_keys(obj) if final_by_key.get(k) not in (None, oid)), None)
        if same:
            return 'merged into a kept object', same
        # Merged into a copy that was dropped later: the copy's reason.
        stage = next((label for label, ids in stages if (kept or oid) not in ids), '')
        if stage == 'dedup':
            filtered = _filter_reason(obj, protected_ids)
            return (f'filtered: {filtered}' if filtered else 'dropped in deduplication'), None
        if stage == 'no-attack-id':
            return 'attack-pattern without an ATT&CK technique id', None
        if stage == 'compaction':
            if REPORT_OBJECT_LIMITS.get(otype) is None:
                return 'no report slot for its type', None
            if (otype == 'vulnerability' and allowed_vulnerability_names is not None
                    and str(obj.get('name') or '').upper() not in allowed_vulnerability_names
                    and 'potential' not in (obj.get('labels') or [])):
                return 'vulnerability allow-list', None
            return 'per-type limit', None
        if stage == 'selection':
            return {'course-of-action': 'mitigation relevance filter',
                    'attack-pattern': 'mitigation typed as attack-pattern'}.get(otype, 'unattributed'), None
        if stage == 'hygiene' and otype == 'software':
            return 'software is not exported', None
        if stage == 'hygiene' and oid in validation_dropped:
            return 'failed STIX validation', None
        if stage == 'hygiene' and otype == 'network-traffic':
            return 'network-traffic with no IP left', None
        if stage == 'hygiene' and otype == 'observed-data':
            return 'observed-data with none of its objects left', None
        if stage in ('orphan', 'hygiene'):
            return 'not connected to any kept object', None
        return 'unattributed', None

    objects = [o for o in ((input_bundle or {}).get('objects') or []) if isinstance(o, dict) and o.get('id')]
    out: Dict[str, Any] = {'input_objects': 0, 'input_relationships': 0, 'doa_authored': 0, 'entries': []}
    kept_as: Dict[str, str] = {}
    object_reason: Dict[str, str] = {}
    for obj in objects:
        otype = str(obj.get('type'))
        if otype in ('identity', 'report', 'marking-definition', 'relationship'):
            continue
        if own_identity_keys and str(obj.get('created_by_ref') or '') in own_identity_keys:
            out['doa_authored'] += 1
            continue
        out['input_objects'] += 1
        if str(obj['id']) in final_by_id:
            continue
        reason, kept = _object_reason(obj)
        object_reason[str(obj['id'])] = reason
        if kept:
            kept_as[str(obj['id'])] = kept
        out['entries'].append({'id': obj['id'], 'type': otype, 'name': obj.get('name') or obj.get('value'),
                               'reason': reason, **({'kept_as': kept} if kept else {})})
    for rel in objects:
        if rel.get('type') != 'relationship':
            continue
        if own_identity_keys and str(rel.get('created_by_ref') or '') in own_identity_keys:
            out['doa_authored'] += 1
            continue
        out['input_relationships'] += 1
        rid = str(rel['id'])
        if rid in final_by_id:
            continue
        src = kept_as.get(str(rel.get('source_ref')), str(rel.get('source_ref')))
        tgt = kept_as.get(str(rel.get('target_ref')), str(rel.get('target_ref')))
        entry: Dict[str, Any] = {'id': rid, 'type': 'relationship', 'name': rel.get('relationship_type'),
                                 'source_ref': src, 'target_ref': tgt}
        # The end that keeps it out, when DOA_KEEP_INPUT_OBJECTS carries the other one.
        missing = min((ref for ref in (src, tgt) if ref not in final_by_id), default=None,
                      key=lambda ref: object_reason.get(ref) in _COVERAGE_CARRIED_REASONS)
        if src == tgt:
            entry['reason'] = 'joins an object to itself after a merge'
        elif missing:
            entry.update(reason='endpoint not in report', endpoint=missing,
                         endpoint_reason=object_reason.get(missing, 'not in the input report'))
        elif (src, tgt, str(rel.get('relationship_type'))) in triples:
            entry.update(reason='same assertion kept', kept_as=triples[(src, tgt, str(rel.get('relationship_type')))])
        elif rid not in selected_rel_ids and not (src in before_relationships and tgt in before_relationships):
            entry['reason'] = 'an endpoint joined the report after relationship selection'
        elif rid not in selected_rel_ids:
            entry['reason'] = 'relationship limit (DOA_MAX_RELATIONSHIPS)'
        else:
            entry['reason'] = 'unattributed'
        out['entries'].append(entry)
    return out


def _carry_input_objects(
    coverage: Dict[str, Any],
    cleaned_by_id: Dict[str, Dict[str, Any]],
    relationships_by_id: Dict[str, Dict[str, Any]],
    final_objects: List[Dict[str, Any]],
    *,
    primary_identity_id: str,
    provenance_by_triple: Dict[Tuple[str, str, str], List[str]],
    merged_ends: bool = False,
    fight_techniques_from: Any = (),
) -> List[Dict[str, Any]]:
    """DOA_KEEP_INPUT_OBJECTS: the input objects the final build left out for a
    reason in _COVERAGE_CARRIED_REASONS, then the input relationships whose two
    ends are in the report, cleaned as the build cleans its own and marked
    x_doa_carried_input. *cleaned_by_id* and *relationships_by_id* hold the
    build's cleaned copies. Marks the carried entries of *coverage*.

    *fight_techniques_from* (DOA_CARRY_FIGHT_TECHNIQUES): the input report's objects;
    its MITRE FiGHT techniques, which the build leaves out for having no ATT&CK id
    (after merging them into copies of its own), are carried from it under their own
    ids. *merged_ends* (DOA_CARRY_MERGED_END_RELATIONSHIPS): a relationship end merged
    into a kept object points at that object; the relationship keeps its id."""
    final_ids = {str(o.get('id')) for o in final_objects if isinstance(o, dict) and o.get('id')}
    entries = {str(e['id']): e for e in coverage.get('entries') or []}
    objs = [
        _compact_object_for_rm(dict(cleaned_by_id[oid])) for oid, e in entries.items()
        if e['type'] != 'relationship' and e['reason'] in _COVERAGE_CARRIED_REASONS and oid in cleaned_by_id
    ]
    objs, _invalid = validate_stix_objects(objs)
    received = {str(o.get('id')): o for o in fight_techniques_from or [] if isinstance(o, dict)}
    fight = [
        _compact_object_for_rm(_normalize_stix_timestamps(_strip_custom_properties(_strip_opencti_metadata(
            _to_stix_dict(received[oid]))))) for oid, e in entries.items()
        if e['reason'] == 'attack-pattern without an ATT&CK technique id' and oid in received
        and any(_FIGHT_ID_RE.fullmatch(str(r.get('external_id') or '').strip())
                for r in received[oid].get('external_references') or [] if isinstance(r, dict))
    ]
    fight_ids = {str(o['id']) for o in fight}
    objs += fight
    kept_as = {oid: str(e['kept_as']) for oid, e in entries.items()
               if merged_ends and e['reason'] == 'merged into a kept object' and e.get('kept_as')}
    # Every ref resolves within the report, as for the build's own objects; one
    # that loses a single *_ref (a sighting's sighting_of_ref) is not carried.
    single_refs = {str(o['id']): {k for k in o if k.endswith('_ref') and k != 'created_by_ref'} for o in objs}
    stubs = [{'id': oid} for oid in final_ids]
    for _pass in range(2):  # the second pass catches refs to an object the first dropped
        pruned, _ = _prune_dangling_refs(stubs + objs, [], default_identity_id=primary_identity_id)
        objs = [o for o in pruned if o.get('type') and single_refs[str(o['id'])] <= set(o)]
    known = final_ids | {str(o['id']) for o in objs}
    triples = {(str(o.get('source_ref')), str(o.get('target_ref')), str(o.get('relationship_type')))
               for o in final_objects if isinstance(o, dict) and o.get('type') == 'relationship'}
    rels: List[Dict[str, Any]] = []
    for rid, e in entries.items():
        rel = relationships_by_id.get(rid)
        if e['type'] != 'relationship' or rel is None:
            continue
        if str(e.get('source_ref')) in fight_ids or str(e.get('target_ref')) in fight_ids:
            # An edge of a carried FiGHT technique, which the build had pointed at its own copy.
            rel = {**_to_stix_dict(rel), 'source_ref': e['source_ref'], 'target_ref': e['target_ref']}
        elif str(rel.get('source_ref')) in kept_as or str(rel.get('target_ref')) in kept_as:
            rel = {**_to_stix_dict(rel), 'source_ref': kept_as.get(str(rel.get('source_ref')), rel.get('source_ref')),
                   'target_ref': kept_as.get(str(rel.get('target_ref')), rel.get('target_ref'))}
        triple = (str(rel.get('source_ref')), str(rel.get('target_ref')), str(rel.get('relationship_type')))
        if triple[0] == triple[1] or triple[0] not in known or triple[1] not in known or triple in triples:
            continue
        triples.add(triple)
        rel = _normalize_stix_timestamps(_strip_custom_properties(_strip_opencti_metadata(_to_stix_dict(rel))))
        rels.append(_compact_object_for_rm(_stamp_relationship_provenance(rel, provenance_by_triple)))
    objs, rels = _prune_dangling_refs(stubs + objs, rels, default_identity_id=primary_identity_id)
    carried = [o for o in objs if o.get('type')] + rels
    for obj in carried:
        obj['x_doa_carried_input'] = True
        entries[str(obj['id'])]['carried'] = True
    return carried


def _without_carried_input(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """*bundle* less the input objects DOA_KEEP_INPUT_OBJECTS carried into the
    final report: doa_rm and doa_fa hold what DOA's selection made, as before."""
    objects = bundle.get('objects') or []
    carried = {o.get('id') for o in objects if isinstance(o, dict) and o.get('x_doa_carried_input')}
    if not carried:
        return bundle
    kept = []
    for obj in objects:
        if isinstance(obj, dict) and obj.get('id') in carried:
            continue
        if isinstance(obj, dict) and obj.get('type') == 'report' and isinstance(obj.get('object_refs'), list):
            obj = {**obj, 'object_refs': [ref for ref in obj['object_refs'] if ref not in carried]}
        kept.append(obj)
    return {**bundle, 'objects': kept}


def generate_stix_bundle(
    merged_cti: Dict[str, Any],
    *,
    skip_vuln_descriptions: bool = False,
    final_build: bool = False,
    coverage_out: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Generate STIX 2.1 bundle preserving input objects only (no AI enrichment).

    Multi-stage processing:
    1. Create normalized identity (used for all objects)
    2. Collect objects from input bundles
    3. Filter and deduplicate objects
    4. Validate relationships (source/target exist)
    5. Generate final bundle with metadata cleanup

    Args:
        merged_cti: Dictionary containing:
            - opencti_bundle: STIX bundle from OpenCTI alert
            - gnn_bundle: STIX bundle from GNN prediction
            - siem_data: Optional SIEM data
        final_build: True ONLY for the final report (app/main.py, after the GNN
            reply). The pre-GNN report, which is what the correlation engine
            receives, is built with the default and must stay exactly as it is;
            tests/test_pre_gnn_guard.py pins it. Output-quality fixes are gated
            on this flag so they can never reach the GNN's input.
        coverage_out: final build only. Receives what became of each object and
            relationship of the input report (_input_report_coverage).

    Returns:
        STIX 2.1 bundle with input objects + basic indicators (clean, deduplicated)
    """
    try:
        timestamp = get_stix_formatted_time()
        author_identity = _build_author_identity(merged_cti.get('author_identity'), timestamp)
        primary_identity_id = author_identity['id']
        Identity(**author_identity)  # validate the author identity (raises on a malformed one)
        
        # Extract bundles from merged CTI. These may be missing or explicitly None
        # (e.g., bundle-driven workflow that skips OpenCTI).
        opencti_bundle = merged_cti.get('opencti_bundle') or {}
        gnn_bundle = merged_cti.get('gnn_bundle') or {}
        # "objects": null (or any non-list) reads as an empty bundle, not a crash.
        if isinstance(opencti_bundle, dict) and not isinstance(opencti_bundle.get('objects', []), list):
            opencti_bundle = {**opencti_bundle, 'objects': []}
        if isinstance(gnn_bundle, dict) and not isinstance(gnn_bundle.get('objects', []), list):
            gnn_bundle = {**gnn_bundle, 'objects': []}
        alert = merged_cti.get('alert') or {}
        analysis_result = merged_cti.get('analysis_result') or {}
        vat_asset_objects = merged_cti.get('vat_asset_objects') or []
        report_context = _build_report_context(
            opencti_bundle, gnn_bundle, alert, analysis_result, timestamp,
            final_build=final_build,
        )

        # Normalize GNN/predicted bundle IDs to match OpenCTI-exported STIX IDs.
        # This fixes common mismatches like:
        #   OpenCTI: indicator--367d... with x_opencti_id a82a...
        #   GNN:     indicator--a82a...
        gnn_bundle, protected_ids = _normalize_gnn_bundle_ids(opencti_bundle, gnn_bundle)
        if final_build and DOA_GNN_PREDICTIONS_ONLY and _alert_is_uc3sc3(alert):
            _input_ids = {str(o.get('id')) for o in (opencti_bundle.get('objects') or []) if isinstance(o, dict)}
            gnn_bundle = _gnn_predictions_only(gnn_bundle, {
                *_input_ids,
                *((merged_cti.get('x_doa_pre_gnn_derived') or {}).get('object_ids') or []),
            }, anchor_ids=_input_ids if DOA_GNN_ANCHORED_PREDICTIONS else None)

        logger.info(f"Processing OpenCTI bundle with {len(opencti_bundle.get('objects', []))} objects")
        logger.info(f"Processing GNN bundle with {len(gnn_bundle.get('objects', []))} objects")
        
        # Track processed object IDs to avoid duplicates.
        # NOTE: We intentionally allow duplicate indicators to be collected so we can merge
        # content across sources (e.g., OpenCTI revoked indicator + predicted active indicator).
        processed_ids: Set[str] = set()

        # Final build: the ids left after each selection stage, so the input report's
        # objects can be told apart by where they left (_input_report_coverage).
        _cov_snaps: List[Tuple[str, Set[str]]] = []
        _cov_on = final_build and (coverage_out is not None or DOA_KEEP_INPUT_OBJECTS)

        def _cov_snap(label: str, objs: List[Any]) -> None:
            if _cov_on:
                _cov_snaps.append((label, {str(o.get('id')) for o in objs if isinstance(o, dict) and o.get('id')}))

        # Final build, SIEM-source alert (UC3): the SIEM partner's own objects
        # travel in opencti_bundle next to real VAT/OpenCTI content and receive
        # the same 'VAT/OpenCTI source' stamp below, although neither source
        # produced them. Record which ones they are, and which indicators are
        # derived from them, so they can be relabelled 'Alert context' once the
        # selection is done. UC2 alerts, whose report does come from OpenCTI, keep
        # the stamp.
        _alert_own_ids: Set[str] = set()
        _alert_own_indicator_ids: Set[str] = set()
        _other_indicator_ids: Set[str] = set()
        if final_build and _alert_source_is_siem(alert):
            _alert_bundle = alert.get('opencti_bundle')
            _alert_own_ids = {
                str(o.get('id'))
                for o in ((_alert_bundle.get('objects') if isinstance(_alert_bundle, dict) else None) or [])
                if isinstance(o, dict) and o.get('id')
            }

        # Process OpenCTI bundle objects
        collected_objects: List[Dict[str, Any]] = []
        opencti_relationships = []
        if opencti_bundle and 'objects' in opencti_bundle:
            for obj in opencti_bundle['objects']:
                obj_type = obj.get('type')
                obj_id = obj.get('id')
                
                if obj_type != 'indicator' and obj_id in processed_ids:
                    continue
                
                # Skip identity and report objects (we create our own)
                if obj_type in ['identity', 'report']:
                    continue
                
                # Add relevant STIX objects
                if obj_type in ALLOWED_EVIDENCE_OBJECT_TYPES:
                    collected_objects.append(obj)
                    if obj_type != 'indicator':
                        processed_ids.add(obj_id)
                    
                    # Create basic indicator for observable types (not for existing indicators).
                    # In strict evidence-only mode we still generate indicators from file SCOs
                    # in the INPUT bundle (SCAR/OpenCTI), because those hashes are authoritative
                    # evidence — not inferred from generic SIEM observations.
                    _gen_indicator = (
                        not _strict_evidence_only_enabled()
                        or obj_type == 'file'  # always generate from input-bundle file hashes
                    )
                    if _gen_indicator and obj_type in ['file', 'domain-name', 'ipv4-addr', 'ipv6-addr',
                                   'url', 'email-addr']:
                        indicator = _create_indicator_from_observable(obj, primary_identity_id, timestamp)
                        if indicator:
                            indicator = _to_stix_dict(indicator)
                            collected_objects.append(indicator)
                            if _alert_own_ids:
                                (_alert_own_indicator_ids if obj_id in _alert_own_ids
                                 else _other_indicator_ids).add(str(indicator.get('id') or ''))

                elif obj_type == 'relationship':
                    opencti_relationships.append(obj)
            collected_objects = _annotate_objects_provenance(collected_objects, 'VAT/OpenCTI source')
        opencti_relationships = _annotate_relationships(opencti_relationships, 'OpenCTI/VAT source')

        # Final build: which input produced each object ('alert', 'opencti',
        # 'gnn' or 'siem'), so the attacker description can name the real
        # source of its IP. Provenance stamps cannot tell: network-traffic is
        # not provenance-annotatable, so SIEM connection records carry none.
        _origin_by_id: Dict[str, str] = {}
        # Placeholder mitigation id -> DOA's own mitigation that replaced it (DOA_COA_REWRITE_OWN_ID).
        _replaced_placeholder_coas: Dict[str, str] = {}

        def _mark_origin(objs: Any, origin: str) -> None:
            if not final_build:
                return
            for _o in objs or []:
                _oid = _o.get('id') if isinstance(_o, dict) else getattr(_o, 'id', None)
                if _oid:
                    _origin_by_id.setdefault(str(_oid), origin)

        if final_build:
            _alert_bundle_for_origin = alert.get('opencti_bundle')
            _alert_bundle_ids = {
                str(o.get('id'))
                for o in ((_alert_bundle_for_origin.get('objects')
                           if isinstance(_alert_bundle_for_origin, dict) else None) or [])
                if isinstance(o, dict) and o.get('id')
            }
            for _o in (opencti_bundle.get('objects') or []):
                if isinstance(_o, dict) and _o.get('id'):
                    _mark_origin([_o], 'alert' if str(_o['id']) in _alert_bundle_ids else 'opencti')
        
        # Process GNN bundle objects and relationships as source-backed output
        # from the correlation engine. These include the GNN's link-prediction
        # results: objects flagged ``x_gnn_stub`` are PREDICTED associations
        # (e.g. likely-chained CVEs the model linked to the alert). They are real
        # correlation-engine output — not DOA-synthesized — so they are kept and
        # tagged ``gnn-predicted`` so RM/FA can distinguish predicted
        # associations from directly-observed evidence.
        gnn_relationships = []
        gnn_objects: List[Dict[str, Any]] = []
        _gnn_seen = 0
        _gnn_dup_skipped = 0
        _gnn_meta_skipped = 0
        _gnn_echo_dropped = 0
        _gnn_echo_dropped_marked = 0
        _gnn_type_rejected: Dict[str, int] = {}
        # Final build: what DOA put into this run's pre-GNN bundle (pre_gnn_derived_markers).
        _pre_gnn_derived = (merged_cti.get('x_doa_pre_gnn_derived') or {}) if final_build else {}
        _pre_gnn_doa_tids = set(_pre_gnn_derived.get('technique_ids') or [])
        _pre_gnn_doa_ids = set(_pre_gnn_derived.get('object_ids') or [])
        _pre_gnn_echo_tids: Dict[str, str] = {}  # GNN copy id -> technique id
        if gnn_bundle and 'objects' in gnn_bundle:
            for obj in gnn_bundle['objects']:
                obj_type = obj.get('type')
                obj_id = obj.get('id')
                _gnn_seen += 1

                if obj_type != 'indicator' and obj_id in processed_ids:
                    _gnn_dup_skipped += 1
                    continue

                if obj_type in ['identity', 'report']:
                    _gnn_meta_skipped += 1
                    continue

                if final_build and obj_type == 'infrastructure' and _DOA_ROLE_NAME_RE.match(str(obj.get('name') or '')):
                    # Final build: DOA's own "Attacker <ip>" / "Asset <ip>" from the
                    # report of another run, returned through OpenCTI without DOA's
                    # identity and x_doa fields, so _is_doa_self_echo cannot tell. It
                    # names the roles of another event: on 13 Oct a benign control's
                    # report named the attacker of a DoS test this way.
                    _gnn_echo_dropped += 1
                    continue

                if (_pre_gnn_doa_tids or _pre_gnn_doa_ids) and (
                        obj_id in _pre_gnn_doa_ids
                        or (obj_type == 'attack-pattern'
                            and (recover_technique_id(obj) or '').upper() in _pre_gnn_doa_tids)):
                    # Final build: the GNN's copy of what DOA itself put into the
                    # pre-GNN bundle the GNN received (a technique from DOA's own
                    # rules, its mitigation). It is DOA's inference returned, not a GNN
                    # prediction; its edges move to DOA's own copy when this build has one.
                    _gnn_echo_dropped += 1
                    if obj_type == 'attack-pattern' and obj_id:
                        _pre_gnn_echo_tids[str(obj_id)] = (recover_technique_id(obj) or '').upper()
                    continue

                if _is_doa_self_echo(obj, primary_identity_id, timestamp):
                    # DOA's own output from an EARLIER run, returned through the
                    # OpenCTI graph the correlation engine reads. It is not
                    # independent corroboration, so admitting it would let the
                    # bundle confirm itself and grow every run.
                    _gnn_echo_dropped += 1
                    if _is_gnn_object(obj):
                        # A correlation-engine prediction that also looks
                        # DOA-authored. Not seen in any captured GNN output, but
                        # if the engine ever starts stamping created_by_ref this
                        # makes the loss visible instead of silent.
                        _gnn_echo_dropped_marked += 1
                    continue

                if obj_type in ALLOWED_EVIDENCE_OBJECT_TYPES:
                    if obj.get('x_gnn_stub'):
                        # Keep the GNN-predicted object; tag it (copy, don't mutate source).
                        obj = dict(obj)
                        _gnn_labels = list(obj.get('labels') or [])
                        if 'gnn-predicted' not in _gnn_labels:
                            _gnn_labels.append('gnn-predicted')
                        obj['labels'] = _gnn_labels
                    if final_build and DOA_GNN_STIX_TIMESTAMPS and _alert_is_uc3sc3(alert):
                        obj = _gnn_object_with_stix_times(obj, timestamp)
                    gnn_objects.append(obj)
                    collected_objects.append(obj)
                    if obj_type != 'indicator':
                        processed_ids.add(obj_id)

                    if not _strict_evidence_only_enabled() and obj_type in ['file', 'domain-name', 'ipv4-addr', 'ipv6-addr', 'url', 'email-addr']:
                        indicator = _create_indicator_from_observable(obj, primary_identity_id, timestamp)
                        if indicator:
                            collected_objects.append(_to_stix_dict(indicator))
                elif obj_type == 'relationship':
                    if final_build and DOA_GNN_MARK_PREDICTIONS and obj.get('x_gnn_prediction') and _alert_is_uc3sc3(alert):
                        obj = _marked_gnn_prediction(obj)
                    if final_build and DOA_GNN_STIX_TIMESTAMPS and _alert_is_uc3sc3(alert):
                        obj = _gnn_object_with_stix_times(obj, timestamp)
                    gnn_relationships.append(obj)
                else:
                    _gnn_type_rejected[str(obj_type)] = _gnn_type_rejected.get(str(obj_type), 0) + 1
        if _gnn_seen:
            # The largest reduction in the whole pipeline used to happen here in
            # complete silence. Report it so the admission gate is auditable.
            logger.info(
                "GNN bundle admission: %d object(s) in → %d admitted, %d relationship(s), "
                "%d already seen, %d identity/report, %d DOA self-echo%s, %d rejected by type%s",
                _gnn_seen,
                len(gnn_objects),
                len(gnn_relationships),
                _gnn_dup_skipped,
                _gnn_meta_skipped,
                _gnn_echo_dropped,
                f" ({_gnn_echo_dropped_marked} GNN-marked)" if _gnn_echo_dropped_marked else "",
                sum(_gnn_type_rejected.values()),
                (": " + ", ".join(
                    f"{name}={count}" for name, count in sorted(
                        _gnn_type_rejected.items(), key=lambda kv: (-kv[1], kv[0])
                    )
                )) if _gnn_type_rejected else "",
            )
        if _pre_gnn_echo_tids:
            logger.info(
                "GNN reply returned technique(s) DOA itself put into the pre-GNN bundle: %s; "
                "not GNN predictions", ", ".join(sorted(set(_pre_gnn_echo_tids.values()))),
            )
        if gnn_objects:
            annotated_gnn_objects = _annotate_objects_provenance(gnn_objects, 'GNN source')
            annotated_map = {obj.get('id'): obj for obj in annotated_gnn_objects if isinstance(obj, dict) and obj.get('id')}
            # Final build: swap in the annotated copy for the GNN copy only. An
            # indicator is collected from both sources under one id, and swapping
            # by id also replaced the OpenCTI copy, so a GNN copy without a
            # pattern took the detection indicator out at Stage 1.
            _gnn_copy_refs = {id(obj) for obj in gnn_objects} if final_build else None
            collected_objects = [
                annotated_map.get(obj.get('id'), obj)
                if isinstance(obj, dict) and (_gnn_copy_refs is None or id(obj) in _gnn_copy_refs)
                else obj
                for obj in collected_objects
            ]
        gnn_relationships = _annotate_relationships(gnn_relationships, 'GNN source')
        _mark_origin(gnn_objects, 'gnn')
        
        # Final build: the engine names some technique stubs only by their id
        # ("T1059"). Their technique ids ride along in the SIEM builder's single
        # OpenCTI attack-pattern lookup, and the real MITRE names it returns are
        # applied once the selection is done (_name_gnn_attack_patterns).
        _gnn_id_named_tids: List[str] = []
        _gnn_ap_lookup: Dict[str, Any] = {}
        if final_build:
            for _o in gnn_objects:
                if isinstance(_o, dict) and _o.get('type') == 'attack-pattern':
                    _n = str(_o.get('name') or '').strip().upper()
                    if TECHNIQUE_ID_RE.fullmatch(_n) and _n not in _gnn_id_named_tids:
                        _gnn_id_named_tids.append(_n)
                    # A named GNN technique with no description rides along too,
                    # for OpenCTI's MITRE description (_name_gnn_attack_patterns).
                    _tid = _extract_attack_pattern_technique_id(_o) or str(_o.get('x_mitre_id') or '').strip().upper()
                    if (not str(_o.get('description') or '').strip() and TECHNIQUE_ID_RE.fullmatch(_tid)
                            and _tid not in _gnn_id_named_tids):
                        _gnn_id_named_tids.append(_tid)
        _siem_cti_final_kwargs: Dict[str, Any] = (
            {'final_build': True, 'extra_ap_lookup_ids': _gnn_id_named_tids,
             'ap_lookup_out': _gnn_ap_lookup}
            if final_build else {}
        )

        def _not_gnn_only(obj: Any) -> bool:
            """Final build: what only the GNN's reply brought is a GNN prediction,
            never evidence DOA derives techniques of its own from. An echoed "SQL
            Injection" became a T1190 tagged SIEM evidence on a DoS report, with
            the siem-triggered label and its floor. The pre-GNN build marks no
            origin, so it is unchanged."""
            oid = obj.get('id') if isinstance(obj, dict) else getattr(obj, 'id', None)
            return _origin_by_id.get(str(oid)) != 'gnn'

        # Add SIEM evidence as compact higher-order CTI plus ObservedData.
        siem_data: Dict[str, Any] = {}
        try:
            siem_data = merged_cti.get('siem_data') or {}
            siem_entity_hits = siem_data.get('entity_hits') or {}
            recent_events = siem_data.get('recent_events') or {}
            siem_temporal_windows = siem_data.get('temporal_windows') or {}
            siem_fanout = siem_data.get('fanout') or {}
            observed, siem_scos = _create_observed_data_from_siem_entity_hits(
                siem_entity_hits,
                created_by_ref=primary_identity_id,
                timestamp=timestamp,
                temporal_windows=siem_temporal_windows,
            )
            if siem_scos:
                collected_objects.extend(_annotate_objects_provenance(siem_scos, 'SIEM evidence'))
            if observed:
                collected_objects.extend(_annotate_objects_provenance([_to_stix_dict(item) for item in observed], 'SIEM evidence'))
                logger.info(f"Added {len(observed)} observed-data object(s) from SIEM")
            _mark_origin(siem_scos, 'siem')
            _mark_origin(observed, 'siem')

            if _strict_evidence_only_enabled():
                # In strict mode, allow both attack-patterns AND threat-actors
                # derived from actual SIEM evidence (network observations, process
                # correlations).  These are evidence-backed CTI, not LLM-synthesized.
                siem_synthesized, siem_relationships = _build_siem_cti_objects(
                    entity_hits=siem_entity_hits,
                    recent_events=recent_events,
                    alert=merged_cti.get('alert') or {},
                    existing_objects=[author_identity] + [_to_stix_dict(obj) if not isinstance(obj, dict) else obj
                                                          for obj in collected_objects if _not_gnn_only(obj)],
                    created_by_ref=primary_identity_id,
                    timestamp=timestamp,
                    fanout=siem_fanout,
                    **_siem_cti_final_kwargs,
                )
                evidence_objects = [
                    obj for obj in siem_synthesized
                    if isinstance(obj, dict)
                    and obj.get('type') in ('attack-pattern', 'threat-actor', 'malware', 'intrusion-set')
                ]
                if evidence_objects:
                    # OpenCTI-fetched adversaries (malware/threat-actor/intrusion-set
                    # that already carry 'OpenCTI evidence') must NOT be tagged as
                    # SIEM evidence; they are CTI lookups, not SIEM observations.
                    _siem_obs = [
                        o for o in evidence_objects
                        if 'OpenCTI evidence' not in (o.get('x_doa_provenance') or [])
                    ]
                    _cti_only = [o for o in evidence_objects if o not in _siem_obs]
                    if _siem_obs:
                        collected_objects.extend(_annotate_objects_provenance(_siem_obs, 'SIEM evidence'))
                    if _cti_only:
                        collected_objects.extend(_cti_only)
                    ap_count = sum(1 for o in evidence_objects if o.get('type') == 'attack-pattern')
                    ta_count = sum(1 for o in evidence_objects if o.get('type') == 'threat-actor')
                    mw_count = sum(1 for o in evidence_objects if o.get('type') == 'malware')
                    is_count = sum(1 for o in evidence_objects if o.get('type') == 'intrusion-set')
                    logger.info(
                        f"Strict evidence-only mode: added {ap_count} attack-pattern(s), "
                        f"{ta_count} threat-actor(s), {mw_count} malware, {is_count} intrusion-set(s) "
                        f"from SIEM evidence (OpenCTI-sourced)"
                    )
                evidence_ids = {obj.get('id') for obj in evidence_objects if obj.get('id')}
                # Keep relationships that connect to evidence objects or existing collected objects
                all_object_ids = {obj.get('id') for obj in collected_objects if isinstance(obj, dict) and obj.get('id')}
                all_object_ids.update(evidence_ids)
                siem_relationships = [
                    rel for rel in siem_relationships
                    if isinstance(rel, dict)
                    and rel.get('source_ref') in all_object_ids
                    and rel.get('target_ref') in all_object_ids
                ]
            else:
                siem_synthesized, siem_relationships = _build_siem_cti_objects(
                    entity_hits=siem_entity_hits,
                    recent_events=recent_events,
                    alert=merged_cti.get('alert') or {},
                    existing_objects=[author_identity] + [_to_stix_dict(obj) if not isinstance(obj, dict) else obj
                                                          for obj in collected_objects if _not_gnn_only(obj)],
                    created_by_ref=primary_identity_id,
                    timestamp=timestamp,
                    fanout=siem_fanout,
                    **_siem_cti_final_kwargs,
                )
                if siem_synthesized:
                    # Don't re-tag OpenCTI-fetched adversaries as SIEM evidence.
                    _siem_obs = [
                        o for o in siem_synthesized
                        if isinstance(o, dict)
                        and 'OpenCTI evidence' not in (o.get('x_doa_provenance') or [])
                    ]
                    _cti_only = [o for o in siem_synthesized if o not in _siem_obs]
                    if _siem_obs:
                        collected_objects.extend(_annotate_objects_provenance(_siem_obs, 'SIEM evidence'))
                    if _cti_only:
                        collected_objects.extend(_cti_only)
                    logger.info(f"Added {len(siem_synthesized)} compact higher-order CTI object(s) from SIEM/Sigma evidence")
        except Exception as e:
            logger.warning(f"Failed to add SIEM ObservedData/compact CTI: {e}")
            siem_relationships = []
        siem_relationships = _annotate_relationships(siem_relationships, 'SIEM evidence')

        # Convert SIEM recent-event records to real SCO-backed observed-data objects.
        # We do this AFTER _build_siem_cti_objects so attack-pattern IDs are known.
        try:
            ap_id_map: Dict[str, str] = {
                (obj.get('external_references') or [{}])[0].get('external_id', ''): obj['id']
                for obj in collected_objects
                if isinstance(obj, dict) and obj.get('type') == 'attack-pattern'
                and obj.get('id')
                and obj.get('external_references')
            }
            siem_recent_objects, siem_recent_rels = _siem_recent_to_stix(
                recent_events=siem_data.get('recent_events') or {},
                ap_id_map=ap_id_map,
                created_by_ref=primary_identity_id,
                timestamp=timestamp,
                alert_ip=alert.get('ip') or '',
                final_build=final_build,
            )
            if siem_recent_objects:
                collected_objects.extend(
                    _annotate_objects_provenance(siem_recent_objects, 'SIEM evidence')
                )
                logger.info(
                    "Added %d SIEM recent-event SCO/observed-data object(s) from live records",
                    len(siem_recent_objects),
                )
            _mark_origin(siem_recent_objects, 'siem')
            siem_relationships = siem_relationships + _annotate_relationships(siem_recent_rels, 'SIEM evidence')
        except Exception as _siem_recent_exc:
            logger.warning("Failed to convert SIEM recent events to SCOs: %s", _siem_recent_exc)

        alert_context_objects, alert_context_relationships, alert_preferred_ids = _build_alert_context_objects(
            alert=alert,
            existing_objects=[author_identity] + [_to_stix_dict(obj) if not isinstance(obj, dict) else obj for obj in collected_objects],
            created_by_ref=primary_identity_id,
            timestamp=timestamp,
            cve_ip_related_to=final_build and DOA_CVE_IP_RELATED_TO and _alert_is_uc3sc3(alert),
        )
        if alert_context_objects:
            collected_objects.extend(_annotate_objects_provenance(alert_context_objects, 'Alert context'))
        _mark_origin(alert_context_objects, 'alert')
        collected_objects = _annotate_existing_trigger_objects(collected_objects, alert, final_build=final_build)
        alert_context_relationships = _annotate_relationships(alert_context_relationships, 'Alert context')

        # Final build: the SIEM lineage of the alert's process (target URL, the
        # address the target saw, the session's origin), before the attacker and
        # asset builder below, which reads its observed-data first.
        _siem_lineage = merged_cti.get('x_doa_siem_lineage') if final_build else None
        _lineage_ids: Set[str] = set()
        if isinstance(_siem_lineage, dict) and _siem_lineage.get('host'):
            _lineage_objects = _siem_lineage_to_stix(
                _siem_lineage, collected_objects, alert, primary_identity_id, timestamp)
            collected_objects.extend(_annotate_objects_provenance(_lineage_objects, 'SIEM evidence'))
            _mark_origin(_lineage_objects, 'siem')
            _lineage_ids = {o['id'] for o in _lineage_objects}
            logger.info("Added %d object(s) from the SIEM lineage of the alert process", len(_lineage_objects))

        # ── Infrastructure SDOs: Attacker + Asset (real evidence) ────────────────
        # Emits up to TWO infrastructure SDOs per alert:
        #   • Attacker (command-and-control) — adversary endpoint (when source IP known)
        #   • Asset/target (hosting-target)  — compromised internal host/pod
        # Each is linked to its IPv4 SCO via `consists-of`.  Observed-data,
        # indicator, attack-pattern, vulnerability, and course-of-action SDOs
        # are wired to these infras via SROs further down so the bundle has a
        # single connected alert subgraph (no orphans).
        # Source priority: explicit `x_doa_attacker_ip` / `x_doa_asset_ip` on
        # observed-data → alert dict fields → URL host derivation.
        _siem_recent_for_attacker = (
            siem_data.get('recent_events') if final_build and isinstance(siem_data, dict) else None
        )
        attacker_infra, asset_infra, infra_sros, infra_extra_scos = _build_attacker_asset_infrastructure(
            alert=alert,
            existing_objects=[_to_stix_dict(obj) if not isinstance(obj, dict) else obj for obj in collected_objects],
            vat_asset_objects=vat_asset_objects,
            created_by_ref=primary_identity_id,
            timestamp=timestamp,
            # Final build: the attacker description names the real source of
            # its IP (the alert, OpenCTI/VAT, the GNN reply or SIEM records).
            **({
                'final_build': True,
                'object_origins': _origin_by_id,
                'siem_records': (
                    _siem_recent_for_attacker.get('records')
                    if isinstance(_siem_recent_for_attacker, dict) else None
                ),
                # The SIEM gave no lineage of the alert process (main.py).
                'lineage_missing': isinstance(merged_cti.get('x_doa_siem_lineage_missing'), dict),
            } if final_build else {}),
        )
        infra_sdo: Optional[Dict[str, Any]] = None
        if infra_extra_scos:
            # Newly-synthesised victim-side SCOs (e.g. node/host IP only seen in
            # SIEM enrichment).  Add them as real evidence observables so both
            # the pod and node addresses survive into the final bundle.
            collected_objects.extend(_annotate_objects_provenance(infra_extra_scos, 'SIEM evidence'))
            logger.info("Added %d asset IP SCO(s) (pod/node) from infrastructure resolution", len(infra_extra_scos))
        if attacker_infra:
            collected_objects.extend(_annotate_objects_provenance([attacker_infra], 'Alert context'))
            logger.info("Added attacker infrastructure SDO '%s'", attacker_infra.get('name'))
        _alert_ip_for_infra = alert.get('ip') or alert.get('asset_ip') or ''
        if asset_infra:
            # `asset_infra` supersedes the legacy VAT-only infra block — it
            # already carries OS/MAC enrichment from VAT (when available) plus
            # the new pod-label / role / service / product fields.
            collected_objects.extend(_annotate_objects_provenance([asset_infra], 'Alert context'))
            infra_sdo = asset_infra
            logger.info("Added asset infrastructure SDO '%s'", asset_infra.get('name'))
        else:
            # Backwards-compat fallback: when no asset_ip could be resolved
            # but VAT still has a matching x-asset record, emit the legacy
            # single-role infrastructure SDO (current behaviour).
            infra_sdo = _build_infrastructure_from_vat_assets(
                vat_asset_objects=vat_asset_objects,
                alert_ip=_alert_ip_for_infra,
                created_by_ref=primary_identity_id,
                timestamp=timestamp,
            )
            if infra_sdo:
                collected_objects.extend(_annotate_objects_provenance([infra_sdo], 'VAT/OpenCTI source'))
                logger.info("Added infrastructure SDO '%s' from VAT x-asset data (fallback)", infra_sdo.get('name'))

        # ── Infrastructure role reconciliation (attacker vs asset) ───────────
        # A single IP must never carry BOTH an "Attacker <ip>" (command-and-
        # control) and an "Asset <ip>" (hosting-target) Infrastructure SDO — that
        # contradiction would make the Remediation Manager apply containment to
        # the wrong host.  This happens when a re-ingested DOA-enriched bundle
        # carries a stale role SDO, or when an upstream producer emitted both
        # roles for one IP.  We resolve each conflicted IP using THIS run's
        # authoritative direction (the freshly-built attacker/asset SDOs, which
        # encode the network-traffic src→dst direction) and drop the SDO with
        # the non-authoritative role, re-labelling the IPv4 SCO accordingly.
        # Real-data only: nothing is synthesised; IPs that match neither the
        # fresh attacker nor the fresh asset are left untouched (no guessing).
        _resolved_attacker_ip = str((attacker_infra or {}).get('x_doa_attacker_ip') or '').strip()
        _resolved_asset_ip = str((asset_infra or {}).get('x_doa_asset_ip') or '').strip()

        def _infra_ip_and_role(_o: Any) -> Tuple[str, Optional[str]]:
            if not isinstance(_o, dict) or _o.get('type') != 'infrastructure':
                return '', None
            _itypes = [str(t).lower() for t in (_o.get('infrastructure_types') or [])]
            _name = str(_o.get('name') or '')
            _role: Optional[str] = None
            if (_o.get('x_doa_role') == 'attacker' or 'command-and-control' in _itypes
                    or _name.lower().startswith('attacker')):
                _role = 'attacker'
            elif (_o.get('x_doa_role') == 'target' or 'hosting-target' in _itypes
                    or _name.lower().startswith('asset')):
                _role = 'target'
            _ip = str(_o.get('x_doa_attacker_ip') or _o.get('x_doa_asset_ip') or '').strip()
            if not _ip:
                _m = re.search(r'(\d{1,3}(?:\.\d{1,3}){3})', _name)
                if _m:
                    _ip = _m.group(1)
            return _ip, _role

        # Map each IP to the set of infrastructure roles asserted for it.
        _ip_roles: Dict[str, Set[str]] = {}
        for _obj in collected_objects:
            _o = _obj if isinstance(_obj, dict) else _to_stix_dict(_obj)
            _ip, _role = _infra_ip_and_role(_o)
            if _ip and _role:
                _ip_roles.setdefault(_ip, set()).add(_role)

        # For each conflicted IP, decide which role to DROP using fresh direction.
        # Fallback: when neither resolved IP matches the conflicted IP (e.g. SIEM-derived
        # infrastructure uses different IPs than the original alert), use the alert's
        # trigger/source IP field as ground truth — the trigger IP is always the ATTACKER
        # (the source endpoint of the malicious traffic in a netflow anomaly alert).
        _alert_trigger_ip_for_conflict = ''
        if isinstance(alert, dict):
            for _atf in ('attacker_ip', 'src_ip', 'ip', 'trigger_ip'):
                _atv = str(alert.get(_atf) or '').strip()
                if _atv:
                    _alert_trigger_ip_for_conflict = _atv
                    break
        _drop_role_for_ip: Dict[str, str] = {}
        for _ip, _roles in _ip_roles.items():
            if len(_roles) < 2:
                continue
            if _ip == _resolved_attacker_ip and _ip != _resolved_asset_ip:
                _drop_role_for_ip[_ip] = 'target'    # keep attacker
            elif _ip == _resolved_asset_ip and _ip != _resolved_attacker_ip:
                _drop_role_for_ip[_ip] = 'attacker'  # keep asset
            elif _alert_trigger_ip_for_conflict and _ip == _alert_trigger_ip_for_conflict:
                # Trigger IP is the attack source → keep the attacker role, drop asset/target.
                _drop_role_for_ip[_ip] = 'target'
                logger.info(
                    'Infrastructure conflict: resolved %s as attacker via alert trigger IP direction',
                    _ip,
                )
            # else: ambiguous (matches neither fresh role nor trigger IP) — leave untouched
        # Final build: an IP the SIEM lineage puts on the attacker's side (the host
        # the attack ran on, the session's origin) is not an asset, whatever an
        # earlier SDO says. The GNN reply echoes the pre-GNN report's "Asset <alert ip>".
        for _obj in collected_objects:
            if isinstance(_obj, dict) and _obj.get('type') == 'observed-data':
                for _side_key in ('x_doa_attacker_host_ip', 'x_doa_attacker_origin_ip'):
                    _side_ip = str(_obj.get(_side_key) or '').strip()
                    if _side_ip and _side_ip != _resolved_asset_ip and 'target' in _ip_roles.get(_side_ip, set()):
                        _drop_role_for_ip.setdefault(_side_ip, 'target')

        if _drop_role_for_ip:
            _kept_objects: List[Dict[str, Any]] = []
            _dropped_conflicts = 0
            for _obj in collected_objects:
                _o = _obj if isinstance(_obj, dict) else _to_stix_dict(_obj)
                _ip, _role = _infra_ip_and_role(_o)
                if _ip and _role and _drop_role_for_ip.get(_ip) == _role:
                    _dropped_conflicts += 1
                    continue
                _kept_objects.append(_obj)
            if _dropped_conflicts:
                collected_objects = _kept_objects
                logger.info(
                    "Infrastructure reconciliation: dropped %d conflicting role SDO(s) for IP(s) %s",
                    _dropped_conflicts, ', '.join(sorted(_drop_role_for_ip)),
                )

        # Force the attacker IP's SCO role to 'attacker' (override any stale
        # 'asset'/'asset-pod' label carried from a prior enrichment).
        if _resolved_attacker_ip:
            for _obj in collected_objects:
                _o = _obj if isinstance(_obj, dict) else None
                if (
                    isinstance(_o, dict)
                    and _o.get('type') == 'ipv4-addr'
                    and str(_o.get('value') or '').strip() == _resolved_attacker_ip
                    and _o.get('x_doa_ip_role') != 'attacker'
                ):
                    _o['x_doa_ip_role'] = 'attacker'

        # Attach attacker/asset SROs to the alert-context relationship bucket
        # so they are subject to the same compaction limits as other
        # alert-evidence SROs.
        if infra_sros:
            alert_context_relationships = alert_context_relationships + _annotate_relationships(infra_sros, 'Alert context')

        # NOTE: The comprehensive evidence-binding SROs for the attacker/asset
        # Infrastructure SDOs (observed-data → infra, indicator → infra,
        # attack-pattern → infra, vulnerability → infra, course-of-action →
        # infra, attacker → asset) are emitted in the late-stage
        # "Infrastructure SDO SROs" block below, AFTER `selected_objects` is
        # stable.  This guarantees the rel source/target refs match the IDs
        # that survive dedup, compaction, and orphan pruning.

        # ── Infrastructure SDOs from SIEM telemetry hosts (real Collector data) ──
        # The SIEM agent host(s) that observed the attack are administrative-domain
        # resources.  By default they are NOT emitted because they represent the
        # detection apparatus rather than the attack surface, carry no IP, and
        # have no actionable evidence.  Set DOA_EMIT_SIEM_INFRASTRUCTURE=true to
        # re-enable.  All fields, when emitted, are taken verbatim from real
        # SIEM records (host/os/architecture/agentId).
        if str(os.getenv('DOA_EMIT_SIEM_INFRASTRUCTURE', 'false')).strip().lower() in {'1', 'true', 'yes', 'on'}:
            siem_host_infras = _build_infrastructure_from_siem_hosts(
                recent_events=siem_data.get('recent_events') or {},
                excluded_ip=_alert_ip_for_infra,
                created_by_ref=primary_identity_id,
                timestamp=timestamp,
            )
        else:
            siem_host_infras = []
        if siem_host_infras:
            collected_objects.extend(_annotate_objects_provenance(siem_host_infras, 'SIEM evidence'))
            logger.info("Added %d infrastructure SDO(s) from SIEM telemetry hosts", len(siem_host_infras))
            # Link target-infra ↔ siem-host-infra with 'related-to' SROs (real
            # observation relationship: the SIEM host observed activity targeting
            # the victim host).
            if infra_sdo:
                for sh in siem_host_infras:
                    siem_relationships.append(_make_relationship(
                        source_ref=sh['id'],
                        target_ref=infra_sdo['id'],
                        relationship_type='related-to',
                        seed=f"{sh['id']}:{infra_sdo['id']}:related-to:siem-host-target",
                        timestamp=timestamp,
                        created_by_ref=primary_identity_id,
                    ))

        # Dedup attack-patterns by MITRE technique ID before ID-based dedup.
        # Sources (OpenCTI > GNN > Alert context > SIEM) may contribute the same
        # technique with different STIX IDs.  Keep the highest-confidence copy.
        _tid_merged_ids: Dict[str, str] = {}  # dropped object_id → kept object_id
        try:
            _provenance_rank = {'VAT/OpenCTI source': 0, 'GNN source': 1, 'Alert context': 2, 'SIEM evidence': 3}
            _seen_tids: Dict[str, str] = {}   # technique_id → kept object_id
            _ap_id_obj: Dict[str, Dict[str, Any]] = {}  # object_id → object
            for _o in collected_objects:
                if not isinstance(_o, dict) or _o.get('type') != 'attack-pattern':
                    continue
                _oid = _o.get('id')
                if _oid:
                    _ap_id_obj[_oid] = _o
            _ap_drop: Set[str] = set()
            for _oid, _o in list(_ap_id_obj.items()):
                for _ref in (_o.get('external_references') or []):
                    if not isinstance(_ref, dict):
                        continue
                    if 'mitre' not in (_ref.get('source_name') or '').lower():
                        continue
                    _tid = str(_ref.get('external_id') or '').upper()
                    if not _tid.startswith('T'):
                        continue
                    if _tid not in _seen_tids:
                        _seen_tids[_tid] = _oid
                    else:
                        _existing_id = _seen_tids[_tid]
                        if _existing_id == _oid:
                            # Same object listed with the same technique ID in multiple
                            # external_references entries — skip to avoid self-drop.
                            continue
                        _existing_obj = _ap_id_obj.get(_existing_id, {})
                        _rank_e = min((_provenance_rank.get(p, 99) for p in (_existing_obj.get('x_doa_provenance') or [])), default=99)
                        _rank_n = min((_provenance_rank.get(p, 99) for p in (_o.get('x_doa_provenance') or [])), default=99)
                        if _rank_n < _rank_e:
                            _ap_drop.add(_existing_id)
                            _seen_tids[_tid] = _oid
                            _tid_merged_ids[_existing_id] = _oid
                        else:
                            _ap_drop.add(_oid)
                            _tid_merged_ids[_oid] = _existing_id
            if _ap_drop:
                logger.info("Dedup attack-patterns by MITRE ID: dropping %d duplicate(s)", len(_ap_drop))
                collected_objects = [o for o in collected_objects if not (isinstance(o, dict) and o.get('id') in _ap_drop)]
        except Exception as _ap_dedup_exc:
            logger.debug("AP technique-ID dedup skipped: %s", _ap_dedup_exc)

        # Deduplicate, filter, and clean objects
        logger.info(f"Deduplicating {len(collected_objects)} collected objects...")
        # Final build: {attack-pattern / course-of-action id merged away by
        # name in Stage 2: id kept}.
        _stage2_merged_ids: Dict[str, str] = {}
        deduplicated_objects = _deduplicate_objects(
            collected_objects,
            # Final build: no made-up "File SHA256: ..." name on file SCOs.
            keep_source_file_names=final_build,
            # Keep revoked indicators the GNN reply references.
            protected_ids=protected_ids,
            # Final build: two techniques that share a MITRE name stay apart.
            split_techniques=final_build,
            merged_ids_out=_stage2_merged_ids if final_build else None,
        )
        _cov_snap('dedup', deduplicated_objects)
        if final_build:
            # Final build: an attack-pattern dropped above for a better copy of
            # the same technique id hands its relationships to that copy too.
            for _merged_id, _kept_id in _tid_merged_ids.items():
                _stage2_merged_ids[_merged_id] = _stage2_merged_ids.get(_kept_id, _kept_id)
            if _pre_gnn_echo_tids:
                # The GNN's edges on its copy of DOA's own technique go to the copy
                # this build derived itself; with none, they are dropped as dangling.
                _own_ap_by_tid: Dict[str, str] = {}
                for _o in deduplicated_objects:
                    if isinstance(_o, dict) and _o.get('type') == 'attack-pattern' and _o.get('id'):
                        _t = (recover_technique_id(_o) or '').upper()
                        if _t:
                            _own_ap_by_tid.setdefault(_t, _o['id'])
                for _echo_id, _t in _pre_gnn_echo_tids.items():
                    if _t in _own_ap_by_tid:
                        _stage2_merged_ids[_echo_id] = _own_ap_by_tid[_t]
        if _stage2_merged_ids:
            # Final build: a technique or mitigation merged into a same-name
            # one left its relationships pointing at an id that is no longer in
            # the bundle, and relationship selection dropped them. Point them at
            # the kept object; an edge that would join an object to itself is
            # dropped.
            def _repoint_merged_refs(rels: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
                repointed: List[Dict[str, Any]] = []
                for rel in rels:
                    if isinstance(rel, dict) and (rel.get('source_ref') in _stage2_merged_ids
                                                  or rel.get('target_ref') in _stage2_merged_ids):
                        rel = dict(rel)
                        rel['source_ref'] = _stage2_merged_ids.get(rel.get('source_ref'), rel.get('source_ref'))
                        rel['target_ref'] = _stage2_merged_ids.get(rel.get('target_ref'), rel.get('target_ref'))
                        if rel['source_ref'] == rel['target_ref']:
                            continue
                    repointed.append(rel)
                return repointed

            opencti_relationships = _repoint_merged_refs(opencti_relationships)
            gnn_relationships = _repoint_merged_refs(gnn_relationships)
            siem_relationships = _repoint_merged_refs(siem_relationships)
            alert_context_relationships = _repoint_merged_refs(alert_context_relationships)

        # Backfill created_by_ref on SDOs that lost it during OpenCTI metadata stripping
        for obj in deduplicated_objects:
            if isinstance(obj, dict) and obj.get('type') not in STIX_SCO_TYPES and not obj.get('created_by_ref'):
                obj['created_by_ref'] = primary_identity_id

        preferred_ids = set(report_context.get('preferred_refs', []) or [])
        preferred_ids.update(
            obj_id
            for obj_id in (merged_cti.get('preferred_object_ids') or [])
            if isinstance(obj_id, str) and obj_id
        )
        preferred_ids.update(alert_preferred_ids)
        # The alert process's own lineage passes the per-type caps as the alert's objects do.
        preferred_ids.update(_lineage_ids)
        allowed_vulnerability_names = _build_allowed_vulnerability_names(alert)
        # Also admit vulnerability SDOs that are explicitly present in the input
        # bundles (VAT/OpenCTI source provenance, Alert context, GNN source, or
        # unannotated from OpenCTI).  OpenCTI-originated SDOs may arrive with
        # x_doa_provenance=None when the upstream bundle came from a prior DOA run
        # or directly from the OpenCTI export API — they are authoritative real
        # data, not generic host-scan noise.  GNN-source vulnerabilities are the
        # real output of the correlation engine and are admitted in full so the
        # final report carries ALL GNN data (UC2-SC1 / UC3-SC1 requirement).
        _opencti_bundle_vuln_ids: Set[str] = {
            obj['id']
            for obj in (opencti_bundle.get('objects') or [])
            if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
        }
        _input_vuln_names: Set[str] = set()
        for _vo in deduplicated_objects:
            if not isinstance(_vo, dict) or _vo.get('type') != 'vulnerability':
                continue
            _vprov = _vo.get('x_doa_provenance') or []
            _is_opencti_input = _vo.get('id') in _opencti_bundle_vuln_ids
            if ('VAT/OpenCTI source' not in _vprov
                    and 'Alert context' not in _vprov
                    and 'GNN source' not in _vprov
                    and not _is_opencti_input):
                continue
            _vname = str(_vo.get('name') or '').upper()
            if re.fullmatch(r'CVE-\d{4}-\d{4,}', _vname):
                _input_vuln_names.add(_vname)
        if _input_vuln_names:
            allowed_vulnerability_names = allowed_vulnerability_names | _input_vuln_names
        # Track GNN-only CVEs for drop-transparency logging (computed before filter runs).
        _gnn_bundle_vuln_ids: Set[str] = {
            obj['id']
            for obj in (gnn_bundle.get('objects') or [])
            if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
        }
        _gnn_only_vuln_ids: Set[str] = _gnn_bundle_vuln_ids - _opencti_bundle_vuln_ids
        if final_build:
            # Final build: an attack-pattern with no ATT&CK id (a detector's
            # "FGT1499.504") is dropped by build-time validation anyway, but only after
            # the per-type cap, where it took a place from a real technique (2026-10-13:
            # T1221, T1027.006 and T1001.002 lost theirs to five FGT ids).
            _no_attack_id = [
                str(o.get('name') or o.get('id')) for o in deduplicated_objects
                if isinstance(o, dict) and o.get('type') == 'attack-pattern' and not _has_attack_technique_id(o)
            ]
            if _no_attack_id:
                logger.info("Dropped %d attack-pattern(s) with no ATT&CK technique id before the per-type cap: %s",
                            len(_no_attack_id), ", ".join(_no_attack_id))
            deduplicated_objects = [
                o for o in deduplicated_objects
                if not (isinstance(o, dict) and o.get('type') == 'attack-pattern' and not _has_attack_technique_id(o))
            ]
            _cov_snap('no-attack-id', deduplicated_objects)
        selected_objects = _compact_non_relationship_objects(
            deduplicated_objects, preferred_ids, allowed_vulnerability_names,
            # Final build: duplicates of a kept SCO value cost no budget, so a
            # repeated parent process can no longer evict evidence.
            distinct_value_budget=final_build,
        )
        _cov_snap('compaction', selected_objects)
        # Log any GNN-only CVEs that were dropped by the allow-list filter.
        _dropped_gnn_cves: List[str] = []
        _selected_vuln_ids: Set[str] = {
            str(o.get('id') or '') for o in selected_objects
            if isinstance(o, dict) and o.get('type') == 'vulnerability'
        }
        for _dvo in deduplicated_objects:
            if not isinstance(_dvo, dict) or _dvo.get('type') != 'vulnerability':
                continue
            if _dvo.get('id') not in _gnn_only_vuln_ids:
                continue
            if _dvo.get('id') in _selected_vuln_ids:
                continue
            _dname = str(_dvo.get('name') or '').strip()
            if _dname:
                _dropped_gnn_cves.append(_dname)
        if _dropped_gnn_cves:
            logger.info(
                'GNN CVE drop: %d GNN-only CVE(s) excluded (not in alert context): %s',
                len(_dropped_gnn_cves), ', '.join(sorted(_dropped_gnn_cves)),
            )

        # ── CoA relevance filter: keep only CoAs linked to selected attack-patterns ──
        # When >DOA_COA_LIMIT CoAs are present (e.g. OpenCTI exports all MITRE mitigations),
        # prune to those that have a `mitigates` relationship to a technique in the final bundle.
        # This prevents generic MITRE mitigation dumps from flooding RM/FA output.
        try:
            _coa_limit = int(os.getenv('DOA_COA_LIMIT', '20'))
            _coas_now = [o for o in selected_objects if isinstance(o, dict) and o.get('type') == 'course-of-action']
            if len(_coas_now) > _coa_limit:
                _ap_ids_now = {o.get('id') for o in selected_objects if isinstance(o, dict) and o.get('type') == 'attack-pattern' and o.get('id')}
                # VAT remediation CoAs link to vulnerabilities (CoA --mitigates-->
                # vuln), not attack-patterns. Count vuln-linked CoAs as relevant too,
                # otherwise per-asset VAT remediation is always dropped as "unlinked".
                _vuln_ids_now = {o.get('id') for o in selected_objects if isinstance(o, dict) and o.get('type') == 'vulnerability' and o.get('id')}
                _relevant_ids_now = _ap_ids_now | _vuln_ids_now
                _all_rels_pool = list(opencti_relationships) + list(gnn_relationships) + list(siem_relationships)
                # CoA is "linked" if it is source or target of a `mitigates` rel that
                # touches a selected attack-pattern OR vulnerability.
                _linked_coa_ids: Set[str] = set()
                for _rel in _all_rels_pool:
                    if not isinstance(_rel, dict) or _rel.get('relationship_type') != 'mitigates':
                        continue
                    _src = _rel.get('source_ref', '')
                    _tgt = _rel.get('target_ref', '')
                    if _tgt in _relevant_ids_now:
                        _linked_coa_ids.add(_src)
                    elif _src in _relevant_ids_now:
                        _linked_coa_ids.add(_tgt)
                _linked_coas_now = [o for o in _coas_now if o.get('id') in _linked_coa_ids]
                _unlinked_coas_now = [o for o in _coas_now if o.get('id') not in _linked_coa_ids]
                # Fill up to limit: linked CoAs first, then unlinked
                _slots_remaining = _coa_limit - len(_linked_coas_now)
                _keep_coa_ids = set(o.get('id') for o in _linked_coas_now[:_coa_limit])
                if _slots_remaining > 0:
                    _keep_coa_ids.update(o.get('id') for o in _unlinked_coas_now[:_slots_remaining])
                _dropped_coa_n = len(_coas_now) - len(_keep_coa_ids)
                if _dropped_coa_n > 0:
                    logger.info(
                        "CoA relevance filter: dropped %d unrelated CoA(s), kept %d (limit=%d, linked=%d).",
                        _dropped_coa_n, len(_keep_coa_ids), _coa_limit, len(_linked_coas_now),
                    )
                    selected_objects = [
                        o for o in selected_objects
                        if not (isinstance(o, dict) and o.get('type') == 'course-of-action' and o.get('id') not in _keep_coa_ids)
                    ]
        except Exception as _coa_filt_exc:
            logger.debug("CoA relevance filter skipped: %s", _coa_filt_exc)

        # ── Demote misclassified "mitigation as attack-pattern" objects ──────────
        # Some upstream feeds (notably OpenCTI report.json reviewed in v5b) ship
        # MITRE *mitigations* (M-series) wrongly typed as `attack-pattern`.  They
        # are recognisable by:
        #   • carrying no `mitre-attack` external_id starting with "T", AND
        #   • having a same-named `course-of-action` peer ("Mitigation for X")
        #     whose description is identical to the AP's description.
        # We drop the misclassified AP and rewire `mitigates`-style rels to the
        # CoA — keeps real data, removes a bogus SDO/relationship pair.
        try:
            _ap_by_name: Dict[str, Dict[str, Any]] = {}
            _coa_by_name: Dict[str, Dict[str, Any]] = {}
            for _o in selected_objects:
                if not isinstance(_o, dict):
                    continue
                _t = _o.get('type'); _n = (_o.get('name') or '').strip()
                if not _n:
                    continue
                if _t == 'attack-pattern':
                    _ap_by_name.setdefault(_n.lower(), _o)
                elif _t == 'course-of-action':
                    _coa_by_name.setdefault(_n.lower(), _o)
            _ap_ids_to_drop: Set[str] = set()
            for _coa_name, _coa in _coa_by_name.items():
                # CoA names typically follow the pattern "Mitigation for <X>"
                _stripped = _coa_name.removeprefix('mitigation for ').strip()
                if not _stripped or _stripped == _coa_name:
                    continue
                _peer_ap = _ap_by_name.get(_stripped)
                if not _peer_ap or not _peer_ap.get('id'):
                    continue
                # Skip if the AP carries any MITRE T-id (it's a real technique).
                _has_tid = any(
                    str((ref or {}).get('external_id') or '').upper().startswith('T')
                    and (ref or {}).get('source_name', '').lower().startswith('mitre')
                    for ref in (_peer_ap.get('external_references') or [])
                )
                if _has_tid:
                    continue
                # Compare normalized first 200 chars of description
                _ap_desc = (_peer_ap.get('description') or '').strip()
                _coa_desc = (_coa.get('description') or '').strip()
                if _ap_desc and _coa_desc and _ap_desc[:200] == _coa_desc[:200]:
                    _ap_ids_to_drop.add(_peer_ap['id'])
            if _ap_ids_to_drop:
                logger.info(
                    "Demoting %d misclassified mitigation-as-attack-pattern object(s): %s",
                    len(_ap_ids_to_drop), sorted(_ap_ids_to_drop),
                )
                selected_objects = [
                    o for o in selected_objects
                    if not (isinstance(o, dict) and o.get('id') in _ap_ids_to_drop)
                ]
        except Exception as _exc:
            logger.debug("Mitigation-AP demotion skipped: %s", _exc)

        # ── Rewrite Detection-Module placeholder "No Mitigation Found" CoA ──
        # Some upstream Detection Module feeds emit a CoA with name
        # "Mitigation for No Mitigation Found" (description: "The mitigation
        # service did not return any actions for the identified CVEs.") when
        # they can't resolve a remediation. Forwarding this verbatim to ReM
        # means ReM has nothing actionable. When the alert's labels/attack_name
        # match a known app-attack class (sql_injection, xss, rce, etc.), we
        # rewrite the CoA in-place using `APP_ATTACK_COA_OVERRIDES` — the CoA
        # ID and existing `mitigates` relationships are preserved.
        try:
            _placeholder_attack_class = _detect_app_attack_signal(alert, selected_objects, whole_words=final_build or DOA_APP_ATTACK_WHOLE_WORDS)
            if _placeholder_attack_class:
                _rewrites = 0
                _coa_replaced: Dict[str, str] = {}  # placeholder id -> DOA mitigation id
                for _i, _o in enumerate(selected_objects):
                    if not (isinstance(_o, dict) and _o.get('type') == 'course-of-action'):
                        continue
                    if DOA_COA_REWRITE_OWN_ID:
                        # DOA's mitigation is an object of its own: rewriting the
                        # input's in place under its id renamed a shared OpenCTI
                        # object for every report that uses it (2026-10-13).
                        if not _rewrite_placeholder_coa_inplace(
                            dict(_o), _placeholder_attack_class, primary_identity_id, timestamp,
                        ):
                            continue
                        _override = APP_ATTACK_COA_OVERRIDES[_placeholder_attack_class]
                        _own_id = _generate_deterministic_uuid(
                            NAMESPACE_COURSE_OF_ACTION, f"{_placeholder_attack_class}:app-attack-coa",
                            'course-of-action',
                        )
                        _coa_replaced[str(_o.get('id'))] = _own_id
                        selected_objects[_i] = {
                            'type': 'course-of-action', 'spec_version': '2.1', 'id': _own_id,
                            'created_by_ref': primary_identity_id, 'created': timestamp, 'modified': timestamp,
                            'name': _override['name'], 'description': _override['description'],
                            'external_references': [dict(_r) for _r in _override['external_refs']],
                            'x_doa_provenance': ['Alert context', 'doa-coa-rewrite'],
                            'x_doa_coa_rewrite': {
                                'attack_class': _placeholder_attack_class,
                                'reason': "Detection Module placeholder CoA replaced with actionable "
                                          "T1190-family mitigation",
                                'original_name': _o.get('name'),
                                'replaces': _o.get('id'),
                            },
                        }
                        _rewrites += 1
                    elif _rewrite_placeholder_coa_inplace(
                        _o, _placeholder_attack_class, primary_identity_id, timestamp,
                    ):
                        _rewrites += 1
                if _coa_replaced:
                    # One DOA mitigation per attack class, and the placeholder's edges
                    # point at it under new ids: an old relationship id must not assert
                    # a new source in OpenCTI.
                    _seen_coa: Set[str] = set()
                    _kept_objects: List[Any] = []
                    for _o in selected_objects:
                        _oid = _o.get('id') if isinstance(_o, dict) else None
                        if _oid in _coa_replaced.values():
                            if _oid in _seen_coa:
                                continue
                            _seen_coa.add(_oid)
                        _kept_objects.append(_o)
                    selected_objects[:] = _kept_objects

                    def _repoint_to_own_coa(rels: List[Any]) -> List[Any]:
                        out: List[Any] = []
                        for rel in rels:
                            if isinstance(rel, dict) and (rel.get('source_ref') in _coa_replaced
                                                          or rel.get('target_ref') in _coa_replaced):
                                rel = dict(rel)
                                rel['source_ref'] = _coa_replaced.get(rel.get('source_ref'), rel.get('source_ref'))
                                rel['target_ref'] = _coa_replaced.get(rel.get('target_ref'), rel.get('target_ref'))
                                if rel['source_ref'] == rel['target_ref']:
                                    continue
                                rel['id'] = _generate_deterministic_uuid(
                                    NAMESPACE_RELATIONSHIP,
                                    f"{rel['source_ref']}|{rel.get('relationship_type')}|{rel['target_ref']}",
                                    'relationship',
                                )
                                rel['x_doa_provenance'] = ['Alert context', 'doa-coa-rewrite']
                            out.append(rel)
                        return out

                    opencti_relationships = _repoint_to_own_coa(opencti_relationships)
                    gnn_relationships = _repoint_to_own_coa(gnn_relationships)
                    siem_relationships = _repoint_to_own_coa(siem_relationships)
                    alert_context_relationships = _repoint_to_own_coa(alert_context_relationships)
                    _replaced_placeholder_coas.update(_coa_replaced)
                if _rewrites:
                    logger.info(
                        "Rewrote %d placeholder CoA(s) for attack class '%s' "
                        "with actionable T1190-family mitigation.",
                        _rewrites, _placeholder_attack_class,
                    )
        except Exception as _exc:
            logger.debug("Placeholder CoA rewrite skipped: %s", _exc)

        # ── App-attack augmentation pass ──
        # For app-layer attack alerts (sql_injection / xss / rce / …), ensure
        # the bundle carries the standard companion SDOs that ReM expects:
        #   1. target Asset Infrastructure SDO  (+ consists-of → ipv4-addr,
        #      + attack-pattern(T1190) → targets → infrastructure)
        #   2. CoA → mitigates → attack-pattern(T1190) SRO  (chain closure)
        #   3. STIX-pattern Indicator SDO       (+ indicates → AP, + based-on
        #      → observed-data)
        # Every field is derived from real alert evidence (alert IP, AP name,
        # CoA id, observed-data id) — no synthesised values.
        try:
            _aug_attack_class = _detect_app_attack_signal(alert, selected_objects, whole_words=final_build or DOA_APP_ATTACK_WHOLE_WORDS)
            if _aug_attack_class:
                # Find the T1190 attack-pattern (any AP whose mitre external_id
                # starts with T1190).
                _t1190_ap = None
                for _o in selected_objects:
                    if not isinstance(_o, dict) or _o.get('type') != 'attack-pattern':
                        continue
                    for _ref in (_o.get('external_references') or []):
                        if not isinstance(_ref, dict):
                            continue
                        if str(_ref.get('source_name', '')).lower() == 'mitre-attack' \
                                and str(_ref.get('external_id', '')).strip().upper().startswith('T1190'):
                            _t1190_ap = _o
                            break
                    if _t1190_ap:
                        break
                # Find rewritten CoAs (those touched by the placeholder rewrite).
                _rewritten_coas = [
                    _o for _o in selected_objects
                    if isinstance(_o, dict) and _o.get('type') == 'course-of-action'
                    and isinstance(_o.get('x_doa_coa_rewrite'), dict)
                    and _o.get('x_doa_coa_rewrite', {}).get('attack_class')
                ]
                # Resolve target IPv4 SCO: prefer alert IP match, else the
                # single IPv4 SCO when there's only one.
                _alert_ip = str(
                    alert.get('ip') or alert.get('asset_ip') or alert.get('dst_ip') or ''
                ).strip()
                _ipv4_objs = [
                    _o for _o in selected_objects
                    if isinstance(_o, dict) and _o.get('type') == 'ipv4-addr' and _o.get('id')
                ]
                _target_ipv4 = None
                if _alert_ip:
                    _target_ipv4 = next(
                        (_o for _o in _ipv4_objs if str(_o.get('value', '')) == _alert_ip),
                        None,
                    )
                if not _target_ipv4 and len(_ipv4_objs) == 1:
                    _target_ipv4 = _ipv4_objs[0]
                    _alert_ip = _alert_ip or str(_target_ipv4.get('value') or '')

                _added: List[str] = []

                # 1. Asset Infrastructure SDO (only if none already present).
                _has_infra = any(
                    isinstance(_o, dict) and _o.get('type') == 'infrastructure'
                    for _o in selected_objects
                )
                if (not _has_infra) and _target_ipv4 and _alert_ip:
                    _asset_infra_id = _generate_deterministic_uuid(
                        NAMESPACE_INFRASTRUCTURE,
                        f"{_alert_ip}:asset-infrastructure",
                        'infrastructure',
                    )
                    _asset_infra = {
                        'type': 'infrastructure',
                        'spec_version': '2.1',
                        'id': _asset_infra_id,
                        'created_by_ref': primary_identity_id,
                        'created': timestamp,
                        'modified': timestamp,
                        'name': f'Asset {_alert_ip}',
                        'description': (
                            f'Target application endpoint identified in the '
                            f'{_aug_attack_class.replace("_", " ")} alert. '
                            f'Asset IP: {_alert_ip}.'
                        ),
                        'infrastructure_types': ['hosting-target'],
                        'x_doa_role': 'target',
                        'x_doa_asset_ip': _alert_ip,
                        'x_doa_provenance': ['Alert context', 'doa-app-attack-augment'],
                    }
                    selected_objects.append(_asset_infra)
                    _added.append(_asset_infra_id)
                    # consists-of → ipv4
                    _rel = _make_relationship(
                        source_ref=_asset_infra_id,
                        target_ref=_target_ipv4['id'],
                        relationship_type='consists-of',
                        seed=f"{_asset_infra_id}:{_target_ipv4['id']}:consists-of:asset-ip",
                        timestamp=timestamp,
                        description=f'Asset infrastructure is identified by IPv4 address {_alert_ip}.',
                        created_by_ref=primary_identity_id,
                    )
                    _rel['x_doa_provenance'] = ['Alert context', 'doa-app-attack-augment']
                    selected_objects.append(_rel)
                    _added.append(_rel['id'])
                    # AP T1190 → targets → infra
                    if _t1190_ap and _t1190_ap.get('id'):
                        _rel2 = _make_relationship(
                            source_ref=_t1190_ap['id'],
                            target_ref=_asset_infra_id,
                            relationship_type='targets',
                            seed=f"{_t1190_ap['id']}:{_asset_infra_id}:targets:asset",
                            timestamp=timestamp,
                            description='Exploit Public-Facing Application targets the asset infrastructure.',
                            created_by_ref=primary_identity_id,
                        )
                        _rel2['x_doa_provenance'] = ['Alert context', 'doa-app-attack-augment']
                        selected_objects.append(_rel2)
                        _added.append(_rel2['id'])

                # 2. CoA → mitigates → AP(T1190) chain closure.
                if _t1190_ap and _t1190_ap.get('id') and _rewritten_coas:
                    _existing_mit_pairs = {
                        (_o.get('source_ref'), _o.get('target_ref'))
                        for _o in selected_objects
                        if isinstance(_o, dict) and _o.get('type') == 'relationship'
                        and _o.get('relationship_type') == 'mitigates'
                    }
                    for _coa in _rewritten_coas:
                        _coa_id = _coa.get('id')
                        if not _coa_id:
                            continue
                        if (_coa_id, _t1190_ap['id']) in _existing_mit_pairs:
                            continue
                        _rel = _make_relationship(
                            source_ref=_coa_id,
                            target_ref=_t1190_ap['id'],
                            relationship_type='mitigates',
                            seed=f"{_coa_id}:{_t1190_ap['id']}:mitigates:t1190",
                            timestamp=timestamp,
                            description='Course of action mitigates Exploit Public-Facing Application (T1190).',
                            created_by_ref=primary_identity_id,
                        )
                        _rel['x_doa_provenance'] = ['Alert context', 'doa-app-attack-augment']
                        selected_objects.append(_rel)
                        _added.append(_rel['id'])
                        _existing_mit_pairs.add((_coa_id, _t1190_ap['id']))

                # 2b. Emit a class-specific CoA when the bundle has NO actionable
                # app-attack CoA. On a re-ingested DOA bundle there is no
                # Detection-Module placeholder to rewrite, so without this the
                # only CoAs are the generic OpenCTI/MITRE mitigations (M1032,
                # M1025, …) that do not address the app-layer attack. We emit
                # the curated override CoA (WAF / parameterised queries / least
                # privilege for SQLi, etc.) and link it to T1190.
                _override = APP_ATTACK_COA_OVERRIDES.get(_aug_attack_class)
                _has_app_attack_coa = any(
                    isinstance(_o, dict) and _o.get('type') == 'course-of-action'
                    and (
                        isinstance(_o.get('x_doa_coa_rewrite'), dict)
                        or 'doa-app-attack-augment' in (_o.get('x_doa_provenance') or [])
                    )
                    for _o in selected_objects
                )
                if _t1190_ap and _t1190_ap.get('id') and _override and not _has_app_attack_coa:
                    _new_coa_id = _generate_deterministic_uuid(
                        NAMESPACE_COURSE_OF_ACTION,
                        f"{_aug_attack_class}:app-attack-coa",
                        'course-of-action',
                    )
                    _new_coa = {
                        'type': 'course-of-action',
                        'spec_version': '2.1',
                        'id': _new_coa_id,
                        'created_by_ref': primary_identity_id,
                        'created': timestamp,
                        'modified': timestamp,
                        'name': _override['name'],
                        'description': _override['description'],
                        'external_references': [dict(_r) for _r in _override['external_refs']],
                        'x_doa_provenance': ['Alert context', 'doa-app-attack-augment'],
                    }
                    selected_objects.append(_new_coa)
                    _added.append(_new_coa_id)
                    _rel = _make_relationship(
                        source_ref=_new_coa_id,
                        target_ref=_t1190_ap['id'],
                        relationship_type='mitigates',
                        seed=f"{_new_coa_id}:{_t1190_ap['id']}:mitigates:t1190",
                        timestamp=timestamp,
                        description='Course of action mitigates Exploit Public-Facing Application (T1190).',
                        created_by_ref=primary_identity_id,
                    )
                    _rel['x_doa_provenance'] = ['Alert context', 'doa-app-attack-augment']
                    selected_objects.append(_rel)
                    _added.append(_rel['id'])

                # 3. STIX-pattern Indicator SDO (sql_injection class only —
                # the only class with a deterministic signature pattern).
                _has_indicator = any(
                    isinstance(_o, dict) and _o.get('type') == 'indicator'
                    for _o in selected_objects
                )
                if (not _has_indicator) and _aug_attack_class == 'sql_injection':
                    _ind_pattern = (
                        "[url:value MATCHES '(?i).*(union(\\\\s+all)?\\\\s+select|"
                        "or\\\\s+1=1|select.+from|insert\\\\s+into|drop\\\\s+table|"
                        "--|;\\\\s*--).*']"
                    )
                    _ind_seed = f"sql_injection:indicator:{_alert_ip or 'app'}"
                    _ind_id = _generate_deterministic_uuid(
                        NAMESPACE_INDICATOR, _ind_seed, 'indicator',
                    )
                    _ind = {
                        'type': 'indicator',
                        'spec_version': '2.1',
                        'id': _ind_id,
                        'created_by_ref': primary_identity_id,
                        'created': timestamp,
                        'modified': timestamp,
                        'name': 'SQL Injection Request Pattern',
                        'description': (
                            'STIX pattern matching SQL injection signatures in HTTP '
                            'request URLs (UNION SELECT, OR 1=1, INSERT INTO, DROP TABLE, '
                            'SQL comment terminators). Generated by DOA from the '
                            'Detection Module sql_injection alert; intended for ReM '
                            'detection-rule tuning.'
                        ),
                        'pattern': _ind_pattern,
                        'pattern_type': 'stix',
                        'valid_from': timestamp,
                        'labels': ['malicious-activity', 'sql-injection'],
                        'indicator_types': ['malicious-activity'],
                        'kill_chain_phases': [
                            {'kill_chain_name': 'mitre-attack', 'phase_name': 'initial-access'},
                        ],
                        'external_references': [
                            {
                                'source_name': 'mitre-attack',
                                'external_id': 'T1190',
                                'url': 'https://attack.mitre.org/techniques/T1190/',
                            },
                            {
                                'source_name': 'cwe',
                                'external_id': 'CWE-89',
                                'url': 'https://cwe.mitre.org/data/definitions/89.html',
                            },
                        ],
                        'x_doa_provenance': ['Alert context', 'doa-app-attack-augment'],
                    }
                    selected_objects.append(_ind)
                    _added.append(_ind_id)
                    if _t1190_ap and _t1190_ap.get('id'):
                        _rel = _make_relationship(
                            source_ref=_ind_id,
                            target_ref=_t1190_ap['id'],
                            relationship_type='indicates',
                            seed=f"{_ind_id}:{_t1190_ap['id']}:indicates",
                            timestamp=timestamp,
                            description=(
                                'Indicator detects activity that uses Exploit '
                                'Public-Facing Application.'
                            ),
                            created_by_ref=primary_identity_id,
                        )
                        _rel['x_doa_provenance'] = ['Alert context', 'doa-app-attack-augment']
                        selected_objects.append(_rel)
                        _added.append(_rel['id'])
                    _od = next(
                        (_o for _o in selected_objects
                         if isinstance(_o, dict) and _o.get('type') == 'observed-data'
                         and _o.get('id')),
                        None,
                    )
                    if _od:
                        _rel = _make_relationship(
                            source_ref=_ind_id,
                            target_ref=_od['id'],
                            relationship_type='based-on',
                            seed=f"{_ind_id}:{_od['id']}:based-on",
                            timestamp=timestamp,
                            description='Indicator is based on the SIEM-observed evidence.',
                            created_by_ref=primary_identity_id,
                        )
                        _rel['x_doa_provenance'] = ['Alert context', 'doa-app-attack-augment']
                        selected_objects.append(_rel)
                        _added.append(_rel['id'])

                # 4. Keep the report self-consistent by appending the new
                # object IDs to its object_refs (subsequent projection passes
                # will re-validate; this prevents Pass 3 from culling them).
                if _added:
                    for _o in selected_objects:
                        if isinstance(_o, dict) and _o.get('type') == 'report' \
                                and isinstance(_o.get('object_refs'), list):
                            _existing_refs = set(_o['object_refs'])
                            for _nid in _added:
                                if _nid not in _existing_refs:
                                    _o['object_refs'].append(_nid)
                                    _existing_refs.add(_nid)
                    logger.info(
                        "App-attack augmentation '%s' added %d object(s): %s",
                        _aug_attack_class, len(_added), _added,
                    )
        except Exception as _aug_exc:
            logger.debug("App-attack augmentation skipped: %s", _aug_exc)

        # Stamp x_doa_severity_metadata from vulnerability_records onto vulnerability SDOs
        vuln_records = merged_cti.get('vulnerability_records') or []
        if vuln_records:
            sev_by_cve: Dict[str, Dict[str, Any]] = {}
            for rec in vuln_records:
                cve = rec.get('cve_id', '')
                meta = rec.get('severity_metadata')
                if cve and isinstance(meta, dict):
                    existing = sev_by_cve.get(cve)
                    if not existing or (meta.get('cvss_score') and not existing.get('cvss_score')):
                        sev_by_cve[cve] = {
                            'cvss_score': meta.get('cvss_score'),
                            'severity': rec.get('severity'),
                            'confidence': meta.get('confidence'),
                            'labels': meta.get('labels'),
                        }
            for obj in selected_objects:
                if not isinstance(obj, dict) or obj.get('type') != 'vulnerability':
                    continue
                obj_name = obj.get('name', '')
                matched_meta = sev_by_cve.get(obj_name)
                if not matched_meta:
                    for ref in obj.get('external_references', []) or []:
                        if isinstance(ref, dict):
                            eid = ref.get('external_id', '')
                            if eid in sev_by_cve:
                                matched_meta = sev_by_cve[eid]
                                break
                if matched_meta:
                    obj['x_doa_severity_metadata'] = matched_meta
                    # Populate root-level CVSS score for direct consumer access
                    cvss = matched_meta.get('cvss_score')
                    if cvss is not None:
                        obj['x_doa_cvss_score'] = cvss
        
        # Back-fill vulnerability descriptions from OpenCTI when missing.
        # Skipped for the throwaway pre-GNN bundle (skip_vuln_descriptions=True): it
        # only triggers the playbook and its descriptions are never read, so the
        # per-CVE sequential OpenCTI round-trips are pure latency there. The final
        # bundle always backfills, so published output is unchanged.
        try:
            from app.services.opencti import fetch_vulnerability_descriptions
            vulns_needing_desc = [] if skip_vuln_descriptions else [
                obj.get('name', '')
                for obj in selected_objects
                if isinstance(obj, dict) and obj.get('type') == 'vulnerability'
                and not (obj.get('description') or '').strip()
                and (obj.get('name') or '').startswith('CVE-')
            ]
            if vulns_needing_desc and final_build:
                # Final build: one lookup per CVE, all at the same time.
                opencti_descs = {}
                for _part in _run_together([
                    (lambda _cve=_cve: fetch_vulnerability_descriptions([_cve]))
                    for _cve in vulns_needing_desc[:30]
                ]):
                    opencti_descs.update(_part or {})
            elif vulns_needing_desc:
                opencti_descs = fetch_vulnerability_descriptions(vulns_needing_desc)
            if vulns_needing_desc:
                if opencti_descs:
                    for obj in selected_objects:
                        if isinstance(obj, dict) and obj.get('type') == 'vulnerability':
                            desc = opencti_descs.get(obj.get('name', ''))
                            if desc:
                                obj['description'] = desc
        except Exception as exc:
            logger.debug("OpenCTI vulnerability description fetch skipped: %s", exc)
        
        # Validate and add relationships
        # Build set of object IDs for validation
        object_ids: Set[str] = set()
        for obj in selected_objects:
            oid = obj.get('id') if hasattr(obj, 'get') else getattr(obj, 'id', None)
            if oid:
                object_ids.add(oid)
        object_ids.add(primary_identity_id)
        
        logger.info(f"Bundle has {len(object_ids)} unique object IDs for relationship validation")

        # Link orphan network SCOs (ipv4-addr, domain-name) to attack-patterns
        # so they survive orphan pruning and provide network context.
        sco_link_relationships: List[Dict[str, Any]] = []
        ap_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'attack-pattern' and obj.get('id')
        ]
        # Collect malware/intrusion-set and observed-data IDs for structural linking below.
        malware_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'malware' and obj.get('id')
        ]
        intrusion_set_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'intrusion-set' and obj.get('id')
        ]
        observed_data_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'observed-data' and obj.get('id')
        ]

        # Only use real malware/intrusion-set objects from upstream sources (OpenCTI, GNN).
        # No synthetic aggregator SDOs are created; the report SDO itself serves as the
        # structural aggregator per STIX 2.1.  Per reviewer guidance: no synthetic data.
        _sdos_to_link = malware_ids + intrusion_set_ids

        # ── Alert asset IP for direct relationship targets ─────────────────────────
        # Use the alert IP directly as the target for attack-patterns and malware.
        # No infrastructure SDO is created; IP is the canonical target per the
        # CTI reference structure (doa_stix_v2.json).
        # Final report: the asset resolved from the traffic direction, not the
        # alert's first-listed IP, which for some netflow reports is the attacker
        # (brute_force, 2026-10-02: techniques "targeted" 192.168.1.88). The
        # pre-GNN report keeps alert.ip (the GNN step is unchanged).
        _asset_ip_val = (
            (_resolved_asset_ip if final_build and _resolved_asset_ip else '')
            or alert.get('ip') or alert.get('asset_ip') or ''
        )
        _alert_ip_obj_id: Optional[str] = None
        if _asset_ip_val:
            _alert_ip_obj_id = next(
                (obj['id'] for obj in selected_objects
                 if isinstance(obj, dict) and obj.get('type') == 'ipv4-addr'
                 and obj.get('value') == _asset_ip_val and obj.get('id')),
                None
            )

        if _sdos_to_link and ap_ids:
            # malware/intrusion-set --uses--> attack-pattern
            for _sdo_id in _sdos_to_link:
                for ap_id in ap_ids:
                    sco_link_relationships.append(_make_relationship(
                        source_ref=_sdo_id,
                        target_ref=ap_id,
                        relationship_type='uses',
                        seed=f"{_sdo_id}:{ap_id}:uses",
                        timestamp=timestamp,
                        created_by_ref=primary_identity_id,
                    ))

        # malware/intrusion-set --targets--> ipv4-addr (alert IP)
        if _sdos_to_link and _alert_ip_obj_id:
            for _sdo_id in _sdos_to_link:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_sdo_id,
                    target_ref=_alert_ip_obj_id,
                    relationship_type='targets',
                    seed=f"{_sdo_id}:{_alert_ip_obj_id}:targets",
                    timestamp=timestamp,
                    created_by_ref=primary_identity_id,
                ))

        # attack-pattern --targets--> ipv4-addr (direct, matching reference structure)
        if ap_ids and _alert_ip_obj_id:
            for _ap_id in ap_ids:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_ap_id,
                    target_ref=_alert_ip_obj_id,
                    relationship_type='targets',
                    seed=f"{_ap_id}:{_alert_ip_obj_id}:targets:ip",
                    timestamp=timestamp,
                    created_by_ref=primary_identity_id,
                ))
            logger.info("Created attack-pattern --targets--> %s for %d APs", _asset_ip_val, len(ap_ids))

        # STIX 2.1: only `indicator` SDOs may source an `indicates` relationship.
        # Collect indicator IDs from selected_objects.
        _indicator_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'indicator' and obj.get('id')
        ]
        if _indicator_ids and ap_ids:
            # indicator --indicates--> attack-pattern (canonical STIX 2.1)
            for _ind_id in _indicator_ids:
                for ap_id in ap_ids:
                    sco_link_relationships.append(_make_relationship(
                        source_ref=_ind_id,
                        target_ref=ap_id,
                        relationship_type='indicates',
                        seed=f"{_ind_id}:{ap_id}:indicates",
                        timestamp=timestamp,
                        created_by_ref=primary_identity_id,
                    ))
            # indicator --based-on--> observed-data (chain to evidence)
            if observed_data_ids:
                _rep_obs = observed_data_ids[0]
                for _ind_id in _indicator_ids:
                    sco_link_relationships.append(_make_relationship(
                        source_ref=_ind_id,
                        target_ref=_rep_obs,
                        relationship_type='based-on',
                        seed=f"{_ind_id}:{_rep_obs}:based-on",
                        timestamp=timestamp,
                        created_by_ref=primary_identity_id,
                    ))
        elif observed_data_ids and ap_ids:
            # No indicator present — link observed-data to attack-pattern with related-to
            # (STIX 2.1 does not allow observed-data as source of indicates)
            _rep_obs = observed_data_ids[0]
            for ap_id in ap_ids:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_rep_obs,
                    target_ref=ap_id,
                    relationship_type='related-to',
                    seed=f"{_rep_obs}:{ap_id}:related-to:obs-ap",
                    timestamp=timestamp,
                    created_by_ref=primary_identity_id,
                ))

        # vulnerability --related-to--> observed-data: links ALL vulnerabilities to the
        # observed network activity.  Replaces the limited AP--targets-->vuln approach
        # with comprehensive connectivity matching the reference CTI structure.
        if observed_data_ids:
            _rep_obs = observed_data_ids[0]
            _all_vuln_ids = [
                obj['id'] for obj in selected_objects
                if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
            ]
            for _vuln_id in _all_vuln_ids:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_vuln_id,
                    target_ref=_rep_obs,
                    relationship_type='related-to',
                    seed=f"{_vuln_id}:{_rep_obs}:related-to:vuln-obs",
                    timestamp=timestamp,
                    created_by_ref=primary_identity_id,
                ))
            logger.info("Created vulnerability --related-to--> observed-data for %d vulnerabilities", len(_all_vuln_ids))

        # ── Infrastructure SDO SROs (role-aware, attacker + asset) ────────────────
        # Two Infrastructure SDOs may be present after `_build_attacker_asset_infrastructure`:
        #   • attacker  (x_doa_role='attacker', infrastructure_types='command-and-control')
        #   • asset     (x_doa_role='target',   infrastructure_types='hosting-target')
        # Discriminate by `x_doa_role` so all evidence-binding SROs land on the
        # correct end.  Legacy bundles without role tagging (single VAT-derived
        # infra) fall back to treating the first non-observation-point infra
        # as the asset.
        _all_infras = [
            obj for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'infrastructure' and obj.get('id')
            and 'observation-point' not in (obj.get('infrastructure_types') or [])
        ]

        _attacker_infra_obj = next(
            (o for o in _all_infras if o.get('x_doa_role') == 'attacker'),
            None,
        )
        _asset_infra_obj = next(
            (o for o in _all_infras if o.get('x_doa_role') == 'target'),
            None,
        )
        # Legacy fallback: if no role-tagged target, use the first non-attacker infra.
        if _asset_infra_obj is None:
            _asset_infra_obj = next(
                (o for o in _all_infras if o.get('x_doa_role') != 'attacker'),
                None,
            )

        _attacker_infra_id = _attacker_infra_obj.get('id') if _attacker_infra_obj else None
        _asset_infra_id = _asset_infra_obj.get('id') if _asset_infra_obj else None
        _attacker_ip_val = (_attacker_infra_obj or {}).get('x_doa_attacker_ip') or ''
        _asset_ip_val_role = (_asset_infra_obj or {}).get('x_doa_asset_ip') or ''
        _attacker_ipv4_id = next(
            (o['id'] for o in selected_objects
             if isinstance(o, dict) and o.get('type') == 'ipv4-addr'
             and str(o.get('value') or '') == _attacker_ip_val and o.get('id')),
            None,
        ) if _attacker_ip_val else None
        _asset_ipv4_id = next(
            (o['id'] for o in selected_objects
             if isinstance(o, dict) and o.get('type') == 'ipv4-addr'
             and str(o.get('value') or '') == _asset_ip_val_role and o.get('id')),
            None,
        ) if _asset_ip_val_role else None

        # Restrict the source APs to exploitation- / discovery- / lateral-movement
        # techniques that meaningfully "target" a host.  Pure credential techniques
        # already target the user-account SDO above.
        _HOST_TARGETING_TIDS = {
            'T1190', 'T1133', 'T1078', 'T1078.001', 'T1078.002', 'T1078.003', 'T1078.004',
            'T1046', 'T1571', 'T1059', 'T1059.001', 'T1059.003', 'T1059.004',
            'T1021', 'T1021.001', 'T1021.002', 'T1021.004',
            'T1110', 'T1110.001', 'T1110.002', 'T1110.003', 'T1110.004',
            'T1486', 'T1499', 'T1498',
        }
        _host_targeting_ap_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'attack-pattern' and obj.get('id')
            and any(
                (ref.get('external_id') or '').upper() in _HOST_TARGETING_TIDS
                for ref in (obj.get('external_references') or [])
                if isinstance(ref, dict)
            )
        ]
        _all_vuln_ids_for_infra = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
        ]
        _by_id_for_infra = {
            obj['id']: obj for obj in selected_objects
            if isinstance(obj, dict) and obj.get('id')
        }
        _all_coa_ids_for_infra = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'course-of-action' and obj.get('id')
        ]
        _all_observed_data_ids_for_infra = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'observed-data' and obj.get('id')
        ]

        # Which endpoint does each observation actually evidence?
        #
        # Emitters 7 and 9 below used to iterate this same list unconditionally,
        # so EVERY observed-data was asserted to be both victim-side and
        # adversary-side telemetry. Measured on a live UC3 run: 5 of 5
        # observations were wired to the attacker while not one of them
        # referenced the attacker's IP. Anyone pivoting from the adversary then
        # sees on-host process activity that never involved them.
        #
        # An observation evidences an endpoint when it references that endpoint's
        # IP in its own object_refs. Both ipv4 ids are already resolved above.
        _od_refs_by_id: Dict[str, Set[str]] = {}
        for obj in selected_objects:
            if isinstance(obj, dict) and obj.get('type') == 'observed-data' and obj.get('id'):
                _refs = obj.get('object_refs')
                _od_refs_by_id[obj['id']] = set(_refs) if isinstance(_refs, list) else set()

        def _observes(_od_id: str, _ipv4_id: Optional[str]) -> bool:
            """True when this observation references that endpoint's IP.

            With the role IP unresolved there is nothing to test against, so fall
            back to the previous unconditional behaviour rather than silently
            dropping every evidence edge.
            """
            if not DOA_OBS_INFRA_ROLE_SCOPED or not _ipv4_id:
                return True
            return _ipv4_id in _od_refs_by_id.get(_od_id, set())

        # Applied to the ATTACKER edge only, deliberately.
        #
        # The asset is the incident's subject: every observation collected for
        # this alert is host-side telemetry about it, whether or not it happens
        # to name the asset IP among its refs (SIEM hash and process hits often
        # do not). Gating the asset edge as well would strip the only
        # relationship many observations have, and observed-data is prunable, so
        # they would then be deleted as orphans and the evidence lost.
        #
        # Attribution to the adversary is the claim that needs evidence, and it
        # is the one that was false: a live run wired 5 of 5 observations to the
        # attacker while not one referenced the attacker's IP.
        _all_indicator_ids_for_infra = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'indicator' and obj.get('id')
        ]

        _infra_sro_counts = {'ap_asset': 0, 'vuln_asset': 0, 'coa_asset': 0,
                             'obs_asset': 0, 'obs_attacker': 0,
                             'ind_attacker': 0, 'consists_attacker': 0,
                             'consists_asset': 0, 'attacker_targets_asset': 0,
                             'ip_alert_related': 0}

        # 1. attacker_infra --consists-of--> ipv4(attacker_ip)
        if _attacker_infra_id and _attacker_ipv4_id:
            sco_link_relationships.append(_make_relationship(
                source_ref=_attacker_infra_id,
                target_ref=_attacker_ipv4_id,
                relationship_type='consists-of',
                seed=f"{_attacker_infra_id}:{_attacker_ipv4_id}:consists-of:attacker-ip",
                timestamp=timestamp,
                description=f'Attacker infrastructure is identified by IPv4 address {_attacker_ip_val}.',
                created_by_ref=primary_identity_id,
            ))
            _infra_sro_counts['consists_attacker'] = 1

        # 2. asset_infra --consists-of--> ipv4(asset_ip)
        if _asset_infra_id and _asset_ipv4_id:
            sco_link_relationships.append(_make_relationship(
                source_ref=_asset_infra_id,
                target_ref=_asset_ipv4_id,
                relationship_type='consists-of',
                seed=f"{_asset_infra_id}:{_asset_ipv4_id}:consists-of:asset-ip",
                timestamp=timestamp,
                description=f'Asset infrastructure is identified by IPv4 address {_asset_ip_val_role}.',
                created_by_ref=primary_identity_id,
            ))
            _infra_sro_counts['consists_asset'] = 1

        # 3. attacker_infra --targets--> asset_infra
        if _attacker_infra_id and _asset_infra_id:
            sco_link_relationships.append(_make_relationship(
                source_ref=_attacker_infra_id,
                target_ref=_asset_infra_id,
                relationship_type='targets',
                seed=f"{_attacker_infra_id}:{_asset_infra_id}:targets:attacker-asset",
                timestamp=timestamp,
                description='Adversary endpoint targets the compromised internal asset.',
                created_by_ref=primary_identity_id,
            ))
            _infra_sro_counts['attacker_targets_asset'] = 1

        # 4. attack-pattern (host-targeting) --targets--> asset_infra
        if _asset_infra_id:
            for _ap_id in _host_targeting_ap_ids:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_ap_id,
                    target_ref=_asset_infra_id,
                    relationship_type='targets',
                    seed=f"{_ap_id}:{_asset_infra_id}:targets:asset-infra",
                    timestamp=timestamp,
                    description='Attack technique targets the compromised internal asset.',
                    created_by_ref=primary_identity_id,
                ))
                _infra_sro_counts['ap_asset'] += 1

            # 5. vulnerability --related-to--> asset_infra
            # CVEs affect the vulnerable host (asset), not the attacker.
            #
            # The edge is emitted for every vulnerability, but WHAT IT CLAIMS now
            # depends on what actually backs it. A live UC2 run asserted
            # "Vulnerability is present on the compromised internal asset" for 44
            # CVEs while VAT had returned an empty placeholder for both IPs and
            # the SIEM reported no telemetry at all: 40 of them were correlation
            # -engine predictions. Stating presence on an unscanned host is the
            # most misleading thing DOA can hand a Remediation Manager.
            #
            # The edge is KEPT rather than gated, deliberately. Dropping it would
            # leave a correlation-derived CVE reachable only through
            # `T1190 --targets-->`, and if that technique does not survive
            # compaction the orphan pass then deletes the vulnerability outright.
            # Qualifying the claim keeps the graph intact and makes it honest.
            _vuln_basis_counts: Dict[str, int] = {}
            for _vuln_id in _all_vuln_ids_for_infra:
                _basis = _vulnerability_assertion_basis(_by_id_for_infra.get(_vuln_id))
                _vuln_basis_counts[_basis] = _vuln_basis_counts.get(_basis, 0) + 1
                _rel = _make_relationship(
                    source_ref=_vuln_id,
                    target_ref=_asset_infra_id,
                    relationship_type='related-to',
                    seed=f"{_vuln_id}:{_asset_infra_id}:related-to:asset-infra",
                    timestamp=timestamp,
                    description=(
                        _VULN_ASSET_DESCRIPTIONS[_basis]
                        if DOA_VULN_ASSET_ASSERTION_BASIS
                        else _VULN_ASSET_LEGACY_DESCRIPTION
                    ),
                    created_by_ref=primary_identity_id,
                )
                if DOA_VULN_ASSET_ASSERTION_BASIS:
                    _rel['x_doa_assertion_basis'] = _basis
                sco_link_relationships.append(_rel)
                _infra_sro_counts['vuln_asset'] += 1
            if _vuln_basis_counts:
                logger.info(
                    "vulnerability->asset assertions by basis: %s",
                    ", ".join(f"{k}={v}" for k, v in sorted(_vuln_basis_counts.items())),
                )

            # 6. course-of-action --mitigates--> asset_infra
            for _coa_id in _all_coa_ids_for_infra:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_coa_id,
                    target_ref=_asset_infra_id,
                    relationship_type='mitigates',
                    seed=f"{_coa_id}:{_asset_infra_id}:mitigates:asset-infra",
                    timestamp=timestamp,
                    description='Remediation applies to the compromised internal asset.',
                    created_by_ref=primary_identity_id,
                ))
                _infra_sro_counts['coa_asset'] += 1

            # 7. observed-data --related-to--> asset_infra
            #    Unconditional: the asset is the incident's subject. See the note
            #    beside _observes above for why this side is not gated.
            for _od_id in _all_observed_data_ids_for_infra:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_od_id,
                    target_ref=_asset_infra_id,
                    relationship_type='related-to',
                    seed=f"{_od_id}:{_asset_infra_id}:related-to:asset-evidence",
                    timestamp=timestamp,
                    description='Observed telemetry targeting the internal asset.',
                    created_by_ref=primary_identity_id,
                ))
                _infra_sro_counts['obs_asset'] += 1

            # 8. ipv4(alert) --related-to--> asset_infra (legacy compat)
            if _alert_ip_obj_id and _alert_ip_obj_id != _asset_ipv4_id:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_alert_ip_obj_id,
                    target_ref=_asset_infra_id,
                    relationship_type='related-to',
                    seed=f"{_alert_ip_obj_id}:{_asset_infra_id}:related-to:ip-infra",
                    timestamp=timestamp,
                    created_by_ref=primary_identity_id,
                ))
                _infra_sro_counts['ip_alert_related'] = 1

        # 9. observed-data --related-to--> attacker_infra
        if _attacker_infra_id:
            for _od_id in _all_observed_data_ids_for_infra:
                if not _observes(_od_id, _attacker_ipv4_id):
                    continue
                sco_link_relationships.append(_make_relationship(
                    source_ref=_od_id,
                    target_ref=_attacker_infra_id,
                    relationship_type='related-to',
                    seed=f"{_od_id}:{_attacker_infra_id}:related-to:attacker-evidence",
                    timestamp=timestamp,
                    description='Observed telemetry attributing activity to the adversary endpoint.',
                    created_by_ref=primary_identity_id,
                ))
                _infra_sro_counts['obs_attacker'] += 1

            # 10. indicator --related-to--> attacker_infra
            # STIX 2.1 §7.2.8 restricts `indicates` source/target to
            # attack-pattern | malware | tool | threat-actor | campaign |
            # intrusion-set.  Infrastructure is NOT a valid target, so we
            # use the canonical `related-to` edge instead.
            for _ind_id in _all_indicator_ids_for_infra:
                sco_link_relationships.append(_make_relationship(
                    source_ref=_ind_id,
                    target_ref=_attacker_infra_id,
                    relationship_type='related-to',
                    seed=f"{_ind_id}:{_attacker_infra_id}:related-to:attacker",
                    timestamp=timestamp,
                    description='Detection pattern relates to activity originating from the adversary endpoint.',
                    created_by_ref=primary_identity_id,
                ))
                _infra_sro_counts['ind_attacker'] += 1

        logger.info(
            "Infrastructure SROs: AP→asset=%d vuln→asset=%d coa→asset=%d "
            "obs→asset=%d obs→attacker=%d ind→attacker=%d "
            "consists(att)=%d consists(asset)=%d att→asset=%d ip→asset=%d",
            _infra_sro_counts['ap_asset'], _infra_sro_counts['vuln_asset'],
            _infra_sro_counts['coa_asset'], _infra_sro_counts['obs_asset'],
            _infra_sro_counts['obs_attacker'], _infra_sro_counts['ind_attacker'],
            _infra_sro_counts['consists_attacker'], _infra_sro_counts['consists_asset'],
            _infra_sro_counts['attacker_targets_asset'], _infra_sro_counts['ip_alert_related'],
        )

        # ── Anchor remaining IPv4 SCOs to the attacker/asset infrastructure ────
        # Any ipv4-addr SCO surviving compaction that is NOT the canonical
        # attacker IP or asset IP (e.g. Kubernetes pod-network hop addresses
        # found in observed-data evidence) gets a `related-to` rel to the
        # closest infrastructure SDO.  This keeps real evidence in the bundle
        # while ensuring no IP becomes a graph orphan.  Preference order:
        # attacker_infra (K8s pod-network IPs are typically intermediate hops
        # originated by the attacker side), fallback to asset_infra.
        _hop_anchor_id = _attacker_infra_id or _asset_infra_id
        if _hop_anchor_id:
            _already_linked: Set[str] = {_attacker_ipv4_id, _asset_ipv4_id} - {None}
            for _o in selected_objects:
                if not isinstance(_o, dict) or _o.get('type') != 'ipv4-addr':
                    continue
                _ipid = _o.get('id')
                if not _ipid or _ipid in _already_linked:
                    continue
                sco_link_relationships.append(_make_relationship(
                    source_ref=_hop_anchor_id,
                    target_ref=_ipid,
                    relationship_type='related-to',
                    seed=f"{_hop_anchor_id}:{_ipid}:related-to:hop-ip",
                    timestamp=timestamp,
                    description=f"IPv4 {_o.get('value')} observed in alert evidence (intermediate hop or co-occurring address).",
                    created_by_ref=primary_identity_id,
                ))

        # ── attack-pattern --targets--> vulnerability (STIX 2.1 §7.4) ─────────────
        # T1190 (Exploit Public-Facing Application) is the MITRE ATT&CK technique that
        # covers exploitation of known CVEs in internet-facing services.  All VAT
        # vulnerabilities are from a scan of the alert asset, so T1190 --targets-->
        # each CVE is factually grounded.  Other network-observation techniques
        # (T1046, T1571, T1071.001) scan/communicate but do not directly exploit CVEs,
        # so they are NOT linked to vulnerabilities (avoids synthetic AP×Vuln cross-product).
        # Uses the standard STIX 2.1 'targets' relation (attack-pattern → vulnerability).
        _t1190_ap_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'attack-pattern' and obj.get('id')
            and any(
                (ref.get('external_id') or '').upper() == 'T1190'
                for ref in (obj.get('external_references') or [])
                if isinstance(ref, dict)
            )
        ]
        _all_vuln_ids_for_exploits = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
        ]
        if _t1190_ap_ids and _all_vuln_ids_for_exploits:
            for _ap_id in _t1190_ap_ids:
                for _vuln_id in _all_vuln_ids_for_exploits:
                    sco_link_relationships.append(_make_relationship(
                        source_ref=_ap_id,
                        target_ref=_vuln_id,
                        relationship_type='targets',
                        seed=f"{_ap_id}:{_vuln_id}:targets:ap-vuln",
                        timestamp=timestamp,
                        created_by_ref=primary_identity_id,
                    ))
            logger.info(
                "Created %d attack-pattern --targets--> vulnerability SROs (T1190 → all CVEs)",
                len(_t1190_ap_ids) * len(_all_vuln_ids_for_exploits),
            )

        # ── attack-pattern --targets--> user-account ──────────────────────────────
        # Link APs to real user-account SCOs sourced from SIEM auth/behavioral records.
        # We restrict the source APs to credential-/account-targeting techniques so we
        # don't fan-out N×M (e.g. T1071 "Web Protocols" does not target a user account).
        _ACCOUNT_TARGETING_TIDS = {
            'T1078', 'T1078.001', 'T1078.002', 'T1078.003', 'T1078.004',
            'T1110', 'T1110.001', 'T1110.002', 'T1110.003', 'T1110.004',
            'T1133', 'T1212', 'T1556', 'T1556.001', 'T1556.002',
            'T1098', 'T1136', 'T1003',
        }
        _user_account_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'user-account' and obj.get('id')
        ]
        _account_targeting_ap_ids = [
            obj['id'] for obj in selected_objects
            if isinstance(obj, dict) and obj.get('type') == 'attack-pattern' and obj.get('id')
            and any(
                (ref.get('external_id') or '').upper() in _ACCOUNT_TARGETING_TIDS
                for ref in (obj.get('external_references') or [])
                if isinstance(ref, dict)
            )
        ]
        if _user_account_ids and _account_targeting_ap_ids:
            for _ua_id in _user_account_ids:
                for _ap_id in _account_targeting_ap_ids:
                    sco_link_relationships.append(_make_relationship(
                        source_ref=_ap_id,
                        target_ref=_ua_id,
                        relationship_type='targets',
                        seed=f"{_ap_id}:{_ua_id}:targets:user-account",
                        timestamp=timestamp,
                        created_by_ref=primary_identity_id,
                    ))
            logger.info(
                "Created %d attack-pattern --targets--> user-account SROs (%d account-targeting APs × %d accounts)",
                len(_account_targeting_ap_ids) * len(_user_account_ids),
                len(_account_targeting_ap_ids), len(_user_account_ids),
            )

        # Add relationships (only if both source and target exist)
        _cov_snap('selection', selected_objects)
        all_relationships = opencti_relationships + gnn_relationships + siem_relationships + alert_context_relationships + sco_link_relationships
        # Real-join corroboration SROs (asset + hash). Additive only — links
        # existing objects; never invents objects or weak causal claims.
        if DOA_CORROBORATION_SROS:
            try:
                _corro = _build_corroboration_sros(selected_objects, primary_identity_id, timestamp)
                if _corro:
                    all_relationships = all_relationships + _corro
                    logger.info("Added %d corroboration SRO(s) (asset/hash joins)", len(_corro))
            except Exception as _corro_exc:  # noqa: BLE001
                logger.debug("Corroboration SROs skipped: %s", _corro_exc)
        selected_relationships = _select_relationships(all_relationships, object_ids, preferred_ids)
        _cov_snap('relationships', selected_relationships)
        selected_objects, selected_relationships = _prune_gnn_ttp_context(selected_objects, selected_relationships, alert)
        logger.info(f"Added {len(selected_relationships)} relationships after compaction")

        # Prune orphan objects: remove non-structural objects not in any relationship
        # Run value-based SCO dedup first so that duplicates from different sources
        # (UUIDv5 vs upstream randomly-seeded ids for the same IP/url/account) collapse
        # to a single canonical object with refs rewritten everywhere.
        selected_objects, selected_relationships = _dedupe_scos_by_value(
            selected_objects, selected_relationships,
        )
        selected_objects, selected_relationships = _dedupe_observed_data_by_refs(
            selected_objects, selected_relationships,
        )
        selected_objects = _prune_orphan_objects(selected_objects, selected_relationships)
        _cov_snap('orphan', selected_objects)

        # ------------------------------------------------------------------
        # Catalog-grounded CoA + CWE-only vulnerability emission.
        # Adds a deterministic MITRE/NVD course-of-action (and `mitigates`
        # SROs to the surviving attack-patterns / vulnerabilities) for any
        # technique/CVE in the catalog that doesn't already have a CoA in
        # the bundle.  Also injects a CWE-89 vulnerability for UC2-SC1 (SQL
        # injection) when no concrete CVE has been derived.
        # ------------------------------------------------------------------
        try:
            _existing_coa_targets: Set[str] = set()
            for _r in selected_relationships:
                if isinstance(_r, dict) and _r.get('relationship_type') == 'mitigates':
                    if _r.get('target_ref'):
                        _existing_coa_targets.add(str(_r['target_ref']))

            _kept_aps = [
                o for o in selected_objects
                if isinstance(o, dict) and o.get('type') == 'attack-pattern'
            ]
            _kept_vulns = [
                o for o in selected_objects
                if isinstance(o, dict) and o.get('type') == 'vulnerability'
            ]

            # Collect technique IDs from kept APs.
            _t_ids: List[str] = []
            _ap_ids_by_tid: Dict[str, List[str]] = {}
            for _ap in _kept_aps:
                # x_doa_provenance may have a T-id; primary source is external_id.
                _tid: Optional[str] = None
                for _xr in (_ap.get('external_references') or []):
                    if isinstance(_xr, dict) and str(_xr.get('source_name', '')).lower() == 'mitre-attack':
                        _ext = str(_xr.get('external_id') or '').strip().upper()
                        if re.fullmatch(r'T\d{4}(?:\.\d{3})?', _ext):
                            _tid = _ext
                            break
                if not _tid:
                    _name_up = str(_ap.get('name') or '').strip().upper()
                    if re.fullmatch(r'T\d{4}(?:\.\d{3})?', _name_up):
                        _tid = _name_up
                if _tid:
                    _ap_ids_by_tid.setdefault(_tid, []).append(str(_ap.get('id')))
                    if _tid not in _t_ids:
                        _t_ids.append(_tid)

            # Collect CVE ids from kept vulnerabilities.
            _cve_ids: List[str] = []
            _vuln_ids_by_cve: Dict[str, List[str]] = {}
            for _v in _kept_vulns:
                _vn = str(_v.get('name') or '').strip().upper()
                if re.fullmatch(r'CVE-\d{4}-\d+', _vn):
                    _vuln_ids_by_cve.setdefault(_vn, []).append(str(_v.get('id')))
                    if _vn not in _cve_ids:
                        _cve_ids.append(_vn)

            # Real-data policy: do NOT emit a synthetic CWE-only vulnerability
            # SDO when no concrete CVE has been bound by VAT / OpenCTI / GNN.
            # A CWE is a weakness class, not a remediable vulnerability — RM
            # cannot patch, version-pin, or CPE-match it.  When the upstream
            # data (SIEM + VAT + OpenCTI) does not surface a CVE for the
            # alert (e.g. UC2-SC1 SQLi against frigate-nvr where no public
            # CVE is mapped to the endpoint), the bundle is shipped with no
            # vulnerability SDO rather than a placeholder.

            # Emit catalog CoAs (technique + CVE) when nothing already mitigates the AP/vuln.
            _ap_ids_needing_coa: List[str] = []
            _t_ids_needing_coa: List[str] = []
            for _tid in _t_ids:
                _aps_for_t = _ap_ids_by_tid.get(_tid, [])
                if any(ap_id in _existing_coa_targets for ap_id in _aps_for_t):
                    continue
                _t_ids_needing_coa.append(_tid)
                _ap_ids_needing_coa.extend(_aps_for_t)
            _vuln_ids_needing_coa: List[str] = []
            _cves_needing_coa: List[str] = []
            for _cve in _cve_ids:
                _vs = _vuln_ids_by_cve.get(_cve, [])
                if any(v_id in _existing_coa_targets for v_id in _vs):
                    continue
                _cves_needing_coa.append(_cve)
                _vuln_ids_needing_coa.extend(_vs)

            if _t_ids_needing_coa or _cves_needing_coa:
                _new_coas, _new_rels = _emit_catalog_course_of_action(
                    technique_ids=_t_ids_needing_coa,
                    cve_ids=_cves_needing_coa,
                    attack_pattern_ids=_ap_ids_needing_coa,
                    vulnerability_ids=_vuln_ids_needing_coa,
                    created_by_ref=primary_identity_id,
                    timestamp=timestamp,
                    # The per-technique mapping, so a CoA fetched for technique T
                    # is bound to T's attack-pattern(s) and not to every AP in the
                    # bundle. Without it the emission is a cross-product: a live
                    # run turned 45 OpenCTI CoA/technique pairs into 143 edges
                    # (11 CoAs x 13 APs), leaving the RM with one antivirus CoA
                    # asserted to mitigate all nine techniques.
                    ap_ids_by_tid=_ap_ids_by_tid,
                    vuln_ids_by_cve=_vuln_ids_by_cve,
                    final_build=final_build,
                    # Final build only: DOA's own identity, so the lookup ignores
                    # the mitigates edges DOA pushed into OpenCTI in earlier runs,
                    # and the identities in DOA_COA_EXCLUDE_AUTHORS.
                    own_identity_keys=(
                        _own_identity_keys(author_identity, merged_cti.get('author_identity'))
                        + list(DOA_COA_EXCLUDE_AUTHORS)
                        if final_build else None
                    ),
                    skip_own_names=final_build and DOA_COA_SKIP_OWN_NAMES and _alert_is_uc3sc3(alert),
                )
                if _new_coas:
                    # Re-apply CoA limit: count CoAs already in selected_objects so
                    # catalog emission does not push the total past DOA_COA_LIMIT.
                    _coa_limit_post = int(os.getenv('DOA_COA_LIMIT', '20'))
                    _existing_coas_count = sum(
                        1 for o in selected_objects
                        if isinstance(o, dict) and o.get('type') == 'course-of-action'
                    )
                    _slots_for_new = max(0, _coa_limit_post - _existing_coas_count)
                    _new_coas_to_add = _new_coas[:_slots_for_new]
                    if len(_new_coas_to_add) < len(_new_coas):
                        logger.info(
                            "CoA catalog cap: adding %d/%d new CoA(s) to stay within DOA_COA_LIMIT=%d",
                            len(_new_coas_to_add), len(_new_coas), _coa_limit_post,
                        )
                    selected_objects.extend(_new_coas_to_add)
                    _new_coas = _new_coas_to_add  # keep count accurate for log below
                # Only keep mitigates SROs whose source CoA actually made it into
                # the bundle. When the CoA cap drops some catalog CoAs, their
                # mitigates relationships would otherwise dangle and get dropped
                # later (noisy "Dropped N relationship(s)" warning + wasted work).
                if _new_rels:
                    _added_coa_ids = {
                        c.get('id') for c in _new_coas if isinstance(c, dict)
                    }
                    _kept_rels = [
                        r for r in _new_rels
                        if isinstance(r, dict) and r.get('source_ref') in _added_coa_ids
                    ]
                    if len(_kept_rels) < len(_new_rels):
                        logger.debug(
                            "Catalog CoA: dropped %d mitigates SRO(s) whose CoA was capped",
                            len(_new_rels) - len(_kept_rels),
                        )
                    _new_rels = _kept_rels
                    selected_relationships.extend(_new_rels)

                # Bind the catalog CoAs to the asset they apply to.
                #
                # Emitter 6 above builds `course-of-action --mitigates--> asset`
                # from the CoA list as it stood BEFORE this catalog pass ran, so
                # every CoA added here was invisible to it. Live UC3 runs
                # therefore shipped `coa->asset=0`: the Remediation Manager was
                # told what to do and never which host to do it on.
                #
                # The triple is already in RM_KEEP_RELATIONSHIPS, so these edges
                # reach the RM; they were simply never created.
                if DOA_COA_ASSET_BACKFILL and _new_coas and _asset_infra_id:
                    _backfilled = 0
                    _already_bound = {
                        r.get('source_ref') for r in selected_relationships
                        if isinstance(r, dict)
                        and r.get('relationship_type') == 'mitigates'
                        and r.get('target_ref') == _asset_infra_id
                    }
                    for _coa in _new_coas:
                        _coa_id = _coa.get('id') if isinstance(_coa, dict) else None
                        if not _coa_id or _coa_id in _already_bound:
                            continue
                        selected_relationships.append(_make_relationship(
                            source_ref=_coa_id,
                            target_ref=_asset_infra_id,
                            relationship_type='mitigates',
                            seed=f"{_coa_id}:{_asset_infra_id}:mitigates:asset-infra",
                            timestamp=timestamp,
                            description='Remediation applies to the compromised internal asset.',
                            created_by_ref=primary_identity_id,
                        ))
                        _already_bound.add(_coa_id)
                        _backfilled += 1
                    if _backfilled:
                        _infra_sro_counts['coa_asset'] += _backfilled
                        logger.info(
                            "CoA->asset backfill: bound %d catalog CoA(s) to %s "
                            "(they are emitted after the infrastructure SRO pass)",
                            _backfilled, _asset_infra_id,
                        )
                logger.info(
                    "Catalog CoA emission: +%d CoA(s), +%d mitigates SRO(s) (techniques=%s cves=%s)",
                    len(_new_coas), len(_new_rels), _t_ids_needing_coa, _cves_needing_coa,
                )
        except Exception as _coa_exc:  # noqa: BLE001
            logger.debug("Catalog CoA emission skipped: %s", _coa_exc)

        # NVD/NIST CVSS back-fill removed: vulnerabilities carry only the data
        # from the use-case sources (VAT / OpenCTI / GNN). CVSS severity, when
        # present, comes from those sources' own STIX, not from a NIST lookup.

        # Strip excluded SCO types unconditionally (software only).
        # network-traffic SCOs are kept — they carry real SIEM connection evidence
        # (src_ip → dst_ip:dst_port) requested by reviewers as "networks involved
        # in the attack".
        _strip_types = {'software'}
        _strip_ids = {o['id'] for o in selected_objects if o.get('type') in _strip_types}
        if _strip_ids:
            selected_objects = [o for o in selected_objects if o.get('type') not in _strip_types]
            selected_relationships = [r for r in selected_relationships
                                      if r.get('source_ref') not in _strip_ids and r.get('target_ref') not in _strip_ids]
            logger.info(f"Stripped {len(_strip_ids)} excluded-type objects (software) and their relationships")

        # Final build: the compaction below drops every relationship
        # description, and for most edges that "Provenance: ..." prefix is the
        # only record of their source (a live run shipped 33 of 34 RM edges with
        # none). Copy it into x_doa_provenance first; an edge with no recorded
        # source was assembled by DOA and is stamped 'DOA inference', unless a
        # source asserted the same triple and lost the selection tie to DOA's
        # copy. Every selection pass has already run, so the stamp cannot
        # change which relationships are kept.
        if final_build:
            _prov_by_triple = _relationship_provenance_by_triple(all_relationships)
            selected_relationships = [
                _stamp_relationship_provenance(rel, _prov_by_triple)
                for rel in selected_relationships
            ]

        # RM compaction: truncate verbose descriptions, cap CPE lists, drop
        # relationship descriptions to keep the bundle minimal.
        selected_objects = [_compact_object_for_rm(obj) for obj in selected_objects]
        selected_relationships = [_compact_object_for_rm(rel) for rel in selected_relationships]
        if final_build and DOA_GNN_IP_VALUE_FROM_NAME and _alert_is_uc3sc3(alert):
            selected_objects = _ip_value_from_name(selected_objects)

        # Build-time integrity validators (see ``validate_stix_objects``).
        selected_objects, _dropped_ids = validate_stix_objects(selected_objects)
        if _dropped_ids:
            selected_relationships = [
                r for r in selected_relationships
                if isinstance(r, dict)
                and r.get('source_ref') not in _dropped_ids
                and r.get('target_ref') not in _dropped_ids
            ]

        # STIX-2.1 hygiene: prune dangling object_refs in observed-data and
        # drop relationships pointing to non-existent objects.  Without this,
        # source helpers that reference SCOs which are filtered out elsewhere
        # produce invalid bundles (e.g. UC2 observed-data referencing a
        # network-traffic object that was dropped by REPORT_OBJECT_LIMITS).
        selected_objects, selected_relationships = _prune_dangling_refs(
            selected_objects, selected_relationships,
            default_identity_id=primary_identity_id,
        )

        # Final orphan re-prune: the first orphan pass ran before excluded-type
        # stripping (software) and dangling-ref cleanup, so SCOs that were
        # only kept alive via a now-removed referrer (e.g. ipv4-addr referenced
        # solely by a network-traffic SCO that got stripped, or an observed-data
        # whose object_refs were filtered to empty) still survive as orphans in
        # the final bundle.  Re-run dedup + orphan pruning so the output
        # contains only objects connected to a surviving relationship or ref.
        selected_objects, selected_relationships = _dedupe_scos_by_value(
            selected_objects, selected_relationships,
        )
        selected_objects, selected_relationships = _dedupe_observed_data_by_refs(
            selected_objects, selected_relationships,
        )
        selected_objects = _prune_orphan_objects(selected_objects, selected_relationships)
        selected_objects, selected_relationships = _prune_dangling_refs(
            selected_objects, selected_relationships,
            default_identity_id=primary_identity_id,
        )
        _cov_snap('hygiene', selected_objects)

        # Final build: the GNN's technique stubs, named only by their id, take
        # the MITRE name OpenCTI returned for them (_gnn_ap_lookup, filled by the
        # SIEM builder's lookup) and the created/modified DOA stamps on every
        # object it authors. Done after every selection pass, so it cannot
        # change which objects are kept.
        if final_build:
            selected_objects = _name_gnn_attack_patterns(selected_objects, _gnn_ap_lookup, timestamp)
            # What only the GNN's reply brought and nothing tagged (its IPs, files,
            # infrastructure) is marked 'GNN source' too, so every object says where
            # it came from. Only now: before the selection the tag would change the
            # caps and the order (_is_gnn_object reads it).
            _gnn_tagged = 0
            for _i, _o in enumerate(selected_objects):
                if (isinstance(_o, dict) and not _o.get('x_doa_provenance')
                        and _origin_by_id.get(str(_o.get('id') or '')) == 'gnn'):
                    selected_objects[_i] = _annotate_object_provenance(_o, 'GNN source', any_type=True)
                    _gnn_tagged += 1
            if _gnn_tagged:
                logger.info("Provenance: tagged %d object(s) only the GNN's reply brought 'GNN source'", _gnn_tagged)

        # Final build, SIEM-source alert: the SIEM partner's own objects (see
        # _alert_own_ids above) are alert context, not VAT/OpenCTI content, and
        # must not count as OpenCTI corroboration. Relabelled only now, after the
        # selection, so the label cannot change which objects are kept; the RM
        # projection accepts 'Alert context' as real provenance.
        if _alert_own_ids:
            _relabel_ids = (_alert_own_ids | _alert_own_indicator_ids) - _other_indicator_ids
            _relabelled_count = 0
            _relabelled_objects: List[Dict[str, Any]] = []
            for _o in selected_objects:
                if isinstance(_o, dict) and _o.get('id') in _relabel_ids:
                    _r = _relabel_object_provenance(_o, 'VAT/OpenCTI source', 'Alert context')
                    if _r is not _o:
                        _relabelled_count += 1
                    _o = _r
                _relabelled_objects.append(_o)
            selected_objects = _relabelled_objects
            if _relabelled_count:
                logger.info(
                    "Provenance: relabelled %d SIEM alert object(s) 'VAT/OpenCTI source' -> "
                    "'Alert context' (the alert's own objects, not VAT or OpenCTI output)",
                    _relabelled_count,
                )

        final_objects = [author_identity] + selected_objects + selected_relationships

        # Deduplicate final objects by id — the same SDO/relationship may have
        # been added by more than one enrichment pass (e.g. carried-forward
        # bundle + fresh emission).  Keep the first occurrence to preserve order
        # and prevent duplicate entries from reaching report.object_refs.
        _seen_final_ids: Set[str] = set()
        _deduped_final: List[Any] = []
        for obj in final_objects:
            oid = obj.get('id') if hasattr(obj, 'get') else getattr(obj, 'id', None)
            if oid and oid in _seen_final_ids:
                continue
            if oid:
                _seen_final_ids.add(oid)
            _deduped_final.append(obj)
        final_objects = _deduped_final

        # Create final report with all object references (including identity)
        all_object_refs = []
        for obj in final_objects:
            oid = obj.get('id') if hasattr(obj, 'get') else getattr(obj, 'id', None)
            if oid:
                all_object_refs.append(oid)
        # Final safety net: guarantee object_refs are unique while preserving order.
        all_object_refs = list(dict.fromkeys(all_object_refs))

        # Guard: STIX Report requires non-empty object_refs.
        # If enrichment yielded no non-identity objects, keep report valid by
        # referencing the identity object.
        if not all_object_refs:
            logger.warning("No non-identity objects available for report; using identity reference guard")
            all_object_refs = [primary_identity_id]
        
        source_summary = _format_source_summary(selected_objects, selected_relationships)
        report_description = report_context['description']
        if source_summary:
            report_description = f"{report_description} {source_summary}".strip()

        # Transparency note: GNN-only CVEs that were excluded from the bundle.
        # These are GNN-correlated predictions not corroborated by the alert context
        # (not in opencti_bundle and not in the alert's trigger CVE list).
        if _dropped_gnn_cves:
            _gnn_drop_note = (
                f" GNN CVEs filtered ({len(_dropped_gnn_cves)} excluded"
                f" — GNN-only predictions, not in alert context):"
                f" {', '.join(sorted(_dropped_gnn_cves))}."
            )
            report_description = (report_description + _gnn_drop_note).strip()

        # Real-data transparency note: when no attacker infrastructure SDO
        # could be derived (initial alert carried no src_ip/attacker_ip and
        # no SIEM-corroborated source endpoint was discovered), document the
        # gap explicitly instead of fabricating a synthetic adversary node.
        # This is required for scenarios such as brute-force authentication
        # alerts where the source IP is not present in the alert payload.
        _has_attacker_infra = any(
            isinstance(_o, dict)
            and _o.get('type') == 'infrastructure'
            and 'command-and-control' in (_o.get('infrastructure_types') or [])
            for _o in selected_objects
        )
        if not _has_attacker_infra:
            _missing_attacker_note = (
                ' Attacker endpoint: not observed in the initial alert; '
                'no attacker infrastructure SDO is emitted to avoid synthetic '
                'data (real-data-only policy).'
            )
            if _missing_attacker_note.strip() not in report_description:
                report_description = (report_description + _missing_attacker_note).strip()
        if isinstance(_siem_lineage, dict) and _siem_lineage.get('host'):
            report_description = f"{report_description} {_siem_lineage_sentence(_siem_lineage)}".strip()

        # Watchlist disposition: when the bundle has no SIEM corroboration
        # (no SIEM-evidence-provenance attack-patterns AND no SIEM-evidence
        # SCO observations) the trigger is a pure CTI advisory.  Flag the
        # report so the RM consumer can treat it as a watchlist entry rather
        # than an actionable incident.
        report_labels = list(report_context.get('labels') or [])
        # SIEM corroboration requires REAL evidence: an observed-data,
        # network-traffic, or a true SCO (ipv4-addr/url/file/process/…) that
        # carries 'SIEM evidence' provenance.  Attack-pattern SDOs tagged
        # with 'SIEM evidence' don't count — they are inferred from the
        # technique list, not observed in telemetry.
        _SIEM_EVIDENCE_TYPES = {
            'observed-data', 'network-traffic', 'ipv4-addr', 'ipv6-addr',
            'domain-name', 'url', 'file', 'process', 'user-account',
            'email-addr', 'email-message', 'mac-addr', 'windows-registry-key',
            'x509-certificate', 'autonomous-system', 'software', 'directory',
        }
        siem_corroborated = False
        for _o in selected_objects:
            if not isinstance(_o, dict):
                continue
            if _o.get('type') not in _SIEM_EVIDENCE_TYPES:
                continue
            prov = _o.get('x_doa_provenance') or []
            if isinstance(prov, str):
                prov = [prov]
            if 'SIEM evidence' in prov or _o.get('type') == 'network-traffic':
                siem_corroborated = True
                break

        # Observed-data + matching SCO corroboration: an observed-data SDO
        # whose ``object_refs`` resolve to real SCOs in the bundle is
        # telemetry of an attack (UC3-SC3 path — SCAR SIEM emits a
        # brute-force fire as STIX with an indicator + observed-data +
        # sighting; the observed-data's referenced ipv4-addr / url /
        # user-account IS the SIEM evidence).  This counts as
        # SIEM-corroboration without requiring the upstream tag.
        if not siem_corroborated:
            _bundle_ids: Set[str] = {
                str(_o.get('id'))
                for _o in selected_objects
                if isinstance(_o, dict) and _o.get('id')
            }
            for _o in selected_objects:
                if not isinstance(_o, dict) or _o.get('type') != 'observed-data':
                    continue
                _refs = _o.get('object_refs') or []
                if not isinstance(_refs, list):
                    continue
                if any(isinstance(r, str) and r in _bundle_ids for r in _refs):
                    siem_corroborated = True
                    logger.info(
                        "Bundle observed-data corroboration: observed-data %s references %d in-bundle SCO(s)",
                        _o.get('id'), sum(1 for r in _refs if r in _bundle_ids),
                    )
                    break

        # Sighting-based confirmation: an alert-supplied or upstream
        # `sighting` SDO with count>=1 directly attests that an indicator
        # was observed in telemetry.  This is a stronger signal than the
        # raw observed-data heuristic above and disambiguates UC3-SC3
        # (watchlist + confirmed observation) from a pure CTI advisory.
        sighting_confirmed = False
        for _o in selected_objects:
            if not isinstance(_o, dict) or _o.get('type') != 'sighting':
                continue
            try:
                _cnt = int(_o.get('count') or 0)
            except (TypeError, ValueError):
                _cnt = 0
            if _cnt >= 1 or _o.get('sighting_of_ref'):
                sighting_confirmed = True
                break
        if sighting_confirmed:
            siem_corroborated = True

        if not siem_corroborated and 'watchlist-only' not in report_labels:
            # Suppress watchlist-only when the originating signal is already SIEM /
            # Sigma fired: the alert *is* the corroborating telemetry, even if the
            # bundle was assembled without SCO-level evidence (e.g. brute-force
            # alerts where the SIEM emits a Sigma fire without raw 4625 events).
            _alert_src_lower = ''
            if isinstance(alert, dict):
                _alert_src_lower = str(alert.get('source') or '').strip().lower()
            if _alert_src_lower in ('siem', 'sigma'):
                if 'siem-triggered' not in report_labels:
                    report_labels.append('siem-triggered')
                logger.info(
                    "Bundle marked siem-triggered (alert.source=%s); skipping watchlist-only label",
                    _alert_src_lower,
                )
            else:
                report_labels.append('watchlist-only')
                advisory_note = (
                    ' Disposition: watchlist-only — no SIEM corroboration; '
                    'CTI advisory bundle. Do not auto-remediate.'
                )
                if advisory_note.strip() not in report_description:
                    report_description = (report_description + advisory_note).strip()
                logger.info("Bundle marked watchlist-only: no SIEM corroboration found")
        elif siem_corroborated and 'siem-triggered' not in report_labels and (not final_build or any(
            isinstance(_o, dict) and 'SIEM evidence' in (
                _o.get('x_doa_provenance') if isinstance(_o.get('x_doa_provenance'), list)
                else [_o.get('x_doa_provenance')]
            )
            for _o in selected_objects
        ) or str((alert or {}).get('source') or '').strip().lower() in ('siem', 'sigma')):
            # Final report: corroboration by the detector's own netflow (no
            # watchlist-only) is kept, but 'siem-triggered' (and its floor below)
            # needs the SIEM: its evidence in the bundle, or a SIEM alert.
            report_labels.append('siem-triggered')

        # Strong-confirmation label when a sighting SDO + watchlist label
        # are both present (UC3-SC3 path): downstream consumers can promote
        # the watchlist entry to actionable status.
        if sighting_confirmed and 'siem-confirmed' not in report_labels:
            report_labels.append('siem-confirmed')

        # ------------------------------------------------------------------
        # Final-pass CVSS / GNN recompute of report confidence + severity.
        # _build_report_context runs early — before VAT vulnerabilities and
        # NVD-enriched x_doa_cvss_score reach the bundle.  Re-sweep
        # selected_objects so a CVSS 9.8 vulnerability promotes the report
        # from medium/low to critical instead of leaving stale values.
        # ------------------------------------------------------------------
        try:
            _final_max_cvss = 0.0
            _CVSS_FIELDS = (
                'x_doa_cvss_score', 'cvss_v3_base_score', 'base_score',
                'cvss_score', 'x_opencti_cvss_v3_base_score', 'x_opencti_base_score',
            )
            _SEV_RANK_FINAL = {'CRITICAL': 9.5, 'HIGH': 7.5, 'MEDIUM': 5.0, 'LOW': 2.5, 'NONE': 0.0}
            for _o in selected_objects:
                if not isinstance(_o, dict) or _o.get('type') != 'vulnerability':
                    continue
                for _f in _CVSS_FIELDS:
                    try:
                        _v = float(_o.get(_f) or 0)
                    except (TypeError, ValueError):
                        _v = 0.0
                    if _v > _final_max_cvss:
                        _final_max_cvss = _v
                _meta = _o.get('x_doa_severity_metadata')
                if isinstance(_meta, dict):
                    try:
                        _v = float(_meta.get('cvss_score') or 0)
                    except (TypeError, ValueError):
                        _v = 0.0
                    if _v > _final_max_cvss:
                        _final_max_cvss = _v
                _sev_tag = str(_o.get('x_doa_cvss_severity') or '').strip().upper()
                if _sev_tag in _SEV_RANK_FINAL:
                    _v = _SEV_RANK_FINAL[_sev_tag]
                    if _v > _final_max_cvss:
                        _final_max_cvss = _v
            if _final_max_cvss > 0:
                # Severity label promotion (never demote).
                if _final_max_cvss >= 9.0:
                    _new_sev = 'critical'
                elif _final_max_cvss >= 7.0:
                    _new_sev = 'high'
                elif _final_max_cvss >= 4.0:
                    _new_sev = 'medium'
                else:
                    _new_sev = 'low'
                _sev_order = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
                _cur_sev = str(report_context.get('x_doa_severity') or 'medium').lower()
                if _sev_order.get(_new_sev, 0) > _sev_order.get(_cur_sev, 0):
                    report_context['x_doa_severity'] = _new_sev
                # Sync vulnerability.x_doa_severity_metadata.severity for every
                # kept vulnerability so the inner severity tag matches its own
                # numeric cvss_score (UC3-SC1: NVD returns critical but the
                # upstream metadata.severity was stamped 'medium' before NVD ran).
                for _o in selected_objects:
                    if not isinstance(_o, dict) or _o.get('type') != 'vulnerability':
                        continue
                    _meta = _o.get('x_doa_severity_metadata')
                    if not isinstance(_meta, dict):
                        continue
                    try:
                        _inner_cvss = float(_meta.get('cvss_score') or 0)
                    except (TypeError, ValueError):
                        _inner_cvss = 0.0
                    if _inner_cvss <= 0:
                        continue
                    if _inner_cvss >= 9.0:
                        _meta['severity'] = 'critical'
                    elif _inner_cvss >= 7.0:
                        _meta['severity'] = 'high'
                    elif _inner_cvss >= 4.0:
                        _meta['severity'] = 'medium'
                    else:
                        _meta['severity'] = 'low'
                # Confidence floor: CVSS / 10 → percent, no dilution because
                # CVSS ≥ 7 is high-evidence.
                _cvss_conf = int(round(min(1.0, _final_max_cvss / 10.0) * 100))
                _cur_conf = report_context.get('confidence')
                if not isinstance(_cur_conf, int) or _cvss_conf > _cur_conf:
                    report_context['confidence'] = _cvss_conf
                # Prioritisation: max of current and CVSS-normalised.
                _cur_prio = float(report_context.get('x_doa_prioritisation_score') or 0)
                _cvss_prio = round(min(1.0, _final_max_cvss / 10.0), 3)
                if _cvss_prio > _cur_prio:
                    report_context['x_doa_prioritisation_score'] = _cvss_prio
        except Exception as _final_cvss_exc:  # noqa: BLE001
            logger.debug("Final CVSS recompute skipped: %s", _final_cvss_exc)

        # ------------------------------------------------------------------
        # Final-pass SIEM-triggered floor (analyst directive).  Some SIEM
        # corroboration paths only resolve *after* _build_report_context has
        # already returned (e.g. sighting_confirmed via SDO, or
        # alert.source-only Sigma fires with no SCO-level evidence such as
        # UC3-SC3 brute-force).  Re-apply the floor here so any bundle that
        # ultimately ends up labelled 'siem-triggered' / 'siem-confirmed'
        # receives confidence >= 80, prioritisation >= 0.80, and severity
        # >= 'high' regardless of the GNN graph density.
        # ------------------------------------------------------------------
        # Final build: {field: (before, after)} for each of confidence / severity
        # a SIEM-triggered floor raised, at either floor site; see the note
        # added to the report description below.
        _siem_floor_raised: Dict[str, Tuple[Any, Any]] = dict(
            report_context.get('_siem_floor_raised') or {}
        ) if final_build else {}
        if 'siem-triggered' in report_labels or 'siem-confirmed' in report_labels:
            try:
                _reapplied = []
                _cur_conf = report_context.get('confidence')
                if not isinstance(_cur_conf, int) or _cur_conf < 80:
                    _reapplied.append(f"confidence {_cur_conf}->80")
                    report_context['confidence'] = 80
                    if final_build:
                        _siem_floor_raised['confidence'] = (_cur_conf, report_context['confidence'])
                _cur_prio = float(report_context.get('x_doa_prioritisation_score') or 0)
                if _cur_prio < 0.80:
                    _reapplied.append(f"prioritisation {_cur_prio}->0.80")
                    report_context['x_doa_prioritisation_score'] = 0.80
                _sev_order_f = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
                _cur_sev = str(report_context.get('x_doa_severity') or 'medium').lower()
                if _sev_order_f.get(_cur_sev, 0) < 3:
                    _reapplied.append(f"severity {_cur_sev}->high")
                    report_context['x_doa_severity'] = 'high'
                    if final_build:
                        _siem_floor_raised['severity'] = (_cur_sev, report_context['x_doa_severity'])
                if _reapplied:
                    # This is the SECOND floor site. The first (in
                    # _build_report_context) already logs; this one did not, so a
                    # live run shipped severity 'high' while logging 'medium' four
                    # times and nothing anywhere explained the promotion.
                    logger.info(
                        "SIEM-triggered floor re-applied after report context: %s "
                        "(labels: %s)",
                        ", ".join(_reapplied),
                        ", ".join(sorted(l for l in report_labels
                                         if 'siem' in str(l).lower())) or "none",
                    )
            except Exception as _siem_floor_exc:  # noqa: BLE001
                logger.debug("SIEM floor re-apply skipped: %s", _siem_floor_exc)

        # Evidence-driven confidence: raise confidence / prioritisation when
        # MULTIPLE independent real sources corroborate the alert. Cross-source
        # agreement (e.g. OpenCTI CVE + SIEM evidence + GNN correlation) is the
        # strongest real signal. Monotonic — never lowers the CVSS/SIEM floors.
        # The score it computed, for the floor note below.
        _evidence_confidence: Optional[int] = None
        if DOA_EVIDENCE_DRIVEN_CONFIDENCE:
            try:
                _sources: Set[str] = set()
                _n_obs = 0
                _n_gnn = 0
                for _o in selected_objects:
                    if not isinstance(_o, dict):
                        continue
                    _prov = _o.get('x_doa_provenance') or []
                    if isinstance(_prov, str):
                        _prov = [_prov]
                    for _p in _prov:
                        _ps = str(_p)
                        if final_build and _ps in _CATALOG_CONTEXT_PROVENANCE:
                            # A catalog mitigation is looked up because the
                            # technique / CVE is already here: context, not a
                            # second source confirming it.
                            continue
                        if 'GNN' in _ps:
                            _sources.add('gnn')
                        elif 'VAT/OpenCTI' in _ps:
                            # AMBIGUOUS by construction: this stamp means "VAT or
                            # OpenCTI", and the elif chain used to credit it to VAT
                            # specifically. A live run therefore counted VAT as a
                            # corroborating source while VAT had returned an empty
                            # placeholder for every IP, taking the source breadth
                            # to 4 and confidence to 95. Credit the source that
                            # demonstrably answered.
                            _sources.add('opencti')
                        elif 'VAT' in _ps:
                            _sources.add('vat')
                        elif 'SIEM' in _ps:
                            _sources.add('siem')
                        elif 'OpenCTI' in _ps or 'CVE-linked' in _ps or 'MITRE' in _ps:
                            _sources.add('opencti')
                    if _o.get('type') == 'observed-data':
                        _n_obs += 1
                    # Final build: count only what THIS run's engine returned. A
                    # 'doa-provenance' GNN reference can be an echo read back from
                    # OpenCTI (a run with no GNN reply counted gnn=3 that way).
                    if _is_gnn_object(_o, ignore_provenance_refs=final_build):
                        _n_gnn += 1
                # A source that produced nothing is not corroboration. VAT counts
                # only when it actually scanned THIS asset and reported a finding
                # (a vulnerability classified scan-confirmed), not merely because
                # its name appears on a provenance stamp.
                if DOA_EVIDENCE_REQUIRES_CONTRIBUTION and 'vat' in _sources:
                    _vat_scanned = any(
                        isinstance(_o, dict) and _o.get('type') == 'vulnerability'
                        and _vulnerability_assertion_basis(_o) == 'scan-confirmed'
                        for _o in selected_objects
                    )
                    if not _vat_scanned:
                        _sources.discard('vat')
                        logger.info(
                            "Corroboration: VAT dropped from the source set - no "
                            "scan-confirmed finding for this asset"
                        )
                _ev = (
                    0.10 * min(len(_sources), 4)   # breadth of corroborating sources
                    + 0.05 * min(_n_obs, 4)        # SIEM observed evidence volume
                    + 0.05 * min(_n_gnn, 4)        # GNN correlation depth
                    + (0.15 if len(_sources) >= 3 else 0.0)  # strong cross-source agreement
                )
                _ev = min(_ev, 1.0)
                _ev_conf = int(round(_ev * 100))
                _evidence_confidence = _ev_conf
                _ev_prio = round(_ev, 3)
                _cur_conf = report_context.get('confidence')
                if not isinstance(_cur_conf, int) or _ev_conf > _cur_conf:
                    report_context['confidence'] = _ev_conf
                _cur_prio = float(report_context.get('x_doa_prioritisation_score') or 0)
                if _ev_prio > _cur_prio:
                    report_context['x_doa_prioritisation_score'] = _ev_prio
                if _sources:
                    report_context['x_doa_corroboration_sources'] = sorted(_sources)
                # Show the arithmetic. This score drives the RM's ranking and was
                # previously unexplained: a run shipped 0.95 with no line saying
                # which sources produced it.
                logger.info(
                    "Evidence-driven confidence: sources=%s (%d) observed-data=%d "
                    "gnn=%d -> confidence=%d prioritisation=%.3f",
                    ",".join(sorted(_sources)) or "none", len(_sources),
                    _n_obs, _n_gnn, _ev_conf, _ev_prio,
                )
            except Exception as _ev_exc:  # noqa: BLE001
                logger.debug("Evidence-driven confidence skipped: %s", _ev_exc)

        # Inbound-detection confidence floor: the DOA-enriched report must never
        # read as LESS certain than the detection report that triggered it. The
        # detector already asserted the alert is real; DOA enriches that, it does
        # not downgrade it. Applied LAST so it floors over every other path
        # (CVSS/SIEM/evidence) but, being a monotonic max, never lowers them.
        if DOA_PRESERVE_INBOUND_CONFIDENCE:
            try:
                _inbound_conf = None
                for _inb in _iter_source_reports(opencti_bundle):
                    _ic = _inb.get('confidence')
                    if isinstance(_ic, (int, float)) and 0 <= int(_ic) <= 100:
                        _inbound_conf = max(_inbound_conf or 0, int(_ic))
                if _inbound_conf:
                    _cur_conf = report_context.get('confidence')
                    if not isinstance(_cur_conf, int) or _inbound_conf > _cur_conf:
                        logger.info(
                            "Confidence floored to inbound detection confidence: %s -> %s",
                            _cur_conf, _inbound_conf,
                        )
                        report_context['confidence'] = _inbound_conf
                    # Keep prioritisation consistent with the (possibly raised)
                    # confidence so RM ranking does not contradict it.
                    _floor_prio = round(_inbound_conf / 100.0, 3)
                    _cur_prio = float(report_context.get('x_doa_prioritisation_score') or 0)
                    if _floor_prio > _cur_prio:
                        report_context['x_doa_prioritisation_score'] = _floor_prio
            except Exception as _inb_exc:  # noqa: BLE001
                logger.debug("Inbound-confidence floor skipped: %s", _inb_exc)

        # Report id resolution. Two modes:
        #  - DOA_REPORT_OWN_ID off (default): reuse the inbound alert's report id so
        #    the DOA report updates the SAME OpenCTI report (found under the original
        #    id). This is what currently triggers GNN via the playbook.
        #  - DOA_REPORT_OWN_ID on: mint a stable DOA-OWNED id (seeded on the inbound
        #    id / alert id, NOT on object_refs) so the detection module's own report
        #    is left untouched. The pre-GNN and final builds derive the SAME id
        #    (constant seed), so the final publish upserts/replaces the pre-GNN DOA
        #    report. Requires the OpenCTI playbook to trigger GNN on the DOA report.
        _reuse_report_id = report_context.get('source_report_id')
        _alert_id_seed = ''
        if isinstance(alert, dict):
            for _c in (alert.get('report_id'), alert.get('id')):
                if isinstance(_c, str) and _c.strip():
                    _alert_id_seed = _c.strip()
                    break
        if DOA_REPORT_OWN_ID:
            _seed = ''
            if isinstance(_reuse_report_id, str) and _reuse_report_id.startswith('report--'):
                _seed = _reuse_report_id
            elif _alert_id_seed:
                _seed = _alert_id_seed
            if _seed:
                _final_report_id = _generate_deterministic_uuid(
                    NAMESPACE_REPORT, f'doa-owned-report::{_seed}', 'report'
                )
                logger.info(
                    "DOA-owned report id minted (inbound/detection report left untouched): %s",
                    _final_report_id,
                )
            else:
                _final_report_id = _build_deterministic_report_id(
                    report_context, report_description, all_object_refs
                )
        elif isinstance(_reuse_report_id, str) and _reuse_report_id.startswith('report--'):
            _final_report_id = _reuse_report_id
            logger.info("Final STIX report reuses inbound report id: %s", _final_report_id)
        else:
            # No inbound report to reuse — UC3-SC1 (siem_doa) always lands here, because
            # a SIEM sigma bundle carries no report--. UC2-SC1 NEVER reaches this branch
            # (it always has an inbound report and takes the elif above).
            #
            # Seed the id on the ALERT id rather than content-hashing. The content hash
            # (_build_deterministic_report_id) folds in labels + object_refs, and BOTH
            # change between the pre-GNN build and the final build (the final adds
            # 'gnn-enriched'/'doa-enriched-final' and more object_refs). That minted a
            # DIFFERENT id per build, so the final publish CREATED A SECOND report in
            # OpenCTI instead of upserting the pre-GNN one. The alert id is constant
            # across both builds, so pre-GNN and final now share one id and the final
            # upserts — the "one report per run" behaviour UC2 already gets from id reuse.
            if _alert_id_seed:
                # Optional per-RUN salt (main.DOA_REPORT_FRESH_PER_RUN, SIEM alerts and
                # OpenCTI reports). Without it a replayed alert re-derives the SAME id every
                # run, so OpenCTI never CREATES a report and the playbook (which triggers
                # on create) never fires GNN. The salt identifies this run: constant across
                # the pre-GNN and final builds (so the final still upserts), but different
                # on the next run. Absent => the id is byte-identical to before.
                _salt_raw = merged_cti.get('report_id_salt') if isinstance(merged_cti, dict) else None
                _salt = str(_salt_raw).strip() if _salt_raw else ''
                _report_seed = f'doa-owned-report::{_alert_id_seed}'
                if _salt:
                    _report_seed = f'{_report_seed}::{_salt}'
                _final_report_id = _generate_deterministic_uuid(
                    NAMESPACE_REPORT, _report_seed, 'report'
                )
                logger.info(
                    "No inbound report to reuse; minted %s alert-seeded report id "
                    "(pre-GNN and final share it, so the final upserts): %s",
                    "per-run" if _salt else "stable",
                    _final_report_id,
                )
            else:
                # No alert id either — fall back to the content hash (unchanged).
                _final_report_id = _build_deterministic_report_id(
                    report_context, report_description, all_object_refs
                )

        # Final build: say so when the report's severity / confidence are the
        # SIEM-triggered floor rather than the evidence score. Only a value the
        # floor raised AND that nothing raised further is mentioned. Added after
        # the report id is resolved, so no id depends on it.
        if final_build and _siem_floor_raised:
            _floor_parts: List[str] = []
            _final_values = {
                'severity': str(report_context.get('x_doa_severity') or '').lower(),
                'confidence': report_context.get('confidence'),
            }
            for _field in ('severity', 'confidence'):
                if _field not in _siem_floor_raised:
                    continue
                _before, _after = _siem_floor_raised[_field]
                if _final_values[_field] != _after:
                    continue
                # The evidence score is computed after the floor; when it is the
                # higher of the two, it is what the floor actually replaced (run 32:
                # "from 38" while the evidence score was 50). A score that reaches
                # the floor itself needed no floor: nothing is claimed for it.
                if _field == 'confidence' and isinstance(_evidence_confidence, int):
                    if isinstance(_after, int) and _evidence_confidence >= _after:
                        continue
                    if not isinstance(_before, int) or _evidence_confidence > _before:
                        _before = _evidence_confidence
                _floor_parts.append(
                    f'{_field} from {_before} to {_after}' if _before not in (None, '')
                    else f'{_field} to {_after}'
                )
            if _floor_parts:
                report_description = (
                    f"{report_description} The SIEM-triggered floor raised "
                    f"{' and '.join(_floor_parts)}: these values reflect the floor applied "
                    f"to SIEM-triggered detections."
                ).strip()

        # Final build: what became of each object and relationship of the input report.
        # With DOA_KEEP_INPUT_OBJECTS the valid ones DOA's selection left out are carried
        # into the report only now, after its labels, confidence, severity, description
        # and id were computed without them; doa_rm and doa_fa leave them out
        # (_without_carried_input). Not for a SIEM alert (UC3-SC1), whose bundle is the
        # SIEM's own observations rather than a report.
        if _cov_on:
            _coverage = _input_report_coverage(
                alert.get('opencti_bundle'), final_objects, _cov_snaps,
                merged_ids=_stage2_merged_ids, replaced_ids=_replaced_placeholder_coas,
                protected_ids=protected_ids,
                own_identity_keys=_own_identity_keys(author_identity, merged_cti.get('author_identity')),
                allowed_vulnerability_names=allowed_vulnerability_names,
                validation_dropped=_dropped_ids,
            )
            if DOA_KEEP_INPUT_OBJECTS and not _alert_source_is_siem(alert):
                _uc3sc3 = _alert_is_uc3sc3(alert)
                _carried = _carry_input_objects(
                    _coverage,
                    {str(o.get('id')): o for o in deduplicated_objects if isinstance(o, dict) and o.get('id')},
                    {str(r.get('id')): r for r in opencti_relationships if isinstance(r, dict) and r.get('id')},
                    final_objects,
                    primary_identity_id=primary_identity_id,
                    provenance_by_triple=_prov_by_triple,
                    merged_ends=DOA_CARRY_MERGED_END_RELATIONSHIPS and _uc3sc3,
                    fight_techniques_from=((alert.get('opencti_bundle') or {}).get('objects') or []
                                           if DOA_CARRY_FIGHT_TECHNIQUES and _uc3sc3 else ()),
                )
                final_objects = final_objects + _carried
                all_object_refs = all_object_refs + [str(o['id']) for o in _carried]
            _coverage['by_reason'] = {}
            for _e in _coverage['entries']:
                _coverage['by_reason'][_e['reason']] = _coverage['by_reason'].get(_e['reason'], 0) + 1
            _coverage['carried'] = sum(1 for e in _coverage['entries'] if e.get('carried'))
            logger.info(
                "Input report coverage: %d object(s) and %d relationship(s) in the input, %d left out of "
                "DOA's selection (%s), %d of them carried into the final report",
                _coverage['input_objects'], _coverage['input_relationships'], len(_coverage['entries']),
                ", ".join(f"{n} {r}" for r, n in sorted(_coverage['by_reason'].items(), key=lambda kv: -kv[1])) or "none",
                _coverage['carried'],
            )
            if coverage_out is not None:
                coverage_out.update(_coverage)

        report = Report(
            id=_final_report_id,
            name=report_context['name'],
            description=report_description,
            created=timestamp,
            modified=timestamp,
            published=timestamp,
            object_refs=all_object_refs,
            created_by_ref=primary_identity_id,
            report_types=report_context['report_types'],
            labels=report_labels,
        )

        # Attach ReM-readiness metadata (custom x_doa_* and confidence).
        # stix2.Report may strip custom props during serialization even with
        # allow_custom=True, so we attach to the post-serialised dict.
        report_dict = _to_stix_dict(report)
        try:
            _conf = report_context.get('confidence')
            if isinstance(_conf, int) and 0 <= _conf <= 100:
                report_dict['confidence'] = _conf
            for _k in (
                'x_doa_prioritisation_score',
                'x_doa_severity',
                'x_doa_use_case',
                'x_doa_destination',
                'x_doa_corroboration_sources',
            ):
                _v = report_context.get(_k)
                if _v not in (None, ''):
                    report_dict[_k] = _v
            _dq = report_context.get('x_doa_data_quality_note')
            if _dq:
                report_dict['x_doa_data_quality_note'] = _dq
            # Always populate relay metadata so downstream RM/FA see
            # consistent x_doa_relay_path / x_doa_action across every
            # use-case (UC2-SC1 SIEM, UC3-SC1 SIEM, UC3-SC3 CTI internal,
            # UC3-SC4 external CTI router).  The path is derived from the
            # alert source so it reflects the real ingestion route.
            _alert_src = str(alert.get('source') or '').lower() if isinstance(alert, dict) else ''
            _alert_type = str(alert.get('type') or '').lower() if isinstance(alert, dict) else ''
            _alert_uc_ctx = alert.get('context') if isinstance(alert, dict) and isinstance(alert.get('context'), dict) else {}
            # NOTE: assign AUTHORITATIVELY (not setdefault).  The relay path is a
            # deterministic function of THIS run's ingestion route.  Using
            # setdefault here let a stale value bleed through when the report id
            # is reused (P2) and an inbound, previously-DOA-authored report
            # carried an old x_doa_relay_path (observed as 'CTI->DOA->ReM->SIEM').
            # Overwriting guarantees correct ordering and zero cross-run bleed.
            if _alert_uc_ctx.get('use_case') == 'UC3-SC3':
                # STDC report from OpenCTI, enriched by the GNN and published back
                # to OpenCTI only (x_doa_destination); a hop is listed once.
                report_dict['x_doa_relay_path'] = ['STDC', 'CTI', 'DOA']
                report_dict['x_doa_action'] = 'enrich-and-publish'
            elif _alert_src in ('opencti', 'cti-router') and 'indicator' in _alert_type:
                # SIEM-detected anomaly surfaced via internal CTI pipeline
                # (UC2-SC1 / UC3-SC3: Sigma/anomaly → Security Threat D/C → CTI → DOA).
                report_dict['x_doa_relay_path'] = ['SIEM', 'CTI', 'DOA', 'ReM']
                report_dict['x_doa_action'] = 'enrich-and-publish'
            elif _alert_src in ('cti-router', 'proactive'):
                # Genuinely EXTERNAL CTI feed (UC3-SC4 external router / proactive
                # push).  'opencti' (internal platform notification) is handled
                # below and never tagged ExternalCTIProvider.
                report_dict['x_doa_relay_path'] = ['ExternalCTIProvider', 'CTI', 'DOA', 'ReM']
                report_dict['x_doa_action'] = 'validate-and-forward'
            elif _alert_src in ('siem', 'sigma', 'wazuh', 'elastic'):
                report_dict['x_doa_relay_path'] = ['SIEM', 'DOA', 'ReM']
                report_dict['x_doa_action'] = 'enrich-and-publish'
            elif _alert_src == 'opencti':
                # Internal OpenCTI notification (UC2-SC1): CTI → DOA → ReM.
                # Not an external provider, so no ExternalCTIProvider hop.
                report_dict['x_doa_relay_path'] = ['CTI', 'DOA', 'ReM']
                report_dict['x_doa_action'] = 'enrich-and-publish'
            else:
                report_dict['x_doa_relay_path'] = ['CTI', 'DOA', 'ReM']
                report_dict['x_doa_action'] = 'enrich-and-publish'
            # Preserve inbound report.published if present in opencti_bundle.
            _orig_pub = None
            for _b in (opencti_bundle, gnn_bundle):
                if not isinstance(_b, dict):
                    continue
                for _o in (_b.get('objects') or []):
                    if isinstance(_o, dict) and _o.get('type') == 'report' and _o.get('published'):
                        _orig_pub = _o.get('published')
                        break
                if _orig_pub:
                    break
            if _orig_pub:
                report_dict['x_doa_original_published'] = _orig_pub
        except Exception as _exc:
            logger.debug("Failed to attach x_doa_* report metadata: %s", _exc)

        # Attach the descriptive LLM analyst narrative (if generated). This is
        # context only for the RM/FA teams — it is NEVER a STIX SDO and does not
        # alter any assessment field, so it remains compatible with the
        # evidence-only policy.
        try:
            _llm_narr = merged_cti.get('llm_narrative')
            if isinstance(_llm_narr, dict) and _llm_narr.get('narrative'):
                report_dict['x_doa_llm_analysis'] = {
                    'narrative': _llm_narr.get('narrative'),
                    'sources': _llm_narr.get('sources', []),
                    'generated_by': _llm_narr.get('generated_by', 'llm'),
                }
                logger.info(
                    "Attached LLM analyst narrative to final report (sources: %s)",
                    ", ".join(_llm_narr.get('sources', []) or []),
                )
        except Exception as _narr_exc:
            logger.debug("Failed to attach x_doa_llm_analysis to report: %s", _narr_exc)

        final_objects.append(report_dict)

        # Final dedup by id: eliminate duplicate relationships that may have
        # been produced by multi-stage SRO generation (e.g. UC2-SC1 infra SROs).
        _seen_final_ids: set = set()
        _deduped_final: list = []
        for _fo in final_objects:
            _foid = _fo.get('id') if hasattr(_fo, 'get') else getattr(_fo, 'id', None)
            if _foid and _foid in _seen_final_ids:
                continue
            if _foid:
                _seen_final_ids.add(_foid)
            _deduped_final.append(_fo)
        final_objects = _deduped_final

        # Create bundle — build dict directly to preserve custom properties
        # (x_doa_provenance, extensions.x-metrics) that stix2's Bundle.serialize()
        # would strip even with allow_custom=True.
        bundle_dict: Dict[str, Any] = {
            "type": "bundle",
            "id": _build_deterministic_bundle_id(final_objects),
            "objects": [_to_stix_dict(o) for o in final_objects],
        }
        # Final build only: the pre-GNN bundle (what the GNN receives) is untouched.
        if final_build:
            _align_final_with_rm_reference(bundle_dict["objects"], alert, merged_cti.get("x_doa_vuln_scores"))
            # DOA_SIEM_LINEAGE_STATUS: the SIEM failed the lineage, so the RM can tell why the
            # report has no target URL (and no attacker the target saw).
            _missing = merged_cti.get("x_doa_siem_lineage_missing")
            if isinstance(_missing, dict) and _missing.get("failed"):
                _failed = _missing["failed"]
                _status = (f"unavailable: the SIEM failed {len(_failed)} read(s) of the alert process's lineage "
                           f"({', '.join(sorted({str(f.get('error')) for f in _failed}))})")
                for _obj in bundle_dict["objects"]:
                    if _obj.get("type") == "report":
                        _obj["x_doa_siem_lineage_status"] = _status

        # Summary statistics
        type_counts = {}
        for obj in final_objects:
            otype = obj.get('type') if hasattr(obj, 'get') else getattr(obj, 'type', 'unknown')
            type_counts[otype] = type_counts.get(otype, 0) + 1
        
        logger.info(f"Final STIX bundle generated:")
        logger.info(f"  Total objects: {len(final_objects)}")
        for otype in sorted(type_counts.keys()):
            logger.info(f"    - {otype}: {type_counts[otype]}")
        logger.info(f"  Compact internal report generated with OpenCTI-safe metadata")
        
        # Return a plain dict (stable for callers/tests); the API layer may still
        # serialize this to JSON for transport/storage.
        return _canonicalize_stix_value(bundle_dict)
        
    except Exception as e:
        logger.error(f"Failed to generate STIX bundle: {e}", exc_info=True)
        raise

def _create_indicator_from_observable(observable: Dict[str, Any], created_by_ref: str, timestamp: str) -> Any:
    """
    Create a basic indicator from an observable object.
    
    Uses deterministic UUID generation for reproducible IDs.
    Normalizes naming conventions.
    
    Args:
        observable: Observable STIX object (dict)
        created_by_ref: Identity ID to attribute indicator to
        timestamp: Created/modified timestamp
        
    Returns:
        Indicator object or None if creation fails
    """
    try:
        obj_type = observable.get('type')
        
        # Build indicator pattern and name based on observable type
        pattern = None
        name = None
        seed = None  # For deterministic UUID generation
        
        if obj_type == 'file':
            hashes = observable.get('hashes', {})
            if 'SHA-256' in hashes:
                sha256 = hashes['SHA-256']
                pattern = f"[file:hashes.'SHA-256' = '{sha256}']"
                name = f"File SHA256: {sha256[:32]}..." if len(sha256) > 32 else f"File SHA256: {sha256}"
                seed = sha256
            elif 'MD5' in hashes:
                md5 = hashes['MD5']
                pattern = f"[file:hashes.MD5 = '{md5}']"
                name = f"File MD5: {md5}"
                seed = md5
            elif 'SHA-1' in hashes:
                sha1 = hashes['SHA-1']
                pattern = f"[file:hashes.'SHA-1' = '{sha1}']"
                name = f"File SHA1: {sha1[:32]}..."
                seed = sha1
                
        elif obj_type == 'domain-name':
            value = observable.get('value')
            if value:
                pattern = f"[domain-name:value = '{value}']"
                name = f"Domain: {value}"
                seed = value
                
        elif obj_type in ['ipv4-addr', 'ipv6-addr']:
            value = observable.get('value')
            if value:
                pattern = f"[{obj_type}:value = '{value}']"
                name = f"IP Address: {value}"
                seed = value
                
        elif obj_type == 'url':
            value = observable.get('value')
            if value:
                pattern = f"[url:value = '{value}']"
                name = f"URL: {value[:50]}..." if len(value) > 50 else f"URL: {value}"
                seed = value
                
        elif obj_type == 'email-addr':
            value = observable.get('value')
            if value:
                pattern = f"[email-addr:value = '{value}']"
                name = f"Email: {value}"
                seed = value
        
        if not pattern or not seed:
            return None
        
        # Deterministic UUID #9: Use UUID5 based on seed + type
        indicator_uuid = _generate_deterministic_uuid(NAMESPACE_INDICATOR, seed, 'indicator')
        
        # Create indicator
        indicator = Indicator(
            id=indicator_uuid,
            name=name or "Unknown Indicator",
            description=f"Indicator derived from {obj_type}",
            pattern=pattern,
            pattern_type="stix",
            valid_from=timestamp,
            created=timestamp,
            modified=timestamp,
            created_by_ref=created_by_ref,
            labels=["malicious-activity"]
        )
        
        logger.debug(f"Created indicator: name={name}, pattern={pattern[:50]}..., uuid={indicator_uuid}")
        return indicator
        
    except Exception as e:
        logger.warning(f"Failed to create indicator from {observable.get('type')}: {e}")
        return None


def _create_observed_data_from_siem_entity_hits(
    entity_hits: Dict[str, Any],
    created_by_ref: str,
    timestamp: str,
    temporal_windows: Optional[Dict[str, Any]] = None,
) -> Tuple[List[ObservedData], List[Dict[str, Any]]]:
    """Create full STIX observed-data objects from SIEM lookup results.

    Returns a tuple of (observed_data_list, referenced_sco_list).
    Uses STIX 2.1 object_refs instead of the deprecated objects dict.
    """
    if not entity_hits or not isinstance(entity_hits, dict):
        return [], []

    # Accept either:
    # 1) the full lookups_for_alert() result (has window + hits), OR
    # 2) just the inner hits dict (ips/domains/cves/...) (common when callers already extracted it)
    if isinstance(entity_hits.get('hits'), dict):
        window = entity_hits.get('window') or {}
        hits = entity_hits.get('hits') or {}
    else:
        window = entity_hits.get('window') or {}
        hits = entity_hits

    first_observed = _normalize_stix_time_value((window.get('start') if isinstance(window, dict) else None), timestamp)
    last_observed = _normalize_stix_time_value((window.get('end') if isinstance(window, dict) else None), timestamp)

    # Use real temporal windows from _time fields when available
    per_ioc_windows = (temporal_windows or {}).get("per_ioc_windows") or {}
    global_first = (temporal_windows or {}).get("global_first_observed")
    global_last = (temporal_windows or {}).get("global_last_observed")
    if global_first:
        first_observed = _normalize_stix_time_value(global_first, timestamp)
    if global_last:
        last_observed = _normalize_stix_time_value(global_last, timestamp)

    def _resolve_ioc_window(bucket: str, ioc_value: str) -> Tuple[str, str]:
        """Return (first_observed, last_observed) using per-IOC window if available."""
        key = f"{bucket}:{ioc_value}"
        ioc_w = per_ioc_windows.get(key, {})
        fo = _normalize_stix_time_value(ioc_w.get("first_observed"), timestamp) if ioc_w.get("first_observed") else first_observed
        lo = _normalize_stix_time_value(ioc_w.get("last_observed"), timestamp) if ioc_w.get("last_observed") else last_observed
        return fo, lo

    if not isinstance(hits, dict):
        return [], []

    def _extract_rows(data: Any) -> Optional[List[Any]]:
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            # SCAR Collector commonly returns results under an 'events' key.
            for k in ('events', 'data', 'rows', 'hits', 'records', 'results', 'result'):
                v = data.get(k)
                if isinstance(v, list):
                    return v
        return None

    def _row_count(data: Any, meta: Any) -> int:
        rows = _extract_rows(data)
        if rows is not None:
            return len(rows)
        if isinstance(meta, dict):
            for k in ('total', 'total_records', 'count', 'hits'):
                v = meta.get(k)
                if isinstance(v, int):
                    return v
        return 0

    def _sample_rows(data: Any, limit: int = 3) -> Any:
        rows = _extract_rows(data)
        if rows is not None:
            return rows[:limit]
        return None

    observed_list: List[ObservedData] = []
    referenced_scos: List[Dict[str, Any]] = []

    # IPs
    ips = hits.get('ips')
    if isinstance(ips, dict):
        for ip, result in ips.items():
            if not isinstance(result, dict):
                continue
            data = result.get('data')
            meta = result.get('meta')
            n = _row_count(data, meta)
            if n <= 0:
                continue

            ioc_fo, ioc_lo = _resolve_ioc_window("ips", str(ip))
            obs_id = _generate_deterministic_uuid(
                NAMESPACE_OBSERVABLE,
                f"siem:ip:{ip}:{ioc_fo}:{ioc_lo}",
                'observed-data',
            )

            sco_id = _generate_deterministic_uuid(
                NAMESPACE_OBSERVABLE,
                f"sco:ipv4-addr:{ip}",
                'ipv4-addr',
            )
            sco = {"type": "ipv4-addr", "id": sco_id, "value": str(ip)}
            referenced_scos.append(sco)

            od = ObservedData(
                id=obs_id,
                created=timestamp,
                modified=timestamp,
                created_by_ref=created_by_ref,
                first_observed=ioc_fo,
                last_observed=ioc_lo,
                number_observed=int(n),
                object_refs=[sco_id],
                allow_custom=True,
                x_doa_siem={
                    "ioc_type": "ip",
                    "ioc_value": str(ip),
                    "query": result.get('query'),
                    "meta": meta,
                    "sample": _sample_rows(data),
                },
            )
            observed_list.append(od)

    # Domains
    domains = hits.get('domains')
    if isinstance(domains, dict):
        for domain, result in domains.items():
            if not isinstance(result, dict):
                continue
            data = result.get('data')
            meta = result.get('meta')
            n = _row_count(data, meta)
            if n <= 0:
                continue

            ioc_fo, ioc_lo = _resolve_ioc_window("domains", str(domain))
            obs_id = _generate_deterministic_uuid(
                NAMESPACE_OBSERVABLE,
                f"siem:domain:{domain}:{ioc_fo}:{ioc_lo}",
                'observed-data',
            )

            sco_id = _generate_deterministic_uuid(
                NAMESPACE_OBSERVABLE,
                f"sco:domain-name:{domain}",
                'domain-name',
            )
            sco = {"type": "domain-name", "id": sco_id, "value": str(domain)}
            referenced_scos.append(sco)

            od = ObservedData(
                id=obs_id,
                created=timestamp,
                modified=timestamp,
                created_by_ref=created_by_ref,
                first_observed=ioc_fo,
                last_observed=ioc_lo,
                number_observed=int(n),
                object_refs=[sco_id],
                allow_custom=True,
                x_doa_siem={
                    "ioc_type": "domain",
                    "ioc_value": str(domain),
                    "query": result.get('query'),
                    "meta": meta,
                    "sample": _sample_rows(data),
                },
            )
            observed_list.append(od)

    # Hashes / file evidence
    hashes = hits.get('hashes')
    if isinstance(hashes, dict):
        for hash_value, result in hashes.items():
            if not isinstance(result, dict):
                continue
            data = result.get('data')
            meta = result.get('meta')
            n = _row_count(data, meta)
            if n <= 0:
                continue

            normalized_hash = str(hash_value).strip().lower()
            if len(normalized_hash) == 64:
                hash_dict = {'SHA-256': normalized_hash}
            elif len(normalized_hash) == 40:
                hash_dict = {'SHA-1': normalized_hash}
            elif len(normalized_hash) == 32:
                hash_dict = {'MD5': normalized_hash}
            else:
                continue

            ioc_fo, ioc_lo = _resolve_ioc_window("hashes", normalized_hash)
            obs_id = _generate_deterministic_uuid(
                NAMESPACE_OBSERVABLE,
                f"siem:file:{normalized_hash}:{ioc_fo}:{ioc_lo}",
                'observed-data',
            )

            sco_id = _generate_deterministic_uuid(
                NAMESPACE_OBSERVABLE,
                f"sco:file:{normalized_hash}",
                'file',
            )
            sco = {"type": "file", "id": sco_id, "hashes": hash_dict}
            referenced_scos.append(sco)

            od = ObservedData(
                id=obs_id,
                created=timestamp,
                modified=timestamp,
                created_by_ref=created_by_ref,
                first_observed=ioc_fo,
                last_observed=ioc_lo,
                number_observed=int(n),
                object_refs=[sco_id],
                allow_custom=True,
                x_doa_siem={
                    "ioc_type": "hash",
                    "ioc_value": normalized_hash,
                    "query": result.get('query'),
                    "meta": meta,
                    "sample": _sample_rows(data),
                },
            )
            observed_list.append(od)

    return observed_list, referenced_scos


def _normalize_siem_hits(entity_hits: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    if not entity_hits or not isinstance(entity_hits, dict):
        return {}, {}

    if isinstance(entity_hits.get('hits'), dict):
        return entity_hits.get('window') or {}, entity_hits.get('hits') or {}

    return entity_hits.get('window') or {}, entity_hits


def _extract_attack_techniques_from_sigma(alert: Dict[str, Any]) -> List[str]:
    sigma_text = str(alert.get('sigma_rule') or alert.get('sigma') or '')
    techniques = []
    seen = set()
    for match in SIGMA_ATTACK_TAG_RE.findall(sigma_text):
        normalized = match.upper()
        if normalized not in seen:
            seen.add(normalized)
            techniques.append(normalized)
    # The SIEM's execution-telemetry format reports its matched Sigma rule's tags
    # on the observations instead of in a rule text (alert['sigma_attack_tags'],
    # set by the siem_doa routing). Each tag is read whole: 'attack.t1059.004'
    # is a technique, 'attack.execution' is a tactic and is skipped.
    for tag in alert.get('sigma_attack_tags') or []:
        match = SIGMA_ATTACK_TAG_RE.fullmatch(str(tag).strip())
        if match:
            normalized = match.group(1).upper()
            if normalized not in seen:
                seen.add(normalized)
                techniques.append(normalized)
    return techniques


def _summarize_siem_result(result: Dict[str, Any]) -> Tuple[int, Optional[str]]:
    data = result.get('data') if isinstance(result, dict) else None
    meta = result.get('meta') if isinstance(result, dict) else None

    rows = None
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict):
        for key in ('events', 'data', 'rows', 'hits', 'records', 'results', 'result'):
            value = data.get(key)
            if isinstance(value, list):
                rows = value
                break

    if rows is not None:
        return len(rows), result.get('query')

    if isinstance(meta, dict):
        for key in ('total', 'total_records', 'count', 'hits'):
            value = meta.get(key)
            if isinstance(value, int):
                return value, result.get('query')

    return 0, result.get('query')


def _extract_rows_from_result(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    data = result.get('data') if isinstance(result, dict) else None
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    if isinstance(data, dict):
        for key in ('events', 'data', 'rows', 'hits', 'records', 'results', 'result'):
            value = data.get(key)
            if isinstance(value, list):
                return [row for row in value if isinstance(row, dict)]
    return []


def _is_private_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_private
    except Exception:
        return False


def _coerce_port(value: Any) -> Optional[int]:
    try:
        port = int(value)
        if 0 <= port <= 65535:
            return port
    except Exception:
        return None
    return None


def _infer_techniques_from_sigma_keywords(alert: Dict[str, Any]) -> List[str]:
    sigma_text = str(alert.get('sigma_rule') or alert.get('sigma') or '').lower()
    inferred = []
    for technique_id, keywords in SIGMA_TECHNIQUE_KEYWORDS.items():
        if any(keyword in sigma_text for keyword in keywords):
            inferred.append(technique_id)
    return inferred


# Canonical application-layer attack signals → MITRE T1190 family.
# When detected, DOA suppresses the network-fan-out attack-patterns
# (T1046/T1571/T1071.001/T1071.004) that the SIEM-inference layer produces
# from port/connection observations, because for app-level exploits those
# techniques are noise (the alert is about an exploit, not a port scan).
APP_ATTACK_SIGNALS: Dict[str, Tuple[str, ...]] = {
    'sql_injection':     ('sql_injection', 'sqli', 'sql-injection', 'sql injection'),
    'xss':               ('xss', 'cross_site_scripting', 'cross-site scripting'),
    'command_injection': ('command_injection', 'command injection', 'cmd_injection'),
    'rce':               ('rce', 'remote_code_execution', 'remote code execution'),
    'path_traversal':    ('path_traversal', 'path traversal', 'directory traversal', 'lfi', 'rfi'),
    'ssrf':              ('ssrf', 'server-side request forgery'),
    'xxe':               ('xxe', 'xml external entity'),
    'web_attack':        ('web_attack', 'web attack', 'web exploit'),
}


_PATTERN_STRING_RE = re.compile(r"'((?:[^'\\]|\\.)*)'")


def _pattern_has_no_value(pattern: Any) -> bool:
    """A STIX pattern whose every compared value is an empty string: no quoted value
    with content, and no number (dst_port = 80) or list compared outside quotes."""
    text = str(pattern or "")
    strings = _PATTERN_STRING_RE.findall(text)
    unquoted = _PATTERN_STRING_RE.sub("''", text)
    return (bool(strings) and not any(s.strip() for s in strings)
            and not re.search(r"(?:=|<|>|\bIN|\bLIKE|\bMATCHES)\s*[\d(]", unquoted, re.IGNORECASE))


def _detect_app_attack_signal(
    alert: Dict[str, Any],
    existing_objects: List[Any],
    *,
    whole_words: bool = False,
) -> Optional[str]:
    """Detect whether the alert is an application-layer attack (SQLi/XSS/RCE/etc).

    Returns the canonical attack class (e.g. ``'sql_injection'``) when any of
    the alert's labels, attack_name, sigma_rule, or input attack-pattern names
    match a known app-attack signal token; otherwise ``None``.

    Used by:
      • ``_build_siem_cti_objects`` — to suppress generic network-fan-out APs
        (T1046/T1571/T1071.001) and force-include T1190.
      • ``generate_stix_bundle`` — to rewrite the placeholder "No Mitigation
        Found" CoA from the Detection Module input into a real T1190 / CWE
        mitigation that ReM can act on.

    ``whole_words`` (the final build, and the pre-GNN build with
    DOA_APP_ATTACK_WHOLE_WORDS): a token must start a word, so "rce" inside
    "source", "resource" or "force" is not RCE. DOA's own "source IP(s)"
    evidence text, a Sigma rule's "logsource" and the "Brute Force" technique
    name all read as RCE otherwise.

    With DOA_APP_ATTACK_SKIP_EMPTY_INDICATORS, an indicator whose pattern compares
    only empty strings is not read (_pattern_has_no_value).
    """
    text_parts: List[str] = []
    try:
        text_parts.append(str(alert.get('attack_name') or ''))
        text_parts.append(str(alert.get('attack') or ''))
        text_parts.append(str(alert.get('threat_category') or ''))
        text_parts.append(str(alert.get('sigma_rule') or alert.get('sigma') or ''))
        for lbl in (alert.get('labels') or []):
            text_parts.append(str(lbl))
        ctx = alert.get('context') or {}
        if isinstance(ctx, dict):
            for lbl in (ctx.get('labels') or []):
                text_parts.append(str(lbl))
    except Exception:
        pass
    for obj in (existing_objects or []):
        if not isinstance(obj, dict):
            continue
        if (DOA_APP_ATTACK_SKIP_EMPTY_INDICATORS and obj.get('type') == 'indicator'
                and _pattern_has_no_value(obj.get('pattern'))):
            continue
        if obj.get('type') in ('report', 'indicator', 'attack-pattern'):
            text_parts.append(str(obj.get('name') or ''))
            text_parts.append(str(obj.get('description') or ''))
            for lbl in (obj.get('labels') or []):
                text_parts.append(str(lbl))
    haystack = ' | '.join(text_parts).lower()
    for canonical, tokens in APP_ATTACK_SIGNALS.items():
        if whole_words:
            if any(re.search(rf"(?<![a-z0-9]){re.escape(tok)}", haystack) for tok in tokens):
                return canonical
        elif any(tok in haystack for tok in tokens):
            return canonical
    return None


# Real, actionable mitigations for app-layer attack classes — used to rewrite
# the Detection Module's placeholder "No Mitigation Found" CoA in-place so the
# CoA's ID and existing ``mitigates`` relationships are preserved.
# Sources: MITRE ATT&CK mitigations (M-series) and OWASP guidance.
APP_ATTACK_COA_OVERRIDES: Dict[str, Dict[str, Any]] = {
    'sql_injection': {
        'name': 'SQL Injection Mitigation (T1190 / CWE-89): WAF, Parameterised Queries, Least-Privilege DB Account',
        'description': (
            "Mitigate SQL injection (CWE-89) against public-facing applications "
            "(MITRE ATT&CK T1190) by combining the following controls:\n"
            "1. Deploy a Web Application Firewall (WAF) in front of the affected "
            "endpoint and enable OWASP CRS SQLi rule set.\n"
            "2. Refactor server-side code to use parameterised queries / prepared "
            "statements; never concatenate untrusted input into SQL.\n"
            "3. Apply input validation and output encoding at all application "
            "boundaries.\n"
            "4. Run the database service under a least-privilege account that "
            "cannot read or modify objects beyond the application schema.\n"
            "5. Patch the affected CVEs (see linked vulnerability objects); "
            "subscribe to vendor advisories for the affected products.\n"
            "6. Enable detailed SQL audit logging and forward to the SIEM for "
            "monitoring of follow-up attempts."
        ),
        'external_refs': [
            {'source_name': 'mitre-attack', 'external_id': 'M1048',
             'url': 'https://attack.mitre.org/mitigations/M1048',
             'description': 'Application Isolation and Sandboxing'},
            {'source_name': 'mitre-attack', 'external_id': 'M1051',
             'url': 'https://attack.mitre.org/mitigations/M1051',
             'description': 'Update Software'},
            {'source_name': 'mitre-attack', 'external_id': 'M1037',
             'url': 'https://attack.mitre.org/mitigations/M1037',
             'description': 'Filter Network Traffic (WAF)'},
            {'source_name': 'cwe', 'external_id': 'CWE-89',
             'url': 'https://cwe.mitre.org/data/definitions/89.html',
             'description': "Improper Neutralization of Special Elements used in an SQL Command"},
            {'source_name': 'owasp', 'external_id': 'OWASP-A03',
             'url': 'https://owasp.org/Top10/A03_2021-Injection/',
             'description': 'OWASP Top 10 — Injection'},
        ],
    },
    'xss': {
        'name': 'Cross-Site Scripting Mitigation (T1190 / CWE-79): Output Encoding, CSP, WAF',
        'description': (
            "Mitigate cross-site scripting (CWE-79) against public-facing apps "
            "(MITRE ATT&CK T1190): apply context-aware output encoding for HTML, "
            "JavaScript, and attribute contexts; enable a strict Content-Security-"
            "Policy header; sanitize user-controlled HTML with an allow-list "
            "library; deploy a WAF with OWASP CRS XSS rules; patch affected CVEs."
        ),
        'external_refs': [
            {'source_name': 'mitre-attack', 'external_id': 'M1048',
             'url': 'https://attack.mitre.org/mitigations/M1048',
             'description': 'Application Isolation and Sandboxing'},
            {'source_name': 'cwe', 'external_id': 'CWE-79',
             'url': 'https://cwe.mitre.org/data/definitions/79.html',
             'description': 'Improper Neutralization of Input During Web Page Generation'},
        ],
    },
    'command_injection': {
        'name': 'Command Injection Mitigation (T1190 / CWE-78): Avoid Shell Execution, Allow-List Validation',
        'description': (
            "Mitigate OS command injection (CWE-78): replace any shell-string "
            "execution with parameterised process APIs; never pass user input as "
            "the command argument; enforce allow-list validation; run services "
            "under least-privilege accounts; deploy a WAF and patch affected CVEs."
        ),
        'external_refs': [
            {'source_name': 'mitre-attack', 'external_id': 'M1042',
             'url': 'https://attack.mitre.org/mitigations/M1042',
             'description': 'Disable or Remove Feature or Program'},
            {'source_name': 'cwe', 'external_id': 'CWE-78',
             'url': 'https://cwe.mitre.org/data/definitions/78.html',
             'description': 'Improper Neutralization of Special Elements used in an OS Command'},
        ],
    },
    'rce': {
        'name': 'Remote Code Execution Mitigation (T1190): Patch, WAF, Network Segmentation',
        'description': (
            "Mitigate remote code execution (MITRE ATT&CK T1190): immediately "
            "apply vendor patches for the affected CVEs; deploy a WAF with virtual "
            "patching rules until the patch is rolled out; segment the affected "
            "service from sensitive networks; enable EDR on the host."
        ),
        'external_refs': [
            {'source_name': 'mitre-attack', 'external_id': 'M1051',
             'url': 'https://attack.mitre.org/mitigations/M1051',
             'description': 'Update Software'},
            {'source_name': 'mitre-attack', 'external_id': 'M1030',
             'url': 'https://attack.mitre.org/mitigations/M1030',
             'description': 'Network Segmentation'},
        ],
    },
    'path_traversal': {
        'name': 'Path Traversal Mitigation (T1190 / CWE-22): Canonicalisation, Chroot, WAF',
        'description': (
            "Mitigate path traversal (CWE-22): canonicalise file paths server-side "
            "and reject any input containing '..' segments; restrict file access "
            "to a chroot/jail directory; run the service under least privilege; "
            "deploy a WAF rule for traversal patterns."
        ),
        'external_refs': [
            {'source_name': 'cwe', 'external_id': 'CWE-22',
             'url': 'https://cwe.mitre.org/data/definitions/22.html',
             'description': 'Improper Limitation of a Pathname to a Restricted Directory'},
        ],
    },
}


def _rewrite_placeholder_coa_inplace(
    coa: Dict[str, Any],
    attack_class: str,
    created_by_ref: str,
    timestamp: str,
) -> bool:
    """Detect a Detection-Module placeholder CoA (e.g. "Mitigation for No
    Mitigation Found") and rewrite its name/description/external_references
    in-place using ``APP_ATTACK_COA_OVERRIDES[attack_class]``.

    Returns ``True`` when a rewrite was applied. The CoA's STIX ``id`` and
    any existing ``mitigates`` relationships pointing at it are preserved,
    so the bundle's relationship graph remains intact while ReM now receives
    actionable remediation text.
    """
    name = str(coa.get('name') or '').strip().lower()
    desc = str(coa.get('description') or '').strip().lower()
    is_placeholder = (
        'no mitigation found' in name
        or 'mitigation for no mitigation' in name
        or 'did not return any actions' in desc
        or 'no mitigation' == name.removeprefix('mitigation for ').strip()
    )
    if not is_placeholder:
        return False
    override = APP_ATTACK_COA_OVERRIDES.get(attack_class)
    if not override:
        return False
    coa['name'] = override['name']
    coa['description'] = override['description']
    refs = list(coa.get('external_references') or [])
    have = {(str(r.get('source_name') or '').lower(), str(r.get('external_id') or '').upper())
            for r in refs if isinstance(r, dict)}
    for ref in override['external_refs']:
        key = (ref['source_name'].lower(), ref['external_id'].upper())
        if key not in have:
            refs.append(dict(ref))
            have.add(key)
    coa['external_references'] = refs
    coa['modified'] = timestamp
    if not coa.get('created_by_ref'):
        coa['created_by_ref'] = created_by_ref
    prov = list(coa.get('x_doa_provenance') or [])
    if 'doa-coa-rewrite' not in prov:
        prov.append('doa-coa-rewrite')
    coa['x_doa_provenance'] = prov
    coa['x_doa_coa_rewrite'] = {
        'attack_class': attack_class,
        'reason': "Detection Module placeholder CoA replaced with actionable T1190-family mitigation",
        'original_name': 'Mitigation for No Mitigation Found',
    }
    return True


# The rules _infer_techniques_with_evidence applies, in words. The final build
# stamps the ones that fired on each SIEM attack-pattern (x_doa_evidence_basis),
# so the RM can tell a port/protocol heuristic from an observed attack.
_SIEM_HEURISTIC_RULES: Dict[str, str] = {
    'connection_query': 'query heuristic: a SIEM query over connection fields returned records',
    'dns_query': 'query heuristic: a SIEM query over DNS/domain fields returned records',
    'web_query': 'query heuristic: a SIEM query over HTTP/URL fields returned records',
    'dns_fields': 'record heuristic: DNS fields or a DNS index in SIEM records',
    'web_port': 'port heuristic: a web port (80, 443, 8080, 8443) in SIEM connection records',
    'dns_port': 'port heuristic: port 53 in SIEM connection records',
    'non_standard_port': (
        'port heuristic: a port outside the common application ports, the Kubernetes '
        'cluster ports and the NodePort/ephemeral range in SIEM connection records'
    ),
    'net_connection_ports': 'port heuristic: ports in SIEM network-connection records',
    'stream_protocol': 'protocol heuristic: a stream/HTTP protocol field in SIEM connection records',
    'private_to_public': 'direction heuristic: a private address connecting to a public one in SIEM connection records',
    'scanner_process': 'process heuristic: a scanner tool name in SIEM process records',
    'remote_access_process': 'process heuristic: a remote-access tool name in SIEM process records',
    'brute_force_process': 'process heuristic: a brute-force tool name in SIEM process records',
    'http_client_process': 'process heuristic: an HTTP client name in SIEM process records',
    'exploit_process': 'process heuristic: an exploit tool name in SIEM process records',
    'vpn_process': 'process heuristic: a VPN tool name in SIEM process records',
    'dns_tool_process': 'process heuristic: a DNS tool name in SIEM process records',
}


def _infer_techniques_with_evidence(
    hits: Dict[str, Any],
    recent_events: Dict[str, Any],
    *,
    rules_out: Optional[Dict[str, List[str]]] = None,
    service_ports_only: bool = False,
    whole_words: bool = False,
) -> Tuple[List[str], Dict[str, Dict[str, List[Any]]]]:
    """Infer ATT&CK techniques from SIEM hits and recent events, and return the
    concrete evidence (ports, urls, hosts, processes) collected from real SIEM
    rows for each triggered technique.

    Evidence map shape: ``{technique_id: {"ports": [...], "urls": [...],
    "domains": [...], "processes": [...], "src_ips": [...]}}``.

    Used by ``_make_attack_pattern`` to embed actionable evidence into the
    attack-pattern's description and ``x_doa_evidence`` custom property.

    ``rules_out`` (final build only): when given, receives the rules that
    fired for each technique, as ``{technique_id: [rule text, ...]}`` (see
    _SIEM_HEURISTIC_RULES). The inference itself is unchanged.

    ``service_ports_only`` (final build only): T1571 (Non-Standard Port) no
    longer counts the Kubernetes cluster's own ports or a port from the
    NodePort/ephemeral range. A live UC3 run raised T1571 on kubelet 10250,
    API server 6443, Calico BGP 179 and client-side ports such as 46434.
    Port 0 and an unspecified peer (0.0.0.0, ::), which a LISTEN socket
    reports in place of a peer, are not evidence for any technique either.

    ``whole_words`` (final build only): a process-name token must start a word,
    so a path containing "wordpress" no longer reads as "rdp" (T1021), while
    "python3" or "bruteforce" still match.
    """
    inferred: Set[str] = set()
    evidence: Dict[str, Dict[str, List[Any]]] = {}

    def _rule(tid: str, rule: str) -> None:
        if rules_out is None:
            return
        fired = rules_out.setdefault(tid, [])
        text = _SIEM_HEURISTIC_RULES[rule]
        if text not in fired:
            fired.append(text)

    def _ev_for(tid: str) -> Dict[str, List[Any]]:
        bucket = evidence.setdefault(tid, {})
        bucket.setdefault('ports', [])
        bucket.setdefault('urls', [])
        bucket.setdefault('domains', [])
        bucket.setdefault('processes', [])
        bucket.setdefault('src_ips', [])
        return bucket

    def _add(tid: str, key: str, value: Any) -> None:
        inferred.add(tid)
        if value is None or value == '':
            return
        bucket = _ev_for(tid)
        if value not in bucket[key]:
            bucket[key].append(value)

    def _scan_result(result: Dict[str, Any]) -> None:
        count, query = _summarize_siem_result(result)
        if count <= 0:
            return

        query_text = str(query or '').lower()
        rows = _extract_rows_from_result(result)
        if any(token in query_text for token in ('laddr_ip', 'raddr_ip', 'src_ip', 'dst_ip', '_net_connections')):
            inferred.add('T1046')
            _rule('T1046', 'connection_query')

        if any(token in query_text for token in ('query', 'domain', 'hostname', 'fqdn', 'dns')):
            inferred.add('T1071.004')
            _rule('T1071.004', 'dns_query')

        if any(token in query_text for token in ('http', 'https', 'url', 'uri')):
            inferred.add('T1071.001')
            _rule('T1071.001', 'web_query')

        for row in rows:
            row_keys = {str(key).lower() for key in row.keys()}
            index_name = str(row.get('_index') or '').lower()
            protocol_text = ' '.join(str(row.get(key, '')).lower() for key in ('proto', 'protocol', 'type'))

            domain_val = str(row.get('query') or row.get('domain') or row.get('fqdn') or '').strip()
            if 'query' in row_keys or 'domain' in row_keys or 'fqdn' in row_keys or 'dns' in index_name:
                _add('T1071.004', 'domains', domain_val)
                _rule('T1071.004', 'dns_fields')

            ports = {
                port
                for port in (
                    _coerce_port(row.get('raddr_port')),
                    _coerce_port(row.get('laddr_port')),
                    _coerce_port(row.get('dst_port')),
                    _coerce_port(row.get('src_port')),
                    _coerce_port(row.get('port')),
                )
                if port is not None and not (service_ports_only and port == 0)
            }
            local_ip = str(row.get('laddr_ip') or row.get('src_ip') or '')
            remote_ip = str(row.get('raddr_ip') or row.get('dst_ip') or '')
            if service_ports_only:
                # Final build: a LISTEN socket has no peer and reports 0.0.0.0 (or ::).
                try:
                    if ipaddress.ip_address(remote_ip).is_unspecified:
                        remote_ip = ''
                except ValueError:
                    pass
            url_val = str(row.get('url') or row.get('uri') or '').strip()

            for p in ports:
                if p in {80, 443, 8080, 8443}:
                    _add('T1071.001', 'ports', p)
                    _rule('T1071.001', 'web_port')
                if p == 53:
                    _add('T1071.004', 'ports', p)
                    _rule('T1071.004', 'dns_port')
                if p not in COMMON_APPLICATION_PORTS and not (
                    service_ports_only
                    and (p in KUBERNETES_CLUSTER_PORTS or p >= CLUSTER_OR_EPHEMERAL_PORT_FLOOR)
                ):
                    _add('T1571', 'ports', p)
                    _rule('T1571', 'non_standard_port')
            # T1046 (Network Service Scanning) is triggered any time we see
            # net_connections rows; record the observed ports as evidence.
            if ports and ('_net' in index_name or 'net_conn' in index_name):
                for p in ports:
                    _add('T1046', 'ports', p)
                _rule('T1046', 'net_connection_ports')
            if remote_ip and 'T1046' in inferred:
                _add('T1046', 'src_ips', remote_ip)

            if 'sock_stream' in protocol_text or 'http' in protocol_text or 'https' in protocol_text:
                _add('T1071.001', 'urls', url_val)
                _rule('T1071.001', 'stream_protocol')

            if local_ip and remote_ip and _is_private_ip(local_ip) and not _is_private_ip(remote_ip):
                _add('T1071.001', 'src_ips', remote_ip)
                _rule('T1071.001', 'private_to_public')

            # Infer techniques from process names and command lines (osquery _process / _open_files)
            process_name = str(row.get('name') or row.get('process_name') or row.get('cmdline') or '').lower()
            cmdline = str(row.get('cmdline') or row.get('command_line') or '').lower()
            path = str(row.get('path') or row.get('file_path') or '').lower()
            process_text = f"{process_name} {cmdline} {path}"
            proc_disp = (process_name or cmdline or path or '').strip()

            def _mentions(tokens: Tuple[str, ...], text: str = process_text) -> bool:
                # Final build: a token must start a word, so a path with
                # "wordpress" in it is not "rdp" (T1021). Its end stays open:
                # "python3", "wget2", "bruteforce", "exploits" still match.
                # Default mode keeps substrings.
                if whole_words:
                    return any(re.search(rf"(?<![a-z0-9]){re.escape(t)}", text) for t in tokens)
                return any(t in text for t in tokens)

            if _mentions(('nmap', 'masscan', 'zmap', 'unicornscan', 'portscan')):
                _add('T1046', 'processes', proc_disp)
                _add('T1595', 'processes', proc_disp)
                _rule('T1046', 'scanner_process')
                _rule('T1595', 'scanner_process')
            if _mentions(('ssh', 'sshd', 'putty', 'plink')):
                _add('T1021', 'processes', proc_disp)
                _rule('T1021', 'remote_access_process')
            if _mentions(('rdp', 'mstsc', 'xfreerdp', 'rdesktop')):
                _add('T1021', 'processes', proc_disp)
                _rule('T1021', 'remote_access_process')
            if _mentions(('hydra', 'medusa', 'patator', 'brute')):
                _add('T1078', 'processes', proc_disp)
                _rule('T1078', 'brute_force_process')
            if _mentions(('curl', 'wget', 'python', 'requests')):
                _add('T1071.001', 'processes', proc_disp)
                _rule('T1071.001', 'http_client_process')
            if _mentions(('exploit', 'metasploit', 'msfconsole', 'msfvenom')):
                _add('T1190', 'processes', proc_disp)
                _add('T1203', 'processes', proc_disp)
                _rule('T1190', 'exploit_process')
                _rule('T1203', 'exploit_process')
            if _mentions(('vpn', 'openvpn', 'wireguard', 'ipsec')):
                _add('T1133', 'processes', proc_disp)
                _rule('T1133', 'vpn_process')
            if _mentions(('dig', 'nslookup', 'host ', 'dnsrecon')):
                _add('T1071.004', 'processes', proc_disp)
                _rule('T1071.004', 'dns_tool_process')

    for bucket in ('ips', 'domains', 'cves', 'hashes'):
        values = hits.get(bucket)
        if isinstance(values, dict):
            for result in values.values():
                if isinstance(result, dict):
                    _scan_result(result)

    recent_records = (recent_events or {}).get('records') if isinstance(recent_events, dict) else None
    if isinstance(recent_records, list):
        wrapped = {'data': {'records': recent_records}, 'query': 'recent_events'}
        _scan_result(wrapped)

    return sorted(inferred), evidence


def _attack_pattern_name(technique_id: str) -> str:
    return SIEM_ATTACK_PATTERN_CATALOG.get(technique_id.upper(), technique_id.upper())


def _run_together(calls: List[Callable[[], Any]]) -> List[Any]:
    """Run independent OpenCTI lookups at the same time; results in call order.

    Final build only. Its lookups ran one after another and were most of the
    STIX build time (UC2 run of 2026-10-02: 1.33 s of 1.425 s). Each call runs
    in a copy of the caller's context, so it keeps the run's id (log tag and
    per-run query cache). At most OPENCTI_POOL_MAXSIZE run at once, the
    connections the pooled OpenCTI session keeps.
    """
    if len(calls) <= 1:
        return [call() for call in calls]
    from concurrent.futures import ThreadPoolExecutor
    from app.services.opencti import OPENCTI_POOL_MAXSIZE
    with ThreadPoolExecutor(max_workers=min(len(calls), max(1, OPENCTI_POOL_MAXSIZE))) as pool:
        futures = [pool.submit(contextvars.copy_context().run, call) for call in calls]
        return [future.result() for future in futures]


def _emit_catalog_course_of_action(
    *,
    technique_ids: List[str],
    cve_ids: List[str],
    attack_pattern_ids: List[str],
    vulnerability_ids: List[str],
    created_by_ref: str,
    timestamp: str,
    ap_ids_by_tid: Optional[Dict[str, List[str]]] = None,
    vuln_ids_by_cve: Optional[Dict[str, List[str]]] = None,
    final_build: bool = False,
    own_identity_keys: Optional[List[str]] = None,
    skip_own_names: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Emit course-of-action SDOs plus ``mitigates`` SROs binding each CoA to
    the relevant attack-pattern(s) and vulnerability/-ies.

    **Source: OpenCTI only — no static catalogs, no synthesis.**

    Technique-level CoAs come from the OpenCTI MITRE ATT&CK connector via
    :func:`fetch_course_of_action_by_attack_patterns`.  CVE-level CoAs come
    from OpenCTI vulnerability records via
    :func:`fetch_course_of_action_by_vulnerabilities` (operator-curated
    remediations stored in the CTI knowledge base).

    If OpenCTI has no CoA for a given technique or CVE, no SDO is emitted
    for that key; a warning is logged so the coverage gap is visible to
    operators.  All emitted CoAs carry ``x_doa_source='opencti-mitre'``
    (techniques) or ``x_doa_source='opencti-vulnerability'`` (CVEs).

    Returns (coas, mitigates_relationships).  Same input always produces
    deterministic UUID5 IDs.

    ``final_build`` (final report only) strips DOA's own ``doa-provenance``
    references from what OpenCTI returns, since they are echoes of earlier DOA
    pushes, and takes the M-code from a MITRE reference only. With
    ``own_identity_keys`` it also has the technique lookup ignore the
    ``mitigates`` edges DOA itself pushed. Both default to today's behaviour.

    ``skip_own_names`` (DOA_COA_SKIP_OWN_NAMES) has both lookups leave out a CoA named
    like one DOA writes itself (APP_ATTACK_COA_OVERRIDES): DOA's text over a catalogue entry.
    """
    coas: List[Dict[str, Any]] = []
    rels: List[Dict[str, Any]] = []
    emitted_seeds: Set[str] = set()
    _own_names = ({str(v.get('name') or '').strip().lower() for v in APP_ATTACK_COA_OVERRIDES.values()}
                  if skip_own_names else set())

    def _without_own_text(found_coas: List[Dict[str, Any]], lookup: str) -> List[Dict[str, Any]]:
        kept = [c for c in found_coas if str(c.get('name') or '').strip().lower() not in _own_names]
        if len(kept) < len(found_coas):
            logger.info(
                "CoA dynamic fetch (%s): left out %d course(s) of action named like DOA's own (%s): "
                "DOA's text over a catalogue entry",
                lookup, len(found_coas) - len(kept),
                sorted({str(c.get('id')) for c in found_coas if c not in kept}),
            )
        return kept

    # Pull OpenCTI CoAs (one round-trip for all techniques, one for all CVEs).
    def _technique_lookup() -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}
        if not technique_ids:
            return found
        try:
            from app.services.opencti import fetch_course_of_action_by_attack_patterns
            # The keyword is passed only when there is something to exclude, so
            # the pre-GNN lookup is called exactly as before.
            _fetch_kwargs: Dict[str, Any] = (
                {'exclude_authors': list(own_identity_keys)}
                if (final_build and own_identity_keys) else {}
            )
            _oc_results = fetch_course_of_action_by_attack_patterns(
                [str(t).strip().upper() for t in technique_ids if t],
                **_fetch_kwargs,
            ) or []
            if _own_names:
                _oc_results = _without_own_text(_oc_results, 'technique')
            for _coa in _oc_results:
                for _tid in (_coa.get('technique_ids') or []):
                    found.setdefault(str(_tid).strip().upper(), _coa)
            if found:
                logger.info(
                    "CoA dynamic fetch (technique): %d technique(s) covered by OpenCTI MITRE connector (%s)",
                    len(found), sorted(found.keys()),
                )
        except Exception as _exc:  # noqa: BLE001
            logger.warning("OpenCTI technique-CoA fetch failed: %s; no CoA will be emitted for techniques", _exc)
        return found

    # Pull OpenCTI CVE-linked CoAs.
    def _cve_lookup() -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}
        if not cve_ids:
            return found
        try:
            from app.services.opencti import fetch_course_of_action_by_vulnerabilities
            # Same self-echo filter as the technique lookup, final build only; the
            # pre-GNN lookup is called exactly as before.
            _vuln_kwargs: Dict[str, Any] = (
                {'exclude_authors': list(own_identity_keys)}
                if (final_build and own_identity_keys) else {}
            )
            _oc_v = fetch_course_of_action_by_vulnerabilities(
                [str(c).strip().upper() for c in cve_ids if c],
                **_vuln_kwargs,
            ) or []
            if _own_names:
                _oc_v = _without_own_text(_oc_v, 'CVE')
            for _coa in _oc_v:
                for _cve in (_coa.get('cve_ids') or []):
                    found.setdefault(str(_cve).strip().upper(), _coa)
            if found:
                logger.info(
                    "CoA dynamic fetch (CVE): %d CVE(s) with curated OpenCTI remediation (%s)",
                    len(found), sorted(found.keys()),
                )
        except Exception as _exc:  # noqa: BLE001
            logger.warning("OpenCTI CVE-CoA fetch failed: %s; no CoA will be emitted for CVEs", _exc)
        return found

    # Final build: both lookups at the same time. The pre-GNN build keeps them
    # one after the other, as before.
    if final_build:
        opencti_coa_by_tid, opencti_coa_by_cve = _run_together([_technique_lookup, _cve_lookup])
    else:
        opencti_coa_by_tid, opencti_coa_by_cve = _technique_lookup(), _cve_lookup()

    def _emit(seed: str, name: str, desc: str, src_name: str, ext_id: str, url: str,
              *, dynamic_source: str,
              dynamic_ext_refs: Optional[List[Dict[str, Any]]] = None) -> Optional[str]:
        if seed in emitted_seeds:
            return None
        emitted_seeds.add(seed)
        coa_id = _generate_deterministic_uuid(
            NAMESPACE_COURSE_OF_ACTION, seed, 'course-of-action'
        )
        if dynamic_source == 'opencti-mitre':
            provenance = ["OpenCTI MITRE Mitigation"]
        elif dynamic_source == 'opencti-vulnerability':
            provenance = ["OpenCTI Vulnerability Mitigation"]
        else:
            provenance = ["OpenCTI"]
        # Sanitize any inherited external_references: an external_id that looks
        # like a STIX object id (contains '--') is malformed — bundle validators
        # treat it as a dangling object reference. Replace such ids with the
        # derived MITRE code (ext_id) when valid, otherwise drop the external_id.
        _sanitized_refs: List[Dict[str, Any]] = []
        for _r in (dynamic_ext_refs or []):
            if not isinstance(_r, dict):
                continue
            _ref = dict(_r)
            _eid = str(_ref.get('external_id') or '')
            if '--' in _eid:
                if ext_id and '--' not in ext_id:
                    _ref['external_id'] = ext_id
                else:
                    _ref.pop('external_id', None)
            _sanitized_refs.append(_ref)
        coa: Dict[str, Any] = {
            "type": "course-of-action",
            "spec_version": "2.1",
            "id": coa_id,
            "created": timestamp,
            "modified": timestamp,
            "created_by_ref": created_by_ref,
            "name": name,
            "description": desc,
            "x_doa_provenance": provenance,
            "x_doa_source": dynamic_source,
            "external_references": _sanitized_refs or (
                [{"source_name": src_name, "external_id": ext_id, "url": url}]
                if (src_name and ext_id) else []
            ),
        }
        coas.append(coa)
        return coa_id

    # Technique-level CoAs — OpenCTI MITRE connector only.
    for t in (technique_ids or []):
        t_norm = str(t or '').strip().upper()

        oc_coa = opencti_coa_by_tid.get(t_norm)
        if not oc_coa and '.' in t_norm:
            oc_coa = opencti_coa_by_tid.get(t_norm.split('.', 1)[0])
        if not (isinstance(oc_coa, dict) and oc_coa.get('name')):
            logger.warning(
                "CoA gap: OpenCTI MITRE connector has no mitigation for %s — "
                "no CoA SDO emitted (operator should ingest M-codes for this technique)",
                t_norm,
            )
            continue

        ext_refs = oc_coa.get('external_references') or []
        if final_build:
            # DOA's own provenance stamps, merged into this CoA by earlier pushes.
            ext_refs = _strip_provenance_refs(ext_refs)
        primary_ref = next(
            (r for r in ext_refs if isinstance(r, dict)
             and (r.get('source_name') or '').lower() in {
                 'mitre-attack', 'mitre-attack-mitigations', 'mitre'
             }),
            # Final build: the M-code comes from a MITRE reference or, failing
            # that, the CoA's own name, never from whichever reference is first.
            {} if final_build else (ext_refs[0] if ext_refs else {}),
        )
        # Derive the MITRE mitigation code (M####) for the external_id. NEVER
        # fall back to the CoA's STIX id — doing so produces a malformed
        # external_reference whose external_id looks like a dangling object
        # reference. Prefer a valid M-code from the external_reference, then
        # parse it from the CoA name (e.g. "... (mitigations/M1048)") or url.
        _MCODE_RE = re.compile(r'\bM\d{4}\b')
        _raw_ext_id = str(primary_ref.get('external_id') or '')
        if _MCODE_RE.fullmatch(_raw_ext_id):
            mitre_id = _raw_ext_id
        else:
            _hay = " ".join([
                _raw_ext_id,
                str(oc_coa.get('name') or ''),
                str(primary_ref.get('url') or ''),
            ])
            _m = _MCODE_RE.search(_hay)
            mitre_id = _m.group(0) if _m else ''
        coa_mitre_id = mitre_id
        seed = f"opencti:technique:{t_norm}:{mitre_id}"
        coa_id = _emit(
            seed=seed,
            name=str(oc_coa.get('name') or ''),
            desc=str(oc_coa.get('description') or ''),
            src_name='mitre-attack-mitigations',
            ext_id=mitre_id,
            url=str(primary_ref.get('url') or ''),
            dynamic_source='opencti-mitre',
            dynamic_ext_refs=[r for r in ext_refs if isinstance(r, dict)] or None,
        )
        if not coa_id:
            continue
        # Bind to THIS technique's attack-pattern(s). Falling back to the flat
        # list reproduces the previous cross-product, so the scoped map is used
        # whenever the caller supplies one.
        _targets = (
            (ap_ids_by_tid or {}).get(t_norm)
            or (ap_ids_by_tid or {}).get(t_norm.split('.', 1)[0])
            if (DOA_COA_MITIGATES_PER_TECHNIQUE and ap_ids_by_tid)
            else None
        )
        if _targets is None:
            _targets = attack_pattern_ids or []
        for ap_id in _targets:
            if not ap_id:
                continue
            rel_seed = f"{coa_id}|mitigates|{ap_id}"
            rels.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": _generate_deterministic_uuid(NAMESPACE_RELATIONSHIP, rel_seed, 'relationship'),
                "created": timestamp,
                "modified": timestamp,
                "created_by_ref": created_by_ref,
                "relationship_type": "mitigates",
                "source_ref": coa_id,
                "target_ref": ap_id,
                "description": f"OpenCTI MITRE mitigation {coa_mitre_id} for {t_norm}",
                "x_doa_provenance": ["OpenCTI MITRE Mitigation"],
            })

    # CVE-level CoAs — OpenCTI vulnerability-mitigation only.
    for cve in (cve_ids or []):
        cve_norm = str(cve or '').strip().upper()
        oc_coa = opencti_coa_by_cve.get(cve_norm)
        if not (isinstance(oc_coa, dict) and oc_coa.get('name')):
            # Advisory, not an error: many GNN-predicted/related CVEs simply have
            # no curated remediation in OpenCTI yet. Info-level so it doesn't read
            # as a failure; the operator can attach a CoA to the vuln in OpenCTI.
            logger.info(
                "CoA gap: OpenCTI has no curated remediation for %s "
                "(attach a CoA to this vuln in OpenCTI to surface CVE-level remediation)",
                cve_norm,
            )
            continue
        ext_refs = oc_coa.get('external_references') or []
        if final_build:
            ext_refs = _strip_provenance_refs(ext_refs)
        primary_ref = ext_refs[0] if ext_refs else {}
        seed = f"opencti:cve:{cve_norm}:{oc_coa.get('id')}"
        coa_id = _emit(
            seed=seed,
            name=str(oc_coa.get('name') or ''),
            desc=str(oc_coa.get('description') or ''),
            src_name=str(primary_ref.get('source_name') or 'nvd'),
            ext_id=str(primary_ref.get('external_id') or cve_norm),
            url=str(primary_ref.get('url') or ''),
            dynamic_source='opencti-vulnerability',
            dynamic_ext_refs=[r for r in ext_refs if isinstance(r, dict)] or None,
        )
        if not coa_id:
            continue
        # Same scoping as the technique side: a remediation curated for THIS CVE
        # binds to this CVE's vulnerability object(s), not to every CVE present.
        _v_targets = (
            (vuln_ids_by_cve or {}).get(cve_norm)
            if (DOA_COA_MITIGATES_PER_TECHNIQUE and vuln_ids_by_cve)
            else None
        )
        if _v_targets is None:
            _v_targets = vulnerability_ids or []
        for v_id in _v_targets:
            if not v_id:
                continue
            rel_seed = f"{coa_id}|mitigates|{v_id}"
            rels.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": _generate_deterministic_uuid(NAMESPACE_RELATIONSHIP, rel_seed, 'relationship'),
                "created": timestamp,
                "modified": timestamp,
                "created_by_ref": created_by_ref,
                "relationship_type": "mitigates",
                "source_ref": coa_id,
                "target_ref": v_id,
                "description": f"OpenCTI remediation for {cve_norm}",
                "x_doa_provenance": ["OpenCTI Vulnerability Mitigation"],
            })

    return coas, rels



def _make_attack_pattern(
    technique_id: str,
    created_by_ref: str,
    timestamp: str,
    extra_description: str = "",
    opencti_cache: Optional[Dict[str, Any]] = None,
    evidence: Optional[Dict[str, List[Any]]] = None,
) -> Dict[str, Any]:
    """Build a STIX 2.1 attack-pattern object for *technique_id*.

    Uses a real attack-pattern object from OpenCTI when available (the live
    knowledge base is the authoritative source).  If OpenCTI is unreachable or
    does not know the technique, a minimal stub is returned that contains only
    the technique ID and its canonical short name — no description is
    synthesised.

    ``opencti_cache`` is a pre-fetched mapping of technique_id → OpenCTI node
    (from ``fetch_attack_patterns_by_technique_ids``) so that callers building
    many attack-patterns can share a single batch HTTP call.

    ``extra_description`` carries real SIEM fan-out context (e.g. source IP
    count) and is stored in ``x_doa_siem_context`` so it never pollutes the
    canonical description field.
    """
    normalized = technique_id.upper()
    attack_pattern_id = _generate_deterministic_uuid(NAMESPACE_ATTACK_PATTERN, normalized, 'attack-pattern')

    # Pull from pre-fetched cache, or fall back to no enrichment.
    opencti_node = (opencti_cache or {}).get(normalized)

    if opencti_node and opencti_node.get('name'):
        # --- Real OpenCTI knowledge-base path ---
        # When OpenCTI returns a stub whose name is just the technique ID
        # (e.g. OpenCTI lacks the upstream MITRE ATT&CK content), prefer the
        # local catalog's canonical name so reports never display bare "T1110".
        _oc_name = str(opencti_node['name']).strip()
        _catalog_name = SIEM_ATTACK_PATTERN_CATALOG.get(normalized)
        if _catalog_name and (
            _oc_name.upper() == normalized
            or re.fullmatch(r'T\d{4}(?:\.\d{3})?', _oc_name, flags=re.IGNORECASE)
        ):
            _oc_name = _catalog_name
        ap: Dict[str, Any] = {
            'type': 'attack-pattern',
            'spec_version': '2.1',
            'id': attack_pattern_id,
            'created': timestamp,
            'modified': timestamp,
            'created_by_ref': created_by_ref,
            'name': _oc_name,
        }
        desc = (opencti_node.get('description') or '').strip()
        if desc:
            ap['description'] = desc
        if opencti_node.get('kill_chain_phases'):
            ap['kill_chain_phases'] = opencti_node['kill_chain_phases']
        if opencti_node.get('x_mitre_platforms'):
            ap['x_mitre_platforms'] = opencti_node['x_mitre_platforms']
        if opencti_node.get('x_mitre_detection'):
            ap['x_mitre_detection'] = opencti_node['x_mitre_detection']
        if opencti_node.get('x_mitre_id'):
            tid = opencti_node['x_mitre_id']
            ref = {
                'source_name': 'mitre-attack',
                'external_id': tid,
            }
            url = _mitre_attack_url(tid)
            if url:
                ref['url'] = url
            ap['external_references'] = [ref]
        if extra_description:
            ap['x_doa_siem_context'] = extra_description
        ap['confidence'] = 70
        _attach_attack_pattern_evidence(ap, evidence)
        return ap

    # --- Fallback: OpenCTI unavailable or technique not in knowledge base ---
    # Minimal stub: technique ID + short canonical name only.
    # No description is generated.
    ap = {
        'type': 'attack-pattern',
        'spec_version': '2.1',
        'id': attack_pattern_id,
        'created': timestamp,
        'modified': timestamp,
        'created_by_ref': created_by_ref,
        'name': _attack_pattern_name(normalized),
        'external_references': [
            {
                'source_name': 'mitre-attack',
                'external_id': normalized,
                **({'url': _mitre_attack_url(normalized)} if _mitre_attack_url(normalized) else {}),
            }
        ],
    }
    # Kill-chain phases come from OpenCTI MITRE connector via main.py
    # AP-backfill; no static catalog is consulted here.
    if extra_description:
        ap['x_doa_siem_context'] = extra_description
    ap['confidence'] = 70
    _attach_attack_pattern_evidence(ap, evidence)
    return ap


def _attach_attack_pattern_evidence(
    ap: Dict[str, Any],
    evidence: Optional[Dict[str, List[Any]]],
) -> None:
    """Embed concrete SIEM-observed evidence into an attack-pattern.

    Evidence is sourced from ``_infer_techniques_with_evidence``.  Only real
    rows from the SIEM are added — no synthesis.  Two custom properties are
    populated when at least one evidence bucket is non-empty:

    * ``x_doa_evidence`` — structured dict (``ports``, ``urls``, ``domains``,
      ``processes``, ``src_ips``) so downstream consumers can render the
      evidence without re-parsing free text.
    * A short ``"Observed evidence:"`` paragraph is appended to ``description``
      so STIX viewers that only show ``description`` still convey the data.
    """
    if not isinstance(evidence, dict):
        return
    parts: List[str] = []
    structured: Dict[str, Any] = {}
    for key in ('ports', 'urls', 'domains', 'processes', 'src_ips'):
        values = evidence.get(key) or []
        if not values:
            continue
        # Drop empty strings, dedupe while preserving order, cap at 10.
        cleaned: List[Any] = []
        seen_items: Set[Any] = set()
        for v in values:
            if v is None or v == '':
                continue
            if v in seen_items:
                continue
            seen_items.add(v)
            cleaned.append(v)
            if len(cleaned) >= 10:
                break
        if not cleaned:
            continue
        structured[key] = cleaned
        label = {'ports': 'observed port(s)', 'urls': 'URL(s)', 'domains': 'domain(s)',
                 'processes': 'process(es)', 'src_ips': 'source IP(s)'}[key]
        parts.append(f"{label}: {', '.join(str(x) for x in cleaned)}")
    if not structured:
        return
    ap['x_doa_evidence'] = structured
    evidence_paragraph = 'Observed evidence (real SIEM data): ' + '; '.join(parts) + '.'
    existing_desc = (ap.get('description') or '').strip()
    if existing_desc:
        ap['description'] = existing_desc + '\n\n' + evidence_paragraph
    else:
        ap['description'] = evidence_paragraph


# ---------------------------------------------------------------------------
# Bundle projection — produce slim, audience-specific STIX bundles from the
# full evidence bundle without re-running the pipeline.
# ---------------------------------------------------------------------------

# Object types that survive RM projection (everything else is stripped).
# The Remediation Manager only needs what it can act on:
#  - the alert subject (vulnerability + attack-pattern of the matched indicator)
#  - who/what was attacked (ipv4-addr, infrastructure, user-account, url)
#  - the observable evidence (observed-data)
#  - the matching indicator (Sigma / VAT)
#  - the mitigation (course-of-action)
#  - the report wrapping it all
# Adversary SDOs (malware / intrusion-set / threat-actor) are intentionally
# EXCLUDED from the RM bundle.  Even when sourced from real OpenCTI data,
# adversary fan-out by MITRE technique (e.g. T1190 has dozens of users)
# floods the RM with background actors that are not specific to THIS
# incident.  Adversary SDOs remain available on the FA bundle for forensic
# analysis.  See project_bundle_for_fa() for the broader projection.
RM_KEEP_TYPES: Set[str] = {
    'identity', 'report',
    'vulnerability', 'attack-pattern',
    'ipv4-addr', 'ipv6-addr', 'observed-data',
    'infrastructure', 'course-of-action',
    'user-account', 'url',
    'indicator',
    # file (hash IoC) and process (command-line evidence) carry real,
    # remediation-relevant evidence from telemetry/SCAR alerts (e.g. the
    # exploit.sh SHA-256 and its command line).  Orphan pruning keeps ONLY
    # those connected to the alert via observed-data.object_refs or a kept
    # SRO, so unrelated SCOs never leak in — exactly the "real data, alert-
    # connected only" contract.
    'file', 'process',
}

# Relationship rules for RM: (relationship_type, source_type, target_type).
# Only canonical STIX 2.1 relationships that connect objects relevant to a
# remediation decision are forwarded.  GNN-only adversary endpoints are
# pre-filtered in Pass 1 of project_bundle_for_rm before this table is used.
RM_KEEP_RELATIONSHIPS: Set[Tuple[str, str, str]] = {
    # Observable / SCO chain (alert evidence)
    # Note: 'indicates' source must be 'indicator' per STIX 2.1 spec
    ('related-to', 'observed-data', 'attack-pattern'),
    # NOTE: ('related-to', 'vulnerability', 'observed-data') intentionally
    # omitted — the evidence chain is already covered by
    # indicator -> based-on -> observed-data; adding a direct
    # vulnerability -> observed-data SRO is non-canonical for STIX 2.1
    # and adds graph noise without buying ReM additional context.
    ('targets', 'attack-pattern', 'ipv4-addr'),
    # AP -> vulnerability (STIX 2.1 §7.4)
    ('targets', 'attack-pattern', 'vulnerability'),
    ('exploits', 'attack-pattern', 'vulnerability'),
    # Administrative-domain resources (infrastructure / user accounts)
    ('targets', 'attack-pattern', 'infrastructure'),
    ('targets', 'attack-pattern', 'user-account'),
    ('targets', 'attack-pattern', 'url'),
    ('targets', 'vulnerability', 'infrastructure'),
    # Vulnerability is *present on* the asset infrastructure — STIX 2.1
    # `related-to` is the canonical edge.  Reviewer feedback (Session 13):
    # `vulnerability --targets--> infrastructure` was emitted onto the
    # attacker SDO, which is semantically wrong.  We now emit
    # `vulnerability --related-to--> infrastructure(asset)` only.
    ('related-to', 'vulnerability', 'infrastructure'),
    ('related-to', 'ipv4-addr', 'infrastructure'),
    # Identification / location: `consists-of` from infrastructure to its
    # IPv4 SCO satisfies the reviewer requirement that each Infrastructure
    # SDO is anchored to its real address evidence.
    ('consists-of', 'infrastructure', 'ipv4-addr'),
    # Attacker → asset relationship (Session 13 reviewer requirement).
    ('targets', 'infrastructure', 'infrastructure'),
    # Evidence binding: observed-data → infrastructure (asset and attacker).
    ('related-to', 'observed-data', 'infrastructure'),
    # Mitigation chain — the core of the RM contract
    ('mitigates', 'course-of-action', 'attack-pattern'),
    ('mitigates', 'course-of-action', 'vulnerability'),
    # CoA → asset infrastructure (Session 13 reviewer requirement).
    ('mitigates', 'course-of-action', 'infrastructure'),
    # Indicator chain (Sigma rule / VAT indicator -> what it detects)
    # STIX 2.1 spec: only indicator may source 'indicates'
    ('based-on', 'indicator', 'observed-data'),
    ('indicates', 'indicator', 'attack-pattern'),
    ('indicates', 'indicator', 'vulnerability'),
    # Indicator → attacker infrastructure (Session 13 reviewer requirement).
    # STIX 2.1 §7.2.8: `indicates` is restricted to attack-pattern/malware/
    # tool/threat-actor/campaign/intrusion-set targets.  Infrastructure is
    # NOT a valid `indicates` target, so we use `related-to` instead.
    ('related-to', 'indicator', 'infrastructure'),
    # Adversary SDOs (malware / intrusion-set / threat-actor) and their
    # 'uses' / 'targets' / 'exploits' / 'attributed-to' relationships are
    # omitted from RM unless DOA_RM_INCLUDE_ADVERSARY is on (below).
}

# DOA_RM_INCLUDE_ADVERSARY: the RM also gets OpenCTI's adversaries for the
# run's techniques and CVEs (malware / intrusion-set / threat-actor with
# provenance "OpenCTI evidence", most labelled contextual-background) and how
# they use the techniques and target the CVEs, as in the reference UC3-SC1
# message (docs/helpers/1009). Off: the RM message is as before, and they stay
# on the FA bundle only.
DOA_RM_INCLUDE_ADVERSARY = os.getenv("DOA_RM_INCLUDE_ADVERSARY", "false").strip().lower() in {"1", "true", "yes", "on"}
RM_ADVERSARY_TYPES: Set[str] = {'malware', 'intrusion-set', 'threat-actor'}
RM_ADVERSARY_RELATIONSHIPS: Set[Tuple[str, str, str]] = {
    (rel, adversary, target)
    for adversary in RM_ADVERSARY_TYPES
    for rel, target in (('uses', 'attack-pattern'), ('targets', 'vulnerability'), ('exploits', 'vulnerability'))
}


def _rm_keeps_adversary(obj: Dict[str, Any]) -> bool:
    """An OpenCTI adversary the RM gets with DOA_RM_INCLUDE_ADVERSARY on."""
    return (DOA_RM_INCLUDE_ADVERSARY and obj.get('type') in RM_ADVERSARY_TYPES
            and 'OpenCTI evidence' in (obj.get('x_doa_provenance') or []))



def _ap_external_technique_ids(ap: Dict[str, Any]) -> Set[str]:
    """Return the set of MITRE T-IDs declared on an attack-pattern's external_references."""
    out: Set[str] = set()
    refs = ap.get('external_references') if isinstance(ap, dict) else None
    if not isinstance(refs, list):
        return out
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if (ref.get('source_name') or '').lower() != 'mitre-attack':
            continue
        ext_id = ref.get('external_id')
        if isinstance(ext_id, str) and ext_id.strip().upper().startswith('T'):
            out.add(ext_id.strip())
    return out


def _indicator_technique_ids(ind: Dict[str, Any]) -> Set[str]:
    """Return MITRE T-IDs explicitly referenced by an indicator (Sigma / VAT)."""
    out: Set[str] = set()
    if not isinstance(ind, dict):
        return out
    refs = ind.get('external_references')
    if isinstance(refs, list):
        for ref in refs:
            if not isinstance(ref, dict):
                continue
            if (ref.get('source_name') or '').lower() != 'mitre-attack':
                continue
            ext_id = ref.get('external_id')
            if isinstance(ext_id, str) and ext_id.strip().upper().startswith('T'):
                out.add(ext_id.strip())
    # Sigma rule body may carry tags as `attack.t1190` — best-effort extract.
    pattern = ind.get('pattern')
    if isinstance(pattern, str) and 'T' in pattern:
        for tok in re.findall(r'\bT\d{4}(?:\.\d{3})?\b', pattern):
            out.add(tok)
    return out


def project_bundle_for_rm(bundle: Dict[str, Any], *, drop_gnn_only_vulns: bool = False) -> Dict[str, Any]:
    """Return a slim copy of *bundle* suitable for the Remediation Manager.

    Rules
    -----
    1. Keep only the SDO/SCO types listed in :data:`RM_KEEP_TYPES`.  Adversary
       SDOs (malware, intrusion-set, threat-actor) are always excluded; they
       live on the FA bundle (see :func:`project_bundle_for_fa`).
    2. Drop attack-patterns whose only provenance is ``SIEM evidence`` *and*
       whose T-ID is not referenced by any kept indicator / vulnerability.
       These are background TTPs (e.g. T1046 inferred from generic port noise)
       that the RM has no remediation playbook for.
    3. Keep only the canonical relationship triples declared in
       :data:`RM_KEEP_RELATIONSHIPS` whose endpoints both survive.
    4. Synthesize a ``course-of-action mitigates attack-pattern`` SRO when
       the bundle contains a CoA and a kept AP but no explicit mitigates edge.
       Same for ``course-of-action mitigates vulnerability``.
    5. Rewrite ``report.object_refs`` to surviving objects only.
    6. With *drop_gnn_only_vulns* (UC3-SC1, main.DOA_RM_DROP_GNN_ONLY_CVES):
       leave out every CVE only the GNN predicted (no VAT, SIEM or alert
       support), and every CVE-level course-of-action that mitigates nothing
       else. The RM cannot act on them; doa_fa and OpenCTI keep them.

    The input bundle is not mutated; a deep-copied projection is returned.
    """
    if not isinstance(bundle, dict) or bundle.get('type') != 'bundle':
        return bundle if isinstance(bundle, dict) else {}
    bundle = _without_carried_input(bundle)

    src_objects: List[Dict[str, Any]] = list(bundle.get('objects') or [])
    id_to_type: Dict[str, str] = {
        obj.get('id'): obj.get('type')
        for obj in src_objects
        if isinstance(obj, dict) and obj.get('id') and obj.get('type')
    }

    # Compute the set of "indicator-driven" T-IDs from kept indicators.  These
    # are the techniques the RM must remediate; SIEM-only background APs that
    # don't match are dropped.
    indicator_t_ids: Set[str] = set()
    has_any_indicator = False
    for obj in src_objects:
        if isinstance(obj, dict) and obj.get('type') == 'indicator':
            has_any_indicator = True
            indicator_t_ids |= _indicator_technique_ids(obj)

    # Compute the set of attack-patterns that are wired to the victim ASSET
    # infrastructure via a `targets` SRO.  These are alert-relevant host-
    # targeting techniques (e.g. T1190 against the compromised pod) and must
    # NOT be dropped by the SIEM-only background-noise filter below, even when
    # their only provenance is SIEM and no indicator pins their T-ID.  This
    # prevents losing the primary attack technique from the final RM bundle.
    _asset_infra_ids: Set[str] = {
        obj['id'] for obj in src_objects
        if isinstance(obj, dict) and obj.get('type') == 'infrastructure'
        and obj.get('id') and obj.get('x_doa_role') == 'target'
    }
    _asset_targeting_ap_ids: Set[str] = set()
    if _asset_infra_ids:
        for obj in src_objects:
            if (
                isinstance(obj, dict)
                and obj.get('type') == 'relationship'
                and obj.get('relationship_type') == 'targets'
                and obj.get('source_ref') in id_to_type
                and id_to_type.get(obj.get('source_ref')) == 'attack-pattern'
                and obj.get('target_ref') in _asset_infra_ids
            ):
                _asset_targeting_ap_ids.add(obj['source_ref'])

    # DOA_RM_KEEP_ALERT_TECHNIQUES: the techniques the alert's own SIEM rule names.
    _alert_t_ids: Set[str] = set()
    if DOA_RM_KEEP_ALERT_TECHNIQUES:
        for obj in src_objects:
            if isinstance(obj, dict) and obj.get('type') == 'observed-data':
                for tag in obj.get('x_sigma_tags') or []:
                    _m = re.fullmatch(r'attack\.(t\d{4}(?:\.\d{3})?)', str(tag).strip().lower())
                    if _m:
                        _alert_t_ids.add(_m.group(1).upper())

    # Rule 6: the GNN-only CVEs, then the CVE-level CoAs whose every 'mitigates'
    # edge goes to one of them (or to the asset, the backfill edge every catalog
    # CoA gets).
    _left_out: Set[str] = set()
    if drop_gnn_only_vulns:
        _gnn_only_vulns = {
            str(obj['id']) for obj in src_objects
            if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
            and not obj.get('x_doa_vat_relevance')
            and {str(p).strip() for p in obj.get('x_doa_provenance') or [] if p} == {'GNN source'}
        }
        _mitigated: Dict[str, Set[str]] = {}
        for obj in src_objects:
            if isinstance(obj, dict) and obj.get('type') == 'relationship' and obj.get('relationship_type') == 'mitigates':
                _mitigated.setdefault(str(obj.get('source_ref')), set()).add(str(obj.get('target_ref')))
        _cve_coas = {
            str(obj['id']) for obj in src_objects
            if _gnn_only_vulns and isinstance(obj, dict) and obj.get('type') == 'course-of-action' and obj.get('id')
            and 'OpenCTI Vulnerability Mitigation' in (obj.get('x_doa_provenance') or [])
            and _mitigated.get(str(obj['id']))
            and not (_mitigated[str(obj['id'])] - _gnn_only_vulns - _asset_infra_ids)
        }
        _left_out = _gnn_only_vulns | _cve_coas
        if _left_out:
            logger.info(
                "RM projection: left out %d CVE(s) only the GNN predicted (%s) and %d course-of-action(s) "
                "that mitigate only them",
                len(_gnn_only_vulns), ", ".join(sorted(str(o.get('name')) for o in src_objects
                                                      if isinstance(o, dict) and o.get('id') in _gnn_only_vulns)),
                len(_cve_coas),
            )

    # Pass 1: keep non-relationship objects whose type is in RM_KEEP_TYPES.
    kept_non_rel: List[Dict[str, Any]] = []
    kept_ids: Set[str] = set()
    for obj in src_objects:
        if not isinstance(obj, dict):
            continue
        otype = obj.get('type')
        if otype == 'relationship' or obj.get('id') in _left_out:
            continue
        # Adversary SDOs (malware, intrusion-set, threat-actor) are not in
        # RM_KEEP_TYPES: they belong in the FA bundle for forensic context,
        # and reach the RM only with DOA_RM_INCLUDE_ADVERSARY.
        if otype not in RM_KEEP_TYPES and not _rm_keeps_adversary(obj):
            continue
        # Drop SIEM-collector / observation-point infrastructure SDOs from the
        # RM bundle — they describe the sensor host, not the victim, and the
        # RM should not target the collector for remediation.
        if otype == 'infrastructure' and 'observation-point' in (obj.get('infrastructure_types') or []):
            continue
        # Drop any SDO whose x_doa_provenance is non-empty but contains ONLY
        # GNN-synthetic tags — no real-source evidence.  This extends the
        # previous adversary-only gate to ALL RM_KEEP_TYPES, catching e.g.
        # GNN-synthesised indicators and observed-data that are not grounded
        # in a real alert or external source.  Objects with no x_doa_provenance
        # field at all (SCOs such as ipv4-addr, url) are unaffected.
        _RM_REAL_PROVENANCE = {
            'OpenCTI evidence', 'CVE-linked', 'VAT/OpenCTI source',
            'Alert context', 'SIEM evidence',
            # Real correlation-engine output — predicted relationships and the
            # SDOs they connect are genuine GNN results, not synthetic.
            'GNN source',
            # CoAs grounded in OpenCTI MITRE / vulnerability records.
            'OpenCTI MITRE Mitigation',
            'OpenCTI Vulnerability Mitigation',
            'OpenCTI',
            'MITRE CWE Catalog',
        }
        _prov_raw = obj.get('x_doa_provenance')
        if isinstance(_prov_raw, list) and _prov_raw:
            _prov_set = {str(p).strip() for p in _prov_raw if p}
            if not (_prov_set & _RM_REAL_PROVENANCE):
                continue
        # Drop background SIEM-only attack-patterns whose T-ID is not pinned
        # by an indicator.  Vulnerability-driven bundles (no indicator at all)
        # keep their APs — the AP-vulnerability link still drives remediation.
        if otype == 'attack-pattern' and has_any_indicator:
            prov_raw = obj.get('x_doa_provenance')
            prov_set = {str(p).strip() for p in prov_raw if p} if isinstance(prov_raw, list) else set()
            ap_t_ids = _ap_external_technique_ids(obj)
            siem_only = prov_set == {'SIEM evidence'}
            indicator_driven = bool(ap_t_ids & indicator_t_ids) if indicator_t_ids else False
            # Exempt APs that target the victim asset infrastructure: they are
            # alert-relevant host-targeting techniques and must be retained.
            _targets_asset = obj.get('id') in _asset_targeting_ap_ids
            _alert_technique = bool(ap_t_ids & _alert_t_ids)
            if siem_only and not indicator_driven and not _targets_asset and not _alert_technique:
                continue
        _kept = copy.deepcopy(obj)
        # RM-side bandwidth: course-of-action descriptions are routinely
        # multi-KB patch-management essays.  Keep up to 1000 chars with a
        # clean sentence-boundary trim so the RM gets a complete actionable
        # summary without ellipsis markers.
        if otype == 'course-of-action':
            _desc = _kept.get('description')
            if isinstance(_desc, str) and len(_desc) > 1000:
                _head = _desc[:1000]
                _cut = _head.rfind('. ')
                if _cut >= 600:
                    _trunc = _head[: _cut + 1]
                else:
                    _trunc = _head
                _kept['description'] = _trunc.rstrip()
        kept_non_rel.append(_kept)
        if obj.get('id'):
            kept_ids.add(obj['id'])

    # Pass 1.5: deduplicate by (type, name) to collapse duplicate OpenCTI
    # records that share an identical name but carry different STIX IDs
    # (e.g. two "Caterpillar WebShell" malware entries from OpenCTI).
    # Keep the first occurrence; orphaned SROs for dropped duplicates are
    # pruned automatically in Pass 2 because their IDs leave kept_ids, except
    # the 'mitigates' edges of a dropped course-of-action, which Pass 2a
    # re-points to the survivor recorded here.
    _seen_type_name: Set[tuple] = set()
    _first_id_by_type_name: Dict[tuple, str] = {}
    _coa_survivor_by_id: Dict[str, str] = {}
    _deduped: List[Dict[str, Any]] = []
    for _obj in kept_non_rel:
        _otype = _obj.get('type')
        _name = _obj.get('name')
        # SCOs are told apart by value and hash, not name: two files named
        # "exploit.sh" with different SHA-256 are two files. Deduping them by
        # name dropped one and left its image_ref / object_refs dangling.
        if _name and _otype and _otype not in STIX_SCO_TYPES:
            _key = (_otype, _name)
            if _key in _seen_type_name:
                _survivor_id = _first_id_by_type_name.get(_key)
                if _otype == 'course-of-action' and _obj.get('id') and _survivor_id:
                    _coa_survivor_by_id[_obj['id']] = _survivor_id
                continue
            _seen_type_name.add(_key)
            if _obj.get('id'):
                _first_id_by_type_name[_key] = _obj['id']
        _deduped.append(_obj)
    if len(_deduped) < len(kept_non_rel):
        kept_non_rel = _deduped
        kept_ids = {o['id'] for o in kept_non_rel if o.get('id')}

    # Pass 2: keep only the explicitly-allowed relationship triples whose
    # endpoints are both surviving objects.
    kept_rels: List[Dict[str, Any]] = []
    existing_triples: Set[Tuple[str, str, str]] = set()
    for obj in src_objects:
        if not isinstance(obj, dict) or obj.get('type') != 'relationship':
            continue
        rtype = obj.get('relationship_type')
        sref = obj.get('source_ref')
        tref = obj.get('target_ref')
        if not (rtype and sref and tref):
            continue
        if sref not in kept_ids or tref not in kept_ids:
            continue
        triple = (rtype, id_to_type.get(sref, ''), id_to_type.get(tref, ''))
        if triple in RM_KEEP_RELATIONSHIPS or (DOA_RM_INCLUDE_ADVERSARY and triple in RM_ADVERSARY_RELATIONSHIPS):
            kept_rels.append(copy.deepcopy(obj))
            existing_triples.add((rtype, sref, tref))

    # Pass 2a: re-point the 'mitigates' edges of the course-of-action duplicates
    # Pass 1.5 collapsed onto the surviving CoA of the same name. The catalog
    # emits one CoA per technique, so a MITRE mitigation mapped to N techniques
    # arrives as N same-name CoAs; without this the RM kept one CoA with one
    # edge and lost the other N-1 mitigations. Run after Pass 2 so an edge the
    # survivor already has wins, and an exact duplicate (same type, source and
    # target) is dropped.
    #
    # This is correct only because of fix 1a: the final build's catalog fetch
    # ignores the mitigates edges DOA itself pushed into OpenCTI
    # (exclude_authors, see _emit_catalog_course_of_action), so each
    # CoA/technique pair here is an OpenCTI (MITRE) mapping. Without that filter
    # this would rebuild DOA's old cross-product: one CoA asserted to mitigate
    # every technique.
    #
    # The re-pointed edge gets a new deterministic id, derived like the
    # catalog's own mitigates ids: the original id stays with the original
    # source in the full bundle published to OpenCTI, and a STIX id may not
    # name two different assertions.
    _repointed_rel_ids: Set[str] = set()
    if _coa_survivor_by_id:
        _repointed = 0
        for obj in src_objects:
            if not isinstance(obj, dict) or obj.get('type') != 'relationship':
                continue
            if obj.get('relationship_type') != 'mitigates':
                continue
            _survivor_id = _coa_survivor_by_id.get(obj.get('source_ref'))
            tref = obj.get('target_ref')
            if not _survivor_id or not tref or tref not in kept_ids:
                continue
            triple = ('mitigates', id_to_type.get(_survivor_id, ''), id_to_type.get(tref, ''))
            if triple not in RM_KEEP_RELATIONSHIPS:
                continue
            if ('mitigates', _survivor_id, tref) in existing_triples:
                continue
            _rel = copy.deepcopy(obj)
            _rel['source_ref'] = _survivor_id
            _rel['id'] = _generate_deterministic_uuid(
                NAMESPACE_RELATIONSHIP, f"{_survivor_id}|mitigates|{tref}", 'relationship',
            )
            kept_rels.append(_rel)
            existing_triples.add(('mitigates', _survivor_id, tref))
            _repointed_rel_ids.add(_rel['id'])
            _repointed += 1
        if _repointed:
            logger.info(
                "RM projection: re-pointed %d mitigates SRO(s) from %d collapsed "
                "same-name course-of-action duplicate(s) to the surviving CoA",
                _repointed, len(_coa_survivor_by_id),
            )

    # Pass 2b: orphan removal — iteratively drop non-anchor objects that are
    # not an endpoint of any kept relationship.  This enforces "every object
    # is connected" so the RM receives only alert-relevant data.
    # Anchor types kept unconditionally:
    #   identity  — issuer / organisation context
    #   report    — container for the bundle
    #   indicator — the detection rule that fired; kept even when no explicit
    #               SRO is present because it IS the alert content
    # SCOs referenced in observed-data.object_refs are ALSO preserved: they
    # are the actual alert observables (IP addresses, URLs, user accounts …)
    # and represent direct evidence from the initial alert even when no
    # dedicated SRO exists.
    # observed-data is also treated as an unconditional anchor: it represents
    # factual observations from the incident (SIEM hits, alert artifacts) and
    # is never synthetic.  This ensures that observed-data objects with no
    # incoming SRO (e.g., the initial exploit URL from the fixture) survive
    # orphan removal, and their object_refs SCOs are preserved in the next round.
    _RM_ANCHOR_TYPES = {'identity', 'report', 'indicator', 'observed-data'}
    for _round in range(3):
        rel_participant_ids: Set[str] = set()
        for _r in kept_rels:
            if _r.get('source_ref'):
                rel_participant_ids.add(_r['source_ref'])
            if _r.get('target_ref'):
                rel_participant_ids.add(_r['target_ref'])
        # Preserve SCOs that are the actual alert observables — they live in
        # observed-data.object_refs rather than in SRO endpoints.
        for _o in kept_non_rel:
            if _o.get('type') == 'observed-data' and isinstance(_o.get('object_refs'), list):
                for _ref in _o['object_refs']:
                    if isinstance(_ref, str):
                        rel_participant_ids.add(_ref)
        _prev_count = len(kept_non_rel)
        kept_non_rel = [
            o for o in kept_non_rel
            if o.get('type') in _RM_ANCHOR_TYPES or o.get('id') in rel_participant_ids
        ]
        if len(kept_non_rel) == _prev_count:
            break
        kept_ids = {o['id'] for o in kept_non_rel if o.get('id')}
        # Re-run relationship filter: prune SROs referencing dropped objects.
        kept_rels = [
            r for r in kept_rels
            if r.get('source_ref') in kept_ids and r.get('target_ref') in kept_ids
        ]

    # Pass 2c: rewrite observed-data.object_refs to remove dangling SCO
    # references (e.g. network-traffic objects removed by Pass 1 because they
    # are not in RM_KEEP_TYPES).  Every kept observed-data's object_refs list
    # is filtered to only IDs that survived all previous passes.
    for obj in kept_non_rel:
        if obj.get('type') == 'observed-data' and isinstance(obj.get('object_refs'), list):
            obj['object_refs'] = [
                ref for ref in obj['object_refs']
                if isinstance(ref, str) and ref in kept_ids
            ]

    # Pass 2d: drop observed-data SDOs that ended up with empty object_refs
    # after Pass 2c stripped their SCO referents.  Remove any SROs that
    # reference those dropped SDOs (e.g. indicator → based-on → observed-data).
    _empty_od_ids: Set[str] = set()
    _kept_non_rel_2d: List[Dict[str, Any]] = []
    for obj in kept_non_rel:
        if obj.get('type') == 'observed-data' and not obj.get('object_refs'):
            _oid = obj.get('id')
            if _oid:
                _empty_od_ids.add(_oid)
        else:
            _kept_non_rel_2d.append(obj)
    if _empty_od_ids:
        kept_non_rel = _kept_non_rel_2d
        kept_ids = {o['id'] for o in kept_non_rel if o.get('id')}
        kept_rels = [
            r for r in kept_rels
            if r.get('source_ref') not in _empty_od_ids
            and r.get('target_ref') not in _empty_od_ids
        ]

    # Pass 3: rewrite report.object_refs to surviving objects only.
    rewritten: List[Dict[str, Any]] = []
    rel_ids = {r['id'] for r in kept_rels if r.get('id')}
    surviving_ids = kept_ids | rel_ids
    for obj in kept_non_rel:
        if obj.get('type') == 'report' and isinstance(obj.get('object_refs'), list):
            self_id = obj.get('id')
            obj['object_refs'] = [
                ref for ref in obj['object_refs']
                if isinstance(ref, str) and ref in surviving_ids and ref != self_id
            ]
            # Add any kept SROs the original report didn't reference so the
            # report stays self-consistent.
            existing_refs = set(obj['object_refs'])
            for rid in sorted(surviving_ids):
                if rid == self_id or rid in existing_refs:
                    continue
                obj['object_refs'].append(rid)
        rewritten.append(obj)

    # Pass 4: ensure every SDO carries created_by_ref pointing at the surviving
    # identity SDO.  OpenCTI strips this on some bundle paths; the RM consumer
    # needs the attribution to disambiguate DOA-authored vs upstream objects.
    _identity_id: Optional[str] = None
    for _obj in rewritten:
        if _obj.get('type') == 'identity' and _obj.get('id'):
            _identity_id = str(_obj['id'])
            break
    if _identity_id:
        _BACKFILL_TYPES = {
            'indicator', 'attack-pattern', 'observed-data', 'vulnerability',
            'course-of-action', 'infrastructure', 'report',
        }
        # Note: STIX 2.1 SCOs (ipv4-addr, url, domain-name, file, etc.) do
        # NOT carry `created_by_ref` per spec \u00a73.2 \u2014 their common-property
        # set is {type, id, spec_version, object_marking_refs,
        # granular_markings, defanged, extensions}.  Attribution for SCOs
        # is conveyed via the containing observed-data SDO's
        # created_by_ref.  Do not backfill SCO created_by_ref \u2014 it would be
        # stripped by the spec-compliant property whitelist anyway.
        # user-account is an SCO too; a live run shipped one with a
        # backfilled created_by_ref, so SCO types are excluded explicitly.
        for _obj in rewritten:
            if (
                _obj.get('type') in _BACKFILL_TYPES
                and _obj.get('type') not in STIX_SCO_TYPES
                and not _obj.get('created_by_ref')
            ):
                _obj['created_by_ref'] = _identity_id
        for _rel in kept_rels:
            if not _rel.get('created_by_ref'):
                _rel['created_by_ref'] = _identity_id

    # Pass 5: indicator polish.
    #  (a) Mirror kill_chain_phases from related attack-patterns onto any
    #      indicator that lacks them, through an indicator -> indicates ->
    #      attack-pattern edge only, and never one stamped 'DOA inference'
    #      alone. DOA links every indicator to every attack-pattern, so such
    #      an edge says nothing about the indicator's phase: a live run gave
    #      the exploit.sh hash indicator 'command-and-control' from T1571 that
    #      way. An edge with no x_doa_provenance at all still counts.
    #  (b) Disambiguate indicator names that exactly match a vulnerability
    #      name OR that contain the CVE id of a vulnerability present in
    #      the same bundle (e.g. indicator "Apache 2.4.50 Path Traversal
    #      RCE (CVE-2021-42013)" + vulnerability "CVE-2021-42013").  We
    #      prefix the indicator name with "Sigma: " when its pattern_type
    #      is "sigma", or "Detection: " otherwise — purely a label change
    #      so downstream consumers can distinguish the detection rule from
    #      the vulnerability SDO.
    _vuln_names_lower: Set[str] = set()
    _vuln_cve_ids: Set[str] = set()
    for _o in rewritten:
        if _o.get('type') != 'vulnerability':
            continue
        _nm = _o.get('name')
        if isinstance(_nm, str) and _nm.strip():
            _vuln_names_lower.add(_nm.strip().lower())
            _cve_match = re.search(r'CVE-\d{4}-\d{4,7}', _nm, re.IGNORECASE)
            if _cve_match:
                _vuln_cve_ids.add(_cve_match.group(0).upper())
        for _xr in (_o.get('external_references') or []):
            if isinstance(_xr, dict):
                _ext = str(_xr.get('external_id') or '').strip().upper()
                if re.fullmatch(r'CVE-\d{4}-\d{4,7}', _ext):
                    _vuln_cve_ids.add(_ext)
    _ap_by_id: Dict[str, Dict[str, Any]] = {
        _o['id']: _o for _o in rewritten
        if _o.get('type') == 'attack-pattern' and _o.get('id')
    }
    for _ind in rewritten:
        if _ind.get('type') != 'indicator':
            continue
        # (a) Inherit kill_chain_phases from a related AP if missing.
        if not _ind.get('kill_chain_phases'):
            _ind_id = _ind.get('id')
            _related_ap_ids: List[str] = []
            for _r in kept_rels:
                if _r.get('relationship_type') != 'indicates':
                    continue
                _r_prov = _r.get('x_doa_provenance')
                if isinstance(_r_prov, str):
                    _r_prov = [_r_prov]
                if isinstance(_r_prov, list) and {
                    str(p).strip() for p in _r_prov if p
                } == {_DOA_INFERENCE_PROVENANCE}:
                    continue
                if _r.get('source_ref') == _ind_id and _r.get('target_ref') in _ap_by_id:
                    _related_ap_ids.append(_r['target_ref'])
            for _ap_id in _related_ap_ids:
                _ap_obj = _ap_by_id.get(_ap_id) or {}
                _phases = _ap_obj.get('kill_chain_phases')
                if isinstance(_phases, list) and _phases:
                    _ind['kill_chain_phases'] = copy.deepcopy(_phases)
                    break
        # (b) Rename indicator if it collides with a vulnerability name
        #     or carries a CVE id that names a vulnerability in the bundle.
        _ind_name = _ind.get('name')
        if isinstance(_ind_name, str):
            _ind_name_lc = _ind_name.strip().lower()
            _collision = _ind_name_lc in _vuln_names_lower
            if not _collision and _vuln_cve_ids:
                _cve_in_name = re.search(r'CVE-\d{4}-\d{4,7}', _ind_name, re.IGNORECASE)
                if _cve_in_name and _cve_in_name.group(0).upper() in _vuln_cve_ids:
                    _collision = True
            if _collision:
                _prefix = 'Sigma: ' if str(_ind.get('pattern_type') or '').lower() == 'sigma' else 'Detection: '
                if not _ind_name.startswith(_prefix):
                    _ind['name'] = f"{_prefix}{_ind_name}"

    # Pass 6: drop generic technique-level CoAs that are superseded by a
    # CVE-specific CoA.  Rule: if at least one CoA `mitigates` a vulnerability
    # AND another CoA `mitigates` only the related attack-pattern with
    # provenance = ["OpenCTI MITRE Mitigation"] (i.e. catalog M-id with no
    # CVE-specific guidance), drop the AP-only generic CoA.  This keeps the
    # RM bundle lean by preferring "Upgrade Apache to 2.4.51" over the
    # generic "Disable or Remove Feature or Program" (M1042) when both
    # are present for the same AP→vulnerability chain.
    _coa_mitigates_vuln_aps: Set[str] = set()  # APs whose vulns have a CVE-specific CoA
    _vuln_to_aps: Dict[str, Set[str]] = {}
    for _r in kept_rels:
        if _r.get('relationship_type') == 'targets' \
                and id_to_type.get(_r.get('source_ref', '')) == 'attack-pattern' \
                and id_to_type.get(_r.get('target_ref', '')) == 'vulnerability':
            _vuln_to_aps.setdefault(_r['target_ref'], set()).add(_r['source_ref'])
    for _r in kept_rels:
        if _r.get('relationship_type') == 'mitigates' \
                and id_to_type.get(_r.get('source_ref', '')) == 'course-of-action' \
                and id_to_type.get(_r.get('target_ref', '')) == 'vulnerability':
            for _ap_id in _vuln_to_aps.get(_r['target_ref'], set()):
                _coa_mitigates_vuln_aps.add(_ap_id)
    if _coa_mitigates_vuln_aps:
        # Find AP-only generic CoAs that are candidates for drop.
        _drop_coa_ids: Set[str] = set()
        # An edge Pass 2a moved onto a surviving CoA is dropped on its own
        # here, never the survivor: before Pass 2a it belonged to a same-name
        # duplicate, and dropping the survivor for it would also lose the
        # mitigations the survivor asserts itself.
        _drop_repointed_ids: Set[str] = set()
        for _r in kept_rels:
            if _r.get('relationship_type') != 'mitigates':
                continue
            if id_to_type.get(_r.get('source_ref', '')) != 'course-of-action':
                continue
            if id_to_type.get(_r.get('target_ref', '')) != 'attack-pattern':
                continue
            if _r['target_ref'] not in _coa_mitigates_vuln_aps:
                continue
            _coa_id = _r['source_ref']
            _coa_obj = next((_o for _o in rewritten if _o.get('id') == _coa_id), None)
            if not _coa_obj:
                continue
            _prov_list = _coa_obj.get('x_doa_provenance') or []
            _prov_set = {str(p).strip() for p in _prov_list if p}
            # Generic = sole provenance is the MITRE catalog mitigation tag.
            if _prov_set == {'OpenCTI MITRE Mitigation'}:
                if _r.get('id') in _repointed_rel_ids:
                    _drop_repointed_ids.add(_r['id'])
                else:
                    _drop_coa_ids.add(_coa_id)
        if _drop_repointed_ids:
            kept_rels = [_r for _r in kept_rels if _r.get('id') not in _drop_repointed_ids]
            for _o in rewritten:
                if _o.get('type') == 'report' and isinstance(_o.get('object_refs'), list):
                    _o['object_refs'] = [
                        _ref for _ref in _o['object_refs'] if _ref not in _drop_repointed_ids
                    ]
        if _drop_coa_ids:
            rewritten = [_o for _o in rewritten if _o.get('id') not in _drop_coa_ids]
            kept_rels = [
                _r for _r in kept_rels
                if _r.get('source_ref') not in _drop_coa_ids
                and _r.get('target_ref') not in _drop_coa_ids
            ]
            kept_ids = {o['id'] for o in rewritten if o.get('id')}
            # Re-rewrite report.object_refs after pruning.
            for _o in rewritten:
                if _o.get('type') == 'report' and isinstance(_o.get('object_refs'), list):
                    _o['object_refs'] = [
                        _ref for _ref in _o['object_refs']
                        if _ref in kept_ids or _ref in {r['id'] for r in kept_rels if r.get('id')}
                    ]

    # Pass 7 — Field normalisation + relationship completeness (analyst gaps).
    #
    # (a) Promote scalar legacy x_doa_cwe / x_doa_cpe fields on vulnerability
    #     SDOs to the canonical array form x_doa_cwe_ids / x_doa_cpes.  This
    #     keeps the wire format consistent across UCs: NVD-enriched vulns
    #     emit arrays natively; VAT-asserted vulns that only ship a scalar
    #     CWE / CPE get promoted in-place.  No new data is invented \u2014 only
    #     the existing values are re-shaped.
    # (b) Synthesise course-of-action -> mitigates -> vulnerability SROs to
    #     close the remediation chain when:
    #         CoA -mitigates-> AP  AND  AP -targets-> vulnerability
    #     ...are both present but the direct CoA->vuln edge is missing.
    #     UC2-SC1 had this gap when the CVE wasn't curated in OpenCTI but the
    #     technique-level CoA still applied to the underlying CVE.
    # (c) Synthesise indicator -based-on-> observed-data when both SDOs are
    #     in the bundle but the explicit evidence edge is missing.  Restores
    #     the analyst-flagged UC3-SC1 gap (GNN bundle drops this rel).
    # (d) Rename generic OpenCTI mitigation CoAs to technique-named CoAs
    #     when the catalog name is opaque (e.g. M1036 -> "Account Use
    #     Policies" becomes "Enforce MFA and Account Lockout (T1110)") so
    #     ReM can see the required action without resolving the catalog.
    try:
        _by_id: Dict[str, Dict[str, Any]] = {
            _o['id']: _o for _o in rewritten if isinstance(_o, dict) and _o.get('id')
        }

        # (a) Promote scalar CWE / CPE to array form.
        for _o in rewritten:
            if not isinstance(_o, dict) or _o.get('type') != 'vulnerability':
                continue
            _cwe_scalar = _o.pop('x_doa_cwe', None)
            if _cwe_scalar and not _o.get('x_doa_cwe_ids'):
                _cwe_str = str(_cwe_scalar).strip().upper()
                if _cwe_str.startswith('CWE-'):
                    _o['x_doa_cwe_ids'] = [_cwe_str]
            _cpe_scalar = _o.pop('x_doa_cpe', None)
            if _cpe_scalar and not _o.get('x_doa_cpes'):
                _cpe_str = str(_cpe_scalar).strip()
                if _cpe_str.startswith('cpe:'):
                    # Best-effort parse of CPE 2.3 URI: cpe:2.3:a:vendor:product:version:...
                    _parts = _cpe_str.split(':')
                    _vendor = _parts[3] if len(_parts) > 3 else ''
                    _product = _parts[4] if len(_parts) > 4 else ''
                    _o['x_doa_cpes'] = [{
                        'vendor': _vendor,
                        'product': _product,
                        'uri': _cpe_str,
                    }]

        # (b) CoA -mitigates-> vulnerability synthesis.
        _coa_mits_ap: Dict[str, Set[str]] = {}   # coa_id -> {ap_id}
        _ap_targets_vuln: Dict[str, Set[str]] = {}  # ap_id -> {vuln_id}
        _existing_coa_vuln: Set[Tuple[str, str]] = set()  # (coa_id, vuln_id)
        for _r in kept_rels:
            if not isinstance(_r, dict):
                continue
            _rt = _r.get('relationship_type')
            _src = _r.get('source_ref')
            _tgt = _r.get('target_ref')
            if _rt == 'mitigates' and id_to_type.get(_src) == 'course-of-action':
                if id_to_type.get(_tgt) == 'attack-pattern':
                    _coa_mits_ap.setdefault(_src, set()).add(_tgt)
                elif id_to_type.get(_tgt) == 'vulnerability':
                    _existing_coa_vuln.add((_src, _tgt))
            elif _rt == 'targets' and id_to_type.get(_src) == 'attack-pattern' \
                    and id_to_type.get(_tgt) == 'vulnerability':
                _ap_targets_vuln.setdefault(_src, set()).add(_tgt)

        _synth_coa_vuln_count = 0
        _now = get_stix_formatted_time()
        _identity_for_synth = next(
            (str(_o['id']) for _o in rewritten
             if isinstance(_o, dict) and _o.get('type') == 'identity' and _o.get('id')),
            None,
        )
        for _coa_id, _ap_set in _coa_mits_ap.items():
            for _ap_id in _ap_set:
                for _vuln_id in _ap_targets_vuln.get(_ap_id, set()):
                    if (_coa_id, _vuln_id) in _existing_coa_vuln:
                        continue
                    _rel_seed = f"{_coa_id}|mitigates|{_vuln_id}"
                    _rel: Dict[str, Any] = {
                        'type': 'relationship',
                        'spec_version': '2.1',
                        'id': _generate_deterministic_uuid(
                            NAMESPACE_RELATIONSHIP, _rel_seed, 'relationship',
                        ),
                        'created': _now,
                        'modified': _now,
                        'relationship_type': 'mitigates',
                        'source_ref': _coa_id,
                        'target_ref': _vuln_id,
                        'description': (
                            'Course of action mitigates the underlying '
                            'vulnerability via its associated MITRE technique.'
                        ),
                        'x_doa_provenance': ['DOA RM projection (chain completion)'],
                    }
                    if _identity_for_synth:
                        _rel['created_by_ref'] = _identity_for_synth
                    kept_rels.append(_rel)
                    _existing_coa_vuln.add((_coa_id, _vuln_id))
                    _synth_coa_vuln_count += 1
        if _synth_coa_vuln_count:
            logger.info(
                "RM projection: synthesised %d CoA->mitigates->vulnerability SRO(s) "
                "to complete the remediation chain.",
                _synth_coa_vuln_count,
            )

        # (c) indicator -based-on-> observed-data synthesis.
        _indicator_ids_synth: List[str] = [
            _o['id'] for _o in rewritten
            if isinstance(_o, dict) and _o.get('type') == 'indicator' and _o.get('id')
        ]
        _observed_data_ids_synth: List[str] = [
            _o['id'] for _o in rewritten
            if isinstance(_o, dict) and _o.get('type') == 'observed-data' and _o.get('id')
        ]
        _existing_based_on: Set[Tuple[str, str]] = {
            (_r.get('source_ref', ''), _r.get('target_ref', ''))
            for _r in kept_rels
            if isinstance(_r, dict) and _r.get('relationship_type') == 'based-on'
        }
        _synth_based_on_count = 0
        if _indicator_ids_synth and _observed_data_ids_synth:
            _primary_obs = _observed_data_ids_synth[0]
            for _ind_id in _indicator_ids_synth:
                if (_ind_id, _primary_obs) in _existing_based_on:
                    continue
                # Only synthesise if no based-on rel originating from this
                # indicator already exists (avoid fanning out to every OD).
                if any(_r.get('relationship_type') == 'based-on'
                       and _r.get('source_ref') == _ind_id
                       for _r in kept_rels):
                    continue
                _rel_seed = f"{_ind_id}|based-on|{_primary_obs}"
                _rel = {
                    'type': 'relationship',
                    'spec_version': '2.1',
                    'id': _generate_deterministic_uuid(
                        NAMESPACE_RELATIONSHIP, _rel_seed, 'relationship',
                    ),
                    'created': _now,
                    'modified': _now,
                    'relationship_type': 'based-on',
                    'source_ref': _ind_id,
                    'target_ref': _primary_obs,
                    'description': (
                        'Detection rule based on the observed SIEM evidence '
                        'captured in this bundle.'
                    ),
                    'x_doa_provenance': ['DOA RM projection (chain completion)'],
                }
                if _identity_for_synth:
                    _rel['created_by_ref'] = _identity_for_synth
                kept_rels.append(_rel)
                _existing_based_on.add((_ind_id, _primary_obs))
                _synth_based_on_count += 1
        if _synth_based_on_count:
            logger.info(
                "RM projection: synthesised %d indicator->based-on->observed-data "
                "SRO(s) to complete the evidence chain.",
                _synth_based_on_count,
            )

        # (d) Rename generic OpenCTI mitigation CoAs to technique-named form.
        # Map: T-id -> human-readable action.  Only applied when the CoA's
        # current name is the opaque MITRE catalog title (e.g. "Account Use
        # Policies").  ReM can then read the required action directly.
        _COA_TECHNIQUE_RENAMES = {
            'T1110': 'Enforce MFA and Account Lockout (T1110)',
            'T1110.001': 'Enforce MFA and Account Lockout (T1110.001)',
            'T1110.003': 'Enforce MFA and Account Lockout (T1110.003)',
            'T1110.004': 'Enforce MFA and Account Lockout (T1110.004)',
            'T1190': 'Patch Public-Facing Application and Deploy WAF (T1190)',
        }
        # Optional canonical descriptions paired with the rename — applied
        # only when the CoA's current description is empty / opaque.  Keeps
        # ReM's view of the action body consistent with the new name.
        _COA_TECHNIQUE_DESCRIPTIONS = {
            'T1110': (
                "Enforce multi-factor authentication and account lockout policies for "
                "all interactive logins to mitigate password brute-force attacks "
                "(MITRE ATT&CK T1110). Apply rate-limiting at the auth endpoint, "
                "monitor failed-login telemetry, and rotate credentials suspected of "
                "being compromised."
            ),
        }
        # Build coa_id -> set of technique IDs from kept mitigates->AP rels.
        _coa_to_techniques: Dict[str, Set[str]] = {}
        for _r in kept_rels:
            if not isinstance(_r, dict):
                continue
            if _r.get('relationship_type') != 'mitigates':
                continue
            _src = _r.get('source_ref')
            _tgt = _r.get('target_ref')
            if id_to_type.get(_src) != 'course-of-action' or id_to_type.get(_tgt) != 'attack-pattern':
                continue
            _ap_obj = _by_id.get(_tgt)
            if not isinstance(_ap_obj, dict):
                continue
            for _ref in (_ap_obj.get('external_references') or []):
                if not isinstance(_ref, dict):
                    continue
                if str(_ref.get('source_name') or '').lower() == 'mitre-attack':
                    _eid = str(_ref.get('external_id') or '').strip().upper()
                    if _eid.startswith('T'):
                        _coa_to_techniques.setdefault(_src, set()).add(_eid)
        _renamed_count = 0
        for _coa_id, _t_ids in _coa_to_techniques.items():
            _coa_obj = _by_id.get(_coa_id)
            if not isinstance(_coa_obj, dict):
                continue
            _cur_name = str(_coa_obj.get('name') or '').strip()
            if not _cur_name:
                continue
            # Skip if the name already references a CVE — those are
            # CVE-specific CoAs we should not rewrite.
            if re.search(r'CVE-\d{4}-\d{4,7}', _cur_name, re.IGNORECASE):
                continue
            # Detect T-ids embedded in the name.  If they all match a
            # technique the CoA actually mitigates, the name is already
            # semantically aligned and we keep it.  If the embedded T-id
            # does NOT match any mitigated AP (e.g. a leaked T1190 name on
            # a CoA that mitigates T1110 brute-force), fall through to the
            # rename loop so the canonical name for the *actual* mitigated
            # technique is applied.
            _name_t_ids = set(
                m.upper() for m in re.findall(r'\bT\d{4}(?:\.\d{3})?\b', _cur_name)
            )
            if _name_t_ids and _name_t_ids.issubset(_t_ids):
                continue

            if DOA_COA_RENAME_STRICT:
                # Guard 1: only rename a CoA that mitigates exactly ONE technique.
                # `_t_ids` is a set, so the loop below picks an arbitrary member.
                # When a CoA mitigates several techniques no single technique name
                # is correct, and after the RM projection collapses CoAs the set is
                # routinely large: a live run renamed a CoA attached to 9
                # techniques, choosing effectively at random.
                if len(_t_ids) != 1:
                    logger.debug(
                        "CoA %s mitigates %d techniques; not renaming (no single "
                        "technique name would be correct)", _coa_id, len(_t_ids),
                    )
                    continue
                # Guard 2: never rewrite authored MITRE mitigation content. A CoA
                # carrying an M-code already has a correct, curated name matching
                # its body. Renaming it to a technique name leaves the two
                # describing different remediations, which is how a live run
                # shipped "Patch Public-Facing Application and Deploy WAF (T1190)"
                # over an M1049 Antivirus/Antimalware body. That is worse than no
                # rename: it looks right and sends the wrong team.
                _m_codes = [
                    str((_ref or {}).get('external_id') or '').strip().upper()
                    for _ref in (_coa_obj.get('external_references') or [])
                    if isinstance(_ref, dict)
                ]
                if any(re.fullmatch(r'M\d{4}', _m) for _m in _m_codes):
                    logger.debug(
                        "CoA %s carries an authored MITRE mitigation id (%s); "
                        "keeping its curated name", _coa_id,
                        ', '.join(_m for _m in _m_codes if _m),
                    )
                    continue

            # Sorted for determinism: the set's iteration order is otherwise
            # arbitrary between runs.
            for _t in sorted(_t_ids):
                _new_name = _COA_TECHNIQUE_RENAMES.get(_t)
                if not _new_name:
                    continue
                if _coa_obj.get('name') == _new_name:
                    continue
                _coa_obj['name'] = _new_name
                # Replace opaque / mismatched descriptions when we have a
                # canonical body for this technique.
                _new_desc = _COA_TECHNIQUE_DESCRIPTIONS.get(_t)
                if _new_desc:
                    _cur_desc = str(_coa_obj.get('description') or '').strip().lower()
                    if (
                        not _cur_desc
                        or 'no mitigation' in _cur_desc
                        or 'did not return any actions' in _cur_desc
                        # Stale body referencing a T-id we just removed from
                        # the name (e.g. an inherited "T1190 / WAF" body on
                        # what is in reality a T1110 brute-force CoA).
                        or any(_other.lower() in _cur_desc
                               for _other in (_name_t_ids - _t_ids))
                    ):
                        _coa_obj['description'] = _new_desc
                # Mark the rewrite for traceability.
                _prov = list(_coa_obj.get('x_doa_provenance') or [])
                if 'doa-coa-technique-rename' not in _prov:
                    _prov.append('doa-coa-technique-rename')
                _coa_obj['x_doa_provenance'] = _prov
                _coa_obj.setdefault('x_doa_coa_rewrite', {})
                if isinstance(_coa_obj['x_doa_coa_rewrite'], dict):
                    _coa_obj['x_doa_coa_rewrite'].setdefault(
                        'technique_rename',
                        {'from': _cur_name, 'to': _new_name, 'technique': _t},
                    )
                _renamed_count += 1
                break
        if _renamed_count:
            logger.info(
                "RM projection: renamed %d generic OpenCTI mitigation CoA(s) "
                "to technique-named form.",
                _renamed_count,
            )

        # Re-add synthesised rel ids to report.object_refs so the report
        # remains self-consistent (Pass 3 ran before our synthesis).
        if _synth_coa_vuln_count or _synth_based_on_count:
            _new_rel_ids = {
                _r['id'] for _r in kept_rels
                if isinstance(_r, dict) and _r.get('id')
                and _r.get('x_doa_provenance') == ['DOA RM projection (chain completion)']
            }
            for _o in rewritten:
                if _o.get('type') != 'report' or not isinstance(_o.get('object_refs'), list):
                    continue
                _existing = set(_o['object_refs'])
                for _rid in sorted(_new_rel_ids):
                    if _rid not in _existing:
                        _o['object_refs'].append(_rid)
    except Exception as _pass7_exc:  # noqa: BLE001
        logger.debug("RM Pass 7 (chain completion) skipped: %s", _pass7_exc)

    projected = {
        'type': 'bundle',
        'id': bundle.get('id') or _build_deterministic_bundle_id(rewritten + kept_rels),
        'objects': rewritten + kept_rels,
    }

    # Report what the projection removed. The build log closes with the FULL
    # bundle's object count while a much smaller payload goes on the wire (a live
    # run logged "212 objects" and published 75), so without this the difference
    # is invisible and the two numbers look like a contradiction.
    try:
        _before = [o for o in (bundle.get('objects') or []) if isinstance(o, dict)]
        _after = projected['objects']
        if len(_before) != len(_after):
            def _census(objs: List[Dict[str, Any]]) -> Dict[str, int]:
                out: Dict[str, int] = {}
                for _o in objs:
                    _t = str(_o.get('type') or '?')
                    out[_t] = out.get(_t, 0) + 1
                return out

            _b_counts = _census(_before)
            _a_counts = _census(_after)
            _dropped = {
                t: n - _a_counts.get(t, 0)
                for t, n in _b_counts.items()
                if n - _a_counts.get(t, 0) > 0
            }
            logger.info(
                "RM projection: %d -> %d object(s); dropped %s",
                len(_before), len(_after),
                ", ".join(f"{t}={n}" for t, n in sorted(_dropped.items(), key=lambda kv: -kv[1]))
                or "none",
            )
    except Exception as _proj_log_exc:  # noqa: BLE001 — reporting must never break the projection
        logger.debug("RM projection summary unavailable: %s", _proj_log_exc)

    return projected


def report_as_opencti_holds_it(bundle: Dict[str, Any], opencti_bundle: Any) -> Dict[str, Any]:
    """*bundle* with its report under the id and published time OpenCTI keeps for it.

    OpenCTI names a report by its name and first published time, so DOA's report
    lives there under another id, with the pre-GNN copy's published time. The GNN
    reply comes through OpenCTI's playbook and carries the report that way, and
    *opencti_bundle* is that reply. The RM matches its own course-of-action to the
    report it was given: given OpenCTI's id when its own import came back from
    OpenCTI, it did not see its first pass and ran the WAF playbook again
    (2026-10-16, every UC3-SC1 run). Unchanged when the reply holds no single
    report of the same name.
    """
    if not isinstance(bundle, dict) or not isinstance(opencti_bundle, dict):
        return bundle
    ours = [o for o in bundle.get('objects') or [] if isinstance(o, dict) and o.get('type') == 'report']
    held = [o for o in opencti_bundle.get('objects') or [] if isinstance(o, dict) and o.get('type') == 'report']
    if len(ours) != 1 or len(held) != 1:
        return bundle
    old_id, new_id, published = ours[0].get('id'), str(held[0].get('id') or ''), held[0].get('published')
    name = str(ours[0].get('name') or '').strip().lower()
    if (not new_id.startswith('report--') or not published
            or not name or name != str(held[0].get('name') or '').strip().lower()
            or (old_id == new_id and ours[0].get('published') == published)):
        return bundle

    def _swap(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: _swap(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_swap(v) for v in node]
        return new_id if node == old_id else node

    out = _swap(bundle)
    for obj in out.get('objects') or []:
        if isinstance(obj, dict) and obj.get('type') == 'report':
            obj['published'] = published
    logger.info("RM message: report sent as OpenCTI holds it: %s -> %s, published %s -> %s",
                old_id, new_id, ours[0].get('published'), published)
    return out


def project_bundle_for_fa(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Return the projection for the Forensic Analysis queue and on-disk
    bundles.

    The FA bundle is the lean RM projection PLUS adversary SDOs (malware,
    intrusion-set, threat-actor) and their ``uses`` SROs that link to a
    surviving attack-pattern.  Adversaries are sourced only from REAL
    evidence in the original bundle — no synthetic objects are admitted.

    This means ``doa_fa`` and disk-saved bundles get the full picture
    (clean graph + attack attribution + malware family) while ``doa_rm``
    receives the strict remediation-only projection.
    """
    if not isinstance(bundle, dict) or bundle.get('type') != 'bundle':
        return bundle if isinstance(bundle, dict) else {}
    bundle = _without_carried_input(bundle)

    # 1. Start from the lean RM projection (handles dedup, CBR backfill,
    #    CoA renames, AP filtering, chain completion, etc.).
    projected = project_bundle_for_rm(bundle, drop_gnn_only_vulns=False)  # FA keeps the GNN's CVEs
    projected_objs: List[Dict[str, Any]] = list(projected.get('objects') or [])

    # 2. Collect adversary SDOs from the original bundle.  Apply the same
    #    real-evidence gate that project_bundle_for_rm uses (provenance must
    #    intersect the real-evidence set).
    _ADVERSARY_TYPES = {'malware', 'intrusion-set', 'threat-actor'}
    _REAL_PROV = {
        'OpenCTI evidence', 'CVE-linked', 'VAT/OpenCTI source',
        'Alert context', 'SIEM evidence',
        # Real correlation-engine output (e.g. GNN-attributed threat-actors).
        'GNN source',
        'OpenCTI MITRE Mitigation', 'OpenCTI Vulnerability Mitigation',
        'OpenCTI', 'MITRE CWE Catalog',
    }
    src_objects: List[Dict[str, Any]] = list(bundle.get('objects') or [])
    surviving_ap_ids: Set[str] = {
        o.get('id') for o in projected_objs
        if isinstance(o, dict) and o.get('type') == 'attack-pattern' and o.get('id')
    }
    surviving_vuln_ids: Set[str] = {
        o.get('id') for o in projected_objs
        if isinstance(o, dict) and o.get('type') == 'vulnerability' and o.get('id')
    }
    # Find adversary SDOs referenced by at least one `uses` SRO pointing at
    # a surviving attack-pattern OR `targets` pointing at a surviving vuln.
    candidate_adv_ids: Set[str] = set()
    candidate_rels: List[Dict[str, Any]] = []
    for obj in src_objects:
        if not isinstance(obj, dict) or obj.get('type') != 'relationship':
            continue
        rtype = obj.get('relationship_type')
        sref = obj.get('source_ref') or ''
        tref = obj.get('target_ref') or ''
        src_type = sref.split('--', 1)[0]
        if rtype == 'uses' and src_type in _ADVERSARY_TYPES and tref in surviving_ap_ids:
            candidate_adv_ids.add(sref)
            candidate_rels.append(obj)
        elif rtype == 'targets' and src_type in _ADVERSARY_TYPES and tref in surviving_vuln_ids:
            candidate_adv_ids.add(sref)
            candidate_rels.append(obj)

    # Filter adversary SDOs by real-evidence provenance and dedupe by name.
    _identity_id: Optional[str] = None
    for o in projected_objs:
        if isinstance(o, dict) and o.get('type') == 'identity' and o.get('id'):
            _identity_id = str(o['id'])
            break

    seen_adv_names: Set[Tuple[str, str]] = set()
    new_adversaries: List[Dict[str, Any]] = []
    accepted_adv_ids: Set[str] = set()
    for obj in src_objects:
        if not isinstance(obj, dict):
            continue
        if obj.get('type') not in _ADVERSARY_TYPES:
            continue
        if obj.get('id') not in candidate_adv_ids:
            continue
        prov_raw = obj.get('x_doa_provenance')
        if isinstance(prov_raw, list) and prov_raw:
            prov_set = {str(p).strip() for p in prov_raw if p}
            if not (prov_set & _REAL_PROV):
                continue
        nm = obj.get('name')
        if nm:
            key = (obj.get('type', ''), str(nm).strip().lower())
            if key in seen_adv_names:
                continue
            seen_adv_names.add(key)
        adv = copy.deepcopy(obj)
        if _identity_id and not adv.get('created_by_ref'):
            adv['created_by_ref'] = _identity_id
        new_adversaries.append(adv)
        if adv.get('id'):
            accepted_adv_ids.add(adv['id'])

    # Keep only `uses` / `targets` SROs whose adversary endpoint survived.
    new_adv_rels: List[Dict[str, Any]] = []
    seen_rel_keys: Set[Tuple[str, str, str]] = set()
    for rel in candidate_rels:
        if rel.get('source_ref') not in accepted_adv_ids:
            continue
        key = (rel.get('relationship_type', ''), rel.get('source_ref', ''), rel.get('target_ref', ''))
        if key in seen_rel_keys:
            continue
        seen_rel_keys.add(key)
        r = copy.deepcopy(rel)
        if _identity_id and not r.get('created_by_ref'):
            r['created_by_ref'] = _identity_id
        new_adv_rels.append(r)

    if not new_adversaries:
        return projected

    # 3. Merge adversaries + their SROs into the projection.  Update
    #    report.object_refs to keep the bundle self-consistent.
    merged_objs = list(projected_objs) + new_adversaries + new_adv_rels
    new_ids = {o.get('id') for o in new_adversaries + new_adv_rels if isinstance(o, dict) and o.get('id')}
    for obj in merged_objs:
        if not isinstance(obj, dict):
            continue
        if obj.get('type') == 'report' and isinstance(obj.get('object_refs'), list):
            existing = set(obj['object_refs'])
            for nid in sorted(new_ids):
                if nid and nid not in existing:
                    obj['object_refs'].append(nid)
            break

    fa_bundle = {
        'type': 'bundle',
        'id': projected.get('id'),
        'objects': merged_objs,
    }
    return fa_bundle


def _make_relationship(source_ref: str, target_ref: str, relationship_type: str, seed: str, timestamp: str, description: Optional[str] = None, created_by_ref: Optional[str] = None) -> Dict[str, Any]:
    relationship_id = _generate_deterministic_uuid(NAMESPACE_RELATIONSHIP, seed, 'relationship')
    relationship = {
        'type': 'relationship',
        'spec_version': '2.1',
        'id': relationship_id,
        'created': timestamp,
        'modified': timestamp,
        'relationship_type': relationship_type,
        'source_ref': source_ref,
        'target_ref': target_ref,
    }
    if created_by_ref:
        relationship['created_by_ref'] = created_by_ref
    if description:
        relationship['description'] = description
    return relationship




# SIEM-index to TTP mapping used by _siem_recent_to_stix.
_NET_CONN_TTPS = ('T1046', 'T1071.001', 'T1571')   # network scanning / C2 patterns
_PROCESS_TTPS  = ('T1190',)                          # exploit public-facing app
_AUTH_TTPS     = ('T1078', 'T1110', 'T1133')         # valid accounts / brute force / ext remote services
# System/service accounts excluded from user-account SCO creation.
_SIEM_SYSTEM_USERS = frozenset({
    'root', 'nobody', 'daemon', 'bin', 'sys', 'sync', 'games', 'man', 'lp', 'mail',
    'news', 'uucp', 'proxy', 'www-data', 'backup', 'list', 'irc', 'gnats',
    'systemd-network', 'systemd-resolve', 'messagebus', 'syslog', 'sshd', 'ntp',
    '_apt', '-', '_', '', 'unknown', 'n/a', 'null',
})


# Surface interactive keystroke evidence (it6_k8s_keystrokes _raw/tty) as an
# observed-data with a capped sample. SENSITIVE (may contain typed secrets) — set
# DOA_SIEM_KEYSTROKES_EVIDENCE=false to disable; sample length is bounded.
DOA_SIEM_KEYSTROKES_EVIDENCE = os.getenv("DOA_SIEM_KEYSTROKES_EVIDENCE", "true").strip().lower() in {"1", "true", "yes", "on"}
DOA_SIEM_KEYSTROKES_MAXLEN = _int_env("DOA_SIEM_KEYSTROKES_MAXLEN", 500)


def _siem_k8s_context(row: Dict[str, Any]) -> Dict[str, str]:
    """Extract real k8s attribution (pod / namespace / node / container) from a
    SCAR it6_k8s_* row as x_doa_k8s_* props. Empty dict when none present."""
    out: Dict[str, str] = {}
    _map = (
        ('x_doa_k8s_pod', ('k8s_pod_name', 'pod_name')),
        ('x_doa_k8s_namespace', ('k8s_namespace', 'namespace')),
        ('x_doa_k8s_pod_ip', ('k8s_pod_ip', 'pod_ip')),
        ('x_doa_k8s_node', ('k8s_worker_node_host', 'worker_node_name', 'k8s_worker_node_ip', 'worker_node_ip')),
        ('x_doa_k8s_container', ('container_name',)),
        ('x_doa_k8s_service', ('k8s_service_name',)),
    )
    for dst, srcs in _map:
        for src in srcs:
            v = str(row.get(src) or '').strip()
            if v:
                out[dst] = v
                break
    return out


def _siem_text(value: Any, whole_numbers: bool = False) -> str:
    """A SIEM field as text. ``whole_numbers`` writes a float that holds a whole
    number as the integer: the SIEM returns numeric columns such as a uid as
    floats, and uid 1000 read "1000.0"."""
    if whole_numbers and isinstance(value, float) and value.is_integer():
        value = int(value)
    return str(value or '').strip()


def _siem_lineage_to_stix(
    lineage: Dict[str, Any],
    existing_objects: List[Any],
    alert: Dict[str, Any],
    created_by_ref: str,
    timestamp: str,
) -> List[Dict[str, Any]]:
    """The SIEM lineage of the alert's process (siem.process_lineage_for_alert)
    as STIX: the child processes that requested a URL, those URLs, the address
    the target saw the requests come from, the target pod's address and node, the
    pod's program starts while the requests were seen, the remote end of the
    session the process ran in, and one observed-data referencing them.

    The observed-data carries x_doa_attacker_ip and x_doa_asset_ip, which
    _build_attacker_asset_infrastructure reads first, and x_doa_attacker_host_ip
    and x_doa_attacker_origin_ip, which it keeps out of the asset. Every value
    comes from the lineage rows; the alert's own address is the attack host.
    """
    existing = [o for o in existing_objects if isinstance(o, dict)]
    objects: List[Dict[str, Any]] = []
    refs: List[str] = []

    def _whole(value: Any) -> Optional[int]:
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return None

    def _ref(sco_id: str) -> str:
        if sco_id not in refs:
            refs.append(sco_id)
        return sco_id

    def _ip(value: Any, role: str = '') -> str:
        value = str(value or '').strip()
        if not value:
            return ''
        sco_id = _find_top_level_ip_id(existing + objects, value)
        if not sco_id:
            kind = 'ipv6-addr' if ':' in value else 'ipv4-addr'
            sco_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, value, kind)
            objects.append({'type': kind, 'spec_version': '2.1', 'id': sco_id, 'value': value})
        if role:
            for o in existing + objects:
                if o.get('id') == sco_id:
                    o['x_doa_ip_role'] = role
        return _ref(sco_id)

    host = str(lineage.get('host') or '')
    pid = _whole((lineage.get('process') or {}).get('pid'))
    parent_id = next((o['id'] for o in existing if o.get('type') == 'process' and o.get('id')
                      and _whole(o.get('pid')) == pid), None)

    def _process(row: Dict[str, Any], context: Dict[str, str]) -> str:
        cmd = str(row.get('cmdline') or '').strip()
        binary = str(row.get('binary_name') or '').strip()
        proc: Dict[str, Any] = {
            'type': 'process', 'spec_version': '2.1',
            'id': _generate_deterministic_uuid(
                NAMESPACE_OBSERVABLE, f"siem:lineage:{host}:{row.get('pid')}:{row.get('_time')}", 'process'),
            'command_line': cmd or binary,
        }
        if _whole(row.get('pid')) is not None:
            proc['pid'] = _whole(row.get('pid'))
        if binary:
            proc['x_doa_process_name'] = binary
        user = _siem_text(row.get('username') or row.get('user'), whole_numbers=True)
        if user:
            proc['x_doa_user'] = user
        proc.update(context)
        objects.append(proc)
        return _ref(proc['id'])

    times: List[datetime] = []

    def _seen(value: Any) -> None:
        stamp = _normalize_stix_time_value(value, '')
        if stamp:
            times.append(datetime.fromisoformat(stamp.replace('Z', '+00:00')))

    # The children that name a target (the evidence for each URL); the others,
    # such as reading the target list, stay in the run record's lineage only.
    requesters = {t.get('pid') for t in lineage.get('targets') or []}
    for child in lineage.get('children') or []:
        _seen(child.get('_time'))
        if _whole(child.get('pid')) not in requesters:
            continue
        _process(child, {})
        if parent_id:
            objects[-1]['parent_ref'] = parent_id
        else:
            objects[-1]['x_doa_ppid'] = _whole(child.get('ppid'))
    for target in lineage.get('targets') or []:
        url_id = next((o['id'] for o in existing + objects
                       if o.get('type') == 'url' and o.get('value') == target.get('url')), None)
        if not url_id:
            url_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, str(target.get('url')), 'url')
            objects.append({'type': 'url', 'spec_version': '2.1', 'id': url_id, 'value': target.get('url')})
        _ref(url_id)

    requests_seen = lineage.get('requests') or []
    for seen in requests_seen:
        _ip(seen.get('src_ip'))
        _seen(seen.get('time'))
    pods = lineage.get('pods') or []
    pod = pods[0] if pods else {}
    def _is_ip(value: Any) -> bool:
        try:
            ipaddress.ip_address(str(value))
            return True
        except ValueError:
            return False

    target_ip = str(pod.get('pod_ip') or next(
        (t['host'] for t in lineage.get('targets') or [] if _is_ip(t.get('host'))), ''))
    for each in pods:
        _ip(each.get('pod_ip'))
        if each.get('worker_node_ip'):
            _ip(each.get('worker_node_ip'))
        for started in each.get('starts') or []:
            _process(started, _siem_k8s_context(each))
            _seen(started.get('_time'))
    if target_ip and not pods:
        _ip(target_ip)
    origin = lineage.get('origin') or {}
    if origin.get('ip'):
        _ip(origin['ip'], 'attacker-origin')
    attack_host = str(alert.get('ip') or '').strip() if isinstance(alert, dict) else ''
    if attack_host:
        _ip(attack_host, 'attacker-host')

    index = str(lineage.get('index') or '')
    first = min(times) if times else None
    last = max(times) if times else None
    observed: Dict[str, Any] = {
        'type': 'observed-data', 'spec_version': '2.1',
        'id': _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, f"siem:lineage:{host}:{pid}", 'observed-data'),
        'created_by_ref': created_by_ref, 'created': timestamp, 'modified': timestamp,
        'first_observed': _normalize_stix_time_value(first, timestamp),
        'last_observed': _normalize_stix_time_value(last, timestamp),
        'number_observed': max(1, len(lineage.get('children') or [])),
        'object_refs': refs,
        'x_doa_siem_source': f"process_lineage:{index}",
        'x_doa_siem': {'ioc_type': 'process', 'ioc_value': str(pid), 'query': list(lineage.get('queries') or []),
                       'meta': {'status': 200, 'source': f"process_lineage:{index}"}},
    }
    if requests_seen and requests_seen[0].get('src_ip'):
        observed['x_doa_attacker_ip'] = str(requests_seen[0]['src_ip'])
    elif DOA_LINEAGE_HOST_AS_ATTACKER and attack_host:
        observed['x_doa_attacker_ip'] = attack_host
        observed['x_doa_attacker_ip_basis'] = ('the host the alert process ran on; the SIEM recorded no request '
                                               'socket to the target')
    if origin.get('ip'):
        observed['x_doa_attacker_origin_ip'] = str(origin['ip'])
    if attack_host:
        observed['x_doa_attacker_host_ip'] = attack_host
    if target_ip:
        observed['x_doa_asset_ip'] = target_ip
    if pod.get('worker_node_ip'):
        observed['x_doa_asset_node_ip'] = str(pod['worker_node_ip'])
    if (pod.get('labels') or {}).get('app.kubernetes.io/name'):
        observed['x_doa_asset_pod_label'] = str(pod['labels']['app.kubernetes.io/name'])
    observed.update(_siem_k8s_context(pod))
    return objects + [observed]


def _siem_lineage_sentence(lineage: Dict[str, Any]) -> str:
    """One report sentence on the alert process's SIEM lineage, from its rows."""
    process = lineage.get('process') or {}
    pid = _siem_text(process.get('pid'), whole_numbers=True)
    parts = [f"SIEM lineage of process {pid} on {lineage.get('host')}"]
    urls = [str(t.get('url')) for t in lineage.get('targets') or [] if t.get('url')]
    if urls:
        parts.append(f"its child processes requested {', '.join(urls)}")
    sources = sorted({f"{r.get('src_ip')} (to port {_siem_text(r.get('dst_port'), whole_numbers=True)})"
                      for r in lineage.get('requests') or [] if r.get('src_ip')})
    if sources:
        parts.append(f"the target saw the requests come from {', '.join(sources)}")
    origin = lineage.get('origin') or {}
    if origin.get('ip'):
        user = next((s.get('user') for s in lineage.get('session') or [] if s.get('user')), '')
        parts.append(f"the process ran in a session{' of ' + str(user) if user else ''} from {origin['ip']} "
                     f"({origin.get('cmd') or origin.get('name')}, port {origin.get('local_port')})")
    for pod in lineage.get('pods') or []:
        text = (f"target pod {pod.get('pod_name')} ({pod.get('namespace')}, node {pod.get('worker_node_name')} "
                f"{pod.get('worker_node_ip')})")
        starts = [f"{s.get('cmdline')} as {_siem_text(s.get('username') or s.get('user'), whole_numbers=True)} "
                  f"at {s.get('_time')}" for s in pod.get('starts') or []]
        parts.append(text + (f" started {'; '.join(starts)}" if starts else ''))
    return '; '.join(parts) + '.'


def _siem_recent_to_stix(
    recent_events: Dict[str, Any],
    ap_id_map: Dict[str, str],
    created_by_ref: str,
    timestamp: str,
    max_net: int = 5,
    max_proc: int = 3,
    max_file: int = 3,
    max_auth: int = 5,
    alert_ip: str = '',
    final_build: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Convert real SIEM recent-event records into STIX SCOs + observed-data.

    Each record from ``recent_events['records']`` represents a real telemetry
    event fetched live from the Collector.  We convert:
      - ``_net_connections`` records → ``network-traffic`` SCO + ``observed-data``
      - ``_process`` records        → ``process`` SCO + ``observed-data``
      - ``_open_files`` records     → ``file`` SCO + ``observed-data``
      - ``it6_linux_auth`` / ``it6_sidewinder`` records → ``user-account`` SCO + ``observed-data``

    Each ``observed-data`` is linked via ``indicates`` SROs to relevant
    attack-patterns (``ap_id_map`` maps technique-id → STIX id).  The IP SCO
    is embedded in ``object_refs`` only — no explicit SRO to the IP.

    Limits (``max_net``, ``max_proc``, ``max_file``) prevent bundle bloat when
    the SIEM returns many records.

    ``final_build`` (final report only) writes a user id the SIEM returns as a
    whole-number float as the integer: uid 1000, not "1000.0".

    Returns ``(new_objects, new_relationships)`` — both lists may be empty if
    ``recent_events`` has no records.
    """
    records = (recent_events or {}).get('records') if isinstance(recent_events, dict) else None
    if not isinstance(records, list) or not records:
        return [], []

    TIME_FIELDS = ('_time', '@timestamp', 'timestamp', 'time', 'event_time', 'created_at')
    NOW = timestamp

    def _ts(row: Dict[str, Any]) -> str:
        for f in TIME_FIELDS:
            v = row.get(f)
            if v:
                try:
                    return str(v)
                except Exception:
                    pass
        return NOW

    new_objects: List[Dict[str, Any]] = []
    new_rels: List[Dict[str, Any]] = []
    net_count = proc_count = file_count = 0

    # Accumulators for consolidated observed-data (one per event type, not one per SCO)
    net_sco_ids: List[str] = []
    net_timestamps: List[str] = []
    proc_sco_ids: List[str] = []
    proc_timestamps: List[str] = []
    file_sco_ids: List[str] = []
    file_timestamps: List[str] = []
    # user-account accumulator: username → sco_id (deduplicated across records)
    user_account_map: Dict[str, str] = {}
    auth_timestamps: List[str] = []
    # keystroke evidence accumulator (real interactive-terminal capture)
    keystroke_samples: List[Dict[str, str]] = []
    max_keystrokes = 5

    for row in records:
        if not isinstance(row, dict):
            continue
        index = str(row.get('_index') or row.get('index') or '').lower()
        ts = _ts(row)

        # ---- network-traffic SCO ----
        is_net = (
            '_net' in index
            or 'net_conn' in index
            or row.get('laddr_ip') or row.get('raddr_ip')
            or row.get('src_ip') or row.get('dst_ip')
        )
        if is_net and net_count < max_net:
            src_ip = str(row.get('laddr_ip') or row.get('src_ip') or '')
            dst_ip = str(row.get('raddr_ip') or row.get('dst_ip') or '')
            dst_port_raw = row.get('raddr_port') or row.get('dst_port')
            src_port_raw = row.get('laddr_port') or row.get('src_port')
            protocol = str(row.get('protocol') or row.get('proto') or 'tcp').lower()
            if not src_ip and not dst_ip:
                continue

            # Suppress loopback↔loopback connections (both endpoints 127.0.0.1
            # collapse to the same ipv4-addr SCO so the network-traffic SDO
            # carries no evidentiary value) unless explicitly requested.
            keep_loopback = str(os.getenv('DOA_KEEP_LOOPBACK_NET', 'false')).strip().lower() in {'1', 'true', 'yes', 'on'}
            if not keep_loopback and src_ip and dst_ip and src_ip == dst_ip and src_ip in {'127.0.0.1', '::1'}:
                continue

            nt_seed = f"siem:net:{src_ip}:{dst_ip}:{src_port_raw}:{dst_port_raw}:{ts}"
            nt_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, nt_seed, 'network-traffic')
            nt_sco: Dict[str, Any] = {
                'type': 'network-traffic',
                'spec_version': '2.1',
                'id': nt_id,
                'protocols': [protocol],
            }
            if src_ip:
                src_sco_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, f"sco:ipv4-addr:{src_ip}", 'ipv4-addr')
                new_objects.append({'type': 'ipv4-addr', 'spec_version': '2.1', 'id': src_sco_id, 'value': src_ip})
                nt_sco['src_ref'] = src_sco_id
            if dst_ip:
                dst_sco_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, f"sco:ipv4-addr:{dst_ip}", 'ipv4-addr')
                new_objects.append({'type': 'ipv4-addr', 'spec_version': '2.1', 'id': dst_sco_id, 'value': dst_ip})
                nt_sco['dst_ref'] = dst_sco_id
            if dst_port_raw:
                try:
                    nt_sco['dst_port'] = int(dst_port_raw)
                except (ValueError, TypeError):
                    pass
            if src_port_raw:
                try:
                    nt_sco['src_port'] = int(src_port_raw)
                except (ValueError, TypeError):
                    pass
            # Real byte counters map to STIX-2.1 network-traffic
            # src_byte_count / dst_byte_count — a data-exfiltration signal.
            for _bc_key, _bc_field in (
                (('bytes_out', 'sent_bytes', 'src_bytes', 'tx_bytes'), 'src_byte_count'),
                (('bytes_in', 'recv_bytes', 'dst_bytes', 'rx_bytes'), 'dst_byte_count'),
            ):
                for _bc in _bc_key:
                    _bv = row.get(_bc)
                    if _bv is None or isinstance(_bv, bool):
                        continue
                    try:
                        _bi = int(_bv)
                    except (ValueError, TypeError):
                        continue
                    if _bi >= 0:
                        nt_sco[_bc_field] = _bi
                        break
            # Real timestamps from the SIEM record become STIX-2.1
            # network-traffic ``start`` (observation time).
            if ts and ts != NOW:
                nt_sco['start'] = ts
            # Connection status (LISTEN / ESTABLISHED / TIME_WAIT) and
            # owning PID are real osquery fields useful for triage.
            status_val = str(row.get('status') or '').strip()
            if status_val:
                nt_sco['x_doa_connection_status'] = status_val
            pid_val = row.get('pid')
            if pid_val:
                try:
                    nt_sco['x_doa_pid'] = int(pid_val)
                except (ValueError, TypeError):
                    pass
            new_objects.append(nt_sco)
            net_sco_ids.append(nt_id)
            net_timestamps.append(ts)
            net_count += 1

        # ---- sidewinder behavioural event → LINKED process + file SCOs ----
        # Each it6_sidewinder / it6_k8s_sidewinder row is a process (cmdline / cwd
        # / ppid / user) acting on a file (path / binary_name / size / hashes /
        # permissions). Emit BOTH SCOs from the one row and link them with a
        # related-to SRO so the file-access evidence keeps its acting process.
        is_sidewinder = 'sidewinder' in index and bool(
            row.get('path') or row.get('binary_name') or row.get('cmdline')
        )
        if is_sidewinder and (proc_count < max_proc or file_count < max_file):
            sw_user = _siem_text(row.get('user') or row.get('username'), final_build)
            sw_cmd = str(row.get('cmdline') or '').strip()
            sw_binary = str(row.get('binary_name') or '').strip()
            sw_path = str(row.get('path') or row.get('dest_path') or '').strip()
            sw_proc_id = None
            sw_file_id = None
            # Process SCO (the actor).
            if proc_count < max_proc and (sw_cmd or sw_binary):
                sw_proc_seed = f"siem:sw:proc:{sw_binary or sw_cmd}:{row.get('pid')}:{ts}"
                sw_proc_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, sw_proc_seed, 'process')
                sw_proc: Dict[str, Any] = {
                    'type': 'process', 'spec_version': '2.1', 'id': sw_proc_id,
                    'command_line': sw_cmd or sw_binary,
                }
                if sw_binary:
                    sw_proc['x_doa_process_name'] = sw_binary
                _swpid = row.get('pid')
                if _swpid is not None and not isinstance(_swpid, bool):
                    try:
                        sw_proc['pid'] = int(_swpid)
                    except (ValueError, TypeError):
                        pass
                _swcwd = str(row.get('cwd') or '').strip()
                if _swcwd:
                    sw_proc['cwd'] = _swcwd
                _swppid = row.get('ppid')
                if _swppid is not None and not isinstance(_swppid, bool):
                    try:
                        sw_proc['x_doa_ppid'] = int(_swppid)
                    except (ValueError, TypeError):
                        pass
                if sw_user:
                    sw_proc['x_doa_user'] = sw_user
                sw_proc.update(_siem_k8s_context(row))
                new_objects.append(sw_proc)
                proc_sco_ids.append(sw_proc_id)
                proc_timestamps.append(ts)
                proc_count += 1
            # File SCO (the accessed file) with real metadata.
            if file_count < max_file and sw_path:
                sw_file_seed = f"siem:sw:file:{sw_path}:{ts}"
                sw_file_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, sw_file_seed, 'file')
                sw_file: Dict[str, Any] = {'type': 'file', 'spec_version': '2.1', 'id': sw_file_id}
                _base = sw_path.replace('\\', '/').rstrip('/').split('/')[-1]
                if _base:
                    sw_file['name'] = _base
                sw_file['x_doa_path'] = sw_path
                # hashes: a {algo: digest} dict or a bare 64-char sha256 string.
                _h = row.get('hashes')
                _stix_hashes: Dict[str, str] = {}
                if isinstance(_h, dict):
                    for _hk, _hv in _h.items():
                        _hvs = str(_hv or '').strip()
                        _hkl = str(_hk).lower().replace('-', '').replace('_', '')
                        if _hkl in ('sha256',) and len(_hvs) == 64:
                            _stix_hashes['SHA-256'] = _hvs.lower()
                        elif _hkl == 'sha1' and len(_hvs) == 40:
                            _stix_hashes['SHA-1'] = _hvs.lower()
                        elif _hkl == 'md5' and len(_hvs) == 32:
                            _stix_hashes['MD5'] = _hvs.lower()
                elif isinstance(_h, str) and len(_h.strip()) == 64:
                    _stix_hashes['SHA-256'] = _h.strip().lower()
                if _stix_hashes:
                    sw_file['hashes'] = _stix_hashes
                _sz = row.get('size')
                if _sz is not None and not isinstance(_sz, bool):
                    try:
                        sw_file['size'] = int(_sz)
                    except (ValueError, TypeError):
                        pass
                for _rk, _xk in (('permissions', 'x_doa_permissions'), ('file_type', 'x_doa_file_type'), ('dest_path', 'x_doa_dest_path')):
                    _rv = str(row.get(_rk) or '').strip()
                    if _rv:
                        sw_file[_xk] = _rv
                sw_file.update(_siem_k8s_context(row))
                new_objects.append(sw_file)
                file_sco_ids.append(sw_file_id)
                file_timestamps.append(ts)
                file_count += 1
            # Link the actor process to the file it touched.
            if sw_proc_id and sw_file_id:
                _method = str(row.get('method') or '').strip()
                _link_desc = f"Process accessed file {sw_path}" + (f" (method={_method})" if _method else "")
                new_rels.append(_make_relationship(
                    sw_proc_id, sw_file_id, 'related-to',
                    f"siem:sw:accessed:{sw_proc_id}:{sw_file_id}", timestamp,
                    description=_link_desc, created_by_ref=created_by_ref,
                ))

        # ---- process SCO ----
        is_proc = (
            '_process' in index
            or row.get('comm') or row.get('process_name') or row.get('name')
        ) and not is_net and not is_sidewinder
        if is_proc and proc_count < max_proc:
            proc_name = str(row.get('comm') or row.get('process_name') or row.get('name') or 'unknown')
            pid_raw = row.get('pid')
            # Prefer the REAL full command line over the bare process name for the
            # STIX command_line field. The SCAR it6_process / it6_k8s_process
            # indexes carry it as ``cmd``; sidewinder carries ``cmdline``.
            cmdline_raw = str(
                row.get('cmd') or row.get('cmdline') or row.get('command_line') or row.get('command') or ''
            ).strip()
            proc_seed = f"siem:proc:{proc_name}:{ts}"
            proc_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, proc_seed, 'process')
            proc_sco: Dict[str, Any] = {
                'type': 'process',
                'spec_version': '2.1',
                'id': proc_id,
                'command_line': cmdline_raw or proc_name,
            }
            if cmdline_raw and proc_name not in ('', 'unknown'):
                # Keep the short executable name distinct from the full command line.
                proc_sco['x_doa_process_name'] = proc_name
            if pid_raw:
                try:
                    proc_sco['pid'] = int(pid_raw)
                except (ValueError, TypeError):
                    pass
            # Process lineage / context — real osquery fields used for the
            # incident narrative (vulnerable app → spawned shell → command).
            cwd_raw = str(row.get('cwd') or row.get('working_dir') or row.get('current_directory') or '').strip()
            if cwd_raw:
                proc_sco['cwd'] = cwd_raw
            for _ppid_key in ('ppid', 'parent_pid', 'parent'):
                _ppid = row.get(_ppid_key)
                if _ppid is not None and not isinstance(_ppid, bool):
                    try:
                        proc_sco['x_doa_ppid'] = int(_ppid)
                        break
                    except (ValueError, TypeError):
                        continue
            _parent_cmd = str(row.get('parent_command_line') or row.get('parent_cmdline') or row.get('parent_process') or '').strip()
            if _parent_cmd:
                proc_sco['x_doa_parent_command_line'] = _parent_cmd
            # Real SCAR fields: the running binary's SHA256 (a first-class IOC for
            # cross-correlation), its path, and the owning OS user (attribution).
            _exe_hash = str(row.get('exe_sha256') or row.get('sha256') or '').strip()
            if len(_exe_hash) == 64:
                proc_sco['x_doa_exe_sha256'] = _exe_hash.lower()
            _exe_path = str(row.get('exe') or row.get('exe_path') or row.get('image') or '').strip()
            if _exe_path:
                proc_sco['x_doa_exe'] = _exe_path
            _proc_user = _siem_text(row.get('user') or row.get('username') or row.get('uid'), final_build)
            if _proc_user:
                proc_sco['x_doa_user'] = _proc_user
            # k8s attribution: which pod / namespace / node ran this process.
            proc_sco.update(_siem_k8s_context(row))
            # Promote the binary's SHA256 to a real file SCO (the executable) and
            # link via the STIX process.image_ref, so hash-based IOC correlation
            # works end-to-end instead of living only as a custom prop.
            if len(_exe_hash) == 64 and file_count < max_file:
                _exe_name = (_exe_path.replace('\\', '/').rstrip('/').split('/')[-1]
                             or (proc_name if proc_name != 'unknown' else 'executable'))
                _exe_file_seed = f"siem:exe:{_exe_hash}"
                _exe_file_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, _exe_file_seed, 'file')
                _exe_file: Dict[str, Any] = {
                    'type': 'file', 'spec_version': '2.1', 'id': _exe_file_id,
                    'name': _exe_name, 'hashes': {'SHA-256': _exe_hash.lower()},
                }
                if _exe_path:
                    _exe_file['x_doa_path'] = _exe_path
                new_objects.append(_exe_file)
                file_sco_ids.append(_exe_file_id)
                file_timestamps.append(ts)
                file_count += 1
                proc_sco['image_ref'] = _exe_file_id
            new_objects.append(proc_sco)
            proc_sco_ids.append(proc_id)
            proc_timestamps.append(ts)
            proc_count += 1

        # ---- file SCO ----
        is_file = (
            '_open_files' in index or '_file' in index
            or row.get('filename') or row.get('path')
        ) and not is_net and not is_proc and not is_sidewinder
        if is_file and file_count < max_file:
            fname = str(row.get('filename') or row.get('name') or '')
            fpath = str(row.get('path') or row.get('file_path') or '')
            if not fname and not fpath:
                continue
            file_seed = f"siem:file:{fpath}:{fname}:{ts}"
            file_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, file_seed, 'file')
            file_sco: Dict[str, Any] = {
                'type': 'file',
                'spec_version': '2.1',
                'id': file_id,
            }
            if fname:
                file_sco['name'] = fname
            if fpath:
                # Store path as a custom extension — parent_directory_ref must be a directory SCO ID.
                file_sco['x_doa_path'] = fpath
            new_objects.append(file_sco)
            file_sco_ids.append(file_id)
            file_timestamps.append(ts)
            file_count += 1

        # ---- user-account SCO ----
        # Extract real user identities from Linux auth / behavioral monitoring records.
        # it6_linux_auth, it6_sidewinder, it6_linux_syslog carry event-level user context.
        is_auth = (
            'linux_auth' in index
            or 'sidewinder' in index
            or 'linux_syslog' in index
        )
        if is_auth and len(user_account_map) < max_auth:
            for user_field in ('user', 'src_user', 'dst_user', 'username', 'account'):
                raw_user = _siem_text(row.get(user_field), final_build).lower()
                if raw_user and raw_user not in _SIEM_SYSTEM_USERS and raw_user not in user_account_map:
                    ua_seed = f"siem:user-account:{raw_user}"
                    ua_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, ua_seed, 'user-account')
                    ua_sco: Dict[str, Any] = {
                        'type': 'user-account',
                        'id': ua_id,
                        'user_id': raw_user,
                        'account_type': 'unix',
                    }
                    new_objects.append(ua_sco)
                    user_account_map[raw_user] = ua_id
                    auth_timestamps.append(ts)
                    logger.debug("SIEM user-account SCO created for user '%s' from index '%s'", raw_user, index)

        # ---- keystroke evidence (it6_k8s_keystrokes) ----
        # Real interactive-terminal capture — the strongest hands-on-keyboard
        # signal. Collected into one observed-data after the loop (no native STIX
        # SCO exists for keystrokes). Sample is length-capped (may hold secrets).
        if DOA_SIEM_KEYSTROKES_EVIDENCE and 'keystroke' in index and len(keystroke_samples) < max_keystrokes:
            _kraw = str(row.get('_raw') or row.get('raw') or row.get('keystrokes') or '').strip()
            if _kraw:
                _entry = {'sample': _kraw[:DOA_SIEM_KEYSTROKES_MAXLEN]}
                _ktty = str(row.get('tty') or '').strip()
                if _ktty:
                    _entry['tty'] = _ktty
                _kctx = _siem_k8s_context(row)
                if _kctx.get('x_doa_k8s_pod'):
                    _entry['pod'] = _kctx['x_doa_k8s_pod']
                if ts:
                    _entry['observed'] = ts
                keystroke_samples.append(_entry)

    # ---- Consolidated observed-data (one per SCO type, not one per event) ----
    # Grouping all events of the same type into a single observed-data reduces
    # visual noise in STIX viewers while preserving STIX 2.1 correctness.
    def _make_consolidated_obs(sco_ids: List[str], timestamps: List[str], siem_source: str) -> Optional[Dict[str, Any]]:
        if not sco_ids:
            return None
        sorted_ts = sorted(t for t in timestamps if t)
        first_ts = sorted_ts[0] if sorted_ts else timestamp
        last_ts = sorted_ts[-1] if sorted_ts else timestamp
        obs_seed = f"obs:consolidated:{siem_source}:{':'.join(sorted(sco_ids))}"
        obs_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, obs_seed, 'observed-data')
        # Reference the alert IP directly (matches CTI reference structure) rather than
        # individual network-traffic SCOs.  The SCO count is preserved in number_observed.
        if alert_ip:
            ip_ref_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, f"sco:ipv4-addr:{alert_ip}", 'ipv4-addr')
            obj_refs = [ip_ref_id]
        else:
            obj_refs = list(sco_ids)
        obs_obj = {
            'type': 'observed-data',
            'spec_version': '2.1',
            'id': obs_id,
            'created_by_ref': created_by_ref,
            'created': timestamp,
            'modified': timestamp,
            'first_observed': first_ts,
            'last_observed': last_ts,
            'number_observed': len(sco_ids),
            'object_refs': obj_refs,
            'x_doa_siem_source': siem_source,
        }
        # Tag loopback / RFC1918 trigger IPs so downstream consumers can
        # interpret evidence as a test-environment observation rather than
        # production telemetry.
        if alert_ip:
            try:
                _addr = ipaddress.ip_address(alert_ip)
                if _addr.is_loopback:
                    obs_obj['x_doa_data_quality'] = 'test-environment-loopback'
                elif _addr.is_private:
                    obs_obj['x_doa_data_quality'] = 'test-environment-rfc1918'
            except (ValueError, TypeError):
                pass
        return obs_obj

    net_obs = _make_consolidated_obs(net_sco_ids, net_timestamps, 'siem_recent/_net_connections')
    if net_obs:
        new_objects.append(net_obs)
        for tid in _NET_CONN_TTPS:
            ap_id = ap_id_map.get(tid)
            if ap_id:
                new_rels.append(_make_relationship(
                    net_obs['id'], ap_id, 'related-to',
                    f"{net_obs['id']}:{ap_id}:related-to:net",
                    timestamp, created_by_ref=created_by_ref,
                ))

    proc_obs = _make_consolidated_obs(proc_sco_ids, proc_timestamps, 'siem_recent/_process')
    if proc_obs:
        new_objects.append(proc_obs)
        for tid in _PROCESS_TTPS:
            ap_id = ap_id_map.get(tid)
            if ap_id:
                new_rels.append(_make_relationship(
                    proc_obs['id'], ap_id, 'related-to',
                    f"{proc_obs['id']}:{ap_id}:related-to:proc",
                    timestamp, created_by_ref=created_by_ref,
                ))
        for ap_id in ap_id_map.values():
            if ap_id and not any(r['target_ref'] == ap_id for r in new_rels if r.get('source_ref') == proc_obs['id']):
                new_rels.append(_make_relationship(
                    proc_obs['id'], ap_id, 'related-to',
                    f"{proc_obs['id']}:{ap_id}:related-to:proc:all",
                    timestamp, created_by_ref=created_by_ref,
                ))

    file_obs = _make_consolidated_obs(file_sco_ids, file_timestamps, 'siem_recent/_open_files')
    if file_obs:
        new_objects.append(file_obs)
        for ap_id in ap_id_map.values():
            new_rels.append(_make_relationship(
                file_obs['id'], ap_id, 'related-to',
                f"{file_obs['id']}:{ap_id}:related-to:file",
                timestamp, created_by_ref=created_by_ref,
            ))

    # ---- auth observed-data (user-account SCOs from Linux auth / sidewinder) ----
    # One consolidated observed-data object references all user-account SCOs, linked
    # to relevant attack-patterns (T1078 Valid Accounts, T1110 Brute Force, T1133).
    if user_account_map:
        ua_ids = list(user_account_map.values())
        auth_obs = _make_consolidated_obs(ua_ids, auth_timestamps, 'siem_recent/it6_linux_auth')
        if auth_obs:
            # Extend object_refs to include user-account SCOs alongside the IP ref
            existing_refs = auth_obs.get('object_refs') or []
            auth_obs['object_refs'] = existing_refs + [uid for uid in ua_ids if uid not in existing_refs]
            new_objects.append(auth_obs)
            # Prefer auth-specific TTPs; fall back to all bundle APs so auth evidence
            # is always connected to the threat picture even if T1078/T1110 are absent.
            linked_ap_ids: List[str] = [ap_id_map[tid] for tid in _AUTH_TTPS if tid in ap_id_map]
            if not linked_ap_ids:
                linked_ap_ids = list(ap_id_map.values())
            for ap_id in linked_ap_ids:
                if ap_id:
                    new_rels.append(_make_relationship(
                        auth_obs['id'], ap_id, 'related-to',
                        f"{auth_obs['id']}:{ap_id}:related-to:auth",
                        timestamp, created_by_ref=created_by_ref,
                    ))
            logger.info(
                "Added %d user-account SCO(s) from SIEM auth records: %s",
                len(user_account_map), ', '.join(user_account_map.keys()),
            )

    # ---- keystroke evidence observed-data ----
    # No native STIX SCO for keystrokes; emit one observed-data referencing the
    # asset IP, carrying the real (capped) samples in x_doa_keystrokes.
    if keystroke_samples and alert_ip:
        _ks_ip_id = _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, f"sco:ipv4-addr:{alert_ip}", 'ipv4-addr')
        _ks_ts = sorted(s['observed'] for s in keystroke_samples if s.get('observed'))
        _ks_seed = f"obs:keystrokes:{alert_ip}:{len(keystroke_samples)}"
        _ks_obs = {
            'type': 'observed-data',
            'spec_version': '2.1',
            'id': _generate_deterministic_uuid(NAMESPACE_OBSERVABLE, _ks_seed, 'observed-data'),
            'created_by_ref': created_by_ref,
            'created': timestamp,
            'modified': timestamp,
            'first_observed': _ks_ts[0] if _ks_ts else timestamp,
            'last_observed': _ks_ts[-1] if _ks_ts else timestamp,
            'number_observed': len(keystroke_samples),
            'object_refs': [_ks_ip_id],
            'x_doa_siem_source': 'siem_recent/it6_k8s_keystrokes',
            'x_doa_keystrokes': keystroke_samples,
            'x_doa_data_quality': 'sensitive-keystroke-capture',
        }
        new_objects.append(_ks_obs)
        # Link to execution / interactive-access techniques when present.
        for _ks_tid in ('T1059', 'T1056.001'):
            _ks_ap = ap_id_map.get(_ks_tid)
            if _ks_ap:
                new_rels.append(_make_relationship(
                    _ks_obs['id'], _ks_ap, 'related-to',
                    f"{_ks_obs['id']}:{_ks_ap}:related-to:keystrokes",
                    timestamp, created_by_ref=created_by_ref,
                ))
        logger.info("Added keystroke-evidence observed-data with %d sample(s)", len(keystroke_samples))

    return new_objects, new_rels


def _build_siem_cti_objects(
    entity_hits: Dict[str, Any],
    recent_events: Dict[str, Any],
    alert: Dict[str, Any],
    existing_objects: List[Any],
    created_by_ref: str,
    timestamp: str,
    fanout: Optional[Dict[str, Any]] = None,
    *,
    final_build: bool = False,
    extra_ap_lookup_ids: Optional[List[str]] = None,
    ap_lookup_out: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Attack-patterns (and, when enabled, OpenCTI adversaries) derived from
    the SIEM evidence and the alert's Sigma rule, plus their relationships.

    ``final_build`` (final report only) adds T1046 only when it has evidence of
    its own or the alert names it, and stamps every attack-pattern built here
    with ``x_doa_evidence_basis``: the rule that produced it.

    ``extra_ap_lookup_ids`` are further technique ids to include in this
    function's single OpenCTI attack-pattern lookup; ``ap_lookup_out``
    receives what that lookup returned. The final build uses them to name the
    GNN's id-only technique stubs without a second lookup. Both default to
    None, which keeps the lookup exactly as before.
    """
    window, hits = _normalize_siem_hits(entity_hits)
    if not hits and not recent_events and not alert:
        return [], []

    attack_patterns: Dict[str, Dict[str, Any]] = {}
    relationships: Dict[str, Dict[str, Any]] = {}
    # Final build: technique id -> the rules that produced it (x_doa_evidence_basis).
    _basis: Dict[str, List[str]] = {}

    def _note_basis(tid: str, text: str) -> None:
        if final_build and text not in _basis.setdefault(tid, []):
            _basis[tid].append(text)

    # Techniques directly from the indicator / Sigma rule → used for both
    # attack-pattern SDOs AND the OpenCTI adversary lookup.  These represent
    # the actual attack being investigated.
    indicator_techniques: List[str] = _extract_attack_techniques_from_sigma(alert)
    for technique in indicator_techniques:
        _note_basis(technique, "ATT&CK tag on the alert's Sigma rule")
    for technique in _infer_techniques_from_sigma_keywords(alert):
        _note_basis(technique, "keyword heuristic over the alert's Sigma rule text")
        if technique not in indicator_techniques:
            indicator_techniques.append(technique)
    # Also pull techniques from MITRE external_references on any indicator or
    # attack-pattern objects already present in the inbound bundle — this covers
    # the OpenCTI-indicator scenario where the alert carries T1190 etc. in the
    # indicator's external_references rather than in a sigma_rule text field.
    for obj in (existing_objects or []):
        if not isinstance(obj, dict):
            continue
        if obj.get('type') not in ('indicator', 'attack-pattern'):
            continue
        for ext in (obj.get('external_references') or []):
            if isinstance(ext, dict) and 'mitre' in (ext.get('source_name') or '').lower():
                eid = str(ext.get('external_id') or '').upper()
                if eid:
                    _note_basis(eid, 'technique referenced by an indicator or attack-pattern already in the bundle')
                if eid and eid not in indicator_techniques:
                    indicator_techniques.append(eid)
        # kill_chain_phases do not carry technique IDs; skip those.

    # SIEM-inferred techniques come from network observations (e.g. T1046 from
    # open ports, T1071 from web traffic).  They provide SIEM evidence context
    # for the attack-pattern SDOs but are NOT used to look up adversaries —
    # those techniques are too generic to identify the specific threat actor.
    _siem_rules: Dict[str, List[str]] = {}
    inferred_siem, siem_evidence_map = _infer_techniques_with_evidence(
        hits, recent_events, rules_out=_siem_rules if final_build else None,
        service_ports_only=final_build, whole_words=final_build,
    )
    for _tid, _rules in _siem_rules.items():
        for _text in _rules:
            _note_basis(_tid, _text)
    if final_build and 'T1046' in inferred_siem and 'T1046' not in indicator_techniques:
        # A query or a record merely touching connection fields is not a scan.
        # Keep T1046 only when the inference recorded evidence for it.
        _t1046_evidence = siem_evidence_map.get('T1046') or {}
        if not any(_t1046_evidence.get(_k) for _k in _t1046_evidence):
            inferred_siem = [t for t in inferred_siem if t != 'T1046']
            logger.info(
                "SIEM techniques: T1046 not emitted (no scan evidence recorded and "
                "not named by the alert)"
            )

    # Application-layer attack signal (sql_injection/xss/rce/etc.): when the
    # alert is clearly about an app-level exploit, the network-fan-out
    # techniques inferred from port observations (T1046/T1571/T1071.001/
    # T1071.004) are noise that distracts from the real attack pattern
    # (T1190 Exploit Public-Facing Application). Suppress them and force
    # T1190 inclusion so the bundle reflects the actual attack.
    _app_attack_class = _detect_app_attack_signal(alert, existing_objects, whole_words=final_build or DOA_APP_ATTACK_WHOLE_WORDS)
    if _app_attack_class:
        _noise = {'T1046', 'T1571', 'T1071.001', 'T1071.004'}
        _before = list(inferred_siem)
        inferred_siem = [t for t in inferred_siem if t not in _noise]
        for _t in list(siem_evidence_map.keys()):
            if _t in _noise:
                siem_evidence_map.pop(_t, None)
        _note_basis('T1190', f"application-attack signal '{_app_attack_class}' in the alert")
        if 'T1190' not in indicator_techniques:
            indicator_techniques.append('T1190')
        _dropped = [t for t in _before if t in _noise]
        if _dropped:
            logger.info(
                "App-attack signal '%s' detected — suppressed network-fan-out APs %s "
                "and force-included T1190 (Exploit Public-Facing Application).",
                _app_attack_class, sorted(_dropped),
            )

    # Combined list used to create all attack-pattern SDOs.
    techniques = list(indicator_techniques)
    for technique in inferred_siem:
        if technique not in techniques:
            techniques.append(technique)

    positive_ips = []
    for ip, result in (hits.get('ips') or {}).items() if isinstance(hits.get('ips'), dict) else []:
        count, query = _summarize_siem_result(result)
        if count > 0:
            positive_ips.append((str(ip), count, query))

    positive_domains = []
    for domain, result in (hits.get('domains') or {}).items() if isinstance(hits.get('domains'), dict) else []:
        count, query = _summarize_siem_result(result)
        if count > 0:
            positive_domains.append((str(domain), count, query))

    positive_cves = []
    for cve, result in (hits.get('cves') or {}).items() if isinstance(hits.get('cves'), dict) else []:
        count, query = _summarize_siem_result(result)
        if count > 0:
            positive_cves.append((str(cve).upper(), count, query))

    merged_iocs = ((alert.get('static_stix_enrichment') or {}).get('merged') or {}) if isinstance(alert, dict) else {}
    merged_cves = [str(cve).upper() for cve in merged_iocs.get('cves', [])] if isinstance(merged_iocs, dict) else []

    # Final build: no T1046 merely because SIEM records exist. It needs evidence
    # of its own (kept in inferred_siem above) or the alert naming it.
    if (not final_build and (positive_ips or positive_domains or (recent_events or {}).get('records'))
            and 'T1046' not in techniques and not _app_attack_class):
        techniques.append('T1046')
    if positive_cves:
        _note_basis('T1190', 'CVE rule: a CVE with SIEM hits')
    # Final build: a CVE only the VAT scan of the asset reported is not an
    # alert CVE (_vat_only_cves), so it does not make T1190.
    _vat_scan_only_cves = _vat_only_cves(alert) if final_build else set()
    _alert_merged_cves = [cve for cve in merged_cves if cve not in _vat_scan_only_cves]
    if _alert_merged_cves:
        _note_basis('T1190', "CVE rule: a CVE in the alert's merged IOCs")
    if (positive_cves or _alert_merged_cves) and 'T1190' not in techniques:
        techniques.append('T1190')

    # Batch-fetch real attack-pattern objects from OpenCTI once for all
    # inferred techniques so we make a single HTTP call per bundle, not one
    # per technique. The final build adds the GNN's id-only technique ids to
    # the same call (extra_ap_lookup_ids) instead of making a second one.
    _lookup_ids = techniques
    if extra_ap_lookup_ids:
        _lookup_ids = techniques + [
            t for t in dict.fromkeys(str(t).upper() for t in extra_ap_lookup_ids if t)
            if t not in techniques
        ]
    _opencti_ap_cache: Dict[str, Any] = {}
    try:
        from app.services.opencti import fetch_attack_patterns_by_technique_ids as _fetch_opencti_aps
        _opencti_ap_cache = _fetch_opencti_aps(_lookup_ids)
    except Exception as _exc:
        logger.debug("OpenCTI attack-pattern batch fetch skipped: %s", _exc)
    if ap_lookup_out is not None and isinstance(_opencti_ap_cache, dict):
        ap_lookup_out.update(_opencti_ap_cache)

    for technique in techniques:
        # Include fan-out context for network-related techniques — this is real
        # SIEM-observed data, not synthetic text.
        extra_desc = ""
        fanout_counts = (fanout or {}).get("fanout_counts") or {}
        if technique in ("T1046", "T1071.001", "T1571") and fanout_counts:
            max_src = max(fanout_counts, key=fanout_counts.get) if fanout_counts else None
            max_count = fanout_counts.get(max_src, 0) if max_src else 0
            if max_count > 1:
                extra_desc = f"Fan-out analysis: {len(fanout_counts)} source IPs observed, max {max_count} distinct remote IPs from {max_src}"
        attack_pattern = _make_attack_pattern(
            technique, created_by_ref, timestamp,
            extra_description=extra_desc,
            opencti_cache=_opencti_ap_cache,
            evidence=siem_evidence_map.get(technique),
        )
        if final_build and _basis.get(technique):
            # Which rule produced this technique, next to the x_doa_evidence it
            # recorded: a port or protocol heuristic is not an observed attack.
            attack_pattern['x_doa_evidence_basis'] = '; '.join(_basis[technique])
        attack_patterns[attack_pattern['id']] = attack_pattern

    technique_ids = list(attack_patterns.keys())

    # No synthetic threat-actors: only real, externally-sourced actors are used.
    # Attack-patterns (MITRE ATT&CK techniques) are kept because they are
    # evidence-backed derivations, not fabricated entities.

    vulnerability_map = {
        obj.get('name', '').upper(): obj.get('id')
        for obj in existing_objects
        if isinstance(obj, dict) and obj.get('type') == 'vulnerability' and obj.get('id')
    }

    # attack-pattern → vulnerability for CVEs with direct SIEM evidence
    siem_evidenced_cves = set(cve for cve, _, _ in positive_cves)
    for cve_name in siem_evidenced_cves:
        vulnerability_id = vulnerability_map.get(cve_name)
        if not vulnerability_id:
            continue
        for attack_pattern_id in technique_ids:
            relationship = _make_relationship(
                attack_pattern_id,
                vulnerability_id,
                'exploits',
                f"{attack_pattern_id}:{vulnerability_id}:exploits",
                timestamp,
                description=f"SIEM evidence references vulnerable asset {cve_name}.",
                created_by_ref=created_by_ref,
            )
            relationships[relationship['id']] = relationship

    # ── OpenCTI-sourced adversary context ──────────────────────────────────
    # Pull real malware and threat-actor / intrusion-set SDOs that have a
    # documented ``uses`` relationship to the indicator-derived MITRE techniques
    # only.  SIEM-inferred network-observation techniques (T1046, T1071, T1571…)
    # are intentionally excluded here: they are far too generic and would return
    # adversaries that use those ubiquitous techniques but are completely unrelated
    # to this specific incident.  Only the techniques that come directly from the
    # alert indicator / Sigma rule identify the specific threat.
    # Every object here originates from OpenCTI; nothing is synthesised.
    # The fetch is gated by DOA_FETCH_OPENCTI_ADVERSARIES, default false here. The
    # CVE-linked adversary fetch further down reads the same variable with default
    # true, so leaving it unset keeps this block off and that one on.
    if str(os.getenv('DOA_FETCH_OPENCTI_ADVERSARIES', 'false')).strip().lower() in {'1', 'true', 'yes', 'on'} and indicator_techniques:
        # Build the lookup restricted to indicator-derived techniques only.
        # tech_id (e.g. "T1190") → attack-pattern STIX id
        tech_to_ap: Dict[str, str] = {}
        for ap_obj in attack_patterns.values():
            for ext in (ap_obj.get('external_references') or []):
                if isinstance(ext, dict) and ext.get('source_name') == 'mitre-attack':
                    eid = str(ext.get('external_id') or '').upper()
                    if eid in {t.upper() for t in indicator_techniques}:
                        tech_to_ap[eid] = ap_obj['id']
                        break

        try:
            from app.services.opencti import (
                fetch_malware_by_attack_patterns as _fetch_malware,
                fetch_threat_actors_by_attack_patterns as _fetch_actors,
            )
        except Exception as _exc:
            logger.debug("OpenCTI adversary fetchers unavailable: %s", _exc)
            _fetch_malware = None
            _fetch_actors = None

        if _fetch_malware is not None:
            try:
                malware_nodes = _fetch_malware(list(tech_to_ap.keys())) or []
            except Exception as exc:
                logger.debug("OpenCTI malware fetch failed: %s", exc)
                malware_nodes = []
            # Deduplicate by canonical name (case-insensitive) before capping,
            # so the count reflects distinct families, not API duplicates.
            _seen_m: set = set()
            _deduped_m = []
            for _mn in malware_nodes:
                _key = (_mn.get('name') or '').strip().lower()
                if _key and _key not in _seen_m:
                    _seen_m.add(_key)
                    _deduped_m.append(_mn)
            malware_nodes = _deduped_m
            # Names of malware/actors explicitly named in the alert — used to
            # decide whether an OpenCTI hit is foreground evidence or just
            # contextual background.
            _alert_named_malware = {
                str(n).strip().lower()
                for n in (merged_iocs.get('malware') or [])
                if isinstance(n, str) and n.strip()
            } if isinstance(merged_iocs, dict) else set()
            try:
                _max_malware = max(1, int(os.getenv('DOA_MAX_OPENCTI_MALWARE', '8')))
            except (ValueError, TypeError):
                _max_malware = 8
            malware_nodes = malware_nodes[:_max_malware]
            for node in malware_nodes:
                m_name = (node.get('name') or '').strip()
                if not m_name:
                    continue
                m_stix_id = _generate_deterministic_uuid(
                    NAMESPACE_INDICATOR, f"malware:{(node.get('id') or m_name).lower()}", 'malware',
                )
                m_sdo: Dict[str, Any] = {
                    'type': 'malware',
                    'spec_version': '2.1',
                    'id': m_stix_id,
                    'created': timestamp,
                    'modified': timestamp,
                    'created_by_ref': created_by_ref,
                    'name': m_name,
                    'is_family': bool(node.get('is_family')),
                    'x_doa_provenance': ['OpenCTI evidence'],
                }
                # Label as contextual-background when not directly named in
                # the alert (foreground evidence is reserved for adversaries
                # corroborated by the alert payload itself).
                if m_name.lower() not in _alert_named_malware:
                    m_sdo['labels'] = ['contextual-background']
                if node.get('description'):
                    m_sdo['description'] = node['description']
                if node.get('malware_types'):
                    m_sdo['malware_types'] = list(node['malware_types'])
                if node.get('aliases'):
                    m_sdo['aliases'] = list(node['aliases'])
                attack_patterns[m_stix_id] = m_sdo  # reuse map for accumulation
                for t_id in (node.get('technique_ids') or []):
                    ap_sid = tech_to_ap.get(str(t_id).upper())
                    if not ap_sid:
                        continue
                    rel = _make_relationship(
                        m_stix_id, ap_sid, 'uses',
                        f"{m_stix_id}:{ap_sid}:uses", timestamp,
                        description=f"OpenCTI: {m_name} uses {t_id}.",
                        created_by_ref=created_by_ref,
                    )
                    relationships[rel['id']] = rel

        if _fetch_actors is not None:
            try:
                actor_nodes = _fetch_actors(list(tech_to_ap.keys())) or []
            except Exception as exc:
                logger.debug("OpenCTI actor fetch failed: %s", exc)
                actor_nodes = []
            # Deduplicate by canonical name before capping.
            _seen_a: set = set()
            _deduped_a = []
            for _an in actor_nodes:
                _key = (_an.get('name') or '').strip().lower()
                if _key and _key not in _seen_a:
                    _seen_a.add(_key)
                    _deduped_a.append(_an)
            actor_nodes = _deduped_a
            try:
                _max_actors = max(1, int(os.getenv('DOA_MAX_OPENCTI_ACTORS', '8')))
            except (ValueError, TypeError):
                _max_actors = 8
            actor_nodes = actor_nodes[:_max_actors]
            _alert_named_actors = {
                str(n).strip().lower()
                for n in (merged_iocs.get('threat_actors') or merged_iocs.get('actors') or [])
                if isinstance(n, str) and n.strip()
            } if isinstance(merged_iocs, dict) else set()
            for node in actor_nodes:
                a_name = (node.get('name') or '').strip()
                if not a_name:
                    continue
                ent_type_raw = str(node.get('entity_type') or 'Threat-Actor').lower()
                is_intrusion_set = 'intrusion' in ent_type_raw
                stix_type = 'intrusion-set' if is_intrusion_set else 'threat-actor'
                a_stix_id = _generate_deterministic_uuid(
                    NAMESPACE_INTRUSION_SET, f"{stix_type}:{(node.get('id') or a_name).lower()}", stix_type,
                )
                a_sdo: Dict[str, Any] = {
                    'type': stix_type,
                    'spec_version': '2.1',
                    'id': a_stix_id,
                    'created': timestamp,
                    'modified': timestamp,
                    'created_by_ref': created_by_ref,
                    'name': a_name,
                    'x_doa_provenance': ['OpenCTI evidence'],
                }
                if a_name.lower() not in _alert_named_actors:
                    a_sdo['labels'] = ['contextual-background']
                if node.get('description'):
                    a_sdo['description'] = node['description']
                if node.get('aliases'):
                    a_sdo['aliases'] = list(node['aliases'])
                if not is_intrusion_set and node.get('threat_actor_types'):
                    a_sdo['threat_actor_types'] = list(node['threat_actor_types'])
                if not is_intrusion_set and node.get('sophistication'):
                    a_sdo['sophistication'] = node['sophistication']
                if node.get('resource_level'):
                    a_sdo['resource_level'] = node['resource_level']
                if node.get('primary_motivation'):
                    a_sdo['primary_motivation'] = node['primary_motivation']
                attack_patterns[a_stix_id] = a_sdo
                for t_id in (node.get('technique_ids') or []):
                    ap_sid = tech_to_ap.get(str(t_id).upper())
                    if not ap_sid:
                        continue
                    rel = _make_relationship(
                        a_stix_id, ap_sid, 'uses',
                        f"{a_stix_id}:{ap_sid}:uses", timestamp,
                        description=f"OpenCTI: {a_name} uses {t_id}.",
                        created_by_ref=created_by_ref,
                    )
                    relationships[rel['id']] = rel

        # ── OpenCTI course-of-action fetch ─────────────────────────────
        # Pull real CoAs that mitigate the indicator-derived techniques and
        # emit canonical `course-of-action mitigates attack-pattern` SROs.
        try:
            from app.services.opencti import (
                fetch_course_of_action_by_attack_patterns as _fetch_coa,
            )
        except Exception as _exc:
            logger.debug("OpenCTI CoA fetcher unavailable: %s", _exc)
            _fetch_coa = None

        if _fetch_coa is not None and tech_to_ap:
            _tech_list = list(tech_to_ap.keys())
            try:
                coa_nodes = _fetch_coa(_tech_list) or []
            except Exception as exc:
                logger.warning("OpenCTI CoA fetch failed for techniques %s: %s", _tech_list, exc)
                coa_nodes = []
            logger.info(
                "CoA fetch: queried OpenCTI for %d technique(s) %s; received %d CoA candidate(s)",
                len(_tech_list), _tech_list, len(coa_nodes),
            )
            if not coa_nodes:
                logger.warning(
                    "CoA fetch returned 0 mitigations for techniques %s — OpenCTI may not have "
                    "ATT&CK CoA content loaded; downstream report will lack course-of-action SDOs.",
                    _tech_list,
                )
            # Dedupe by canonical name.
            _seen_c: set = set()
            _deduped_c = []
            for _cn in coa_nodes:
                _key = (_cn.get('name') or '').strip().lower()
                if _key and _key not in _seen_c:
                    _seen_c.add(_key)
                    _deduped_c.append(_cn)
            coa_nodes = _deduped_c
            try:
                _max_coa = max(1, int(os.getenv('DOA_MAX_OPENCTI_COA', '8')))
            except (ValueError, TypeError):
                _max_coa = 8
            coa_nodes = coa_nodes[:_max_coa]
            for node in coa_nodes:
                c_name = (node.get('name') or '').strip()
                if not c_name:
                    continue
                c_stix_id = _generate_deterministic_uuid(
                    NAMESPACE_INDICATOR, f"course-of-action:{(node.get('id') or c_name).lower()}",
                    'course-of-action',
                )
                c_sdo: Dict[str, Any] = {
                    'type': 'course-of-action',
                    'spec_version': '2.1',
                    'id': c_stix_id,
                    'created': timestamp,
                    'modified': timestamp,
                    'created_by_ref': created_by_ref,
                    'name': c_name,
                    'x_doa_provenance': ['OpenCTI evidence'],
                }
                desc = (node.get('description') or '').strip()
                if desc:
                    c_sdo['description'] = desc
                if node.get('external_references'):
                    c_sdo['external_references'] = list(node['external_references'])
                attack_patterns[c_stix_id] = c_sdo
                for t_id in (node.get('technique_ids') or []):
                    ap_sid = tech_to_ap.get(str(t_id).upper())
                    if not ap_sid:
                        continue
                    rel = _make_relationship(
                        c_stix_id, ap_sid, 'mitigates',
                        f"{c_stix_id}:{ap_sid}:mitigates", timestamp,
                        description=f"OpenCTI: {c_name} mitigates {t_id}.",
                        created_by_ref=created_by_ref,
                    )
                    relationships[rel['id']] = rel

    # ── CVE-direct adversary context ───────────────────────────────────────
    # OpenCTI commonly carries `Malware ─targets→ Vulnerability` and
    # `IntrusionSet ─targets→ Vulnerability` edges for documented exploit
    # campaigns (e.g. EnemyBot and Mirai are linked to CVE-2021-42013).
    # Those adversaries are *not* discoverable via attack-pattern fan-out and
    # are the most defensible attributions because they are pinned to the
    # exact CVE the SIEM observed.  Fetch them and materialise real
    # `targets` SROs back to the vulnerability SDO.
    if (
        str(os.getenv('DOA_FETCH_OPENCTI_ADVERSARIES', 'true')).strip().lower() in {'1', 'true', 'yes', 'on'}
        and (siem_evidenced_cves or merged_cves)
        and vulnerability_map
    ):
        cve_scope = sorted({c for c in (list(siem_evidenced_cves) + list(merged_cves)) if c in vulnerability_map})
        if cve_scope:
            try:
                from app.services.opencti import fetch_adversaries_by_cves as _fetch_adv_cve
            except Exception as _exc:
                logger.debug("OpenCTI CVE-adversary fetcher unavailable: %s", _exc)
                _fetch_adv_cve = None

            if _fetch_adv_cve is not None:
                try:
                    cve_result = _fetch_adv_cve(cve_scope) or {}
                except Exception as exc:
                    logger.debug("OpenCTI CVE-adversary fetch failed: %s", exc)
                    cve_result = {}
                cve_malware = cve_result.get('malware') or []
                cve_actors = cve_result.get('actors') or []

                # Build name → existing-malware-id map so we merge with AP-fetched ones
                existing_malware = {
                    (o.get('name') or '').strip().lower(): o['id']
                    for o in attack_patterns.values()
                    if isinstance(o, dict) and o.get('type') == 'malware' and o.get('name') and o.get('id')
                }
                existing_actors = {
                    (o.get('name') or '').strip().lower(): o['id']
                    for o in attack_patterns.values()
                    if isinstance(o, dict)
                    and o.get('type') in ('threat-actor', 'intrusion-set')
                    and o.get('name') and o.get('id')
                }

                for node in cve_malware:
                    m_name = (node.get('name') or '').strip()
                    if not m_name:
                        continue
                    key = m_name.lower()
                    m_stix_id = existing_malware.get(key)
                    if not m_stix_id:
                        m_stix_id = _generate_deterministic_uuid(
                            NAMESPACE_INDICATOR,
                            f"malware:{(node.get('id') or m_name).lower()}",
                            'malware',
                        )
                        m_sdo: Dict[str, Any] = {
                            'type': 'malware',
                            'spec_version': '2.1',
                            'id': m_stix_id,
                            'created': timestamp,
                            'modified': timestamp,
                            'created_by_ref': created_by_ref,
                            'name': m_name,
                            'is_family': bool(node.get('is_family')),
                            'x_doa_provenance': ['OpenCTI evidence', 'CVE-linked'],
                        }
                        if node.get('description'):
                            m_sdo['description'] = node['description']
                        if node.get('malware_types'):
                            m_sdo['malware_types'] = list(node['malware_types'])
                        if node.get('aliases'):
                            m_sdo['aliases'] = list(node['aliases'])
                        attack_patterns[m_stix_id] = m_sdo
                        existing_malware[key] = m_stix_id
                    else:
                        # Promote provenance on already-emitted AP-fetched malware
                        sdo = attack_patterns.get(m_stix_id)
                        if isinstance(sdo, dict):
                            existing_prov = list(sdo.get('x_doa_provenance') or [])
                            for p in ('OpenCTI evidence', 'CVE-linked'):
                                if p not in existing_prov:
                                    existing_prov.append(p)
                            sdo['x_doa_provenance'] = existing_prov

                    for cve in (node.get('cve_ids') or []):
                        vuln_sid = vulnerability_map.get(cve)
                        if not vuln_sid:
                            continue
                        rel = _make_relationship(
                            m_stix_id, vuln_sid, 'targets',
                            f"{m_stix_id}:{vuln_sid}:targets", timestamp,
                            description=f"OpenCTI: {m_name} targets {cve}.",
                            created_by_ref=created_by_ref,
                        )
                        relationships[rel['id']] = rel

                for node in cve_actors:
                    a_name = (node.get('name') or '').strip()
                    if not a_name:
                        continue
                    ent_type_raw = str(node.get('entity_type') or 'Threat-Actor').lower()
                    is_intrusion_set = 'intrusion' in ent_type_raw
                    stix_type = 'intrusion-set' if is_intrusion_set else 'threat-actor'
                    key = a_name.lower()
                    a_stix_id = existing_actors.get(key)
                    if not a_stix_id:
                        a_stix_id = _generate_deterministic_uuid(
                            NAMESPACE_INTRUSION_SET,
                            f"{stix_type}:{(node.get('id') or a_name).lower()}",
                            stix_type,
                        )
                        a_sdo: Dict[str, Any] = {
                            'type': stix_type,
                            'spec_version': '2.1',
                            'id': a_stix_id,
                            'created': timestamp,
                            'modified': timestamp,
                            'created_by_ref': created_by_ref,
                            'name': a_name,
                            'x_doa_provenance': ['OpenCTI evidence', 'CVE-linked'],
                        }
                        if node.get('description'):
                            a_sdo['description'] = node['description']
                        if node.get('aliases'):
                            a_sdo['aliases'] = list(node['aliases'])
                        if not is_intrusion_set and node.get('threat_actor_types'):
                            a_sdo['threat_actor_types'] = list(node['threat_actor_types'])
                        if not is_intrusion_set and node.get('sophistication'):
                            a_sdo['sophistication'] = node['sophistication']
                        if node.get('resource_level'):
                            a_sdo['resource_level'] = node['resource_level']
                        if node.get('primary_motivation'):
                            a_sdo['primary_motivation'] = node['primary_motivation']
                        attack_patterns[a_stix_id] = a_sdo
                        existing_actors[key] = a_stix_id
                    else:
                        sdo = attack_patterns.get(a_stix_id)
                        if isinstance(sdo, dict):
                            existing_prov = list(sdo.get('x_doa_provenance') or [])
                            for p in ('OpenCTI evidence', 'CVE-linked'):
                                if p not in existing_prov:
                                    existing_prov.append(p)
                            sdo['x_doa_provenance'] = existing_prov

                    for cve in (node.get('cve_ids') or []):
                        vuln_sid = vulnerability_map.get(cve)
                        if not vuln_sid:
                            continue
                        rel = _make_relationship(
                            a_stix_id, vuln_sid, 'targets',
                            f"{a_stix_id}:{vuln_sid}:targets", timestamp,
                            description=f"OpenCTI: {a_name} targets {cve}.",
                            created_by_ref=created_by_ref,
                        )
                        relationships[rel['id']] = rel

    synthesized_objects = list(attack_patterns.values())
    return synthesized_objects, list(relationships.values())

