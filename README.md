# Data Orchestrator Agent (DOA)
<!-- README last update: 2026-05-19 -->

<p align="center">
  <strong>Security-focused threat intelligence orchestration for the iTrust6G platform</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.13-blue?logo=python&logoColor=white" alt="Python 3.13">
  <img src="https://img.shields.io/badge/FastAPI-0.103+-009688?logo=fastapi&logoColor=white" alt="FastAPI">
  <img src="https://img.shields.io/badge/STIX-2.1-orange" alt="STIX 2.1">
  <img src="https://img.shields.io/badge/LangGraph-agent-purple" alt="LangGraph">
  <img src="https://img.shields.io/badge/Docker-containerized-2496ED?logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/K8s-ready-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT License">
</p>

---

## Overview

The **Data Orchestrator Agent (DOA)** ingests security alerts from multiple sources, enriches them with threat intelligence from six external integrations, performs multi-stage correlation and analysis, and produces production-quality **STIX 2.1** cyber threat intelligence bundles for downstream remediation and forensic systems.

DOA operates as a FastAPI service behind Gunicorn/Uvicorn, containerized with Docker, and deployed on Kubernetes. It coordinates between:

- **SCAR Collector SIEM** — network/process/file telemetry and Sigma rule execution
- **Vulnerability Assessment Tool (VAT)** — asset vulnerability reports
- **OpenCTI v6.8.x** — bidirectional threat intelligence platform integration
- **Graph Neural Network (GNN) Engine** — structural correlation via RabbitMQ/OpenCTI
- **RabbitMQ HA** — asynchronous message broker for inter-component communication

Every object in the final STIX bundle traces to a real data source. **No LLM-synthesized threat intelligence** is included when strict-evidence-only mode is enabled (default).

---

## Table of Contents

- [Architecture](#architecture)
- [Workflow Pipeline](#workflow-pipeline)
- [External Integrations](#external-integrations)
- [STIX 2.1 Bundle Generation](#stix-21-bundle-generation)
- [LangGraph Security Agent](#langgraph-security-agent)
- [Data Provenance & Authenticity](#data-provenance--authenticity)
- [API Reference](#api-reference)
- [Configuration Reference](#configuration-reference)
- [Deployment](#deployment)
- [Health Checks](#health-checks)
- [Data Flow Summary](#data-flow-summary)
- [Project Structure](#project-structure)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## Architecture

```
                                    ┌─────────────────────────────────┐
                                    │        DOA Application          │
                                    │   (FastAPI + Gunicorn/Uvicorn)  │
                                    │                                 │
  ┌──────────┐  POST /process       │  ┌───────────────────────────┐  │
  │  Client   │────────────────────▶│  │   Alert Normalization     │  │
  │ (TDC/API) │                     │  │   & Enrichment Policy     │  │
  └──────────┘                      │  └───────────┬───────────────┘  │
                                    │              │                  │
  ┌──────────┐  POST /mq/publish    │  ┌───────────▼───────────────┐  │
  │ RabbitMQ │◀────────────────────▶│  │  Correlation Engine       │  │
  │   HA     │  gnn_doa / doa_gnn   │  │  (pass 1: pre-LLM)        │  │
  └──────────┘  doa_rm  / doa_fa    │  └───────────┬───────────────┘  │
                                    │              │                  │
  ┌──────────┐  stixBundlePush +    │  ┌───────────▼───────────────┐  │
  │  OpenCTI │◀────────────────────▶│  │  LangGraph Security Agent │  │
  │  v6.8.x  │  bidirectional       │  │  (Triage→Evidence→Assess) │  │
  └──────────┘                      │  └───────────┬───────────────┘  │
                                    │              │                  │     ┌───────────┐
  ┌──────────┐  reads from OpenCTI  │  ┌───────────▼───────────────┐  │     │ SCAR SIEM │
  │   GNN    │──▶ doa_gnn queue ──▶ │  │  Multi-Source Enrichment  │──│────▶│ Collector │
  │ Engine   │  (external process)  │  │  (VAT + SIEM)             │──│────▶│  VAT API  │
  └──────────┘                      │  └───────────┬───────────────┘  │     │           │
                                    │              │                  │     └───────────┘
  ┌──────────┐                      │  ┌───────────▼───────────────┐  │
  │  Redis   │◀────────────────────▶│  │  Correlation Engine       │  │
  │          │  State & Results     │  │  (pass 2: post-enrichment)│  │
  └──────────┘                      │  └───────────┬───────────────┘  │
                                    │              │                  │
                                    │  ┌───────────▼───────────────┐  │
                                    │  │  STIX 2.1 Bundle Gen     │  │
                                    │  │  & Multi-Channel Publish  │  │
                                    │  └───────────────────────────┘  │
                                    └─────────────────────────────────┘
```

### Technology Stack

| Layer | Technology |
|-------|-----------|
| **Runtime** | Python 3.13, FastAPI, Gunicorn with Uvicorn workers |
| **LLM** | Ollama (configurable model, temperature 0.0) |
| **Agent Framework** | LangGraph StateGraph with 4-node pipeline |
| **Message Broker** | RabbitMQ HA with SSL/TLS (pika client) |
| **State Store** | Redis with AOF persistence |
| **CTI Standard** | STIX 2.1 with deterministic UUID v5 generation |
| **Container** | Docker (Python 3.13-slim, non-root `appuser`) |
| **Orchestration** | Kubernetes (Deployment, Service, Ingress, Job) |
| **Validation** | stix2 library, MITRE ATT&CK framework |

---

## Workflow Pipeline

DOA executes a 21-stage threat intelligence enrichment pipeline for each incoming alert, organized into six functional phases.

### Phase 1: Ingestion and Normalization

| Stage | Description |
|-------|-------------|
| **sigma_input** | Normalize sigma rule input if present. Extract IOCs (IPs, domains, CVEs, URLs, file hashes) from the alert payload. |
| **enrichment_policy** | Resolve enrichment policy — dynamic per-alert overrides determine which integrations are active for this run. |
| **stix_enrichment** | Load pre-existing STIX bundles from paths provided in the alert context (if any). |

### Phase 2: Initial Threat Intelligence

| Stage | Description |
|-------|-------------|
| **query_opencti** | Query OpenCTI for existing threat intelligence related to alert IOCs: labels, indicators, vulnerabilities, reports, incidents. |
| **correlation_engine (initial)** | Build an initial pre-correlation STIX bundle, publish to OpenCTI via GraphQL, and await the GNN result on the `doa_gnn` RabbitMQ queue. |
| **analyze_alert** | Run the LangGraph Security Agent for triage, evidence collection, threat assessment, and remediation handoff. |

### Phase 3: Multi-Source Enrichment

| Stage | Description |
|-------|-------------|
| **query_vat** | Retrieve the latest vulnerability assessment report from the VAT scanner for the target asset IP. Deduplicate vulnerability objects by CVE name. (VAT data only — no NVD/NIST enrichment.) |
| **query_siem_sigma** | Translate Sigma YAML rules to Collector-native SQL queries via `/sigma/translate` and execute against the SIEM. Supports asynchronous execution with HTTP 202 polling (exponential backoff, 90-second deadline). |
| **query_siem** | Fetch recent SIEM events from configured osquery indexes (`_net_connections`, `_process`, `_open_files`). |
| **query_siem_entities** | Execute multi-entity lookups across the SIEM: targeted queries for each IP, domain, file hash, CVE, process name, and filename extracted from the alert and enrichment data. |

### Phase 4: Advanced SIEM Analytics

| Stage | Description |
|-------|-------------|
| **siem_pid_correlation** | Correlate process IDs across `_process`, `_net_connections`, and `_open_files` indexes to build a unified process-to-network-to-file activity map. PID lookups capped at 50 per run. |
| **siem_temporal_correlation** | Extract temporal observation windows from `_time` fields in all SIEM records. Compute per-IOC first/last observed timestamps and a global observation window. |
| **siem_fanout_analysis** | Analyze connection fan-out: count distinct remote IPs per source IP from `_net_connections` data to detect network scanning, lateral movement, or data exfiltration patterns. |

### Phase 5: Correlation and Synthesis

| Stage | Description |
|-------|-------------|
| **correlation_engine (post-VAT)** | Second correlation pass with fully enriched data (VAT + SIEM). Pre-GNN bundle is published to OpenCTI; GNN result is awaited on `doa_gnn`. SIEM-evidence-backed attack patterns are preserved and merged with GNN results. |
| **generate_stix** | Generate the final STIX 2.1 bundle: merge all sources, 4-stage deduplication, relationship validation, enforce object and relationship limits, orphan pruning, RM compaction, and wrap in a deterministic Report. |

### Phase 6: Publication and Distribution

| Stage | Description |
|-------|-------------|
| **publish_opencti** | Publish the final STIX bundle to OpenCTI using the `stixBundlePush` GraphQL mutation with the `ImportFileStix` connector. |
| **opencti_bidirectional** | After publishing, query OpenCTI back for pre-existing threat intelligence linked to the same CVEs (up to 20) and IPs (up to 20). |
| **publish_stix** | Publish the RM-projected STIX bundle to the `doa_rm` RabbitMQ queue for the Remediation Manager. Bundles labelled `watchlist-only` (no SIEM corroboration) are suppressed from this queue. |
| **publish_stix_fa** | Publish the full FA-projected STIX bundle to the `doa_fa` RabbitMQ queue for Forensic Analysis. FA receives the broader CTI context (adversaries, observation infrastructure) stripped from the RM bundle. |
| **publish_remediation** | Deliver the enriched incident report to the external remediation manager REST endpoint (when configured). |
| **store** | Persist the complete alert data, decision points, STIX bundle, and all enrichment results in Redis with a 24-hour TTL. Correlation runs and SIEM PID correlation are stored as compact summaries (object counts only). Duplicate bundles are dropped from `merged_cti` to prevent data duplication. |

### Workflow Execution Paths

**HTTP Path (POST /process):**
```
Client → POST /process → normalize_alert_input → process_alert_workflow (all 21 stages)
→ Result in Redis → Client polls GET /task_status/{task_id} → GET /alert_results/{task_id}
```

**RabbitMQ Path (POST /mq/publish or direct queue injection):**
```
Client → POST /mq/publish OR message arrives on gnn_doa queue
→ Consumer thread picks up message → normalize_alert_input → process_alert_workflow
→ STIX published to doa_rm + doa_fa → Result in Redis
```

**Proactive Router Path (POST /process_proactive):**
```
External CTI provider → POST /process_proactive (STIX bundle)
→ Sanitize + stamp DOA metadata
→ project_bundle_for_rm (Pass 7 chain completion) → publish to doa_rm
```

The RabbitMQ consumer accepts both STIX bundle payloads and raw JSON alert payloads, and honors caller-supplied `task_id` fields for traceability.

---

## External Integrations

### SCAR Collector SIEM

DOA integrates with the SCAR Collector API for Security Information and Event Management data retrieval.

**Endpoints used:**

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/login` | POST | Session authentication with username/password |
| `/indexes` | GET | Discover available osquery tables |
| `/schema/{index}` | GET | Fetch column metadata for field validation |
| `/query` | POST | Execute KQL-style queries against indexed data |
| `/query?query_id={id}` | GET | Poll asynchronous query results (HTTP 202 flow) |
| `/sigma/translate` | POST | Translate Sigma YAML to Collector-native SQL |
| `/sigma/execute` | POST | Translate and execute Sigma rules (may return HTTP 202 for async) |
| `/sources/{index}/last_records` | GET | Retrieve most recent cached records |

**Sigma query async polling:**
When `/sigma/execute` or `/query` returns HTTP 202, DOA enters a polling loop:
- Polls `GET /query?query_id={id}` with exponential backoff (2s → 10s)
- Maximum deadline: 90 seconds
- Returns results upon HTTP 200, or times out gracefully

**Osquery tables queried:**

| Table | Fields Used | Purpose |
|-------|-------------|---------|
| `_net_connections` | `laddr_ip`, `raddr_ip`, `laddr_port`, `raddr_port`, `pid`, `status`, `_time` | Network connection telemetry |
| `_process` | `pid`, `name`, `cmdline`, `path`, `_time` | Process execution data |
| `_open_files` | `pid`, `path`, `filename` | File descriptor tracking |
| `dns-*` | `query`, `client_ip` | DNS query logs |
| `firewall-*`, `ids-*` | `src_ip`, `dst_ip` | Firewall/IDS event logs |

**Schema Discovery:**
DOA dynamically discovers available indexes and their schemas at runtime. The schema inspection mechanism walks response JSON recursively to extract field names, enabling adaptive queries that match the Collector's current data model. CVE and hash lookup targets are discovered by inspecting which indexes contain the relevant fields.

**Advanced Analytics:**

| Function | Description |
|----------|-------------|
| **PID Correlation** | Queries `_net_connections` for active PIDs, then looks up each PID (capped at 50) in `_process` and `_open_files` to build a correlated process → network → file activity map. |
| **Connection Fan-out** | Counts distinct remote IPs per source IP from `_net_connections` to identify scanning behavior, C2 beacon patterns, or lateral movement. |
| **Temporal Windows** | Scans all SIEM records for `_time`, `@timestamp`, and related time fields to compute per-IOC observation windows and a global first/last observed timeframe. |

### Vulnerability Assessment Tool (VAT)

DOA retrieves vulnerability assessment reports from the VAT REST API.

**Request flow:**
1. `POST /reports/last` with `{"ip": "<target>"}` — primary endpoint
2. `GET /reports` — fallback to list all available reports

The VAT returns STIX bundles containing `vulnerability`, `software`, `relationship`, and `identity` objects. After retrieval, DOA performs:
- **Deduplication**: Remove duplicate vulnerability objects by CVE name
- **Potential Vulnerability Derivation**: Scan descriptions and references for related CVEs not in the original bundle
- **Asset IP Matching**: VAT bundles are merged only when extracted observable IPs include the requested asset IP (including `x-asset.ip` fields)

> **Note:** NVD/NIST enrichment and the local-sample fallback were removed. NVD is not one of the use-case sources (UC2-SC1 / UC3-SC1 only involve OpenCTI, VAT, GNN and SIEM), and querying it mid-build mixed out-of-scope data into the VAT step and made the generated bundle non-deterministic. Vulnerability objects now carry only the data produced by the involved components.

### OpenCTI Threat Intelligence Platform

DOA integrates bidirectionally with OpenCTI v6.8.x via GraphQL.

**Read operations:**
- Search across indicators, vulnerabilities, reports, incidents, and labels by alert IOCs (IPs, domains, CVEs)
- Query existing threat intelligence relationships for CVEs and IPs
- Fetch attack-pattern kill-chain-phases from the MITRE connector for dynamic AP resolution

**Write operations:**
- Publish STIX bundles using the `stixBundlePush` GraphQL mutation with the `ImportFileStix` connector
- Pre-GNN bundles are published to OpenCTI as part of the `opencti` GNN transport mode

**Bidirectional enrichment:**
After publishing a STIX bundle, DOA queries OpenCTI back to discover pre-existing threat intelligence linked to the same CVEs (up to 20) and IPs (up to 20). This enriches the final analysis with knowledge that OpenCTI has accumulated from other connectors and feeds.

### GNN Correlation Engine

DOA sends pre-correlation STIX bundles to a Graph Neural Network correlation engine for structural pattern analysis.

**Transport modes** (configured by `GNN_TRANSPORT`):

| Mode | Mechanism |
|------|-----------|
| `http` (default) | POST STIX bundle to GNN webhook endpoint (`/webhook`). Trigger fallback to `/trigger` endpoint available on webhook failure. Result polling with configurable attempts. |
| `opencti` | Publish pre-GNN STIX bundle to OpenCTI via `stixBundlePush`, then await the GNN result on the `doa_gnn` RabbitMQ queue. The GNN engine operates as an external process that reads from OpenCTI and publishes its output to `doa_gnn`. |
| `rabbitmq` | Publish STIX bundle to `doa_gnn` queue. Poll GNN HTTP `/logs` endpoint for the enriched bundle. |

**HTTP transport flow (default):**
```
DOA builds pre-GNN STIX
  → POST to GNN webhook (/webhook)
  → [fallback: POST to /trigger endpoint]
  → GNN processes bundle and returns enriched result
  → DOA merges GNN result into workflow
```

**Two correlation passes per workflow:**
1. **Initial pass**: Before enrichment — correlates the base alert context
2. **Post-VAT pass**: After VAT + SIEM enrichment — correlates the fully enriched data

**Attack pattern preservation:** When the GNN correlation engine strips attack patterns from the bundle, DOA merges pre-GNN SIEM-evidence-backed attack patterns back into the GNN result to prevent loss of observed evidence.

### RabbitMQ Message Broker

DOA uses RabbitMQ HA for asynchronous message passing between components.

**Queue topology:**

| Queue | Direction | Purpose |
|-------|-----------|---------|
| `siem_doa` | DOA consumes | Inbound: SIEM/Sigma alert messages — triggers DOA from start (UC3-SC1) |
| `doa_gnn` | DOA polls mid-workflow | Inbound: GNN correlation engine results (polled via `receive_matching()` after DOA publishes pre-GNN bundle) |
| `doa_rm` | DOA publishes | Outbound: RM-projected STIX bundles for the Remediation Manager |
| `doa_fa` | DOA publishes | Outbound: Full FA-projected STIX bundles for Forensic Analysis |

**Connection configuration:**
- SSL/TLS support with `RABBITMQ_SSL=true` (uses `ssl.create_default_context()`)
- Heartbeat: 600 seconds (high to survive long LLM and SIEM operations)
- Connection attempts: 3 with 2-second retry delay
- Each publish opens a new connection for reliability
- Queues are declared as durable with persistent message delivery (`delivery_mode=2`)

---

## STIX 2.1 Bundle Generation

### Object Types Produced

DOA generates STIX 2.1-compliant bundles containing the following object types:

| Type | Source | Limit | Description |
|------|--------|-------|-------------|
| `identity` | DOA | 1 | Deterministic author identity (UUID v5) for provenance attribution |
| `report` | DOA | 1 | Compact summary referencing all bundle objects |
| `vulnerability` | VAT / OpenCTI / GNN | 20 (configurable via `DOA_VULNERABILITY_LIMIT`) | CVE entries from the use-case sources (CVSS severity / CWE / CPE only when the source bundle provides them) |
| `attack-pattern` | SIEM evidence | 10 | MITRE ATT&CK techniques backed by observed network/process data |
| `threat-actor` | OpenCTI / GNN | 8 | Real threat actors from external sources only (no synthetic generation) |
| `malware` | OpenCTI / GNN | 8 | Malware families linked to detected vulnerabilities or techniques |
| `indicator` | Alert / SIEM | 10 | Detection indicators (Sigma-derived and observable-based) |
| `campaign` | OpenCTI / GNN | 5 | Threat campaigns from external intelligence sources |
| `intrusion-set` | OpenCTI / GNN | 5 | Advanced persistent threat groups from OpenCTI |
| `tool` | OpenCTI / GNN | 5 | Adversarial tools associated with detected techniques |
| `observed-data` | SIEM | 10 | Temporal observation records with first/last seen windows |
| `ipv4-addr` / `ipv6-addr` | Alert + SIEM | 8 / 6 | IP address observables (SCOs — no `spec_version`) |
| `domain-name` | Alert + SIEM | 8 | Domain name observables |
| `url` | Alert + SIEM | 8 | URL observables |
| `email-addr` | Alert + SIEM | 5 | Email address observables |
| `file` | Alert + SIEM | 8 | File hash observables (MD5, SHA-1, SHA-256) |
| `network-traffic` | SIEM | 10 | Network flow objects from SIEM connection telemetry |
| `process` | SIEM | 5 | Process objects from PID correlation data |
| `user-account` | SIEM | 10 | User account objects from authentication events |
| `software` | OpenCTI | 5 | Software objects related to observed threats (pruned if orphaned) |
| `infrastructure` | OpenCTI / GNN | 5 | Infrastructure objects associated with threats |
| `location` | OpenCTI / GNN | 3 | Geographic location objects |
| `course-of-action` | OpenCTI | 10 | Remediation actions sourced dynamically from OpenCTI (static MITRE CoA catalogs removed) |
| `relationship` | DOA | 150 | Links between objects — uses, targets, mitigates, exploits, indicates, etc. |

### Relationship Generation

Relationships are generated deterministically from real data — no LLM involvement:

| Type | Source → Target | How Generated |
|------|----------------|---------------|
| `targets` | attack-pattern → vulnerability, threat-actor → vulnerability | SIEM-evidence-backed attack patterns linked to VAT-sourced vulnerabilities co-present on the same asset |
| `uses` | threat-actor → attack-pattern, malware → attack-pattern | Correlation of observed threat actor/malware activity with detected techniques |
| `mitigates` | course-of-action → attack-pattern / vulnerability | Sourced from OpenCTI vulnerability mitigations; also synthesised via chain completion (Pass 7) |
| `indicates` | indicator → attack-pattern | Sigma-rule indicators linked to the correlated MITRE technique |
| `based-on` | indicator → observed-data | Synthesised via chain completion (Pass 7) when a SIEM-corroborated observed-data object exists |
| `related-to` | threat-actor → ipv4-addr | SCO linkage to prevent orphan pruning |

**Relationship budget:**
- Total cap: `MAX_RELATIONSHIPS = 150`
- Slots filled by priority: `uses` > `targets` > `mitigates` > `exploits` / `consists-of` > `attributed-to` > `indicates` > `delivers` > `hosts` > `related-to`
- `based-on` relationships are synthesised exclusively by Pass 7 chain completion and added as structural links outside the main budget

### Strict-Evidence-Only Mode

Controlled by `DOA_STRICT_EVIDENCE_ONLY` (default: `true`).

When enabled:
- No LLM-synthesized threat actors, campaigns, or attack patterns are included
- Only SIEM-evidence-backed attack patterns are allowed (derived from actual observed data: sigma hits, network telemetry, process activity)
- No auto-created indicators from observables
- All `x_opencti_*` and non-standard `x_*` properties are stripped for strict STIX 2.1 compliance
- SCOs (ipv4-addr, domain-name, file, software, etc.) never carry `spec_version` per STIX 2.1 specification
- Agent confidence scores are capped based on actual entity and enrichment counts

### Bundle Generation Pipeline

The STIX bundle generation follows a 10-step pipeline:

1. **Author identity**: Create a deterministic `Identity` object with UUID v5 namespace
2. **OpenCTI collection**: Collect and filter objects from the OpenCTI bundle (annotated `OpenCTI/VAT source`)
3. **GNN collection**: Collect and normalize objects from the GNN bundle (annotated `GNN source`)
4. **SIEM evidence**: Add `ObservedData` objects with temporal windows, IP/domain SCOs, evidence-backed `attack-pattern` and `threat-actor` objects with fan-out context (annotated `SIEM evidence`)
5. **Alert context**: Build context objects from alert fields (annotated `Alert context`)
6. **4-stage deduplication**: Filter invalid objects → canonical-ID dedup → one-indicator-per-observable → metadata normalization (including SCO `spec_version` stripping)
7. **Object selection**: Enforce `REPORT_OBJECT_LIMITS` per type with multi-factor sorting:
   - Preferred IDs first → description-less vulnerabilities deprioritized → type priority → CVSS score (descending) → confidence (descending) → object ID
8. **Relationship selection**: `_select_relationships()` fills budget by type priority. `MAX_RELATIONSHIPS = 150`. Orphan safety net guarantees every non-structural object has at least one relationship even if over the cap.
9. **Orphan pruning**: Remove `software` objects not referenced in any relationship
10. **RM compaction**: Strip relationship descriptions, cap vulnerability CPE lists to 5 entries, wrap in a deterministic `Report` and STIX 2.1 `Bundle`

---

## LangGraph Security Agent

DOA incorporates a LangGraph-based security reasoning agent that performs structured alert analysis through a 4-stage pipeline.

### Agent Pipeline

```
triage_stage → evidence_stage → assessment_stage → remediation_stage → END
```

| Stage | LLM Used | Purpose |
|-------|----------|---------|
| **Triage** | Yes | Assess severity, urgency, confidence, threat type, and required analysis depth |
| **Evidence** | No | Collect grounded evidence from alert fields only — no external tools, no inference |
| **Assessment** | Yes | Threat analysis using a conservative rubric — grades confidence against evidence quality |
| **Remediation** | No | Handoff structure for external remediation manager — does not generate actions |

The agent gracefully degrades when the LLM is unavailable (e.g., CUDA OOM on shared GPU nodes). The workflow continues with evidence-only analysis. Agent output does not contribute to the STIX bundle — the bundle is built exclusively from real source data.

---

## Data Provenance & Authenticity

Provenance metadata is carried via `external_references` with `source_name: "doa-provenance"`, and on some objects as the `x_doa_provenance` custom property. Reading only one of the two under-reports: `external_references` is the more complete record for merged objects, while directly tagged objects carry only the custom property, so the union of both is the correct view.

In the doa_rm / doa_fa messages, `slim_bundle_for_transport` drops each "doa-provenance" external reference that only repeats a value already in `x_doa_provenance` (`DOA_SLIM_FOLD_PROVENANCE_REFS`, default on), and the messages are written as compact JSON. A reference whose value the list lacks (after a merge, or DOA's own earlier push read back from OpenCTI) stays where it is, so still read the union of both: it is unchanged, and nothing is lost. The final report in OpenCTI keeps both records as built.

Coverage is **not** universal. Tagging applies to the SDO types in `PROVENANCE_ANNOTATABLE_TYPES` (`app/services/stix.py`): `vulnerability`, `observed-data`, `attack-pattern`, `threat-actor`, `intrusion-set`, `malware`, `indicator`, `software`, `course-of-action`, `sighting`. SCOs (`ipv4-addr`, `network-traffic`, `file`, `process`, `url`, `domain-name`, `user-account`), plus `infrastructure`, `identity`, `report` and `relationship`, carry no provenance tag. Relationships are annotated in their description instead, and that description is stripped by `_compact_object_for_rm` before emission, so emitted relationships carry none. Anchoring for untagged SCOs is indirect: they are referenced by an `observed-data` object that is itself tagged.

| Provenance Tag | Applied To | Meaning |
|----------------|-----------|---------|
| `VAT/OpenCTI source` | Vulnerabilities, software | Object originated from the VAT vulnerability scanner or OpenCTI platform |
| `SIEM evidence` | Attack patterns, observed-data | Object derived from actual SCAR Collector network/process observations |
| `GNN source` | Objects enriched by correlation engine | Object contributed by the GNN structural analysis |
| `Alert context` | Objects from alert payload | Object built from the original alert fields |
| `OpenCTI evidence` | Malware, intrusion-sets, threat-actor context | Object retrieved directly from the OpenCTI knowledge base |
| `OpenCTI Vulnerability Mitigation` | Course-of-action objects | Remediation action sourced from OpenCTI's CVE mitigation data |
| `CVE-linked` | Malware families | Malware associated with a CVE in OpenCTI |
| `DOA RM projection (chain completion)` | Synthesised SROs only | Structural edge derived from real bundle evidence by Pass 7 |
| `mitre-attack` | Attack patterns | MITRE ATT&CK technique reference |

**Data authenticity guarantees:**
- All vulnerability data comes from the use-case sources (VAT / OpenCTI / GNN)
- CVSS / CWE / CPE fields are populated only when the source bundle (VAT / OpenCTI) provides them
- All attack patterns map to real MITRE ATT&CK technique IDs with kill chain phases
- Threat actors and malware families are sourced exclusively from OpenCTI/GNN (no synthetic generation)
- Relationships are generated deterministically by code (not LLM-generated)
- Pass 7 synthesised SROs link only real pre-existing objects and are tagged with their provenance
- No synthetic data, no placeholder values, no LLM-hallucinated content

---

## API Reference

### Endpoints

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/` | GET | No | Version and service information |
| `/health` | GET | No | Fast health check for container probes — returns `{status, version}` without hitting external dependencies |
| `/health/deep` | GET | Yes | Dependency-aware health check — validates Redis, SIEM, GNN, OpenCTI, RabbitMQ, and GPU availability |
| `/process` | POST | Yes | Submit an alert for full 21-stage workflow processing. Returns `task_id` immediately; processing runs in the background |
| `/task_status/{task_id}` | GET | Yes | Poll workflow progress — returns `{status, percent, message, updated_at}` |
| `/alert_results/{task_id}` | GET | Yes | Retrieve complete workflow results: STIX bundle, decision points, all enrichment data, vulnerability records |
| `/process_proactive` | POST | Yes | UC3-SC4 router-only path: accepts an externally-enriched STIX bundle, stamps DOA metadata, back-fills missing vulnerability descriptions from OpenCTI, applies RM projection (Pass 7), and publishes to `doa_rm` without running the full enrichment workflow |
| `/process_opencti_alert` | POST | Yes | Fetch an OpenCTI incident by ID via GraphQL, force-enable OpenCTI enrichment, and run the full 21-stage workflow as a background task. Returns `task_id` immediately. |
| `/process_opencti_alert_batch` | POST | Yes | Fetch up to `limit` recent OpenCTI incidents from the last `days_back` days and spawn a parallel background workflow task for each. Returns an array of `task_id`s. |
| `/opencti/alerts` | GET | Yes | List recent alerts from OpenCTI (`limit`, `days_back` query params) |
| `/opencti/report/{report_id}` | GET | Yes | Fetch a published report by ID from OpenCTI with all contained objects |
| `/opencti/webhook` | POST | Yes | Receive a webhook from an OpenCTI playbook and trigger the full DOA workflow for the embedded IP or STIX bundle |
| `/tasks` | GET | Yes | List all in-memory tasks with optional `status` filter and `limit` |
| `/mq/publish` | POST | Yes | Publish a raw message to any specified RabbitMQ queue (`{queue, payload}`) |
| `/siem/sanity` | GET | Yes | SIEM connectivity check: available indexes, `_net_connections` schema, and ingestion record counts |
| `/siem/recent` | GET | Yes | Return recent in-memory records for a specific SIEM index (`index` query param) |

### Endpoint Details

#### `POST /process`
Accepts any JSON object as the alert body. Required fields are normalised from common alert formats:
- `id` — alert identifier (generated if absent)
- `type` — alert type (`siem_alert`, `sigma_rule`, `tdc_anomaly`, etc.)
- `severity` — `critical` | `high` | `medium` | `low`
- `ip` — primary asset IP
- `sigma_rule` / `sigma` / `rule` — Sigma rule YAML or JSON (triggers sigma normalisation pipeline)
- `context.enrichment` — per-alert enrichment policy overrides

Returns `{task_id, status_url, result_endpoint}` immediately.

#### `POST /process_proactive`
Designed for UC3-SC4 proactive enforcement: routes an externally-sourced STIX bundle to the Remediation Manager without performing SIEM/VAT/GNN enrichment.

Steps performed:
1. Validate `type=bundle` with non-empty `objects`
2. Sanitize: drop malformed objects (no type/id, AP without MITRE id, empty SCO stubs)
3. Stamp DOA `identity` as `created_by_ref`, refresh `modified` timestamps
4. Backfill `kill_chain_phases` on attack-patterns from OpenCTI MITRE connector
5. Narrow broad UDP/TCP indicator patterns to privileged port range (`dst_port < 1024`)
6. Truncate dangling `[…]` suffixes from CoA descriptions
7. Optionally back-fill missing vulnerability descriptions from OpenCTI (`DOA_PROACTIVE_VAT_ENRICH=true`)
8. Apply `project_bundle_for_rm` including Pass 7 chain completion
9. Suppress publication if report is labelled `watchlist-only`
10. Publish RM-projected bundle to `doa_rm` queue

Returns `{status, queue, object_count, projection, mode, bundle}`.

#### `POST /process_opencti_alert`

Fetches a specific OpenCTI incident by ID and runs the full 21-stage DOA enrichment workflow on it as a background task.

**Request body:** a raw JSON string — the OpenCTI incident UUID:
```json
"<opencti-incident-id>"
```

**Process:**
1. Call `get_single_alert_from_opencti(alert_id)` — executes the `GetIncident` GraphQL query against OpenCTI to retrieve the incident by ID. Fields fetched: `id`, `name`, `description`, `created_at`, `modified`, `severity`, `priority`, `incident_type`, `source`, linked `objectStixCoreRelationship` edges (observables, indicators, attack-patterns, threat-actors), and `objectLabel` tags.
2. If the incident is not found in OpenCTI → HTTP 404.
3. Force-enable OpenCTI enrichment on the alert context: `context.enrichment.opencti = true`.
4. Normalize via `normalize_alert_input()` — extracts `ip`, `id`, `type`, `severity`, IOCs from the OpenCTI object.
5. Assign a new `task_id` (UUID v4) and record `initiated` progress.
6. Launch `process_alert_workflow` as a FastAPI `BackgroundTask` — runs all stages (SIEM, VAT, GNN, STIX generation, OpenCTI publish, RabbitMQ publish).
7. Return immediately with the task handle.

**Response:**
```json
{
  "message": "OpenCTI alert processing started",
  "task_id": "<uuid>",
  "alert_id": "<opencti-incident-id>",
  "status_url": "/task_status/<uuid>",
  "result_endpoint": "/alert_results/<uuid>"
}
```

**Example:**
```bash
# Submit a specific OpenCTI incident for processing
curl -X POST http://<doa-host>:<port>/process_opencti_alert \
  -H "X-API-Key: <key>" \
  -H "Content-Type: application/json" \
  -d '"<opencti-incident-id>"'

# Poll processing status
curl http://<doa-host>:<port>/task_status/<task_id> -H "X-API-Key: <key>"

# Retrieve the generated STIX bundle and all enrichment data
curl http://<doa-host>:<port>/alert_results/<task_id> -H "X-API-Key: <key>"
```

> **Prerequisites:** `DOA_ENABLE_OPENCTI=true` and valid `OPENCTI_API_URL` / `OPENCTI_TOKEN` must be configured. The incident must exist as an `Incident` object in OpenCTI (not a generic observable or report).

#### `POST /process_opencti_alert_batch`

Fetches multiple recent OpenCTI incidents and spawns a parallel background workflow task for each.

**Request body:**
```json
{
  "limit": 5,
  "days_back": 1
}
```
Both fields are optional (defaults: `limit=5`, `days_back=1`).

**Process:**
1. Call `get_alerts_from_opencti(limit, days_back)` — queries OpenCTI for incidents created/modified in the last `days_back` days, returning up to `limit` results.
2. If no alerts are found → returns `{processed_count: 0}` immediately (no error).
3. For each alert: force-enable OpenCTI enrichment, normalize, assign a UUID `task_id`, and add to `BackgroundTasks`.
4. Each alert runs `process_alert_workflow` independently and in parallel.
5. Errors on individual alerts are caught per-alert — failed alerts are skipped and logged; other alerts continue.

**Response:**
```json
{
  "message": "Started processing 3 OpenCTI alerts",
  "processed_count": 3,
  "alerts_found": 3,
  "tasks": [
    {"task_id": "<uuid1>", "alert_id": "<id1>", "alert_title": "...", "status_url": "/task_status/<uuid1>"},
    {"task_id": "<uuid2>", "alert_id": "<id2>", "alert_title": "...", "status_url": "/task_status/<uuid2>"}
  ],
  "batch_status_url": "/tasks?status=initiated"
}
```

**Example:**
```bash
# Process the last 10 OpenCTI incidents from the past 3 days
curl -X POST http://<doa-host>:<port>/process_opencti_alert_batch \
  -H "X-API-Key: <key>" \
  -H "Content-Type: application/json" \
  -d '{"limit": 10, "days_back": 3}'

# Monitor all spawned tasks
curl http://<doa-host>:<port>/tasks?status=initiated -H "X-API-Key: <key>"
```

#### `POST /opencti/webhook`
Accepts either:
- A STIX bundle (`type=bundle`) — extracts first `ipv4-addr` value as the target
- A raw OpenCTI entity notification — uses `value`, `ip`, or `observable_value` field

Triggers a full `process_alert_workflow` in background with all enrichments enabled. Returns `{task_id, status, ip}`.

#### `GET /opencti/report/{report_id}`
Fetches a specific OpenCTI report with its full contained object graph via `fetch_report_from_opencti`. Returns `{success, report, objects}` or HTTP 404 if not found.

#### `GET /siem/sanity`
Quick diagnostic for the SCAR Collector integration. `hours` query param (default: 24) controls the time window. Returns:
- `available_indexes` — discovered index names
- `net_connections.schema` — field list for `_net_connections`
- `net_connections.counts` — total event count from a lightweight probe query
- `net_connections.last_records` — recent in-memory records

### Authentication

All endpoints except `/health` require API key authentication when `REQUIRE_API_KEY=true`.

- **Header**: `X-API-Key` (configurable via `API_KEY_HEADER`)
- **Valid keys**: Comma-separated list in `API_KEYS` environment variable
- **Exempt paths**: `/health`, plus the exact paths in `API_KEY_EXEMPT_PATHS` (comma separated)
- Unauthorized requests receive HTTP 401 (missing key) or HTTP 403 (invalid key)

> Note: API-key auth is off unless `REQUIRE_API_KEY=true` (with `API_KEYS` set). Turn it on whenever the service is reachable from outside. It exempts `/opencti/webhook`, which the OpenCTI playbook notifier calls without a key, and the logs cleanup CronJob sends the first key of `API_KEYS`. UC3-SC1 runs come from RabbitMQ and never pass through this check.

### Example Requests

**Submit an alert:**
```bash
curl -X POST http://<doa-host>:<port>/process \
  -H "X-API-Key: <key>" \
  -H "Content-Type: application/json" \
  -d '{
    "type": "siem_alert",
    "severity": "high",
    "ip": "<asset-ip>",
    "source": "SIEM",
    "description": "Suspicious network activity detected"
  }'
```

**Poll task status:**
```bash
curl http://<doa-host>:<port>/task_status/<task_id> -H "X-API-Key: <key>"
```

Response:
```json
{
  "task_id": "<task_id>",
  "status": "completed",
  "percent": 100,
  "message": "Workflow completed successfully"
}
```

**Retrieve results:**
```bash
curl http://<doa-host>:<port>/alert_results/<task_id> -H "X-API-Key: <key>"
```

**Route an external CTI bundle (UC3-SC4 proactive path):**
```bash
curl -X POST http://<doa-host>:<port>/process_proactive \
  -H "Content-Type: application/json" \
  -d @external_bundle.json
```

**Deep health check:**
```bash
curl http://<doa-host>:<port>/health/deep -H "X-API-Key: <key>"
```

---

## Configuration Reference

### Core Application

| Variable | Default | Description |
|----------|---------|-------------|
| `API_KEYS` | — | Comma-separated list of valid API keys |
| `REQUIRE_API_KEY` | `false` | Enable API key enforcement |
| `API_KEY_EXEMPT_PATHS` | empty | Exact paths served without a key, besides `/health` |
| `ALLOWED_ORIGINS` | `*` | CORS allowed origins |
| `GUNICORN_WORKERS` | `1` | Number of Gunicorn worker processes |
| `GUNICORN_TIMEOUT` | `1800` | Worker timeout in seconds (Dockerfile CMD; the compose command sets its own `--timeout 0`) |
| `DOA_DYNAMIC_ENRICHMENT` | `true` | Enable dynamic enrichment policy |
| `DOA_STRICT_EVIDENCE_ONLY` | `true` | Restrict output to evidence-backed objects only |
| `DOA_PROACTIVE_VAT_ENRICH` | `true` | Back-fill missing vulnerability descriptions from OpenCTI on the proactive router path |

### SIEM (SCAR Collector)

| Variable | Default | Description |
|----------|---------|-------------|
| `SIEM_API_URL` | — | Collector API base URL |
| `SIEM_USERNAME` | — | Login username |
| `SIEM_PASSWORD` | — | Login password |
| `SIEM_API_KEY` | — | Bearer token (alternative to login) |
| `SIEM_INDEX_PATTERN` | — | Comma-separated osquery table names |
| `SIEM_DEFAULT_INDEX` | — | Default table for queries |
| `SIEM_CVE_INDEX_PATTERN` | — | Tables containing CVE fields |
| `SIEM_DOMAIN_INDEX_PATTERN` | — | Tables containing DNS/domain fields |
| `SIEM_FORCE_CVE_LOOKUPS` | `false` | Force CVE lookups even without discovered targets |
| `SIEM_FORCE_DOMAIN_LOOKUPS` | `false` | Force domain lookups even without discovered targets |
| `DOA_ENABLE_SIEM_RECENT` | `true` | Enable recent events fetch |
| `DOA_ENABLE_SIEM_ENTITY_LOOKUPS` | `true` | Enable multi-entity lookups |

### VAT (Vulnerability Assessment Tool)

| Variable | Default | Description |
|----------|---------|-------------|
| `VULN_SCANNER_API_URL` | `https://vat.example.org` | VAT REST API base URL |
| `VULN_SCANNER_REPORT_PATH` | `/reports/last` | Single report endpoint |
| `VULN_SCANNER_API_KEY` | — | Bearer token |
| `VULN_SCANNER_TIMEOUT` | `60` | HTTP timeout |
| `VULN_SCANNER_VALIDATE_STIX` | `true` | Validate bundles with stix2 library |

### OpenCTI

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENCTI_API_URL` | — | OpenCTI GraphQL endpoint |
| `OPENCTI_TOKEN` | — | Bearer token |
| `OPENCTI_TIMEOUT` | `30` | Request timeout |
| `OPENCTI_IMPORT_CONNECTOR_ID` | — | Override connector ID for publishing |
| `DOA_ENABLE_OPENCTI` | `false` | Enable OpenCTI read queries |
| `DOA_PUBLISH_PRE_GNN_TO_OPENCTI` | `false` | Publish pre-correlation bundles |
| `DOA_PUBLISH_FINAL_STIX_TO_OPENCTI` | `true` | Publish final STIX bundle |

### GNN Correlation Engine

| Variable | Default | Description |
|----------|---------|-------------|
| `GNN_API_URL` | `http://correlation-engine:5000` | Correlation engine base URL |
| `GNN_API_KEY` | — | Bearer token |
| `GNN_TIMEOUT` | `120` | Request timeout |
| `GNN_TRANSPORT` | `http` | Transport mode: `http`, `opencti`, or `rabbitmq` |
| `GNN_WEBHOOK_PATH` | `/webhook` | HTTP webhook endpoint |
| `GNN_TRIGGER_PATH` | `/trigger` | HTTP trigger fallback endpoint |
| `GNN_ENABLE_TRIGGER_FALLBACK` | `true` | Enable trigger fallback on webhook failure |
| `DOA_ENABLE_GNN` | `true` | Enable correlation engine integration |

### RabbitMQ

| Variable | Default | Description |
|----------|---------|-------------|
| `RABBITMQ_HOST` | `rabbitmq` | Broker hostname |
| `RABBITMQ_PORT` | `5672` | Broker port |
| `RABBITMQ_USERNAME` | `guest` | Connection username |
| `RABBITMQ_PASSWORD` | `guest` | Connection password |
| `RABBITMQ_VHOST` | `/` | Virtual host |
| `RABBITMQ_SSL` | `false` | Enable SSL/TLS |
| `RABBITMQ_HEARTBEAT` | `600` | Heartbeat interval in seconds |
| `RABBITMQ_CONSUME_QUEUE` | `siem_doa` | Inbound consumer queue (SIEM/Sigma trigger for UC3-SC1) |
| `RABBITMQ_GNN_QUEUE` | `doa_gnn` | Queue for GNN correlation results |
| `RABBITMQ_STIX_QUEUE` | `doa_rm` | Outbound queue to Remediation Manager |
| `RABBITMQ_FA_QUEUE` | `doa_fa` | Outbound queue to Forensic Analysis |

### LLM (Ollama)

| Variable | Default | Description |
|----------|---------|-------------|
| `OLLAMA_MODEL` | — | Model identifier |
| `OLLAMA_HOST` | — | Ollama API endpoint |
| `OLLAMA_TEMPERATURE` | `0.0` | Generation temperature (deterministic) |

### Redis

| Variable | Default | Description |
|----------|---------|-------------|
| `REDIS_HOST` | `redis` | Redis hostname |
| `REDIS_PORT` | `6379` | Redis port |
| `REDIS_DB` | `0` | Redis database index |

---

## Deployment

### Run with Docker

```bash
cp .env.example .env   # set the endpoints and credentials of your OpenCTI, SIEM, VAT, RabbitMQ, Redis and LLM
docker build -t doa .
docker run --env-file .env -p 8000:8000 doa
```

The agent keeps its task state in Redis (`REDIS_HOST`, default `redis`), so a Redis instance must be reachable.

### Dockerfile

- **Base image**: `python:3.13-slim`
- **Non-root user**: `appuser`
- **Runtime**: Gunicorn with Uvicorn workers (`--preload` for shared memory)
- **Timeout**: 1800 seconds (accommodates long GNN correlation waits)
- **Keep-alive**: 300 seconds
- **Worker recycling**: `max-requests=100` with jitter of 20

---

## Health Checks

**Fast health check (container probes):**
```bash
curl http://<doa-host>:<port>/health
```

**Deep health check (all dependencies):**
```bash
curl -H "X-API-Key: <key>" http://<doa-host>:<port>/health/deep
```

The deep health check validates:
- API service status
- Redis connectivity
- SIEM Collector reachability
- GNN correlation engine availability
- OpenCTI platform version and connectivity
- RabbitMQ broker health
- GPU availability (optional)
- LangGraph agent status

---

## Data Flow Summary

```
Alert Input (HTTP POST or RabbitMQ message)
    │
    ├── OpenCTI ──────── existing threat intel (indicators, vulnerabilities, reports)
    │
    ├── LangGraph Agent ─ triage → evidence → assessment → remediation handoff
    │
    ├── VAT Scanner ───── vulnerability report (CVEs + software per asset)
    │
    ├── SIEM Collector
    │   ├── Recent events ─── last 24h from osquery tables
    │   ├── Sigma execution ─ translated SQL queries with async polling
    │   ├── Entity lookups ── IP, domain, hash, CVE, process queries
    │   ├── PID correlation ── process → network → file cross-reference
    │   ├── Temporal windows ─ per-IOC first/last observed from _time fields
    │   └── Fan-out analysis ─ distinct remote IPs per source IP
    │
    └── GNN Engine ──────── structural correlation (2 passes: initial + post-enrichment)
            │
            ▼
    STIX 2.1 Bundle Generation (10-step pipeline)
    (collect → deduplicate → select → prune → compact → report)
            │
            ├── RM Projection: Pass 7 chain completion
            │   ├── scalar→array CWE/CPE promotion
            │   ├── CoA→mitigates→vulnerability synthesis
            │   ├── indicator→based-on→observed-data synthesis
            │   └── technique-based CoA renaming (T1110 → Enforce MFA…)
            │
            ├──▶ OpenCTI ──────── stixBundlePush (bidirectional query-back)
            ├──▶ RabbitMQ doa_rm ─ Remediation Manager (RM-projected bundle)
            ├──▶ RabbitMQ doa_fa ─ Forensic Analysis (full bundle)
            ├──▶ Redis ──────────── state persistence (24h TTL)
            └──▶ External RM ───── REST endpoint (optional)
```

### Output Characteristics

The final STIX bundle is optimized for downstream consumers (Remediation Manager, Forensic Analysis):

| Metric | Typical Range | Description |
|--------|--------------|-------------|
| **Bundle size** | 8–96 KB | Compacted for RM consumption |
| **Total objects** | 11–98 | Depends on alert enrichment depth |
| **Vulnerabilities** | 0–20 | Capped, CVSS-sorted, CPEs limited to 5 per CVE |
| **Attack patterns** | 0–10 | SIEM-evidence-backed only, with MITRE ATT&CK technique IDs |
| **Relationships** | 3–150 | Priority-selected by type with orphan safety net |
| **Stored result size** | 40–318 KB | Redis payload with all enrichment data |

All objects in the STIX bundle trace to real data sources (SIEM, VAT, OpenCTI, GNN). No LLM-synthesized threat intelligence objects are included when strict-evidence-only mode is enabled.

#### Latest Live Run Results

| Metric | UC2-SC1 (SQL injection) | UC3-SC1 (Apache RCE) | UC3-SC3 (Brute force) | UC3-SC4 (Proactive) |
|--------|------------------------|---------------------|----------------------|---------------------|
| **Alert trigger** | SQL injection | Remote code execution | Brute-force login | External CTI bundle |
| **Severity** | critical | critical | high | high |
| **Kill-chain phase** | initial-access (T1190) | initial-access (T1190) | credential-access (T1110) | discovery (T1046) |
| **Vulnerabilities** | 1 (source-provided) | 1 (source-provided) | 0 | 0 |
| **Attack patterns** | 1 (T1190) | 1 (T1190) | 1 (T1110) | 1 (T1046) |
| **CoAs** | 1 (Update SW + WAF) | 1 (Upgrade affected component) | 1 (Enforce MFA + Account Lockout) | 1 |
| **Relationships** | varies (incl. CoA→vuln synthesis) | varies (incl. indicator→OD synthesis) | varies | varies |
| **Orphans** | 0 | 0 | 0 | 0 |
| **CPEs** | source-provided (array) | source-provided (array) | — | — |
| **CWE IDs** | source-provided (array) | source-provided (array) | — | — |
| **Destination queue** | `doa_rm` + `doa_fa` | `doa_rm` + `doa_fa` | `doa_rm` + `doa_fa` | `doa_rm` |

---

## Project Structure

```
app/
├── main.py                      # API endpoints, workflow orchestration, RabbitMQ consumer
├── __init__.py
├── agent/
│   ├── agent.py                 # LLM initialization (ChatOllama)
│   ├── graph.py                 # LangGraph StateGraph (4-node pipeline)
│   └── interface.py             # analyze_alert() entry point, strict-evidence post-processing
├── security/
│   └── auth.py                  # API key authentication middleware
└── services/
    ├── siem.py                  # SCAR Collector client (auth, query, schema, sigma, polling)
    ├── stix.py                  # STIX 2.1 bundle generation, RM/FA projection, Pass 7 chain completion
    ├── vuln_scanner.py          # VAT integration, deduplication, product-family grouping
    ├── opencti.py               # OpenCTI GraphQL client (read, publish, bidirectional, report fetch)
    ├── gnn.py                   # Correlation engine client (opencti/HTTP/RabbitMQ transport)
    ├── rabbitmq.py              # RabbitMQ connection, publish, consume helpers
    ├── redis_storage.py         # Redis state persistence with compression
    ├── health.py                # Health check logic (fast + deep)
    ├── gpu_detection.py         # GPU availability detection
    ├── enrichment_decision.py   # Dynamic enrichment policy resolution
    ├── stix_ingestion.py        # STIX bundle ingestion from files
    ├── stix_validator.py        # STIX 2.1 validation
    └── external_remediation.py  # External remediation manager client
```

---

## Troubleshooting

### RabbitMQ HA Login Refused

If `/health/deep` reports RabbitMQ as unhealthy with `ACCESS_REFUSED`, verify:
1. The username/password secret values are correct
2. The app uses `RABBITMQ_USERNAME` (or `RABBITMQ_USER`)
3. The connection target matches the expected endpoint (in-cluster service vs. public)

### VAT Returns Empty Placeholder

The VAT backend is reachable but has no report for the requested IP (returns `{"type":"","id":""}`). DOA records the VAT step as skipped and adds no VAT data: only real scan results are used. Ask the VAT owner to scan the asset.

### Sigma Query Returns HTTP 202

Sigma execution on the SCAR Collector may return HTTP 202 (accepted, processing). DOA automatically polls `GET /query?query_id={id}` with exponential backoff (2s → 10s, 90s deadline). If queries consistently time out, verify Collector load and index availability.

### `_open_files` Index Permission Denied

The SIEM user lacks read access to `_open_files`. PID correlation gracefully handles this — process and network data are still correlated without file descriptor data. To resolve: grant the DOA's SIEM user access to `_open_files` in the Collector configuration.

### GNN Correlation Timeout

When the correlation engine does not respond within the configured timeout (default 120s), the workflow proceeds with the pre-GNN bundle. All SIEM-evidence-backed attack patterns are preserved in the final output regardless of GNN availability. Container `unhealthy` status during long GNN polling is benign — the app is still processing.

### Long Workflow Runtime

Full enrichment workflows (SIEM lookups + a single GNN correlation pass) can take 2–5 minutes. Gunicorn timeout is set to 1800s. For HTTP clients, use the async pattern: `POST /process` → poll `GET /task_status/{task_id}` → `GET /alert_results/{task_id}`.

### SCO spec_version Validation Errors

STIX 2.1 Cyber Observable Objects (ipv4-addr, domain-name, file, software, etc.) must NOT carry `spec_version`. DOA strips this field during deduplication and canonicalization. If validation errors persist, check external bundle sources.

### Pass 7 Chain Completion Skipped

If `RM Pass 7 (chain completion) skipped` appears in logs, check the `stix.py` log output for the underlying exception. Pass 7 is wrapped in a single try/except that logs the error and continues — the bundle is still valid, it will just be missing the synthesised edges.

---

## License

This repository is licensed under the [MIT License](LICENSE).
