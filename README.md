# Enterprise & Agentic SOC Monitoring Pipeline (Elastic SIEM + Local AI Triage)

![Elastic SIEM](https://img.shields.io/badge/SIEM-Elastic%20Security%208.15-005571?logo=elastic&logoColor=white)
![Filebeat](https://img.shields.io/badge/Collector-Filebeat%20%2B%20ECS%20v8-00BFB3?logo=elasticstack&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Threat Intel](https://img.shields.io/badge/Threat%20Intel-VirusTotal%20%2B%20AbuseIPDB-F43F5E)
![Local LLM](https://img.shields.io/badge/AI%20Triage-Ollama%20Qwen2.5-6366F1)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-v15%20Mapped-EAB308)

An end-to-end **SOC Tier 1 Monitoring, Detection, Healthcheck, and Incident Triage** project implementing real-world security operations workflows across **Elastic Security (ELK Stack + Filebeat + ECS v8)** and an **automated Threat Intelligence & Local AI Triage Assistant**.

> **Disclaimer**: All attack telemetry generators, indicators, and detection playbooks in this repository are built strictly for defensive cybersecurity engineering, SOC operational training, and research.

---

## Operational Highlights (SOC Tier 1 Workflow)

1. **ECS-Compliant Multi-Source Telemetry & Filebeat Collection**:
   - Ingests structured **Elastic Common Schema (ECS v8.11)** telemetry across 4 core enterprise visibility layers: **Web (`soc.web`)**, **Linux SSH Authentication (`soc.auth`)**, **Perimeter NetFlow (`soc.network`)**, and **Windows Sysmon Endpoint (`soc.endpoint`)**.
   - Collected continuously via **Filebeat (`filestream` + `ndjson` parser)** into **Elasticsearch** (`mini-soc-ecs-*`).
2. **KQL Threat Hunting & Kibana Security Detection Rules**:
   - Automated provisioning (`elastic/setup_elastic_siem.py`) of ECS field mappings, Kibana Data Views, and **6 MITRE ATT&CK-mapped Detection Rules** (both **KQL Custom Query** and **Threshold Correlation** rules).
   - Documented **KQL Hunting Playbook** ([kql_playbook.md](elastic/kql_playbook.md)) for investigating lateral movement, brute-force bursts, web exploitation, and data exfiltration in **Kibana Discover & Security Timeline**.
3. **Periodic Infrastructure, Agent & Log Source Healthcheck**:
   - Built-in shift healthcheck script (`elastic/soc_healthcheck.py`) monitoring **Elasticsearch cluster health**, **Kibana rule engine status**, **Filebeat spool activity**, and **per-source ingestion lag** to immediately detect **Silent Log Sources**.
4. **Automated IOC Enrichment, Safe Defanging & Tier 2 Case Escalation**:
   - Enriches offending external indicators via **VirusTotal v3** & **AbuseIPDB v2** (with SQLite TTL caching), defangs malicious indicators (`185.190.140[.]22`, `hxxp://...`), synthesizes **Explainable AI (XAI)** triage notes via local **Ollama (`qwen2.5:3b`)**, and automatically opens **Kibana Security Cases** (`elastic/elastic_ai_triage.py --create-case`) for Tier 2 escalation.
   - Also includes a lightweight standalone **SQLite WAL + Flask/Socket.IO SOC Workbench** (`run_soc.py`) for offline portable testing without Docker.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Sources["1. Multi-Layer Log Sources (ECS v8)"]
        W["Web Server<br/>(SQLi / Path Traversal)"]
        A["Linux SSH Auth<br/>(Brute-Force)"]
        N["Firewall NetFlow<br/>(Port Scan / C2 / Exfil)"]
        E["Windows Endpoint<br/>(Mimikatz / PS -enc / Registry)"]
    end

    subgraph Agent["2. Log Forwarding"]
        FB["Filebeat Agent<br/>(filestream NDJSON)"]
        HC["soc_healthcheck.py<br/>(SIEM, Agent & Silent-Log Check)"]
    end

    subgraph SIEM["3. Elastic Security (ELK 8.15)"]
        ES[("Elasticsearch<br/>mini-soc-ecs-*")]
        KB["Kibana Security<br/>• KQL Discover & Timeline<br/>• 6 MITRE Detection Rules<br/>• Incident Cases"]
    end

    subgraph Triage["4. Tier 1 Triage & Enrichment"]
        TI["VirusTotal v3 + AbuseIPDB v2<br/>+ Safe IOC Defanging"]
        AI["elastic_ai_triage.py<br/>Local Ollama (qwen2.5:3b)<br/>Tier 2 Escalation Report"]
    end

    W & A & N & E -->|"logs/ecs/*.ndjson"| FB --> ES <--> KB
    HC -. "Periodic Health Probe" .-> FB & ES & KB
    KB <-->|"Signals & Cases API"| AI
    AI <--> TI
```

---

## Live Elastic SIEM Operational Walkthrough (Screenshots)

### 1. Multi-Source ECS v8 Telemetry Ingestion in Kibana Discover
Normalized events (`ecs.version: 8.11.0`) shipped across `soc.web`, `soc.auth`, `soc.network`, and `soc.endpoint` with structured host, user, IP, process, and registry fields for KQL threat hunting:
![Kibana Discover ECS Telemetry](docs/screenshots/01_kibana_discover_ecs.jpg)

### 2. Automated Detection Rules Triggering Live Alerts in Elastic Security
Custom **KQL Query** and **Threshold Correlation** rules detecting Port Scanning, Web LFI/SQLi, SSH Brute-Force, and Endpoint Malware/Persistence mapped to **MITRE ATT&CK**:
![Kibana Security Detection Alerts](docs/screenshots/02_kibana_security_alerts.jpg)

### 3. Automated Incident Case Queue & Tier 2 Escalation Handover
Open Elastic Security alerts are automatically triaged by `elastic_ai_triage.py` (combining **VirusTotal / AbuseIPDB** enrichment, indicator defanging, and local **Ollama `qwen2.5:3b`** synthesis) and pushed into **Kibana Cases**:
![Kibana Cases Queue](docs/screenshots/03_kibana_cases_queue.jpg)

![Kibana Case AI Escalation Detail](docs/screenshots/04_kibana_case_detail.jpg)

### 4. Periodic SIEM, Collector Agent & Silent-Log-Source Healthcheck
Routine Tier 1 infrastructure healthcheck (`soc_healthcheck.py`) verifying **Elasticsearch cluster health (`GREEN`)**, active Kibana Detection Rules (`6`), local Ollama readiness, and flagging **Silent Log Sources (`>5m` ingestion lag)**:
![SOC Tier 1 Infrastructure Healthcheck](docs/screenshots/05_soc_healthcheck_cli.jpg)

---

## Detection Rules & MITRE ATT&CK Coverage

| Rule ID | Rule Type | Detection Logic (KQL / Threshold) | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `mini_soc_ssh_bruteforce` | **Threshold** | `event.dataset: "soc.auth" and event.outcome: "failure"` (`>= 5` per `source.ip`) | `High` | `T1110.001` (Password Guessing) |
| `mini_soc_web_sqli` | **KQL Query** | `event.dataset: "soc.web" and url.original: (*union*select* or *1=1* or *user_tables*)` | `High` | `T1190` (Exploit Public-Facing App) |
| `mini_soc_web_traversal` | **KQL Query** | `event.dataset: "soc.web" and url.original: (*../* or *..%5c* or *etc/passwd*)` | `High` | `T1083` (File & Directory Discovery) |
| `mini_soc_network_portscan` | **Threshold** | `event.dataset: "soc.network" and event.action: "deny"` (`>= 8` per `source.ip`) | `Medium` | `T1046` (Network Service Discovery) |
| `mini_soc_data_exfiltration` | **KQL Query** | `event.dataset: "soc.network" and network.bytes > 10000000` (`> 10 MB` outbound) | `Critical` | `T1048` (Exfiltration) |
| `mini_soc_endpoint_malware` | **KQL Query** | `process.command_line: (*mimikatz* or *-enc* or *nc.exe*) or registry.path: *CurrentVersion*Run*` | `Critical` | `T1003.001`, `T1059.001`, `T1547.001` |

---

## Quick Start — Elastic SIEM Mode (Recommended)

### Option A: Local Docker Stack (Elasticsearch + Kibana + Filebeat)
```bash
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Start Elasticsearch, Kibana & Filebeat (tuned to ~1GB ES Heap)
docker compose up -d

# 3. Provision ECS Index Template, Data View & 6 Kibana Detection Rules
python elastic/setup_elastic_siem.py

# 4. Generate initial burst of multi-source ECS logs (or run continuous simulators)
python web_simulator.py --burst 60
python auth_simulator.py --burst 25
python network_simulator.py --burst 40
python endpoint_simulator.py --burst 30
```
* **Kibana Console**: `http://127.0.0.1:5601` (Login: `elastic` / `SocLab2026!`)

### Option B: Elastic Cloud (Zero Local Docker RAM)
1. Create a free deployment on **Elastic Cloud**, copy `ELASTIC_URL`, `KIBANA_URL`, and `ELASTIC_PASSWORD` into `.env`, and set `cloud.id` / `cloud.auth` in `elastic/filebeat.cloud.yml`.
2. Run `python elastic/setup_elastic_siem.py` and start `filebeat.exe -e -c elastic/filebeat.cloud.yml`.

### Run SOC Tier 1 Operations (Healthcheck & Automated Case Triage)
```bash
# Periodic healthcheck of SIEM cluster, Filebeat spool & Silent Log Sources
python elastic/soc_healthcheck.py

# Enrich open Elastic Security Alerts via VirusTotal/AbuseIPDB + Ollama & open Kibana Cases
python elastic/elastic_ai_triage.py --limit 3 --create-case
```

---

## Quick Start — Standalone Lightweight Workbench Mode (No Docker Required)
For environments without Docker/ELK, the repository also provides a self-contained **SQLite WAL + IsolationForest ML + 5-Step Agentic AI Flask/WebSocket Workbench**:
```bash
python setup_ollama.py --auto-pull
python run_soc.py
# Open http://127.0.0.1:5000
```

---

## Repository Structure

```text
├── docker-compose.yml              # Single-node Elasticsearch 8.15 + Kibana + Filebeat stack
├── ecs_logger.py                   # ECS v8.11 nested JSON formatter for all 4 log sources
├── elastic/
│   ├── filebeat.docker.yml         # Filebeat NDJSON collector config (Docker)
│   ├── filebeat.cloud.yml          # Filebeat collector config (Elastic Cloud)
│   ├── setup_elastic_siem.py       # Auto-provisions ECS template, Data View & 6 Kibana Rules
│   ├── soc_healthcheck.py          # Periodic SIEM, Filebeat & Silent-Log-Source healthcheck
│   ├── elastic_ai_triage.py        # Enriches Elastic Alerts (VT/AbuseIPDB + Ollama) -> Kibana Cases
│   └── kql_playbook.md             # KQL Threat Hunting queries & Tier 1 Triage SOP
├── rules/                          # Local YAML Sigma-style correlation rules
├── threat_intel_service.py         # Hybrid VirusTotal v3 + AbuseIPDB v2 client with SQLite cache
├── mitre_kb.py                     # MITRE ATT&CK v15 Technique & Tactic mapping engine
├── defang.py                       # IOC extractor & safe indicator defanging utility
├── detection_engine.py             # Standalone Tier A (Rule) + Tier B (IsolationForest ML) engine
├── llm_worker.py                   # Standalone 5-step Agentic AI SOC Analyst worker
├── dashboard.py & templates/       # Standalone real-time WebSocket SOC Workbench
└── *_simulator.py / log_feeder.py  # Dual-mode telemetry & attack scenario generators (Raw + ECS)
```
