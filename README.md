# AI-Powered 4-Layer Mini SIEM (SOC Workbench v2.5)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask%20%2B%20Socket.IO-Real--Time-000000?logo=flask)
![Scikit-Learn](https://img.shields.io/badge/ML-Isolation%20Forest-F7931E?logo=scikitlearn&logoColor=white)
![Ollama](https://img.shields.io/badge/Local%20LLM-Qwen2.5%20%7C%20Ollama-4F46E5)
![SQLite](https://img.shields.io/badge/Storage-SQLite%20WAL-003B57?logo=sqlite)

A lightweight, fully local **4-Layer Security Information and Event Management (SIEM)** platform that simulates end-to-end **Security Operations Center (SOC)** workflows—combining **Sigma-style correlation rules**, **online unsupervised Machine Learning (`IsolationForest`)**, and an **asynchronous local LLM Incident Analyst (Ollama)** with a real-time **Flask + WebSocket SOC Workbench**.

Designed to run 100% offline on standard laptops (CPU-friendly, zero cloud dependencies, zero data leakage).

---

## System Architecture

```mermaid
flowchart TD
    subgraph L1["Layer 1 — Telemetry & Threat Intel Simulators"]
        W["web_simulator.py<br/>(HTTP / SQLi / LFI)"]
        A["auth_simulator.py<br/>(SSH Syslog / Brute Force)"]
        N["network_simulator.py<br/>(NetFlow / Port Scan / C2 / Exfil)"]
        E["endpoint_simulator.py<br/>(Process & Registry JSON)"]
        TI["threat_intel.py<br/>(Dynamic IOC Feed)"]
    end

    subgraph L2["Layer 2 — High-Throughput Normalization & Enrichment"]
        AGG["log_aggregator.py<br/>• Real-time file tailing & batch inserts<br/>• URL-decoded payload normalization<br/>• O(1) Threat Intel IOC & GeoIP enrichment"]
        DB[("siem.db (SQLite WAL)<br/>normalized_events | alerts | ai_jobs")]
    end

    subgraph L3["Layer 3 — 3-Tier Detection & Async AI Triage"]
        TA["Tier A: RuleCorrelationEngine<br/>Sigma-style YAML + Threshold/Window + Cooldown Dedup"]
        TB["Tier B: MLAnomalyDetector<br/>Online IsolationForest + O(1) RAM Sliding Window"]
        TC["Tier C: llm_worker.py (Async VIP Queue)<br/>Ollama qwen2.5:1.5b • MITRE Mapping • Remediation"]
    end

    subgraph L4["Layer 4 — Real-Time SOC Workbench (Flask + Socket.IO)"]
        UI["dashboard.py + templates/index.html<br/>• Live WebSocket Alert Stream & Multi-Filter Search<br/>• XSS-Sanitized Evidence Viewer & Analyst Notes<br/>• Interactive Ask AI Lead & Markdown Incident Export"]
    end

    W & A & N & E --> AGG
    TI -. "mtime-cached IOCs" .-> AGG
    AGG --> DB
    DB --> TA & TB
    TA & TB -->|"Upsert & Dedup Alert"| DB
    DB <-->|"VIP Priority Queue"| TC
    TA & TB & TC -. "WebSocket Push" .-> UI
    UI <--> DB
```

---

## Key Engineering Highlights (v2.5 Upgrades)

| Area | Engineering Design | Why It Matters |
| :--- | :--- | :--- |
| **Concurrency & Storage** | **SQLite WAL Mode** (`PRAGMA journal_mode=WAL`), batched `executemany()` writes, and composite B-Tree indexes. | Eliminates `database is locked` errors across 9 concurrent processes and removes full-table scans as telemetry grows. |
| **Evasion-Resilient Parsing** | `urllib.parse.unquote_plus` normalization + JSON path normalization + `mtime`-cached `set` IOC lookups (`O(1)`). | Catches URL-encoded attacks (`%20union%20select`, `..%5c..%5c`) that bypass naive raw-string matching. |
| **Anti-Alert-Fatigue Engine** | **Threshold + Time-Window Correlation** (`threshold`, `window_seconds`, `group_by`), **180s Cooldown Deduplication** (`×N` badge), and **False-Positive Suppression**. | Prevents single mistyped SSH passwords from raising false Brute Force alerts and coalesces attack bursts instead of flooding analysts. |
| **Zero-SQL ML Scoring** | Online `IsolationForest` retrained every 30s paired with an **in-memory 10-second sliding `deque`** per IP (`event_count`, `total_bytes`, `deny_ratio`, `avg_hour`). | Removes `N+1` SQL/Pandas queries from the real-time event loop (`O(1)` per event). |
| **VIP Priority AI Queue** | Persistent SQLite `ai_jobs` queue with **On-Demand VIP Boosting** (`priority=100` on UI click, `priority=200` on Re-analyze), CPU-tuned context (`num_ctx=768`), burst rule caching, and **Strict English-Only CJK/Diacritic Guards**. | Prevents queue starvation on CPU hardware, cuts LLM latency by ~3–4×, defends against log prompt injection, and guarantees consistent English triage output. |
| **Hardened SOC Workbench** | Strict client-side HTML escaping (`escapeHtml`), live multi-criteria search/filtering, analyst investigation notes, and **1-click `.md` Incident Report export**. | Protects SOC analysts against Stored/DOM XSS embedded in malicious HTTP User-Agents or URIs. |

---

## Detection Coverage Matrix

| Rule / Detector | Source | Logic / Threshold | Severity | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `rule_web_sqli` | `web` | Decoded SQLi keywords (`union select`, `'or 1=1`, `information_schema`) | `High` | Initial Access (`T1190`) |
| `rule_web_traversal` | `web` | Directory traversal / LFI (`../`, `..\`, `/etc/passwd`, `cmd.exe`) | `High` | Initial Access / Collection |
| `rule_auth_bruteforce` | `auth` | `>= 5` failed SSH logins within `60s` grouped by `source_ip` | `High` | Credential Access (`T1110`) |
| `rule_network_portscan` | `network` | `>= 8` blocked (`DENY`) connections within `30s` grouped by `source_ip` | `Medium` | Discovery (`T1046`) |
| `rule_network_exfiltration` | `network` | Outbound transfer `> 10 MB` (`net_data_exfil` signature) | `Critical` | Exfiltration (`T1048`) |
| `rule_endpoint_malware` | `endpoint` | Suspicious processes (`mimikatz`, `powershell -enc`, `nc -e`, `whoami /priv`) or Registry `CurrentVersion\Run` persistence | `Critical` | Execution / Persistence / PrivEsc |
| `ml_isolation_forest` | `web`, `network`, `auth` | Unsupervised 4D anomaly detection over 10s sliding windows | `High` | Reconnaissance / C2 / Exfiltration |
| **Threat Intel Match** | All | Dynamic IP & domain IOC enrichment from `logs/intel.json` | Escalates to `Critical` | Command & Control |

---

## Project Structure

```text
├── config.py                 # Centralized settings, LLM tuning & English-only output guards
├── db_utils.py               # SQLite WAL connection factory, schema & auto-migrations
├── run_soc.py                # Unified 1-command supervisor for all services & simulators
├── log_aggregator.py         # Layer 2: Real-time log tailer, normalizer & IOC enricher
├── detection_engine.py       # Layer 3: Tier A (YAML Correlation) + Tier B (IsolationForest)
├── llm_worker.py             # Layer 3: Tier C Async VIP Ollama Analyst Worker
├── dashboard.py              # Layer 4: Flask + Socket.IO REST & Real-time API backend
├── templates/
│   └── index.html            # Layer 4: Dark-mode SOC Workbench UI
├── rules/                    # Sigma-style YAML detection rules (hot-reloaded every 15s)
│   ├── auth_bruteforce.yaml
│   ├── endpoint_malware.yaml
│   ├── network_exfiltration.yaml
│   ├── network_portscan.yaml
│   ├── web_sqli.yaml
│   └── web_traversal.yaml
├── web_simulator.py          # Layer 1: Apache/Nginx HTTP traffic & attack simulator
├── auth_simulator.py         # Layer 1: Linux OpenSSH syslog & brute-force simulator
├── network_simulator.py      # Layer 1: NetFlow firewall, port scan, C2 & exfil simulator
├── endpoint_simulator.py     # Layer 1: Windows process & registry telemetry simulator
├── threat_intel.py           # Layer 1: Live Threat Intelligence IOC feed generator
├── benchmark_llm.py          # Local Ollama model latency & JSON compliance benchmark
└── requirements.txt          # Python package dependencies
```

---

## Quick Start

### 1. Prerequisites
1. **Python 3.10+** (or Conda virtual environment).
2. **[Ollama](https://ollama.com/)** installed locally with a lightweight model pulled:
   ```bash
   ollama serve
   ollama pull qwen2.5:1.5b
   ```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Launch the Entire Stack (1 Command)
Use the unified orchestrator `run_soc.py` to start the Log Aggregator, 3-Tier Detection Engine, Async AI Worker, Web Dashboard, and all 5 Simulators in a single terminal:

```bash
python run_soc.py
```

Useful flags:
```bash
# Run core SIEM + Dashboard only (without log simulators)
python run_soc.py --no-simulators

# Override Ollama model or Dashboard port
python run_soc.py --model qwen2.5:3b --port 5000
```

Open your browser at **`http://127.0.0.1:5000`** to access the SOC Workbench. Press **`Ctrl + C`** in the terminal to stop all child processes cleanly.

---

## Configuration (Environment Variables)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SOC_DB` | `siem.db` | Path to the SQLite database file |
| `OLLAMA_URL` | `http://127.0.0.1:11434/api/generate` | Ollama generation endpoint |
| `OLLAMA_MODEL` | `qwen2.5:1.5b` | Local LLM model used by Tier C Worker & Ask AI |
| `DASHBOARD_PORT` | `5000` | Web Dashboard HTTP/WebSocket port |
| `ALERT_COOLDOWN_SECONDS` | `180` | Deduplication window (seconds) for repeated identical alerts |
| `ML_CONTAMINATION` | `0.04` | Expected anomaly proportion for `IsolationForest` |

---

## REST API Overview

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/alerts` | List alerts with `severity`, `status`, `tier`, and `q` (search) filters |
| `GET` | `/api/alert/<id>` | Fetch incident details, correlated logs, and boost alert to **VIP AI Priority** |
| `POST` | `/api/alert/<id>/status` | Update status (`New`, `Acknowledged`, `False Positive`) |
| `POST` | `/api/alert/<id>/note` | Save analyst investigation notes |
| `POST` | `/api/alert/<id>/reanalyze` | Force fresh `#1` priority Ollama re-analysis |
| `GET` | `/api/alert/<id>/export` | Download formatted Markdown Incident Report (`.md`) |
| `POST` | `/api/ask_ai` | Interactive contextual Q&A with the AI SOC Lead |
| `GET` | `/api/stats` | Aggregated metrics for Chart.js visualizations |
| `GET` | `/api/system_health` | Live event counts, AI queue telemetry, and Ollama health status |
