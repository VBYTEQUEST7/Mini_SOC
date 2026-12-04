# SOC Tier 1 — Kibana KQL Hunting & Triage Playbook

Use these **Kibana Query Language (KQL)** queries directly inside **Kibana → Analytics → Discover** or **Kibana → Security → Timelines** against the `mini-soc-ecs-*` Data View.

---

## 1. Ready-to-Use KQL Threat Hunting Queries

### A. Hunt SSH Brute-Force & Credential Stuffing (`T1110.001`)
```kql
event.dataset: "soc.auth" and event.outcome: "failure"
```
* **Check for compromise after brute-force (Successful login from external IP)**:
```kql
event.dataset: "soc.auth" and event.outcome: "success" and not source.ip: (10.0.0.0/8 or 172.16.0.0/12 or 192.168.0.0/16)
```

### B. Hunt Web SQL Injection & Automated Vulnerability Scanners (`T1190`, `T1595.002`)
```kql
event.dataset: "soc.web" and (url.original: (*union*select* or *1=1* or *user_tables*) or user_agent.original: (*sqlmap* or *Nikto*))
```

### C. Hunt Directory Traversal / Local File Inclusion (`T1083`)
```kql
event.dataset: "soc.web" and url.original: (*../* or *..%5c* or *etc/passwd* or *system32*)
```

### D. Hunt Network Port Scanning & C2 Beaconing (`T1046`, `T1071`)
```kql
event.dataset: "soc.network" and event.action: "deny"
```
* **Hunt High-Volume Outbound Data Exfiltration (`> 10 MB`, `T1048`)**:
```kql
event.dataset: "soc.network" and network.bytes > 10000000
```

### E. Hunt Endpoint Malware Execution & Registry Persistence (`T1003.001`, `T1059.001`, `T1547.001`)
```kql
event.dataset: "soc.endpoint" and (process.command_line: (*mimikatz* or *-enc* or *nc.exe* or *whoami*) or registry.path: *CurrentVersion*Run*)
```

### F. Full Kill-Chain Pivot on a Suspicious IP (e.g. `185.190.140.22`)
```kql
source.ip: "185.190.140.22" or destination.ip: "185.190.140.22"
```

---

## 2. Standard SOC Tier 1 Alert Triage & Escalation SOP

1. **Detect & Acknowledge**: Open **Kibana → Security → Alerts**, sort by `Severity: Critical / High`, and mark the alert `In Progress`.
2. **Context Pivot in Timeline**: Click **Investigate in Timeline** on `source.ip` or `host.name` to verify whether reconnaissance (`deny` port scans or `failure` SSH logins) was followed by a `"success"` outcome or outbound data transfer.
3. **IOC Enrichment & AI Case Report**: Run `python elastic/elastic_ai_triage.py` to enrich the attacker IP via **VirusTotal + AbuseIPDB**, defang indicators (`185.190.140[.]22`), and generate a structured Tier 2 Escalation Report via local **Ollama (`qwen2.5:3b`)**.
4. **Classify & Escalate**:
   - **False Positive (FP)**: Document benign business justification in Analyst Notes, close alert, and propose rule exception/threshold tuning.
   - **True Positive (TP)**: Create a **Kibana Case**, attach the defanged Markdown report from `reports/`, and escalate to Tier 2 / Incident Response with immediate containment recommendations (Perimeter Firewall block + Endpoint isolation).
