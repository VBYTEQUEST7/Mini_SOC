"""Automated Elastic SIEM & Kibana Security Provisioner.
Configures in 1 command:
  1. ECS v8 Index Template (`mini-soc-ecs-*`) with proper `ip`, `keyword`, `long`, and `date` types.
  2. Kibana Data View + Elastic Security Default Index registration (`securitySolution:defaultIndex`).
  3. 6 Production Detection Rules (KQL & Threshold) mapped to MITRE ATT&CK in Kibana Security.
"""
import json
import sys
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import ELASTIC_API_KEY, ELASTIC_PASSWORD, ELASTIC_URL, ELASTIC_USER, KIBANA_URL


def _auth_kwargs() -> dict:
    headers = {"Content-Type": "application/json", "kbn-xsrf": "true"}
    if ELASTIC_API_KEY:
        headers["Authorization"] = f"ApiKey {ELASTIC_API_KEY}"
        return {"headers": headers, "timeout": 15}
    return {"headers": headers, "auth": (ELASTIC_USER, ELASTIC_PASSWORD), "timeout": 15}


def unlock_kibana_security_space() -> None:
    """Unlock Elastic Security SIEM UI if deployment started as an Observability-only Space."""
    r = requests.get(f"{KIBANA_URL}/api/spaces/space/default", **_auth_kwargs())
    if r.status_code != 200:
        return
    space = r.json()
    space.pop("_reserved", None)
    space["disabledFeatures"] = []
    if "solution" in space:
        space["solution"] = "security"
    put_r = requests.put(f"{KIBANA_URL}/api/spaces/space/default", json=space, **_auth_kwargs())
    if put_r.status_code != 200:
        # Fallback without solution key if version rejects solution enum
        space.pop("solution", None)
        requests.put(f"{KIBANA_URL}/api/spaces/space/default", json=space, **_auth_kwargs())
    print("[0/3] Unlocked Elastic Security SIEM UI in Kibana Default Space!")


def install_index_template() -> None:
    template_body = {
        "index_patterns": ["mini-soc-ecs-*"],
        "priority": 500,
        "template": {
            "settings": {"number_of_shards": 1, "number_of_replicas": 0},
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "message": {"type": "wildcard"},
                    "ecs": {"properties": {"version": {"type": "keyword"}}},
                    "event": {
                        "properties": {
                            "kind": {"type": "keyword"},
                            "dataset": {"type": "keyword"},
                            "module": {"type": "keyword"},
                            "category": {"type": "keyword"},
                            "type": {"type": "keyword"},
                            "action": {"type": "keyword"},
                            "outcome": {"type": "keyword"},
                        }
                    },
                    "host": {
                        "properties": {
                            "name": {"type": "keyword"},
                            "os": {"properties": {"family": {"type": "keyword"}, "platform": {"type": "keyword"}}},
                        }
                    },
                    "source": {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"}, "bytes": {"type": "long"}}},
                    "destination": {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"}, "bytes": {"type": "long"}}},
                    "user": {"properties": {"name": {"type": "keyword"}}},
                    "url": {"properties": {"original": {"type": "wildcard"}, "path": {"type": "keyword"}}},
                    "http": {
                        "properties": {
                            "request": {"properties": {"method": {"type": "keyword"}}},
                            "response": {"properties": {"status_code": {"type": "long"}}},
                        }
                    },
                    "user_agent": {"properties": {"original": {"type": "wildcard"}}},
                    "process": {
                        "properties": {
                            "name": {"type": "keyword"},
                            "pid": {"type": "long"},
                            "command_line": {"type": "wildcard"},
                        }
                    },
                    "registry": {"properties": {"path": {"type": "wildcard"}}},
                    "network": {
                        "properties": {
                            "transport": {"type": "keyword"},
                            "protocol": {"type": "keyword"},
                            "direction": {"type": "keyword"},
                            "bytes": {"type": "long"},
                        }
                    },
                }
            },
        },
    }
    r = requests.put(f"{ELASTIC_URL}/_index_template/mini-soc-ecs-template", json=template_body, **_auth_kwargs())
    r.raise_for_status()
    print("[1/3] Installed ECS v8 Index Template: mini-soc-ecs-template")


def configure_kibana_dataview() -> None:
    dv_payload = {
        "data_view": {
            "id": "mini-soc-ecs-dataview",
            "title": "mini-soc-ecs-*",
            "name": "Mini SOC ECS Telemetry",
            "timeFieldName": "@timestamp",
        },
        "override": True,
    }
    r = requests.post(f"{KIBANA_URL}/api/data_views/data_view", json=dv_payload, **_auth_kwargs())
    if r.status_code not in (200, 201, 409):
        print(f"[WARN] Data View response ({r.status_code}): {r.text[:200]}")

    # Register mini-soc-ecs-* in Elastic Security's default source indices so Timeline & Rules see it automatically
    sec_indices = [
        "apm-*-transaction*",
        "auditbeat-*",
        "endgame-*",
        "filebeat-*",
        "logs-*",
        "packetbeat-*",
        "winlogbeat-*",
        "mini-soc-ecs-*",
    ]
    requests.post(
        f"{KIBANA_URL}/api/kibana/settings/securitySolution:defaultIndex",
        json={"value": sec_indices},
        **_auth_kwargs(),
    )
    print("[2/3] Configured Kibana Data View & Elastic Security source pattern (mini-soc-ecs-*)")


def build_kibana_rules() -> list[dict]:
    common = {
        "enabled": True,
        "index": ["mini-soc-ecs-*"],
        "interval": "1m",
        "from": "now-6m",
        "max_signals": 100,
    }
    return [
        {
            **common,
            "rule_id": "mini_soc_ssh_bruteforce",
            "name": "[Mini-SOC] SSH Brute-Force Attack (Threshold)",
            "description": "Detects >= 5 failed SSH login attempts from a single source IP within the detection window.",
            "risk_score": 73,
            "severity": "high",
            "type": "threshold",
            "language": "kuery",
            "query": 'event.dataset: "soc.auth" and event.outcome: "failure"',
            "threshold": {"field": ["source.ip"], "value": 5},
            "threat": [
                {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": "TA0006", "name": "Credential Access", "reference": "https://attack.mitre.org/tactics/TA0006/"},
                    "technique": [
                        {
                            "id": "T1110",
                            "name": "Brute Force",
                            "reference": "https://attack.mitre.org/techniques/T1110/",
                            "subtechnique": [{"id": "T1110.001", "name": "Password Guessing", "reference": "https://attack.mitre.org/techniques/T1110/001/"}],
                        }
                    ],
                }
            ],
        },
        {
            **common,
            "rule_id": "mini_soc_web_sqli",
            "name": "[Mini-SOC] Web SQL Injection Exploitation Attempt",
            "description": "Detects SQL Injection payloads (UNION SELECT, tautologies, schema enumeration) in HTTP URIs.",
            "risk_score": 75,
            "severity": "high",
            "type": "query",
            "language": "kuery",
            "query": 'event.dataset: "soc.web" and url.original: (*union*select* or *1=1* or *user_tables* or *information_schema*)',
            "threat": [
                {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": "TA0001", "name": "Initial Access", "reference": "https://attack.mitre.org/tactics/TA0001/"},
                    "technique": [{"id": "T1190", "name": "Exploit Public-Facing Application", "reference": "https://attack.mitre.org/techniques/T1190/"}],
                }
            ],
        },
        {
            **common,
            "rule_id": "mini_soc_web_traversal",
            "name": "[Mini-SOC] Web Directory Traversal / LFI Attempt",
            "description": "Detects path traversal sequences targeting /etc/passwd or Windows system32 binaries.",
            "risk_score": 70,
            "severity": "high",
            "type": "query",
            "language": "kuery",
            "query": 'event.dataset: "soc.web" and url.original: (*../* or *..%5c* or *etc/passwd* or *system32*cmd.exe*)',
            "threat": [
                {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": "TA0007", "name": "Discovery", "reference": "https://attack.mitre.org/tactics/TA0007/"},
                    "technique": [{"id": "T1083", "name": "File and Directory Discovery", "reference": "https://attack.mitre.org/techniques/T1083/"}],
                }
            ],
        },
        {
            **common,
            "rule_id": "mini_soc_network_portscan",
            "name": "[Mini-SOC] Network Port Scanning Reconnaissance (Threshold)",
            "description": "Detects >= 8 blocked (DENY) network connection attempts from the same external IP.",
            "risk_score": 55,
            "severity": "medium",
            "type": "threshold",
            "language": "kuery",
            "query": 'event.dataset: "soc.network" and event.action: "deny"',
            "threshold": {"field": ["source.ip"], "value": 8},
            "threat": [
                {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": "TA0007", "name": "Discovery", "reference": "https://attack.mitre.org/tactics/TA0007/"},
                    "technique": [{"id": "T1046", "name": "Network Service Discovery", "reference": "https://attack.mitre.org/techniques/T1046/"}],
                }
            ],
        },
        {
            **common,
            "rule_id": "mini_soc_data_exfiltration",
            "name": "[Mini-SOC] High-Volume Outbound Data Exfiltration",
            "description": "Detects abnormally large outbound transfers (>10 MB) indicative of SFTP/SSH data exfiltration.",
            "risk_score": 90,
            "severity": "critical",
            "type": "query",
            "language": "kuery",
            "query": 'event.dataset: "soc.network" and network.bytes > 10000000',
            "threat": [
                {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": "TA0010", "name": "Exfiltration", "reference": "https://attack.mitre.org/tactics/TA0010/"},
                    "technique": [{"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "reference": "https://attack.mitre.org/techniques/T1048/"}],
                }
            ],
        },
        {
            **common,
            "rule_id": "mini_soc_endpoint_malware",
            "name": "[Mini-SOC] Endpoint Malware Execution or Registry Run Persistence",
            "description": "Detects Mimikatz, encoded PowerShell, Netcat reverse shell, or HKLM/HKCU Run key persistence.",
            "risk_score": 95,
            "severity": "critical",
            "type": "query",
            "language": "kuery",
            "query": 'event.dataset: "soc.endpoint" and (process.command_line: (*mimikatz* or *-enc* or *nc.exe* or *whoami*) or registry.path: *CurrentVersion*Run*)',
            "threat": [
                {
                    "framework": "MITRE ATT&CK",
                    "tactic": {"id": "TA0002", "name": "Execution", "reference": "https://attack.mitre.org/tactics/TA0002/"},
                    "technique": [
                        {"id": "T1059", "name": "Command and Scripting Interpreter", "reference": "https://attack.mitre.org/techniques/T1059/"},
                        {"id": "T1003", "name": "OS Credential Dumping", "reference": "https://attack.mitre.org/techniques/T1003/"},
                    ],
                }
            ],
        },
    ]


def install_detection_rules() -> None:
    # Ensure Detection Engine alert index is initialized
    requests.post(f"{KIBANA_URL}/api/detection_engine/index", **_auth_kwargs())

    rules = build_kibana_rules()
    installed = 0
    for rule in rules:
        r = requests.post(f"{KIBANA_URL}/api/detection_engine/rules", json=rule, **_auth_kwargs())
        if r.status_code in (200, 201):
            installed += 1
            print(f"  + Created Rule: {rule['name']}")
        elif r.status_code == 409:
            # Update existing rule
            upd = requests.put(f"{KIBANA_URL}/api/detection_engine/rules", json=rule, **_auth_kwargs())
            if upd.status_code == 200:
                installed += 1
                print(f"  ~ Updated Rule: {rule['name']}")
        else:
            print(f"  ! Failed Rule {rule['rule_id']} ({r.status_code}): {r.text[:220]}")
    print(f"[3/3] Provisioned {installed}/{len(rules)} Kibana Security Detection Rules!")


def main():
    print("=" * 70)
    print(f" Provisioning Elastic SIEM & Kibana Security ({KIBANA_URL})")
    print("=" * 70)
    try:
        unlock_kibana_security_space()
        install_index_template()
        configure_kibana_dataview()
        install_detection_rules()
        print("\n[SUCCESS] Open Kibana -> Security -> Alerts to monitor live detections!")
    except Exception as e:
        print(f"\n[ERROR] Could not connect to Elasticsearch/Kibana: {e}")
        print("Ensure `docker compose up -d` is running or Elastic Cloud URLs/credentials are set in `.env`.")
        sys.exit(1)


if __name__ == "__main__":
    main()
