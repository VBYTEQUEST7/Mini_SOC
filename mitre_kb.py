"""Authoritative MITRE ATT&CK Technique & Tactic Mapping Knowledge Base.
Prevents small local LLMs from hallucinating invalid MITRE Technique IDs.
"""

MITRE_TECHNIQUES_DB = {
    "T1190": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1110.001": {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1046": {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1083": {
        "id": "T1083",
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1083/",
    },
    "T1059.001": {
        "id": "T1059.001",
        "name": "Command & Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
    },
    "T1059.003": {
        "id": "T1059.003",
        "name": "Command & Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/003/",
    },
    "T1003.001": {
        "id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1003/001/",
    },
    "T1547.001": {
        "id": "T1547.001",
        "name": "Boot or Logon Autostart Execution: Registry Run Keys",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1547/001/",
    },
    "T1082": {
        "id": "T1082",
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "url": "https://attack.mitre.org/techniques/T1082/",
    },
    "T1071.001": {
        "id": "T1071.001",
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
    },
    "T1095": {
        "id": "T1095",
        "name": "Non-Application Layer Protocol (Netcat Reverse Shell)",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1095/",
    },
    "T1048": {
        "id": "T1048",
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "url": "https://attack.mitre.org/techniques/T1048/",
    },
    "T1595.002": {
        "id": "T1595.002",
        "name": "Active Scanning: Vulnerability Scanning",
        "tactic": "Reconnaissance",
        "url": "https://attack.mitre.org/techniques/T1595/002/",
    },
}

RULE_TO_TECHNIQUES = {
    "rule_web_sqli": ["T1190", "T1595.002"],
    "rule_web_traversal": ["T1190", "T1083"],
    "rule_auth_bruteforce": ["T1110.001"],
    "rule_network_portscan": ["T1046"],
    "rule_network_exfiltration": ["T1048"],
    "ml_isolation_forest": ["T1046", "T1071.001"],
}


def map_alert_to_mitre(alert: dict, evidence_text: str) -> list[dict]:
    """Deterministically map an alert & its raw log evidence to validated MITRE ATT&CK techniques."""
    matched_ids: list[str] = []

    def _add(tid: str):
        if tid in MITRE_TECHNIQUES_DB and tid not in matched_ids:
            matched_ids.append(tid)

    rule_id = (alert.get("rule_id") or "").lower()
    for tid in RULE_TO_TECHNIQUES.get(rule_id, []):
        _add(tid)

    haystack = f"{alert.get('title', '')} {alert.get('description', '')} {evidence_text}".lower()

    if "mimikatz" in haystack or "lsadump" in haystack:
        _add("T1003.001")
    if "powershell" in haystack:
        _add("T1059.001")
    if "nc.exe" in haystack or "nc -e" in haystack:
        _add("T1095")
        _add("T1059.003")
    if "currentversion\\run" in haystack or "currentversion\\\\run" in haystack or "registry" in haystack:
        _add("T1547.001")
    if "whoami" in haystack:
        _add("T1082")
    if "union select" in haystack or "1=1" in haystack or "sqlmap" in haystack:
        _add("T1190")
    if "../" in haystack or "..\\" in haystack or "/etc/passwd" in haystack:
        _add("T1083")
    if "failed password" in haystack:
        _add("T1110.001")
    if "exfil" in haystack or "high volume" in haystack:
        _add("T1048")
    if "nikto" in haystack or "scanner" in haystack:
        _add("T1595.002")

    if not matched_ids:
        _add("T1071.001")

    return [MITRE_TECHNIQUES_DB[tid] for tid in matched_ids[:4]]
