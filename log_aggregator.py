"""Layer 2: High-throughput Log Aggregator, Universal Log Parser & O(1) Threat Intel Enricher."""
import json
import os
import re
import time
from datetime import datetime
from urllib.parse import unquote_plus

from db_utils import get_db, init_db
from defang import IPV4_RE

INTEL_FILE = "logs/intel.json"
BATCH_LIMIT = 200

_intel_cache = {
    "mtime": 0.0,
    "malicious_ips": set(),
    "malicious_domains": [],
}


def get_geoip(ip: str | None) -> str:
    if not ip:
        return "Unknown"
    if ip.startswith(("192.168.", "10.", "172.16.")):
        return "Internal Network"

    geoip_map = {
        "185.190.140.22": "Netherlands",
        "203.0.113.5": "Russia",
        "198.51.100.12": "United States",
        "45.33.22.11": "Japan",
        "8.8.8.8": "United States",
        "1.1.1.1": "Australia",
    }
    if ip in geoip_map:
        return geoip_map[ip]
    if ip.startswith("198.51.100."):
        return "United States"
    return "Unknown Country"


def load_threat_intel() -> dict:
    """Return Threat Intel IOCs using mtime caching and O(1) IP set lookup."""
    if not os.path.exists(INTEL_FILE):
        return _intel_cache

    try:
        mtime = os.path.getmtime(INTEL_FILE)
        if mtime != _intel_cache["mtime"]:
            with open(INTEL_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            iocs = data.get("iocs", {})
            _intel_cache["malicious_ips"] = set(iocs.get("malicious_ips", []))
            _intel_cache["malicious_domains"] = [
                d.lower() for d in iocs.get("malicious_domains", []) if d
            ]
            _intel_cache["mtime"] = mtime
    except Exception as e:
        print(f"[Aggregator] Warning loading threat intel: {e}")

    return _intel_cache


WEB_LOG_RE = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<date>[^\]]+)\]\s+"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+(?P<status>\d+)\s+(?P<bytes>\S+)\s+"(?P<ua>[^"]*)"'
)
SSH_FAILED_RE = re.compile(
    r"sshd\[(?P<pid>\d+)\]: Failed password for (?P<invalid_type>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2"
)
SSH_ACCEPTED_RE = re.compile(
    r"sshd\[(?P<pid>\d+)\]: Accepted password for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2"
)

SQLI_PATTERNS = ("union select", "' or 1=1", "'or 1=1", "or 1=1--", "sys.user_tables", "information_schema")
TRAVERSAL_PATTERNS = ("../", "..\\", "/etc/passwd", "system32\\cmd.exe")


def parse_web_log(line: str) -> dict | None:
    match = WEB_LOG_RE.match(line.strip())
    if not match:
        return None
    gd = match.groupdict()

    status = int(gd["status"])
    raw_path = gd["path"]
    decoded_path = unquote_plus(raw_path).lower()
    ua_lower = gd["ua"].lower()

    severity = "low"
    sig_id = "web_access_normal"
    name = "Web Request Successful"

    if any(pat in decoded_path for pat in SQLI_PATTERNS):
        severity = "high"
        sig_id = "web_attack_sqli"
        name = "Web SQL Injection Attempt"
    elif any(pat in decoded_path for pat in TRAVERSAL_PATTERNS):
        severity = "high"
        sig_id = "web_attack_traversal"
        name = "Web Path Traversal Attempt"
    elif any(scanner in ua_lower for scanner in ("sqlmap", "nikto", "nmap", "nuclei")):
        severity = "medium"
        sig_id = "web_scanner_detected"
        name = "Automated Web Vulnerability Scanner"
    elif status >= 400:
        severity = "medium"
        sig_id = "web_access_error"
        name = "Web Client Error"

    try:
        bytes_val = int(gd["bytes"])
    except ValueError:
        bytes_val = 0

    exts = {
        "method": gd["method"],
        "path": raw_path,
        "decoded_path": decoded_path,
        "status": status,
        "bytes": bytes_val,
        "user_agent": gd["ua"],
    }

    try:
        dt = datetime.strptime(gd["date"].split()[0], "%d/%b/%Y:%H:%M:%S")
        iso_ts = dt.isoformat()
    except Exception:
        iso_ts = datetime.now().isoformat()

    return {
        "timestamp": iso_ts,
        "source": "web",
        "signature_id": sig_id,
        "name": name,
        "severity": severity,
        "source_ip": gd["ip"],
        "dest_ip": "127.0.0.1",
        "user": None,
        "extensions": exts,
    }


def parse_auth_log(line: str) -> dict | None:
    parts = line.strip().split()
    if len(parts) < 5:
        return None

    syslog_time_str = " ".join(parts[:3])
    try:
        current_year = datetime.now().year
        dt = datetime.strptime(f"{current_year} {syslog_time_str}", "%Y %b %d %H:%M:%S")
        iso_ts = dt.isoformat()
    except Exception:
        iso_ts = datetime.now().isoformat()

    msg_part = " ".join(parts[4:])

    failed_match = SSH_FAILED_RE.search(msg_part)
    if failed_match:
        gd = failed_match.groupdict()
        exts = {"port": int(gd["port"]), "sshd_pid": int(gd["pid"]), "action": "DENY"}
        if gd["invalid_type"]:
            exts["invalid_user"] = True
        return {
            "timestamp": iso_ts,
            "source": "auth",
            "signature_id": "ssh_login_failed",
            "name": "SSH Login Failed",
            "severity": "medium",
            "source_ip": gd["ip"],
            "dest_ip": "127.0.0.1",
            "user": gd["user"],
            "extensions": exts,
        }

    accepted_match = SSH_ACCEPTED_RE.search(msg_part)
    if accepted_match:
        gd = accepted_match.groupdict()
        return {
            "timestamp": iso_ts,
            "source": "auth",
            "signature_id": "ssh_login_success",
            "name": "SSH Login Successful",
            "severity": "low",
            "source_ip": gd["ip"],
            "dest_ip": "127.0.0.1",
            "user": gd["user"],
            "extensions": {"port": int(gd["port"]), "sshd_pid": int(gd["pid"]), "action": "ALLOW"},
        }

    return None


def parse_network_log(line: str) -> dict | None:
    parts = line.strip().split("\t")
    if len(parts) < 9:
        return None

    try:
        timestamp, src_ip, sport, dst_ip, dport, proto, tx_bytes, rx_bytes, action = parts[:9]
        tx_int = int(tx_bytes)
        rx_int = int(rx_bytes)
        sport_int = int(sport)
        dport_int = int(dport)
    except ValueError:
        return None

    severity = "low"
    sig_id = "net_flow_allow"
    name = "Network Connection Allowed"

    if action == "DENY":
        severity = "medium"
        sig_id = "net_flow_deny"
        name = "Network Connection Blocked"

    if tx_int > 10_000_000:
        severity = "high"
        sig_id = "net_data_exfil"
        name = "High Volume Network Transmit"

    exts = {
        "sport": sport_int,
        "dport": dport_int,
        "protocol": proto,
        "bytes_tx": tx_int,
        "bytes_rx": rx_int,
        "action": action,
    }

    return {
        "timestamp": timestamp,
        "source": "network",
        "signature_id": sig_id,
        "name": name,
        "severity": severity,
        "source_ip": src_ip,
        "dest_ip": dst_ip,
        "user": None,
        "extensions": exts,
    }


def parse_endpoint_log(line: str) -> dict | None:
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        data = json.loads(stripped)
        if "event_type" not in data:
            return None
        sig_id = f"endpoint_{data['event_type']}"
        name = f"Endpoint Event: {data['event_type'].replace('_', ' ').title()}"
        severity = "low"

        cmdline = data.get("cmdline", "")
        tgt_path = data.get("target_path", "")
        cmd_lower = cmdline.lower()
        tgt_lower = tgt_path.lower()

        if any(
            kw in cmd_lower
            for kw in ("mimikatz", "powershell -enc", "-executionpolicy bypass", "nc.exe", "nc -e", "whoami /priv")
        ):
            severity = "critical"
            sig_id = "endpoint_malicious_process"
            name = "Endpoint Malicious Process Spawned"
        elif "currentversion\\run" in tgt_lower or ("run" in tgt_lower and data.get("action") == "Created"):
            severity = "high"
            sig_id = "endpoint_persistence_registry"
            name = "Endpoint Startup Registry Persistence Added"

        exts = {
            "host": data.get("host", "workstation"),
            "event_type": data["event_type"],
            "details": data.get("details", ""),
        }
        if "process_name" in data:
            exts["process_name"] = data["process_name"]
            exts["cmdline"] = cmdline
        if "target_path" in data:
            exts["target_path"] = tgt_path
            exts["action"] = data.get("action")

        return {
            "timestamp": data.get("timestamp") or datetime.now().isoformat(),
            "source": "endpoint",
            "signature_id": sig_id,
            "name": name,
            "severity": severity,
            "source_ip": data.get("source_ip"),
            "dest_ip": None,
            "user": data.get("user", "SYSTEM"),
            "extensions": exts,
        }
    except Exception:
        return None


def parse_custom_fallback(line: str, source_hint: str = "custom") -> dict | None:
    """Fallback normalizer for arbitrary security logs pasted/uploaded via Web UI or CLI."""
    text = line.strip()
    if not text:
        return None

    decoded = unquote_plus(text).lower()
    ips = IPV4_RE.findall(text)
    src_ip = ips[0] if ips else None
    dst_ip = ips[1] if len(ips) > 1 else None

    severity = "medium"
    sig_id = "custom_security_event"
    name = "Ingested Security Telemetry"
    src = source_hint if source_hint != "auto" else "custom"

    if any(k in decoded for k in ("mimikatz", "powershell -enc", "nc -e", "ransomware", "reverse shell")):
        src, severity, sig_id, name = "endpoint", "critical", "endpoint_malicious_process", "Malicious Endpoint Execution"
    elif any(k in decoded for k in SQLI_PATTERNS):
        src, severity, sig_id, name = "web", "high", "web_attack_sqli", "Web SQL Injection Attempt"
    elif any(k in decoded for k in TRAVERSAL_PATTERNS):
        src, severity, sig_id, name = "web", "high", "web_attack_traversal", "Web Path Traversal Attempt"
    elif "failed password" in decoded or "authentication failure" in decoded:
        src, severity, sig_id, name = "auth", "medium", "ssh_login_failed", "Authentication Failure"
    elif "exfil" in decoded:
        src, severity, sig_id, name = "network", "critical", "net_data_exfil", "Data Exfiltration Event"
    elif "deny" in decoded or "blocked" in decoded or "drop" in decoded:
        src, severity, sig_id, name = "network", "medium", "net_flow_deny", "Firewall Blocked Connection"

    return {
        "timestamp": datetime.now().isoformat(),
        "source": src,
        "signature_id": sig_id,
        "name": name,
        "severity": severity,
        "source_ip": src_ip,
        "dest_ip": dst_ip,
        "user": None,
        "extensions": {"ingested_via": "manual_feed"},
    }


def parse_any_log(line: str, source_hint: str = "auto") -> dict | None:
    """Auto-detect log format or use source_hint, falling back to generic security parser."""
    if not line or not line.strip():
        return None
    hint_map = {
        "web": parse_web_log,
        "auth": parse_auth_log,
        "network": parse_network_log,
        "endpoint": parse_endpoint_log,
    }
    if source_hint in hint_map:
        parsed = hint_map[source_hint](line)
        if parsed:
            return parsed

    for fn in (parse_endpoint_log, parse_web_log, parse_auth_log, parse_network_log):
        parsed = fn(line)
        if parsed:
            return parsed

    return parse_custom_fallback(line, source_hint=source_hint)


PARSERS = {
    "logs/web.log": parse_web_log,
    "logs/auth.log": parse_auth_log,
    "logs/network.log": parse_network_log,
    "logs/endpoint.log": parse_endpoint_log,
}


def enrich_event(normalized: dict, raw_line: str, iocs: dict) -> tuple:
    """Enrich normalized event with Threat Intel O(1) lookup & GeoIP and return DB tuple."""
    src_ip = normalized.get("source_ip")
    dest_ip = normalized.get("dest_ip")
    exts = normalized.get("extensions", {})
    cmdline = exts.get("cmdline", "").lower()
    path_str = exts.get("decoded_path", exts.get("path", "")).lower()
    raw_lower = raw_line.lower()

    malicious_ips = iocs["malicious_ips"]
    intel_details = []

    if src_ip and src_ip in malicious_ips:
        intel_details.append(f"Source IP {src_ip} in Malicious IPs feed")
    if dest_ip and dest_ip in malicious_ips:
        intel_details.append(f"Destination IP {dest_ip} in Malicious IPs feed")

    for domain in iocs["malicious_domains"]:
        if domain in cmdline or domain in path_str or domain in raw_lower:
            intel_details.append(f"Malicious domain '{domain}' found in payload")

    threat_intel_match = 1 if intel_details else 0
    if threat_intel_match:
        normalized["severity"] = "critical"
        normalized["name"] = f"{normalized['name']} [Threat Intel Match]"
        exts["intel_details"] = "; ".join(intel_details)

    geoip_country = get_geoip(src_ip)

    return (
        normalized["timestamp"],
        normalized["source"],
        normalized["signature_id"],
        normalized["name"],
        normalized["severity"],
        src_ip,
        dest_ip,
        normalized["user"],
        geoip_country,
        threat_intel_match,
        raw_line.strip(),
        json.dumps(exts),
    )


def open_tail(file_path: str):
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    if not os.path.exists(file_path):
        open(file_path, "a", encoding="utf-8").close()
    f_obj = open(file_path, "r", encoding="utf-8", errors="replace")
    f_obj.seek(0, os.SEEK_END)
    return f_obj


def main():
    init_db()
    print("[Aggregator] Started with WAL batch-insert & O(1) IOC cache. Monitoring logs...")

    file_objects = {path: open_tail(path) for path in PARSERS}
    conn = get_db(row_factory=False)

    while True:
        try:
            iocs = load_threat_intel()
            batch_rows = []

            for path, f_obj in file_objects.items():
                try:
                    if os.path.getsize(path) < f_obj.tell():
                        f_obj.seek(0, os.SEEK_SET)
                except OSError:
                    pass

                parser_func = PARSERS[path]
                for _ in range(BATCH_LIMIT // len(PARSERS)):
                    line = f_obj.readline()
                    if not line:
                        break
                    normalized = parser_func(line)
                    if normalized:
                        batch_rows.append(enrich_event(normalized, line, iocs))

            if batch_rows:
                conn.executemany(
                    """
                    INSERT INTO normalized_events (
                        timestamp, source, signature_id, name, severity,
                        source_ip, dest_ip, user, geoip_country,
                        threat_intel_match, raw_message, extensions
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    batch_rows,
                )
                conn.commit()
                high_prio = sum(1 for r in batch_rows if r[4] in ("high", "critical"))
                print(
                    f"[Aggregator] Committed {len(batch_rows)} event(s) "
                    f"({high_prio} high/critical)",
                    flush=True,
                )
            else:
                time.sleep(0.2)

        except KeyboardInterrupt:
            print("\n[Aggregator] Stopped.")
            for f in file_objects.values():
                f.close()
            conn.close()
            break
        except Exception as e:
            print(f"[Aggregator] Loop error: {e}")
            time.sleep(1)


if __name__ == "__main__":
    main()
