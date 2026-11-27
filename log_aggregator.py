"""Layer 2: High-throughput Log Aggregator, URL-decoded Normalizer & O(1) Threat Intel Enricher."""
import json
import os
import re
import time
from datetime import datetime
from urllib.parse import unquote_plus

from db_utils import get_db, init_db

INTEL_FILE = "logs/intel.json"
BATCH_LIMIT = 200

# Cached Threat Intel state (reloaded only when file mtime changes)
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


# Pre-compiled Regex Parsers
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
    match = WEB_LOG_RE.match(line)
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
    parts = line.split()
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

    timestamp, src_ip, sport, dst_ip, dport, proto, tx_bytes, rx_bytes, action = parts

    severity = "low"
    sig_id = "net_flow_allow"
    name = "Network Connection Allowed"

    if action == "DENY":
        severity = "medium"
        sig_id = "net_flow_deny"
        name = "Network Connection Blocked"

    tx_int = int(tx_bytes)
    rx_int = int(rx_bytes)
    if tx_int > 10_000_000:  # >10 MB outbound transfer
        severity = "high"
        sig_id = "net_data_exfil"
        name = "High Volume Network Transmit"

    exts = {
        "sport": int(sport),
        "dport": int(dport),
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
    try:
        data = json.loads(line.strip())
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
            "host": data["host"],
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
            "timestamp": data["timestamp"],
            "source": "endpoint",
            "signature_id": sig_id,
            "name": name,
            "severity": severity,
            "source_ip": None,
            "dest_ip": None,
            "user": data["user"],
            "extensions": exts,
        }
    except Exception:
        return None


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

    malicious_ips = iocs["malicious_ips"]
    intel_details = []

    if src_ip and src_ip in malicious_ips:
        intel_details.append(f"Source IP {src_ip} in Malicious IPs feed")
    if dest_ip and dest_ip in malicious_ips:
        intel_details.append(f"Destination IP {dest_ip} in Malicious IPs feed")

    for domain in iocs["malicious_domains"]:
        if domain in cmdline or domain in path_str:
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
                # Handle log rotation or truncation safely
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
