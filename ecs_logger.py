"""Elastic Common Schema (ECS v8.11) NDJSON Logger for Filebeat & Elastic Security.
Emits properly nested ECS JSON documents (`logs/ecs/*.ndjson`) so Kibana Security
Timeline, Entity Analytics (IPs, Users, Hosts), and KQL Detection Rules work natively.
"""
import json
import os
from datetime import datetime, timezone

ECS_DIR = os.path.join("logs", "ecs")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def append_ecs_event(dataset: str, doc: dict) -> None:
    """Append a single nested ECS v8 event line to `logs/ecs/<dataset>.ndjson`."""
    os.makedirs(ECS_DIR, exist_ok=True)
    base = {
        "@timestamp": doc.pop("@timestamp", None) or utc_now_iso(),
        "ecs": {"version": "8.11.0"},
    }
    base.update(doc)
    filepath = os.path.join(ECS_DIR, f"{dataset}.ndjson")
    with open(filepath, "a", encoding="utf-8") as f:
        f.write(json.dumps(base, ensure_ascii=False) + "\n")


def build_web_ecs(
    *,
    src_ip: str,
    method: str,
    url_path: str,
    status_code: int,
    bytes_sent: int,
    user_agent: str,
    raw_message: str,
    host_name: str = "web-prod-01",
) -> dict:
    outcome = "success" if status_code < 400 else "failure"
    return {
        "@timestamp": utc_now_iso(),
        "event": {
            "kind": "event",
            "dataset": "soc.web",
            "module": "apache",
            "category": ["web", "network"],
            "type": ["access"],
            "action": "http_request",
            "outcome": outcome,
        },
        "host": {"name": host_name},
        "source": {"ip": src_ip},
        "destination": {"ip": "10.0.0.80", "port": 80},
        "http": {
            "request": {"method": method},
            "response": {"status_code": status_code, "body": {"bytes": bytes_sent}},
        },
        "url": {"original": url_path, "path": url_path.split("?", 1)[0]},
        "user_agent": {"original": user_agent},
        "network": {"protocol": "http", "transport": "tcp", "bytes": bytes_sent},
        "message": raw_message.strip(),
    }


def build_auth_ecs(
    *,
    src_ip: str,
    src_port: int,
    user_name: str,
    accepted: bool,
    pid: int,
    raw_message: str,
    host_name: str = "auth-srv",
) -> dict:
    return {
        "@timestamp": utc_now_iso(),
        "event": {
            "kind": "event",
            "dataset": "soc.auth",
            "module": "system",
            "category": ["authentication", "session"],
            "type": ["start" if accepted else "info"],
            "action": "ssh_login",
            "outcome": "success" if accepted else "failure",
        },
        "host": {"name": host_name, "os": {"family": "linux", "platform": "ubuntu"}},
        "source": {"ip": src_ip, "port": src_port},
        "destination": {"ip": "10.0.0.5", "port": 22},
        "user": {"name": user_name},
        "process": {"name": "sshd", "pid": pid},
        "network": {"transport": "tcp", "protocol": "ssh"},
        "message": raw_message.strip(),
    }


def build_network_ecs(
    *,
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    proto: str,
    bytes_tx: int,
    bytes_rx: int,
    action: str,
    raw_message: str,
    host_name: str = "edge-fw-01",
) -> dict:
    allowed = action.upper() == "ALLOW"
    return {
        "@timestamp": utc_now_iso(),
        "event": {
            "kind": "event",
            "dataset": "soc.network",
            "module": "netflow",
            "category": ["network"],
            "type": ["connection", "allowed" if allowed else "denied"],
            "action": "allow" if allowed else "deny",
            "outcome": "success" if allowed else "failure",
        },
        "host": {"name": host_name},
        "source": {"ip": src_ip, "port": src_port, "bytes": bytes_tx},
        "destination": {"ip": dst_ip, "port": dst_port, "bytes": bytes_rx},
        "network": {
            "transport": proto.lower(),
            "bytes": bytes_tx + bytes_rx,
            "direction": "outbound" if src_ip.startswith(("192.168.", "10.", "172.16.")) else "inbound",
        },
        "message": raw_message.strip(),
    }


def build_endpoint_ecs(event_dict: dict) -> dict:
    ev_type = event_dict.get("event_type", "process_creation")
    is_proc = ev_type == "process_creation"
    doc = {
        "@timestamp": utc_now_iso(),
        "event": {
            "kind": "event",
            "dataset": "soc.endpoint",
            "module": "sysmon",
            "category": ["process"] if is_proc else ["registry", "configuration"],
            "type": ["start"] if is_proc else ["change"],
            "action": ev_type,
            "outcome": "success",
        },
        "host": {
            "name": event_dict.get("host", "workstation-01"),
            "os": {"family": "windows", "platform": "windows"},
        },
        "user": {"name": event_dict.get("user", "SYSTEM")},
        "process": {
            "name": event_dict.get("process_name", "unknown.exe"),
            "command_line": event_dict.get("cmdline", event_dict.get("details", "")),
        },
        "message": json.dumps(event_dict),
    }
    if "target_path" in event_dict:
        doc["registry"] = {
            "path": event_dict["target_path"],
            "data": {"strings": [event_dict.get("details", "")]},
        }
    return doc
