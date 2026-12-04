"""SOC Tier 1 Periodic Infrastructure, Agent & Log Source Healthcheck Utility.
Validates end-to-end monitoring pipeline health:
  1. SIEM Storage (Elasticsearch cluster status & index doc count)
  2. SIEM Console (Kibana availability & active Detection Rules)
  3. Collector Agent & Log Source Freshness (detects 'Silent Log Sources' across web/auth/network/endpoint)
  4. Enrichment Tier (Local Ollama LLM & VirusTotal/AbuseIPDB configuration)
"""
import argparse
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import (
    ABUSEIPDB_API_KEY,
    ELASTIC_API_KEY,
    ELASTIC_INDEX_PATTERN,
    ELASTIC_PASSWORD,
    ELASTIC_URL,
    ELASTIC_USER,
    KIBANA_URL,
    OLLAMA_MODEL,
    OLLAMA_TAGS_URL,
    VT_API_KEY,
)

EXPECTED_DATASETS = ["soc.web", "soc.auth", "soc.network", "soc.endpoint"]


def _es_kwargs() -> dict:
    headers = {"Content-Type": "application/json", "kbn-xsrf": "true"}
    if ELASTIC_API_KEY:
        headers["Authorization"] = f"ApiKey {ELASTIC_API_KEY}"
        return {"headers": headers, "timeout": 6}
    return {"headers": headers, "auth": (ELASTIC_USER, ELASTIC_PASSWORD), "timeout": 6}


def check_local_spool() -> list[tuple[str, str, str]]:
    rows = []
    ecs_dir = Path(__file__).resolve().parent.parent / "logs" / "ecs"
    files = {
        "soc.web": ecs_dir / "web_ecs.ndjson",
        "soc.auth": ecs_dir / "auth_ecs.ndjson",
        "soc.network": ecs_dir / "network_ecs.ndjson",
        "soc.endpoint": ecs_dir / "endpoint_ecs.ndjson",
    }
    now = time.time()
    for ds, fp in files.items():
        if not fp.exists():
            rows.append((ds, "MISSING", "No local ECS spool file yet"))
            continue
        age_s = int(now - fp.stat().st_mtime)
        size_kb = fp.stat().st_size / 1024
        status = "OK" if age_s < 300 else "STALE (>5m)"
        rows.append((ds, status, f"Size={size_kb:.1f} KB, LastWrite={age_s}s ago"))
    return rows


def check_elasticsearch(max_lag_sec: int) -> tuple[bool, list[str]]:
    notes = []
    try:
        r = requests.get(f"{ELASTIC_URL}/_cluster/health", **_es_kwargs())
        r.raise_for_status()
        h = r.json()
        status = h.get("status", "unknown").upper()
        notes.append(f"[SIEM-ES] Cluster Status: {status} | Active Shards: {h.get('active_shards')}")

        # Query per-dataset ingestion freshness to detect Silent Log Sources / Filebeat drop
        agg_query = {
            "size": 0,
            "aggs": {
                "by_source": {
                    "terms": {"field": "event.dataset", "size": 10},
                    "aggs": {"latest_ts": {"max": {"field": "@timestamp"}}},
                }
            },
        }
        sr = requests.post(f"{ELASTIC_URL}/{ELASTIC_INDEX_PATTERN}/_search", json=agg_query, **_es_kwargs())
        if sr.status_code == 200:
            body = sr.json()
            total_docs = body.get("hits", {}).get("total", {}).get("value", 0)
            notes.append(f"[SIEM-ES] Indexed ECS Documents ({ELASTIC_INDEX_PATTERN}): {total_docs:,}")
            buckets = {
                b["key"]: b["latest_ts"]["value_as_string"]
                for b in body.get("aggregations", {}).get("by_source", {}).get("buckets", [])
            }
            now_utc = datetime.now(timezone.utc)
            for ds in EXPECTED_DATASETS:
                ts_str = buckets.get(ds)
                if not ts_str:
                    notes.append(f"  ! [SILENT SOURCE] {ds}: 0 events received by Elasticsearch (Check Filebeat!)")
                else:
                    dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    lag = int((now_utc - dt).total_seconds())
                    flag = "OK" if lag <= max_lag_sec else "WARNING: HIGH LAG / SILENT"
                    notes.append(f"  - [LOG SOURCE] {ds:<14} -> {flag} (Last event {lag}s ago)")
        return True, notes
    except Exception as e:
        return False, [f"[SIEM-ES] UNREACHABLE at {ELASTIC_URL} ({e})"]


def check_kibana() -> tuple[bool, str]:
    try:
        r = requests.get(f"{KIBANA_URL}/api/status", **_es_kwargs())
        r.raise_for_status()
        overall = r.json().get("status", {}).get("overall", {}).get("level", "unknown")
        rr = requests.get(f"{KIBANA_URL}/api/detection_engine/rules/_find?per_page=20", **_es_kwargs())
        rule_cnt = rr.json().get("total", 0) if rr.status_code == 200 else "N/A"
        return True, f"[KIBANA ] Status: {overall.upper()} | Enabled Detection Rules: {rule_cnt}"
    except Exception as e:
        return False, f"[KIBANA ] UNREACHABLE at {KIBANA_URL} ({e})"


def check_enrichment() -> list[str]:
    out = []
    try:
        r = requests.get(OLLAMA_TAGS_URL, timeout=2)
        models = [m.get("name") for m in r.json().get("models", [])]
        has_target = OLLAMA_MODEL in models
        out.append(f"[OLLAMA ] Online | Target Model '{OLLAMA_MODEL}': {'READY' if has_target else 'MISSING'}")
    except Exception:
        out.append("[OLLAMA ] Offline (Run `ollama serve` to enable AI Triage)")

    ti_mode = "Live API Keys Configured" if (VT_API_KEY or ABUSEIPDB_API_KEY) else "Hybrid Simulated Fallback"
    out.append(f"[TI-API ] VirusTotal={bool(VT_API_KEY)} | AbuseIPDB={bool(ABUSEIPDB_API_KEY)} ({ti_mode})")
    return out


def main():
    parser = argparse.ArgumentParser(description="SOC Tier 1 Periodic SIEM, Agent & Log Source Healthcheck.")
    parser.add_argument("--max-lag", type=int, default=300, help="Seconds before flagging a log source as silent")
    args = parser.parse_args()

    print("=" * 74)
    print(f" SOC TIER 1 INFRASTRUCTURE & AGENT HEALTHCHECK — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 74)

    print("\n1. Local Collector Spool (Filebeat Input Source):")
    for ds, st, detail in check_local_spool():
        print(f"  - {ds:<14} : {st:<12} ({detail})")

    print("\n2. Elastic SIEM & Log Source Ingestion Health:")
    _, es_lines = check_elasticsearch(args.max_lag)
    for ln in es_lines:
        print(" ", ln)

    _, kb_line = check_kibana()
    print(" ", kb_line)

    print("\n3. Threat Intelligence & Local AI Enrichment Tier:")
    for ln in check_enrichment():
        print(" ", ln)
    print("=" * 74)


if __name__ == "__main__":
    main()
