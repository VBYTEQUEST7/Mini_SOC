"""Zero-Install ECS Log Shipper to Elasticsearch / Elastic Cloud (_bulk API).
Ideal when Docker or Filebeat binary is not installed locally on Windows:
reads `logs/ecs/*.ndjson` and ships events in real time (or `--once`) to Elastic SIEM.
"""
import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from config import ELASTIC_API_KEY, ELASTIC_PASSWORD, ELASTIC_URL, ELASTIC_USER


def _es_kwargs() -> dict:
    headers = {"Content-Type": "application/x-ndjson"}
    if ELASTIC_API_KEY:
        headers["Authorization"] = f"ApiKey {ELASTIC_API_KEY}"
        return {"headers": headers, "timeout": 20}
    return {"headers": headers, "auth": (ELASTIC_USER, ELASTIC_PASSWORD), "timeout": 20}


def ship_batch(docs: list[dict], index_name: str) -> int:
    if not docs:
        return 0
    payload_lines = []
    for doc in docs:
        doc.setdefault("agent", {"type": "filebeat", "name": "soc-tier1-forwarder", "version": "8.15.0"})
        payload_lines.append(json.dumps({"index": {"_index": index_name}}))
        payload_lines.append(json.dumps(doc, ensure_ascii=False))
    ndjson_body = "\n".join(payload_lines) + "\n"

    r = requests.post(f"{ELASTIC_URL}/_bulk", data=ndjson_body.encode("utf-8"), **_es_kwargs())
    r.raise_for_status()
    resp = r.json()
    if resp.get("errors"):
        first_err = next((item["index"].get("error") for item in resp["items"] if "error" in item.get("index", {})), None)
        print(f"[WARN] Partial bulk indexing error: {first_err}")
    return len(docs)


def main():
    parser = argparse.ArgumentParser(description="Ship local ECS NDJSON logs directly to Elasticsearch / Elastic Cloud.")
    parser.add_argument("--once", action="store_true", help="Ship all current events in logs/ecs/*.ndjson and exit")
    parser.add_argument("--reset-offsets", action="store_true", help="Re-ship from the beginning of all ECS files")
    args = parser.parse_args()

    ecs_dir = ROOT_DIR / "logs" / "ecs"
    ecs_dir.mkdir(parents=True, exist_ok=True)
    offset_file = ecs_dir / ".shipper_offsets.json"

    offsets: dict[str, int] = {}
    if offset_file.exists() and not args.reset_offsets:
        try:
            offsets = json.loads(offset_file.read_text(encoding="utf-8"))
        except Exception:
            offsets = {}

    print(f"[ECS Shipper] Target Elasticsearch: {ELASTIC_URL}")
    while True:
        index_name = f"mini-soc-ecs-logs-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}"
        total_shipped = 0

        for fp in sorted(ecs_dir.glob("*.ndjson")):
            key = fp.name
            pos = offsets.get(key, 0)
            size = fp.stat().st_size
            if size < pos:
                pos = 0

            batch = []
            with fp.open("r", encoding="utf-8", errors="replace") as f:
                f.seek(pos)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        batch.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                    if len(batch) >= 200:
                        total_shipped += ship_batch(batch, index_name)
                        batch.clear()
                new_pos = f.tell()

            if batch:
                total_shipped += ship_batch(batch, index_name)
            offsets[key] = new_pos

        offset_file.write_text(json.dumps(offsets, indent=2), encoding="utf-8")

        if total_shipped:
            print(f"[ECS Shipper] Shipped {total_shipped} ECS event(s) -> {index_name}", flush=True)

        if args.once:
            if total_shipped == 0:
                print("[ECS Shipper] No new unshipped events (use --reset-offsets to re-ship existing files).")
            break

        time.sleep(2.0)


if __name__ == "__main__":
    main()
