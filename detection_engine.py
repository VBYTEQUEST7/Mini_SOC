"""Layer 3: Upgraded 3-Tier Detection Engine.
- Tier A: Sigma-style YAML Rule Engine v2 (URL-decoded match, threshold + time-window correlation, cooldown deduplication)
- Tier B: Online IsolationForest Anomaly Detector with O(1) in-memory sliding window & FP suppression
- Tier C: Direct SQLite persistent AI queue handoff to llm_worker.py
"""
import json
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

import pandas as pd
import requests
import yaml
from sklearn.ensemble import IsolationForest

from config import (
    ALERT_COOLDOWN_SECONDS,
    DASHBOARD_TRIGGER_URL,
    ML_CONTAMINATION,
    ML_RETRAIN_INTERVAL_SECONDS,
    ML_WINDOW_SECONDS,
)
from db_utils import get_db, init_db


def load_rules(rules_dir: str = "rules") -> list[dict]:
    rules = []
    if not os.path.exists(rules_dir):
        return rules

    for filename in sorted(os.listdir(rules_dir)):
        if filename.endswith((".yaml", ".yml")):
            filepath = os.path.join(rules_dir, filename)
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    rule_data = yaml.safe_load(f)
                    if rule_data and "id" in rule_data:
                        rules.append(rule_data)
            except Exception as e:
                print(f"[Tier A] Error reading rule {filename}: {e}")
    return rules


class RuleCorrelationEngine:
    """Evaluates YAML rules with URL-decoding and threshold/window correlation."""

    def __init__(self, rules: list[dict]):
        self.rules = rules
        # (rule_id, group_key) -> deque of unix timestamps
        self.hit_windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def reload(self, rules: list[dict]) -> None:
        self.rules = rules

    def evaluate(self, event: dict, now_ts: float | None = None) -> list[tuple[dict, int]]:
        """Return list of (matched_rule, window_hit_count) that crossed threshold."""
        now_ts = now_ts if now_ts is not None else time.time()
        triggered = []

        source = event["source"]
        sig_id = event["signature_id"] or ""
        raw_decoded = unquote_plus(event["raw_message"] or "").lower()
        ext_decoded = unquote_plus(event["extensions"] or "").lower()
        haystack = f"{raw_decoded}\n{ext_decoded}".replace("\\\\", "\\")

        for rule in self.rules:
            if rule.get("source") != source:
                continue

            detection = rule.get("detection", {})
            allowed_sigs = detection.get("signature_ids", [])
            keywords = detection.get("keywords", [])

            sig_match = bool(allowed_sigs) and sig_id in allowed_sigs
            kw_match = any(kw.lower() in haystack for kw in keywords)

            if not (sig_match or kw_match):
                continue

            threshold = int(detection.get("threshold", 1))
            window_sec = int(detection.get("window_seconds", 60))
            group_field = detection.get("group_by", "source_ip")

            group_val = event.get(group_field)
            if not group_val and event.get("extensions"):
                try:
                    group_val = json.loads(event["extensions"]).get(group_field)
                except Exception:
                    group_val = None
            group_key = str(group_val or "local")

            if threshold <= 1:
                triggered.append((rule, 1))
                continue

            dq = self.hit_windows[(rule["id"], group_key)]
            dq.append(now_ts)
            cutoff = now_ts - window_sec
            while dq and dq[0] < cutoff:
                dq.popleft()

            if len(dq) >= threshold:
                hit_count = len(dq)
                dq.clear()  # Reset burst window once threshold fires; cooldown handles follow-ups
                triggered.append((rule, hit_count))

        return triggered


class MLAnomalyDetector:
    """Tier B IsolationForest with zero-SQL in-memory 10-second sliding windows."""

    FEATURE_COLS = ["event_count", "total_bytes", "deny_ratio", "avg_hour"]

    def __init__(self):
        self.clf = IsolationForest(
            n_estimators=75,
            contamination=ML_CONTAMINATION,
            random_state=42,
        )
        self.is_trained = False
        # source_ip -> deque of (unix_ts, bytes_total, is_deny)
        self.live_windows: dict[str, deque[tuple[float, int, int]]] = defaultdict(deque)

    @staticmethod
    def _extract_ext_metrics(ext_str: str | None) -> tuple[int, int]:
        if not ext_str:
            return 0, 0
        try:
            exts = json.loads(ext_str)
            total_b = (
                int(exts.get("bytes_tx", 0))
                + int(exts.get("bytes_rx", 0))
                + int(exts.get("bytes", 0))
            )
            is_deny = 1 if exts.get("action") == "DENY" or int(exts.get("status", 200)) >= 400 else 0
            return total_b, is_deny
        except Exception:
            return 0, 0

    def record_event(self, event: dict, now_ts: float | None = None) -> None:
        src_ip = event.get("source_ip")
        if not src_ip or event.get("source") not in ("web", "network", "auth"):
            return
        now_ts = now_ts if now_ts is not None else time.time()
        total_b, is_deny = self._extract_ext_metrics(event.get("extensions"))
        dq = self.live_windows[src_ip]
        dq.append((now_ts, total_b, is_deny))
        cutoff = now_ts - ML_WINDOW_SECONDS
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def train_model(self) -> bool:
        one_hour_ago = (datetime.now() - timedelta(hours=1)).isoformat()
        with get_db() as conn:
            df = pd.read_sql_query(
                """
                SELECT timestamp, source_ip, extensions
                FROM normalized_events
                WHERE source_ip IS NOT NULL AND timestamp > ?
                """,
                conn,
                params=(one_hour_ago,),
            )

        if len(df) < 50:
            return False

        df["dt"] = pd.to_datetime(df["timestamp"], format="ISO8601", errors="coerce")
        df = df.dropna(subset=["dt"])
        if len(df) < 50:
            return False

        df["hour"] = df["dt"].dt.hour
        metrics = df["extensions"].apply(self._extract_ext_metrics)
        df["bytes"] = [m[0] for m in metrics]
        df["is_deny"] = [m[1] for m in metrics]
        df["time_bin"] = df["dt"].dt.floor(f"{ML_WINDOW_SECONDS}s")

        grouped = (
            df.groupby(["source_ip", "time_bin"])
            .agg(
                event_count=("timestamp", "count"),
                total_bytes=("bytes", "sum"),
                deny_ratio=("is_deny", "mean"),
                avg_hour=("hour", "mean"),
            )
            .reset_index()
        )

        X = grouped[self.FEATURE_COLS].fillna(0)
        if len(X) < 25:
            return False

        try:
            self.clf.fit(X)
            self.is_trained = True
            print(f"[Tier B - ML] Retrained IsolationForest on {len(X)} 10s-windows.", flush=True)
            return True
        except Exception as e:
            print(f"[Tier B - ML] Training error: {e}")
            return False

    def check_anomaly(self, source_ip: str, now_ts: float | None = None) -> tuple[float, bool, dict]:
        if not self.is_trained or not source_ip:
            return 0.0, False, {}

        now_ts = now_ts if now_ts is not None else time.time()
        dq = self.live_windows.get(source_ip)
        if not dq:
            return 0.0, False, {}

        cutoff = now_ts - ML_WINDOW_SECONDS
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        if not dq:
            return 0.0, False, {}

        event_count = len(dq)
        total_bytes = sum(item[1] for item in dq)
        deny_ratio = sum(item[2] for item in dq) / event_count
        hour = datetime.now().hour

        feature_vector = pd.DataFrame(
            [[event_count, total_bytes, deny_ratio, hour]],
            columns=self.FEATURE_COLS,
        )

        pred = self.clf.predict(feature_vector)[0]
        raw_score = self.clf.score_samples(feature_vector)[0]
        anomaly_score_pct = float(min(max((-raw_score - 0.3) * 200, 0), 100))

        # Require meaningful volume/bytes/deny surge so low-rate idle noise isn't flagged
        is_anomaly = (pred == -1) and (event_count >= 6 or total_bytes >= 5_000_000)
        stats = {
            "event_count": event_count,
            "total_bytes": total_bytes,
            "deny_ratio": round(deny_ratio * 100, 1),
        }
        return anomaly_score_pct, is_anomaly, stats


def notify_dashboard(alert_id: int, event_type: str = "new") -> None:
    try:
        requests.post(
            DASHBOARD_TRIGGER_URL,
            json={"alert_id": alert_id, "event_type": event_type},
            timeout=0.5,
        )
    except requests.RequestException:
        pass


def upsert_alert(
    conn,
    *,
    event_id: int,
    timestamp: str,
    tier: str,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    source_ip: str | None,
    user: str | None,
    ml_score: float | None = None,
) -> tuple[int | None, bool]:
    """Insert a new alert or coalesce into an active alert within cooldown.
    Returns (alert_id, is_new). Returns (None, False) if suppressed by analyst False Positive.
    """
    try:
        ref_dt = datetime.fromisoformat(timestamp)
    except (ValueError, TypeError):
        ref_dt = datetime.now()
    fp_cutoff = (ref_dt - timedelta(minutes=10)).isoformat()
    cooldown_cutoff = (ref_dt - timedelta(seconds=ALERT_COOLDOWN_SECONDS)).isoformat()

    # 1. Suppress if analyst marked this exact rule + IP/user as False Positive recently
    fp_row = conn.execute(
        """
        SELECT id FROM alerts
        WHERE tier = ? AND rule_id = ?
          AND COALESCE(source_ip, '') = COALESCE(?, '')
          AND status = 'False Positive'
          AND last_seen > ?
        LIMIT 1
        """,
        (tier, rule_id, source_ip, fp_cutoff),
    ).fetchone()
    if fp_row:
        return None, False

    # 2. Deduplicate / coalesce repeated alerts within cooldown window
    existing = conn.execute(
        """
        SELECT id, dedup_count FROM alerts
        WHERE tier = ? AND rule_id = ?
          AND COALESCE(source_ip, '') = COALESCE(?, '')
          AND COALESCE(user, '') = COALESCE(?, '')
          AND status != 'False Positive'
          AND last_seen > ?
        ORDER BY id DESC LIMIT 1
        """,
        (tier, rule_id, source_ip, user, cooldown_cutoff),
    ).fetchone()

    if existing:
        alert_id = existing["id"]
        conn.execute(
            """
            UPDATE alerts
            SET dedup_count = COALESCE(dedup_count, 1) + 1,
                last_seen = ?,
                event_id = ?,
                ml_score = COALESCE(?, ml_score)
            WHERE id = ?
            """,
            (timestamp, event_id, ml_score, alert_id),
        )
        return alert_id, False

    # 3. Create fresh alert and enqueue AI analysis job atomically
    cur = conn.execute(
        """
        INSERT INTO alerts (
            event_id, timestamp, tier, rule_id, title, description,
            severity, source_ip, user, ml_score, dedup_count, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            event_id,
            timestamp,
            tier,
            rule_id,
            title,
            description,
            severity,
            source_ip,
            user,
            ml_score,
            timestamp,
        ),
    )
    alert_id = cur.lastrowid
    prio = 20 if severity == "critical" else (10 if severity == "high" else 5)
    conn.execute(
        "INSERT OR IGNORE INTO ai_jobs (alert_id, state, priority) VALUES (?, 'pending', ?)",
        (alert_id, prio),
    )
    return alert_id, True


def main():
    init_db()
    print("[Detection Engine] 3-Tier Engine v2 started (Threshold Correlation + Cooldown Dedup)...")

    rules = load_rules()
    print(f"[Tier A] Loaded {len(rules)} YAML detection rules.")
    rule_engine = RuleCorrelationEngine(rules)
    detector = MLAnomalyDetector()

    with get_db() as conn:
        row = conn.execute("SELECT MAX(id) AS max_id FROM normalized_events").fetchone()
        last_event_id = row["max_id"] if row and row["max_id"] else 0

    print(f"[Detection Engine] Resuming from Event ID: {last_event_id}", flush=True)
    last_ml_training_time = 0.0
    last_rule_reload_time = time.time()

    while True:
        try:
            now_ts = time.time()

            # Periodically retrain ML model and hot-reload YAML rules
            if now_ts - last_ml_training_time > ML_RETRAIN_INTERVAL_SECONDS:
                detector.train_model()
                last_ml_training_time = now_ts

            if now_ts - last_rule_reload_time > 15:
                rule_engine.reload(load_rules())
                last_rule_reload_time = now_ts

            with get_db() as conn:
                new_events = conn.execute(
                    """
                    SELECT id, timestamp, source, signature_id, name, severity,
                           source_ip, user, raw_message, extensions
                    FROM normalized_events
                    WHERE id > ?
                    ORDER BY id ASC LIMIT 250
                    """,
                    (last_event_id,),
                ).fetchall()

                if new_events:
                    notifications: list[tuple[int, str]] = []
                    candidate_ml_ips: dict[str, dict] = {}

                    for ev_row in new_events:
                        event = dict(ev_row)
                        event_id = event["id"]
                        last_event_id = event_id

                        # Feed in-memory ML sliding window (O(1), 0 SQL queries)
                        detector.record_event(event, now_ts)
                        if event["source_ip"] and event["source"] in ("web", "network", "auth"):
                            candidate_ml_ips[event["source_ip"]] = event

                        # Tier A: Rule Engine with threshold/window correlation
                        matched = rule_engine.evaluate(event, now_ts)
                        for rule, hit_count in matched:
                            desc = rule["description"]
                            if hit_count > 1:
                                desc = f"{desc} (Observed {hit_count} matching events within window)."

                            # Escalate severity to critical if Threat Intel matched on the underlying event
                            sev = "critical" if event["severity"] == "critical" else rule["level"]
                            alert_id, is_new = upsert_alert(
                                conn,
                                event_id=event_id,
                                timestamp=event["timestamp"],
                                tier="Tier A - Rule",
                                rule_id=rule["id"],
                                title=rule["title"],
                                description=desc,
                                severity=sev,
                                source_ip=event["source_ip"],
                                user=event["user"],
                            )
                            if alert_id:
                                notifications.append((alert_id, "new" if is_new else "updated"))
                                if is_new:
                                    print(
                                        f"[ALERT][Tier A] {rule['title']} | IP={event['source_ip'] or 'local'} (Alert #{alert_id})",
                                        flush=True,
                                    )

                    # Tier B: Evaluate ML Anomaly once per active IP in this batch
                    for src_ip, last_ev in candidate_ml_ips.items():
                        ml_score, is_anomaly, stats = detector.check_anomaly(src_ip, now_ts)
                        if is_anomaly:
                            desc = (
                                f"IsolationForest flagged IP {src_ip}: "
                                f"{stats['event_count']} events, {stats['total_bytes']:,} bytes, "
                                f"{stats['deny_ratio']}% denied/errors in {ML_WINDOW_SECONDS}s window."
                            )
                            alert_id, is_new = upsert_alert(
                                conn,
                                event_id=last_ev["id"],
                                timestamp=last_ev["timestamp"],
                                tier="Tier B - ML",
                                rule_id="ml_isolation_forest",
                                title="Anomalous Traffic Pattern Detected",
                                description=desc,
                                severity="high",
                                source_ip=src_ip,
                                user=None,
                                ml_score=round(ml_score, 1),
                            )
                            if alert_id:
                                notifications.append((alert_id, "new" if is_new else "updated"))
                                if is_new:
                                    print(
                                        f"[ALERT][Tier B] ML Anomaly IP={src_ip} Score={ml_score:.1f}% (Alert #{alert_id})",
                                        flush=True,
                                    )

                    conn.commit()
                    for aid, ev_type in notifications:
                        notify_dashboard(aid, ev_type)

            time.sleep(0.4)

        except KeyboardInterrupt:
            print("\n[Detection Engine] Stopped.")
            break
        except Exception as e:
            print(f"[Detection Engine] Loop error: {e}")
            time.sleep(1)


if __name__ == "__main__":
    main()
