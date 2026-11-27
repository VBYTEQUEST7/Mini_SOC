"""SQLite connection factory, WAL tuning, schema setup, and safe migrations."""
import sqlite3
from config import DB_FILE


def get_db(db_path: str = DB_FILE, row_factory: bool = True) -> sqlite3.Connection:
    """Return a concurrency-safe SQLite connection with WAL mode enabled."""
    conn = sqlite3.connect(db_path, timeout=15)
    if row_factory:
        conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path: str = DB_FILE) -> None:
    """Initialize all Mini SIEM tables, safe column migrations, and indexes."""
    with get_db(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS normalized_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source TEXT,
                signature_id TEXT,
                name TEXT,
                severity TEXT,
                source_ip TEXT,
                dest_ip TEXT,
                user TEXT,
                geoip_country TEXT,
                threat_intel_match INTEGER DEFAULT 0,
                raw_message TEXT,
                extensions TEXT
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER,
                timestamp TEXT,
                tier TEXT,
                rule_id TEXT,
                title TEXT,
                description TEXT,
                severity TEXT,
                source_ip TEXT,
                user TEXT,
                ml_score REAL,
                status TEXT DEFAULT 'New',
                dedup_count INTEGER DEFAULT 1,
                last_seen TEXT,
                analyst_note TEXT,
                llm_narrative TEXT,
                llm_mitigation TEXT,
                mitre_tactics TEXT,
                FOREIGN KEY(event_id) REFERENCES normalized_events(id)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_jobs (
                alert_id INTEGER PRIMARY KEY,
                state TEXT NOT NULL DEFAULT 'pending',
                priority INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Safe forward migrations for ai_jobs
        ai_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(ai_jobs)").fetchall()
        }
        if "priority" not in ai_cols:
            conn.execute("ALTER TABLE ai_jobs ADD COLUMN priority INTEGER NOT NULL DEFAULT 0")

        # Safe forward migrations for existing siem.db databases
        existing_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
        }
        migrations = {
            "rule_id": "ALTER TABLE alerts ADD COLUMN rule_id TEXT",
            "dedup_count": "ALTER TABLE alerts ADD COLUMN dedup_count INTEGER DEFAULT 1",
            "last_seen": "ALTER TABLE alerts ADD COLUMN last_seen TEXT",
            "analyst_note": "ALTER TABLE alerts ADD COLUMN analyst_note TEXT",
        }
        for col, ddl in migrations.items():
            if col not in existing_cols:
                conn.execute(ddl)

        # Backfill defaults on legacy rows
        conn.execute("UPDATE alerts SET dedup_count = 1 WHERE dedup_count IS NULL")
        conn.execute("UPDATE alerts SET last_seen = timestamp WHERE last_seen IS NULL")

        # High-impact indexes to eliminate full-table scans
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON normalized_events(timestamp)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_src_ts ON normalized_events(source_ip, timestamp)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_events_source ON normalized_events(source)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(tier, rule_id, source_ip, last_seen)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_sev_status ON alerts(severity, status)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ai_jobs_prio ON ai_jobs(state, priority DESC, alert_id DESC)"
        )
