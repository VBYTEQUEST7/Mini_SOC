"""Centralized configuration for the Agentic AI Mini SIEM v3.0."""
import os
import re


from pathlib import Path


def _load_dotenv(dotenv_path: str | Path | None = None) -> None:
    """Lightweight .env loader (handles Windows UTF-8 BOM & resolves relative to repo root)."""
    target = Path(dotenv_path) if dotenv_path else (Path(__file__).resolve().parent / ".env")
    if not target.exists():
        return
    try:
        with open(target, "r", encoding="utf-8-sig") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                key = k.strip()
                val = v.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = val
    except OSError:
        pass


_load_dotenv()

# Database
DB_FILE = os.getenv("SOC_DB", "siem.db")

# Ollama Local LLM settings
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
OLLAMA_TAGS_URL = os.getenv("OLLAMA_TAGS_URL", "http://127.0.0.1:11434/api/tags")
OLLAMA_PULL_URL = os.getenv("OLLAMA_PULL_URL", "http://127.0.0.1:11434/api/pull")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "1024"))

# Analyst output language locked to English ('en') for consistency
SOC_LANG = "en"

# External Threat Intelligence API Keys (Optional — Hybrid Mode auto-falls back to Simulated Intel)
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
TI_CACHE_TTL_SECONDS = int(os.getenv("TI_CACHE_TTL_SECONDS", "3600"))

# Elastic SIEM / Kibana Integration (Works with both Local Docker & Elastic Cloud)
ELASTIC_URL = os.getenv("ELASTIC_URL", "http://127.0.0.1:9200").rstrip("/")
KIBANA_URL = os.getenv("KIBANA_URL", "http://127.0.0.1:5601").rstrip("/")
ELASTIC_USER = os.getenv("ELASTIC_USER", "elastic")
ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD", "SocLab2026!")
ELASTIC_API_KEY = os.getenv("ELASTIC_API_KEY", "").strip()
ELASTIC_INDEX_PATTERN = os.getenv("ELASTIC_INDEX_PATTERN", "mini-soc-ecs-*")

# Dashboard internal webhook
DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", "5000"))
DASHBOARD_TRIGGER_URL = f"http://{DASHBOARD_HOST}:{DASHBOARD_PORT}/api/alert_trigger"

# Detection Engine tuning
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "180"))
ML_RETRAIN_INTERVAL_SECONDS = int(os.getenv("ML_RETRAIN_INTERVAL_SECONDS", "30"))
ML_WINDOW_SECONDS = 10
ML_CONTAMINATION = float(os.getenv("ML_CONTAMINATION", "0.04"))

# Agentic AI Worker settings
AI_MAX_ATTEMPTS = int(os.getenv("AI_MAX_ATTEMPTS", "3"))
AI_POLL_SECONDS = float(os.getenv("AI_POLL_SECONDS", "0.8"))

THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)

NON_ENGLISH_RE = re.compile(
    r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af"
    r"àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđ]",
    flags=re.IGNORECASE,
)


def strip_thinking(text: str) -> str:
    """Remove <think>...</think> blocks emitted by reasoning models."""
    if not text:
        return ""
    return THINK_BLOCK_RE.sub("", text).strip()


def contains_non_english(text: str) -> bool:
    """Return True if text contains CJK characters or Vietnamese diacritics."""
    if not text:
        return False
    return bool(NON_ENGLISH_RE.search(text))
