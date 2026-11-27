"""Centralized configuration for the 4-Layer AI Mini SIEM."""
import os
import re

# Database
DB_FILE = os.getenv("SOC_DB", "siem.db")

# Ollama Local LLM settings (unified across AI Worker & Dashboard)
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
OLLAMA_TAGS_URL = os.getenv("OLLAMA_TAGS_URL", "http://127.0.0.1:11434/api/tags")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b")

# Analyst output language locked to English ('en') by default for consistency
SOC_LANG = os.getenv("SOC_LANG", "en").lower()

# Dashboard internal webhook
DASHBOARD_HOST = os.getenv("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", "5000"))
DASHBOARD_TRIGGER_URL = f"http://{DASHBOARD_HOST}:{DASHBOARD_PORT}/api/alert_trigger"

# Detection Engine tuning
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "180"))
ML_RETRAIN_INTERVAL_SECONDS = int(os.getenv("ML_RETRAIN_INTERVAL_SECONDS", "30"))
ML_WINDOW_SECONDS = 10
ML_CONTAMINATION = float(os.getenv("ML_CONTAMINATION", "0.04"))

# AI Worker settings
AI_MAX_ATTEMPTS = int(os.getenv("AI_MAX_ATTEMPTS", "3"))
AI_POLL_SECONDS = float(os.getenv("AI_POLL_SECONDS", "0.8"))

THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", flags=re.DOTALL | re.IGNORECASE)

# Matches CJK (Chinese/Japanese/Korean) characters or Vietnamese diacritics
NON_ENGLISH_RE = re.compile(
    r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af"
    r"àáạảãâầấậẩẫăằắặẳẵèéẹẻẽêềếệểễìíịỉĩòóọỏõôồốộổỗơờớợởỡùúụủũưừứựửữỳýỵỷỹđ]",
    flags=re.IGNORECASE,
)


def strip_thinking(text: str) -> str:
    """Remove <think>...</think> blocks emitted by reasoning models (e.g. DeepSeek-R1)."""
    if not text:
        return ""
    return THINK_BLOCK_RE.sub("", text).strip()


def contains_non_english(text: str) -> bool:
    """Return True if text contains CJK characters or Vietnamese diacritics."""
    if not text:
        return False
    return bool(NON_ENGLISH_RE.search(text))
