"""SentinelAI Backend Configuration."""
from pathlib import Path
import os
import secrets

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = DATA_DIR / "models"
DATA_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)

APP_NAME = "SentinelAI"
APP_VERSION = "2.0.0"

# Security
SECRET_KEY = os.getenv("SENTINEL_SECRET_KEY") or secrets.token_hex(32)
TOKEN_TTL_HOURS = int(os.getenv("TOKEN_TTL_HOURS", "24"))

# Storage: Uses MongoDB when MONGO_URI is set and reachable, else SQLite fallback.
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "sentinel_ai")
MONGO_FORCE = os.getenv("MONGO_FORCE", "false").lower() == "true"
SQLITE_PATH = DATA_DIR / "sentinel.db"

# Optional External Threat Intel & AI Integrations
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

# CORS
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:3000",
    ).split(",")
    if origin.strip()
]

# Risk Scoring Thresholds
SEVERITY_BANDS = [
    (75, "Critical"),
    (50, "High"),
    (25, "Medium"),
    (0, "Low"),
]
