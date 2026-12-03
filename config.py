import os
from pathlib import Path
from datetime import timedelta

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _bool_env(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _database_uri() -> str:
    uri = os.getenv("DATABASE_URL") or os.getenv("SQLALCHEMY_DATABASE_URI")

    if not uri:
        return f"sqlite:///{BASE_DIR / 'database' / 'siem_ids.db'}"

    # Railway/PostgreSQL may provide postgres://
    if uri.startswith("postgres://"):
        uri = uri.replace("postgres://", "postgresql://", 1)

    return uri


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "development-only-change-me")
    SQLALCHEMY_DATABASE_URI = _database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    WTF_CSRF_ENABLED = _bool_env("WTF_CSRF_ENABLED", True)
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=int(os.getenv("SESSION_LIFETIME_MINUTES", "30")))
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool_env("SESSION_COOKIE_SECURE", False)
    LOGIN_RATE_LIMIT = os.getenv("LOGIN_RATE_LIMIT", "5 per minute")
    RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    FAILED_LOGIN_THRESHOLD = int(os.getenv("FAILED_LOGIN_THRESHOLD", "5"))
    ACCOUNT_LOCKOUT_MINUTES = int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))
    HIGH_RISK_ALERT_THRESHOLD = float(os.getenv("HIGH_RISK_ALERT_THRESHOLD", "0.75"))
    MEDIUM_RISK_ALERT_THRESHOLD = float(os.getenv("MEDIUM_RISK_ALERT_THRESHOLD", "0.45"))
    DATABASE_DIR = BASE_DIR / "database"
    LOG_DIR = BASE_DIR / "logs"
    REPORT_DIR = BASE_DIR / "reports"
    ML_DIR = BASE_DIR / "ml"
    MODEL_PATH = ML_DIR / "random_forest_ids.joblib"
    METRICS_PATH = ML_DIR / "model_metrics.txt"
    MAIL_SERVER = os.getenv("MAIL_SERVER", "")
    MAIL_PORT = int(os.getenv("MAIL_PORT", "587"))
    MAIL_USERNAME = os.getenv("MAIL_USERNAME", "")
    MAIL_PASSWORD = os.getenv("MAIL_PASSWORD", "")
    MAIL_USE_TLS = _bool_env("MAIL_USE_TLS", True)
    # Gmail and most authenticated SMTP relays require an envelope sender that
    # belongs to the authenticated account.  An explicit value can still be
    # supplied for providers that support verified sender identities.
    MAIL_DEFAULT_SENDER = os.getenv("MAIL_DEFAULT_SENDER") or os.getenv("MAIL_USERNAME", "")
    APP_BASE_URL = os.getenv("APP_BASE_URL", "")
    PASSWORD_RESET_MINUTES = int(os.getenv("PASSWORD_RESET_MINUTES", "30"))
    # Keep operational SMTP diagnostics visible during local development.
    LOG_TO_CONSOLE = _bool_env("LOG_TO_CONSOLE", True)
    # Enable explicitly for the deployment that provisions the administrator.
    BOOTSTRAP_ADMIN = _bool_env("BOOTSTRAP_ADMIN", False)
    ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").strip().lower()
    ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")


class TestingConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    LOGIN_RATE_LIMIT = "1000 per minute"
    RATELIMIT_STORAGE_URI = "memory://"
    BOOTSTRAP_ADMIN = False
