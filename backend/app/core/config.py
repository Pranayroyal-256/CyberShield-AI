import os
from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

_BACKEND_ROOT = Path(__file__).resolve().parents[2]

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_BACKEND_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "CyberShield AI"
    APP_ENV: str = "development"
    DEBUG: bool = False

    # Security
    JWT_SECRET_KEY: str = "dev-only-insecure-change-in-production-32chars-min"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 120

    # Database (PostgreSQL in production; configurable SQLite fallback for local dev/testing)
    DATABASE_URL: str = "sqlite:///./cybershield_dev.db"

    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # File upload constraints
    UPLOAD_DIR: str = "./private_uploads"
    REPORTS_DIR: str = "./reports_output"
    MAX_UPLOAD_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB

    # Optional External Threat Intelligence Providers (backend-only)
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    URLHAUS_API_KEY: str = ""

    # Optional LLM Copilot Integration (backend-only; deterministic fallback if unset)
    LLM_PROVIDER: str = "none"
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "gpt-4o-mini"
    LLM_BASE_URL: str = ""

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, value):
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value


@lru_cache
def get_settings() -> Settings:
    settings = Settings()

    database_url = make_url(settings.DATABASE_URL)
    if (
        database_url.get_backend_name() == "sqlite"
        and database_url.database not in (None, "", ":memory:")
        and not database_url.database.startswith("file:")
    ):
        database_path = Path(database_url.database).expanduser()
        if not database_path.is_absolute():
            database_path = _BACKEND_ROOT / database_path
        settings.DATABASE_URL = database_url.set(
            database=str(database_path.resolve())
        ).render_as_string(hide_password=False)

    for path_setting in ("UPLOAD_DIR", "REPORTS_DIR"):
        path = Path(getattr(settings, path_setting)).expanduser()
        if not path.is_absolute():
            path = _BACKEND_ROOT / path
        setattr(settings, path_setting, str(path.resolve()))

    os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
    os.makedirs(settings.REPORTS_DIR, exist_ok=True)
    return settings
