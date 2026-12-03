from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.database.session import get_db

router = APIRouter(prefix="/api", tags=["Health"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)):
    settings = get_settings()
    db_status = "connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    db_backend = "postgresql" if "postgresql" in settings.DATABASE_URL else "sqlite"

    return {
        "status": "healthy" if db_status == "connected" else "degraded",
        "service": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": {
            "status": db_status,
            "dialect": db_backend,
        },
        "integrations": {
            "virustotal": bool(settings.VIRUSTOTAL_API_KEY),
            "abuseipdb": bool(settings.ABUSEIPDB_API_KEY),
            "urlhaus": bool(settings.URLHAUS_API_KEY),
            "llm_copilot": settings.LLM_PROVIDER != "none" and bool(settings.LLM_API_KEY),
        },
    }
