from contextlib import asynccontextmanager
import threading
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.core.config import get_settings
from app.core.logging import logger
from app.database.base import Base
from app.database.session import engine
import app.models  # noqa: F401
from app.routes.anomaly import router as anomaly_router
from app.routes.auth import router as auth_router
from app.routes.copilot import router as copilot_router
from app.routes.dashboard import router as dashboard_router
from app.routes.forensics import router as forensics_router
from app.routes.health import router as health_router
from app.routes.history import router as history_router
from app.routes.investigations import router as investigations_router
from app.routes.mitre import router as mitre_router
from app.routes.monitoring import router as monitoring_router
from app.routes.posture import router as posture_router
from app.routes.reports import router as reports_router
from app.routes.scans import router as scans_router
from app.routes.threats import router as threats_router

settings = get_settings()


def _warm_heavy_libraries() -> None:
    try:
        import pandas  # noqa: F401
        from sklearn.ensemble import IsolationForest  # noqa: F401
        import reportlab.platypus  # noqa: F401
    except Exception:
        pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing CyberShield AI backend...")
    Base.metadata.create_all(bind=engine)
    threading.Thread(target=_warm_heavy_libraries, daemon=True).start()
    yield
    logger.info("Shutting down CyberShield AI backend.")


app = FastAPI(
    title="CyberShield AI API",
    description="Explainable Threat Intelligence and Security Investigation Platform",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(Exception)
async def safe_exception_handler(request: Request, exc: Exception):
    logger.error("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred."},
    )


app.include_router(health_router)
app.include_router(auth_router)
app.include_router(dashboard_router)
app.include_router(scans_router)
app.include_router(history_router)
app.include_router(threats_router)
app.include_router(mitre_router)
app.include_router(investigations_router)
app.include_router(forensics_router)
app.include_router(monitoring_router)
app.include_router(anomaly_router)
app.include_router(posture_router)
app.include_router(copilot_router)
app.include_router(reports_router)


@app.get("/")
def root():
    return {
        "name": "CyberShield AI",
        "tagline": "See Threats. Understand Risks. Stay Protected.",
        "docs": "/api/docs",
    }
