"""SENTINEL HTTP API entry point."""

from fastapi import FastAPI, HTTPException
from sqlalchemy import text

from sentinel.api.dlp import router as dlp_router
from sentinel.api.events import router as events_router
from sentinel.api.forensics import router as forensics_router
from sentinel.api.sessions import router as sessions_router
from sentinel.config import settings

app = FastAPI(
    title="SENTINEL Security API",
    version="0.1.0",
    description="Security telemetry foundation. Enterprise integrations must be configured before use.",
)
app.include_router(events_router, prefix=settings.api_prefix)
app.include_router(sessions_router, prefix=settings.api_prefix)
app.include_router(dlp_router, prefix=settings.api_prefix)
app.include_router(forensics_router, prefix=settings.api_prefix)


@app.get("/health/live", tags=["health"])
def liveness() -> dict[str, str]:
    return {"status": "live"}


@app.get("/health/ready", tags=["health"])
def readiness() -> dict[str, str]:
    if not settings.database_url:
        raise HTTPException(status_code=503, detail="SENTINEL_DATABASE_URL is not configured")
    try:
        from sentinel.db import get_session_factory

        with get_session_factory()() as session:
            session.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Database is unavailable") from exc
    return {"status": "ready"}
