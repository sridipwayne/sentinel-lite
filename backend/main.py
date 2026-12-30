"""FastAPI application entry point for SENTINEL LITE."""

from fastapi import FastAPI

from backend.api.routes import router
from backend.core.config import get_settings

settings = get_settings()
app = FastAPI(
    title=settings.application_name,
    version=settings.application_version,
    description="Defensive security event analysis and monitoring platform.",
)
app.include_router(router)
