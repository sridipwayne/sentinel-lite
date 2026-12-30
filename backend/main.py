"""FastAPI application entry point for SENTINEL LITE."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.api.incident_routes import router as incident_router
from backend.api.ml_routes import router as ml_router
from backend.api.routes import router
from backend.core.config import get_settings
from backend.core.database import init_db


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Initialize persistence infrastructure when the service starts."""
    init_db()
    yield


settings = get_settings()
app = FastAPI(
    title=settings.application_name,
    version=settings.application_version,
    description="Defensive security event analysis and monitoring platform.",
    lifespan=lifespan,
)
app.include_router(router)
app.include_router(ml_router)
app.include_router(incident_router)
