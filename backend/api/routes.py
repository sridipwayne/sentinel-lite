"""HTTP routes for the SENTINEL LITE API."""

from fastapi import APIRouter

from backend.core.config import get_settings
from backend.schemas.health import HealthResponse, RootResponse

router = APIRouter()


@router.get("/", response_model=RootResponse)
def read_root() -> RootResponse:
    """Return basic application information."""
    settings = get_settings()
    return RootResponse(
        application=settings.application_name,
        version=settings.application_version,
        message="Security event analysis platform",
    )


@router.get("/health", response_model=HealthResponse)
def read_health() -> HealthResponse:
    """Return the current application health status."""
    settings = get_settings()
    return HealthResponse(
        status="healthy",
        application=settings.application_name,
        version=settings.application_version,
    )
