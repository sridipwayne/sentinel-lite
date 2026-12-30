"""HTTP routes for the SENTINEL LITE API."""

from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.core.database import get_db
from backend.ingestion.models.event import Event
from backend.ingestion.parser import (
    MAX_UPLOAD_SIZE,
    MalformedLogFileError,
    UnsupportedLogFormatError,
    parse_log_content,
)
from backend.ingestion.schemas.event import (
    EventListResponse,
    EventRead,
    IngestionResponse,
)
from backend.ingestion.services.log_service import (
    EventPersistenceError,
    ingest_records,
    ingestion_timestamp,
)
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


@router.post(
    "/api/v1/logs/upload",
    response_model=IngestionResponse,
    status_code=status.HTTP_200_OK,
)
async def upload_logs(
    file: Annotated[UploadFile, File(...)],
    database: Annotated[Session, Depends(get_db)],
) -> IngestionResponse:
    """Parse, normalize and transactionally persist a CSV or JSONL upload."""
    content = bytearray()
    while chunk := await file.read(64 * 1024):
        content.extend(chunk)
        if len(content) > MAX_UPLOAD_SIZE:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Uploaded file exceeds the 5 MB limit",
            )
    try:
        records, parse_issues = parse_log_content(file.filename, bytes(content))
    except UnsupportedLogFormatError as error:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail=str(error)
        ) from error
    except MalformedLogFileError as error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)
        ) from error
    try:
        accepted, errors = ingest_records(records, parse_issues, database)
    except EventPersistenceError as error:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(error),
        ) from error
    return IngestionResponse(
        status="completed",
        filename=file.filename or "unnamed",
        total_records=len(records) + len(parse_issues),
        accepted_records=accepted,
        rejected_records=len(records) + len(parse_issues) - accepted,
        ingestion_timestamp=ingestion_timestamp(),
        validation_errors=errors,
    )


@router.get("/api/v1/logs", response_model=EventListResponse)
def list_logs(
    database: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EventListResponse:
    """Return newest persisted normalized events with validated pagination."""
    try:
        total = database.scalar(select(func.count()).select_from(Event)) or 0
        events = database.scalars(
            select(Event)
            .order_by(Event.timestamp.desc(), Event.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
    except SQLAlchemyError as error:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to retrieve security events",
        ) from error
    return EventListResponse(
        events=[EventRead.model_validate(event) for event in events],
        total=total,
        limit=limit,
        offset=offset,
    )
