"""Validated schemas for normalized security events and API responses."""

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


def utc_now() -> datetime:
    """Return the current timezone-aware UTC time."""
    return datetime.now(UTC)


class EventCreate(BaseModel):
    """Validated normalized event input."""

    model_config = ConfigDict(extra="forbid")

    timestamp: datetime
    source: str = Field(min_length=1, max_length=255)
    event_type: str = Field(min_length=1, max_length=100)
    username: str | None = Field(default=None, max_length=255)
    source_ip: IPvAnyAddress | None = None
    status: str | None = Field(default=None, max_length=50)
    raw_event: dict[str, Any]
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("timestamp", "created_at")
    @classmethod
    def normalize_datetime(cls, value: datetime) -> datetime:
        """Normalize naive input to UTC and convert aware input to UTC."""
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class EventRead(BaseModel):
    """Public representation of a persisted normalized event."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    source: str
    event_type: str
    username: str | None
    source_ip: str | None
    status: str | None
    raw_event: dict[str, Any]
    created_at: datetime

    @field_validator("timestamp", "created_at")
    @classmethod
    def normalize_datetime(cls, value: datetime) -> datetime:
        """Ensure SQLite-returned datetimes are exposed as UTC."""
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class ValidationErrorItem(BaseModel):
    """A concise record-level ingestion error."""

    row: int
    reason: str


class IngestionResponse(BaseModel):
    """Summary returned after processing a log upload."""

    status: str
    filename: str
    total_records: int
    accepted_records: int
    rejected_records: int
    ingestion_timestamp: datetime
    validation_errors: list[ValidationErrorItem]


class EventListResponse(BaseModel):
    """Paginated normalized event response."""

    events: list[EventRead]
    total: int
    limit: int
    offset: int
