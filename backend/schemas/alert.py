"""Pydantic contracts for detection and alert APIs."""

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AlertRead(BaseModel):
    """Public representation of an explainable alert."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: str
    category: str
    title: str
    description: str
    severity: str
    risk_score: int = Field(ge=0, le=100)
    source_ip: str | None
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    evidence: dict[str, Any]
    contributing_rules: list[str]
    status: str
    created_at: datetime

    @field_validator("first_seen", "last_seen", "created_at")
    @classmethod
    def normalize_datetime(cls, value: datetime) -> datetime:
        """Expose SQLite timestamps as timezone-aware UTC values."""
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class AlertListResponse(BaseModel):
    """Paginated alert response."""

    alerts: list[AlertRead]
    total: int
    limit: int
    offset: int


class DetectionRunResponse(BaseModel):
    """Summary returned after running the detection engine."""

    status: str
    processed_events: int
    generated_alerts: int
    persisted_alerts: int
    skipped_duplicates: int
    detection_timestamp: datetime
