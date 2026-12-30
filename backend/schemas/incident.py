"""Pydantic contracts for incident correlation APIs."""

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.schemas.alert import AlertRead

IncidentStatus = Literal["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    incident_key: str
    title: str
    description: str
    category: str
    severity: str
    risk_score: int = Field(ge=0, le=100)
    status: IncidentStatus
    first_seen: datetime
    last_seen: datetime
    alert_count: int
    affected_users: list[str]
    source_ips: list[str]
    evidence: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    alerts: list[AlertRead] = []

    @field_validator("first_seen", "last_seen", "created_at", "updated_at")
    @classmethod
    def normalize_datetime(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


class IncidentListResponse(BaseModel):
    incidents: list[IncidentRead]
    total: int
    limit: int
    offset: int


class IncidentCorrelationResponse(BaseModel):
    status: str
    processed_alerts: int
    created_incidents: int
    updated_incidents: int
    merged_incidents: int
    incidents: list[IncidentRead]


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatus


class TimelineEntry(BaseModel):
    timestamp: datetime
    item_type: Literal["alert", "event"]
    alert_id: int | None = None
    event_id: int | None = None
    category: str | None = None
    severity: str | None = None
    event_type: str | None = None
    source: str | None = None
    username: str | None = None
    source_ip: str | None = None
    evidence: dict[str, Any] | None = None


class IncidentTimelineResponse(BaseModel):
    incident_id: int
    entries: list[TimelineEntry]
