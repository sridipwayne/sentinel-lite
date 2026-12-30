"""Incident correlation and investigation routes."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from backend.core.database import get_db
from backend.ingestion.models.event import Event
from backend.models.incident import Incident
from backend.schemas.incident import (
    IncidentCorrelationResponse,
    IncidentListResponse,
    IncidentRead,
    IncidentStatusUpdate,
    IncidentTimelineResponse,
    TimelineEntry,
)
from backend.services.incident_service import (
    IncidentPersistenceError,
    correlate_incidents,
)

router = APIRouter()
VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"}
TRANSITIONS = {
    "OPEN": VALID_STATUSES,
    "INVESTIGATING": VALID_STATUSES,
    "RESOLVED": {"OPEN", "INVESTIGATING", "RESOLVED"},
    "FALSE_POSITIVE": {"OPEN", "INVESTIGATING", "FALSE_POSITIVE"},
}


@router.post("/api/v1/incidents/correlate", response_model=IncidentCorrelationResponse)
def run_correlation(
    database: Annotated[Session, Depends(get_db)],
) -> IncidentCorrelationResponse:
    try:
        incidents, summary = correlate_incidents(database)
    except IncidentPersistenceError as error:
        raise HTTPException(status_code=500, detail=str(error)) from error
    return IncidentCorrelationResponse(
        status="completed",
        **summary,
        incidents=[IncidentRead.model_validate(item) for item in incidents],
    )


@router.get("/api/v1/incidents", response_model=IncidentListResponse)
def list_incidents(
    database: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    severity: str | None = None,
    incident_status: str | None = Query(default=None, alias="status"),
    category: str | None = None,
) -> IncidentListResponse:
    query = select(Incident).options(selectinload(Incident.alerts))
    count_query = select(func.count()).select_from(Incident)
    for field, value, allowed in (
        (Incident.severity, severity, VALID_SEVERITIES),
        (Incident.status, incident_status, VALID_STATUSES),
    ):
        if value is not None:
            value = value.upper()
            if value not in allowed:
                raise HTTPException(status_code=422, detail="Invalid incident filter")
            query, count_query = (
                query.where(field == value),
                count_query.where(field == value),
            )
    if category:
        query, count_query = (
            query.where(Incident.category == category),
            count_query.where(Incident.category == category),
        )
    total = database.scalar(count_query) or 0
    incidents = (
        database.scalars(
            query.order_by(Incident.last_seen.desc(), Incident.id.desc())
            .offset(offset)
            .limit(limit)
        )
        .unique()
        .all()
    )
    return IncidentListResponse(
        incidents=[IncidentRead.model_validate(item) for item in incidents],
        total=total,
        limit=limit,
        offset=offset,
    )


def _load(database: Session, incident_id: int) -> Incident:
    incident = database.scalar(
        select(Incident)
        .options(selectinload(Incident.alerts))
        .where(Incident.id == incident_id)
    )
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get("/api/v1/incidents/{incident_id}", response_model=IncidentRead)
def get_incident(
    incident_id: int, database: Annotated[Session, Depends(get_db)]
) -> IncidentRead:
    return IncidentRead.model_validate(_load(database, incident_id))


@router.patch("/api/v1/incidents/{incident_id}/status", response_model=IncidentRead)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    database: Annotated[Session, Depends(get_db)],
) -> IncidentRead:
    incident = _load(database, incident_id)
    if payload.status not in TRANSITIONS[incident.status]:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Invalid status transition from {incident.status} to {payload.status}"
            ),
        )
    incident.status, incident.updated_at = payload.status, datetime.now(UTC)
    database.commit()
    return IncidentRead.model_validate(_load(database, incident_id))


@router.get(
    "/api/v1/incidents/{incident_id}/timeline", response_model=IncidentTimelineResponse
)
def incident_timeline(
    incident_id: int, database: Annotated[Session, Depends(get_db)]
) -> IncidentTimelineResponse:
    incident = _load(database, incident_id)
    entries: list[TimelineEntry] = []
    event_ids: set[int] = set()
    for alert in incident.alerts:
        event_ids.update(
            int(item)
            for item in alert.evidence.get("event_ids", [])
            if str(item).isdigit()
        )
        entries.append(
            TimelineEntry(
                timestamp=alert.first_seen,
                item_type="alert",
                alert_id=alert.id,
                category=alert.category,
                severity=alert.severity,
                evidence=alert.evidence,
            )
        )
    for event in (
        database.scalars(select(Event).where(Event.id.in_(event_ids))).all()
        if event_ids
        else []
    ):
        entries.append(
            TimelineEntry(
                timestamp=event.timestamp,
                item_type="event",
                event_id=event.id,
                event_type=event.event_type,
                source=event.source,
                username=event.username,
                source_ip=event.source_ip,
            )
        )
    entries.sort(
        key=lambda item: (
            item.timestamp,
            item.item_type,
            item.alert_id or item.event_id or 0,
        )
    )
    return IncidentTimelineResponse(incident_id=incident_id, entries=entries)
