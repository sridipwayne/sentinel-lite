"""Transactional service for normalizing and storing security logs."""

from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from backend.ingestion.models.event import Event
from backend.ingestion.normalizer import EventNormalizationError, normalize_event
from backend.ingestion.parser import ParsedRecord, ParseIssue
from backend.ingestion.schemas.event import ValidationErrorItem


class EventPersistenceError(RuntimeError):
    """Raised when the accepted event batch cannot be persisted."""


def ingest_records(
    records: Iterable[ParsedRecord],
    parse_issues: Iterable[ParseIssue],
    database: Session,
) -> tuple[int, list[ValidationErrorItem]]:
    """Normalize all records and commit accepted events in one transaction."""
    errors = [
        ValidationErrorItem(row=item.row, reason=item.reason) for item in parse_issues
    ]
    accepted: list[Event] = []
    for record in records:
        try:
            normalized = normalize_event(record.value)
        except EventNormalizationError as error:
            if len(errors) < 50:
                errors.append(ValidationErrorItem(row=record.row, reason=str(error)))
            continue
        accepted.append(
            Event(
                timestamp=normalized.timestamp,
                source=normalized.source,
                event_type=normalized.event_type,
                username=normalized.username,
                source_ip=(
                    str(normalized.source_ip)
                    if normalized.source_ip is not None
                    else None
                ),
                status=normalized.status,
                raw_event=normalized.raw_event,
                created_at=normalized.created_at,
            )
        )
    try:
        database.add_all(accepted)
        database.commit()
    except Exception as error:
        database.rollback()
        raise EventPersistenceError(
            "Unable to persist accepted security events"
        ) from error
    return len(accepted), errors[:50]


def ingestion_timestamp() -> datetime:
    """Return an ingestion timestamp in UTC."""
    return datetime.now(UTC)
