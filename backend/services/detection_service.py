"""Database adapter for running and persisting the pure detection engine."""

import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.detection.engine import DetectionEngine
from backend.detection.rules import DetectionEvent
from backend.detection.scoring import ScoredAlert
from backend.ingestion.models.event import Event
from backend.models.alert import Alert


class DetectionPersistenceError(RuntimeError):
    """Raised when alert persistence fails."""


def run_detection(
    database: Session, engine: DetectionEngine | None = None
) -> tuple[int, int, int]:
    """Run detection and persist only alerts not previously stored.

    Returns processed event count, generated alert count and skipped duplicate
    count. All new alerts are committed as one transaction.
    """
    events = database.scalars(
        select(Event).order_by(Event.timestamp.asc(), Event.id.asc())
    ).all()
    detection_events = [_to_detection_event(event) for event in events]
    result = (engine or DetectionEngine()).run(detection_events)
    existing = set(database.scalars(select(Alert.fingerprint)).all())
    new_alerts: list[Alert] = []
    skipped = 0
    for scored in result.alerts:
        fingerprint = alert_fingerprint(scored)
        if fingerprint in existing:
            skipped += 1
            continue
        new_alerts.append(_to_alert_model(scored, fingerprint))
        existing.add(fingerprint)
    try:
        database.add_all(new_alerts)
        database.commit()
    except SQLAlchemyError as error:
        database.rollback()
        raise DetectionPersistenceError("Unable to persist detection alerts") from error
    return result.processed_events, len(result.alerts), skipped


def alert_fingerprint(alert: ScoredAlert) -> str:
    """Create a stable duplicate key from deterministic alert identity."""
    identity = {
        "rule_ids": alert.rule_ids,
        "source_ip": alert.source_ip,
        "username": alert.username,
        "first_seen": alert.first_seen.isoformat(),
        "last_seen": alert.last_seen.isoformat(),
        "event_ids": alert.event_ids,
    }
    serialized = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _to_detection_event(event: Event) -> DetectionEvent:
    timestamp = event.timestamp
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=UTC)
    return DetectionEvent(
        event_id=event.id,
        timestamp=timestamp.astimezone(UTC),
        source=event.source,
        event_type=event.event_type,
        username=event.username,
        source_ip=event.source_ip,
        status=event.status,
        raw_event=event.raw_event,
    )


def _to_alert_model(scored: ScoredAlert, fingerprint: str) -> Alert:
    return Alert(
        rule_id=",".join(scored.rule_ids),
        category=scored.category,
        title=scored.title,
        description=scored.description,
        severity=scored.severity,
        risk_score=scored.risk_score,
        source_ip=scored.source_ip,
        username=scored.username,
        first_seen=scored.first_seen,
        last_seen=scored.last_seen,
        event_count=scored.event_count,
        evidence=scored.evidence,
        contributing_rules=list(scored.rule_ids),
        status="OPEN",
        created_at=datetime.now(UTC),
        fingerprint=fingerprint,
    )
