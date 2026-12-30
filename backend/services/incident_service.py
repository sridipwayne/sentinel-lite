"""Persistence adapter for incident correlation."""

import hashlib
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from backend.core.config import get_settings
from backend.correlation.engine import CorrelationConfig, CorrelationEngine
from backend.correlation.entities import CorrelationAlert
from backend.correlation.incident_scoring import ScoredIncident
from backend.models.alert import Alert
from backend.models.incident import Incident


class IncidentPersistenceError(RuntimeError):
    """Raised when correlation persistence fails."""


def correlate_incidents(database: Session) -> tuple[list[Incident], dict[str, int]]:
    """Correlate all alerts and upsert incident associations idempotently."""
    alerts = database.scalars(select(Alert).order_by(Alert.id.asc())).all()
    result = CorrelationEngine(
        CorrelationConfig(window_minutes=get_settings().correlation_window_minutes)
    ).correlate([_to_dto(alert) for alert in alerts])
    by_alert = {alert.id: alert for alert in alerts}
    existing = (
        database.scalars(select(Incident).options(selectinload(Incident.alerts)))
        .unique()
        .all()
    )
    associated = {
        alert.id: incident for incident in existing for alert in incident.alerts
    }
    created = updated = merged = 0
    output: list[Incident] = []
    try:
        for scored in result.incidents:
            group_ids = {alert.id for alert in scored.alerts}
            matches = {associated[item] for item in group_ids if item in associated}
            if matches:
                target = min(matches, key=lambda item: item.id)
                updated += 1
                for duplicate in matches - {target}:
                    merged += 1
                    target.alerts.extend(
                        item for item in duplicate.alerts if item not in target.alerts
                    )
                    duplicate.status = "RESOLVED"
                    duplicate.evidence = {
                        **duplicate.evidence,
                        "merged_into": target.id,
                    }
            else:
                target = Incident(
                    incident_key=_incident_key(group_ids),
                    status="OPEN",
                    created_at=datetime.now(UTC),
                    updated_at=datetime.now(UTC),
                    affected_users=[],
                    source_ips=[],
                    evidence={},
                )
                database.add(target)
                created += 1
            target.alerts = [by_alert[item.id] for item in scored.alerts]
            _apply_score(target, scored)
            output.append(target)
            for alert in scored.alerts:
                associated[alert.id] = target
        database.commit()
    except SQLAlchemyError as error:
        database.rollback()
        raise IncidentPersistenceError(
            "Unable to persist correlated incidents"
        ) from error
    return output, {
        "processed_alerts": len(alerts),
        "created_incidents": created,
        "updated_incidents": updated,
        "merged_incidents": merged,
    }


def _to_dto(alert: Alert) -> CorrelationAlert:
    return CorrelationAlert(
        alert.id,
        alert.category,
        alert.title,
        alert.severity,
        alert.risk_score,
        alert.first_seen,
        alert.last_seen,
        alert.source_ip,
        alert.username,
        alert.rule_id,
        alert.evidence,
    )


def _incident_key(alert_ids: set[int]) -> str:
    return hashlib.sha256(",".join(map(str, sorted(alert_ids))).encode()).hexdigest()


def _apply_score(incident: Incident, scored: ScoredIncident) -> None:
    incident.title = scored.title
    incident.description = scored.description
    incident.category = scored.category
    incident.severity = scored.severity
    incident.risk_score = scored.risk_score
    incident.first_seen = min(alert.first_seen for alert in scored.alerts)
    incident.last_seen = max(alert.last_seen for alert in scored.alerts)
    incident.alert_count = len(scored.alerts)
    incident.affected_users = scored.affected_users
    incident.source_ips = scored.source_ips
    incident.evidence = scored.evidence
    incident.updated_at = datetime.now(UTC)
