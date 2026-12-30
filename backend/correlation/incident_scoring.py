"""Bounded, explainable incident risk scoring."""

from dataclasses import dataclass
from typing import Any

from backend.correlation.entities import CorrelationAlert, extract_entities
from backend.correlation.relationships import AlertRelationship

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True, slots=True)
class ScoredIncident:
    """Pure scoring result for one candidate incident."""

    alerts: list[CorrelationAlert]
    risk_score: int
    severity: str
    category: str
    title: str
    description: str
    affected_users: list[str]
    source_ips: list[str]
    evidence: dict[str, Any]


def score_incident(
    alerts: list[CorrelationAlert], relationships: list[AlertRelationship]
) -> ScoredIncident:
    """Score using strongest alert plus bounded correlation signals."""
    strongest = max(alerts, key=lambda item: (item.risk_score, item.id))
    categories = sorted({alert.category for alert in alerts})
    entity_count = len(
        {entity for alert in alerts for entity in extract_entities(alert)}
    )
    score = strongest.risk_score + min(15, max(0, len(alerts) - 1) * 5)
    score += min(10, len(categories) * 3) + min(10, len(relationships) * 2)
    score = min(100, score)
    severity = max(
        (alert.severity for alert in alerts),
        key=lambda value: SEVERITY_RANK.get(value, 0),
    )
    users = sorted({alert.username for alert in alerts if alert.username})
    ips = sorted({alert.source_ip for alert in alerts if alert.source_ip})
    evidence = {
        "alert_ids": [alert.id for alert in sorted(alerts, key=lambda item: item.id)],
        "categories": categories,
        "relationship_count": len(relationships),
        "entity_count": entity_count,
        "scoring_factors": [
            "strongest_alert",
            "alert_count",
            "category_diversity",
            "entity_relationships",
        ],
    }
    return ScoredIncident(
        alerts=sorted(alerts, key=lambda item: item.id),
        risk_score=score,
        severity=severity,
        category=strongest.category,
        title=f"Correlated {strongest.category.replace('_', ' ').title()} activity",
        description=(
            f"{len(alerts)} related security alert(s) were correlated by "
            "shared entities and time."
        ),
        affected_users=users,
        source_ips=ips,
        evidence=evidence,
    )
