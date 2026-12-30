"""Pure incident correlation orchestration."""

from dataclasses import dataclass

from backend.correlation.entities import CorrelationAlert
from backend.correlation.grouping import group_alerts
from backend.correlation.incident_scoring import ScoredIncident, score_incident
from backend.correlation.relationships import AlertRelationship, find_relationships


@dataclass(frozen=True, slots=True)
class CorrelationConfig:
    """Correlation settings."""

    window_minutes: int = 30


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    """Complete deterministic correlation output."""

    incidents: list[ScoredIncident]
    relationships: list[AlertRelationship]


class CorrelationEngine:
    """Correlate alerts without database or framework dependencies."""

    def __init__(self, config: CorrelationConfig | None = None) -> None:
        self.config = config or CorrelationConfig()

    def correlate(self, alerts: list[CorrelationAlert]) -> CorrelationResult:
        relationships = find_relationships(alerts, self.config.window_minutes)
        groups = group_alerts(alerts, relationships)
        scored = [
            score_incident(
                group,
                [
                    relationship
                    for relationship in relationships
                    if {relationship.source_alert_id, relationship.related_alert_id}
                    <= {item.id for item in group}
                ],
            )
            for group in groups
        ]
        return CorrelationResult(scored, relationships)
