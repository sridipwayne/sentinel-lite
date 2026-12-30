"""Explainable pairwise alert relationships."""

from dataclasses import dataclass

from backend.correlation.entities import CorrelationAlert, extract_entities
from backend.correlation.temporal import within_window


@dataclass(frozen=True, slots=True)
class AlertRelationship:
    """A reason two alerts belong to the same incident candidate."""

    source_alert_id: int
    related_alert_id: int
    relationship_type: str
    matching_entity: str | None
    explanation: str


def find_relationships(
    alerts: list[CorrelationAlert], window_minutes: int
) -> list[AlertRelationship]:
    """Find strong entity relationships constrained by time."""
    relationships: list[AlertRelationship] = []
    for index, left in enumerate(alerts):
        left_entities = set(extract_entities(left))
        for right in alerts[index + 1 :]:
            if not within_window(left, right, window_minutes):
                continue
            shared = sorted(
                left_entities & set(extract_entities(right)),
                key=lambda e: (e.kind, e.value),
            )
            if not shared:
                continue
            entity = shared[0]
            relationships.append(
                AlertRelationship(
                    left.id,
                    right.id,
                    "shared_entity",
                    f"{entity.kind}:{entity.value}",
                    (
                        f"Alerts share {entity.kind} '{entity.value}' within "
                        f"{window_minutes} minutes."
                    ),
                )
            )
    return relationships
