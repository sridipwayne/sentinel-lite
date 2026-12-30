"""Entity extraction for deterministic alert correlation."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any


@dataclass(frozen=True, slots=True)
class CorrelationAlert:
    """Minimal alert representation consumed by the pure engine."""

    id: int
    category: str
    title: str
    severity: str
    risk_score: int
    first_seen: datetime
    last_seen: datetime
    source_ip: str | None
    username: str | None
    rule_id: str
    evidence: dict[str, Any]

    def normalized_times(self) -> tuple[datetime, datetime]:
        """Return timezone-aware UTC timestamps."""
        return (_utc(self.first_seen), _utc(self.last_seen))


@dataclass(frozen=True, slots=True)
class Entity:
    """An entity that can connect two alerts."""

    kind: str
    value: str


def extract_entities(alert: CorrelationAlert) -> tuple[Entity, ...]:
    """Extract strong, normalized correlation entities from an alert."""
    values = (("username", alert.username), ("source_ip", alert.source_ip))
    return tuple(
        Entity(kind, value.strip().lower())
        for kind, value in values
        if value and value.strip()
    )


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC)
