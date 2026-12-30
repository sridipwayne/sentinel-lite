"""Deterministic connected-component grouping."""

from backend.correlation.entities import CorrelationAlert
from backend.correlation.relationships import AlertRelationship


def group_alerts(
    alerts: list[CorrelationAlert], relationships: list[AlertRelationship]
) -> list[list[CorrelationAlert]]:
    """Return stable connected components, including isolated alerts."""
    parents = {alert.id: alert.id for alert in alerts}

    def find(item: int) -> int:
        while parents[item] != item:
            parents[item] = parents[parents[item]]
            item = parents[item]
        return item

    for relationship in relationships:
        left = find(relationship.source_alert_id)
        right = find(relationship.related_alert_id)
        if left != right:
            parents[right] = left
    components: dict[int, list[CorrelationAlert]] = {}
    for alert in sorted(alerts, key=lambda item: item.id):
        components.setdefault(find(alert.id), []).append(alert)
    return [components[key] for key in sorted(components)]
