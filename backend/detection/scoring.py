"""Transparent risk scoring and severity classification."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from backend.detection.rules import DetectionCandidate
from backend.detection.thresholds import DetectionConfig

SEVERITY_LOW = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH = "HIGH"
SEVERITY_CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class ScoredAlert:
    """Final explainable alert produced by the detection engine."""

    rule_ids: tuple[str, ...]
    category: str
    title: str
    description: str
    severity: str
    risk_score: int
    source_ip: str | None
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    evidence: dict[str, Any]
    event_ids: tuple[int, ...]


def score_candidates(
    candidates: list[DetectionCandidate], config: DetectionConfig
) -> list[ScoredAlert]:
    """Score candidates, merging overlapping evidence without double counting it."""
    groups: list[list[DetectionCandidate]] = []
    for candidate in sorted(candidates, key=_candidate_sort_key):
        matching = next((group for group in groups if _related(candidate, group)), None)
        if matching is None:
            groups.append([candidate])
        else:
            matching.append(candidate)
    scored: list[ScoredAlert] = []
    for group in groups:
        unique_rules = tuple(sorted({item.rule_id for item in group}))
        unique_event_ids = tuple(
            sorted({event_id for item in group for event_id in item.event_ids})
        )
        score = min(
            100, sum(config.rule_weights.get(rule_id, 0) for rule_id in unique_rules)
        )
        strongest = max(
            group, key=lambda item: config.rule_weights.get(item.rule_id, 0)
        )
        evidence = {
            "contributing_rules": list(unique_rules),
            "score_method": "sum of unique rule weights, capped at 100",
            "rule_weights": {
                rule_id: config.rule_weights.get(rule_id, 0) for rule_id in unique_rules
            },
            "rule_evidence": [
                item.evidence for item in sorted(group, key=_candidate_sort_key)
            ],
        }
        scored.append(
            ScoredAlert(
                rule_ids=unique_rules,
                category=strongest.category,
                title=strongest.title
                if len(group) == 1
                else "Correlated security detections",
                description=(
                    strongest.description
                    if len(group) == 1
                    else (
                        "Multiple explainable detection rules identified overlapping "
                        "evidence."
                    )
                ),
                severity=severity_for_score(
                    score, max_severity_floor(item.default_severity for item in group)
                ),
                risk_score=score,
                source_ip=next(
                    (item.source_ip for item in group if item.source_ip), None
                ),
                username=next((item.username for item in group if item.username), None),
                first_seen=min(item.first_seen for item in group),
                last_seen=max(item.last_seen for item in group),
                event_count=len(unique_event_ids),
                evidence=evidence,
                event_ids=unique_event_ids,
            )
        )
    return sorted(
        scored, key=lambda item: (item.last_seen, item.rule_ids), reverse=True
    )


def severity_for_score(score: int, minimum: str | None = None) -> str:
    """Map a bounded score to the documented severity band."""
    bounded = max(0, min(100, score))
    if bounded >= 70:
        calculated = SEVERITY_CRITICAL
    elif bounded >= 40:
        calculated = SEVERITY_HIGH
    elif bounded >= 20:
        calculated = SEVERITY_MEDIUM
    else:
        calculated = SEVERITY_LOW
    if minimum is None:
        return calculated
    order = [SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL]
    return order[max(order.index(calculated), order.index(minimum))]


def max_severity_floor(severities: object) -> str:
    """Return the strongest configured default severity in a candidate group."""
    order = [SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL]
    values = [str(value) for value in severities]
    return max(values, key=lambda value: order.index(value))


def _candidate_sort_key(
    candidate: DetectionCandidate,
) -> tuple[datetime, str, tuple[int, ...]]:
    return candidate.first_seen, candidate.rule_id, candidate.event_ids


def _related(candidate: DetectionCandidate, group: list[DetectionCandidate]) -> bool:
    for existing in group:
        same_identity = (
            candidate.source_ip == existing.source_ip
            and candidate.username == existing.username
            and candidate.source_ip is not None
        )
        overlapping_events = bool(set(candidate.event_ids) & set(existing.event_ids))
        if same_identity and overlapping_events:
            return True
    return False
