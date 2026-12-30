"""Orchestration for deterministic rule evaluation and scoring."""

from collections.abc import Iterable
from dataclasses import dataclass

from backend.detection.rules import (
    DetectionCandidate,
    DetectionEvent,
    brute_force_suspected,
    privileged_activity,
    repeated_failed_login,
    successful_login_after_failures,
    unusual_login_time,
)
from backend.detection.scoring import ScoredAlert, score_candidates
from backend.detection.thresholds import DetectionConfig


@dataclass(frozen=True)
class DetectionRunResult:
    """Deterministic output of one detection run."""

    processed_events: int
    candidates: tuple[DetectionCandidate, ...]
    alerts: tuple[ScoredAlert, ...]


class DetectionEngine:
    """Evaluate all Day 3 rules over normalized events."""

    def __init__(self, config: DetectionConfig | None = None) -> None:
        self.config = config or DetectionConfig()

    def run(self, events: Iterable[DetectionEvent]) -> DetectionRunResult:
        """Deduplicate and evaluate events in a deterministic order."""
        unique_events = _deduplicate_events(events)
        candidates = [
            *repeated_failed_login(
                unique_events,
                self.config.repeated_failure_threshold,
                self.config.repeated_failure_window_minutes,
            ),
            *brute_force_suspected(
                unique_events,
                self.config.brute_force_threshold,
                self.config.brute_force_window_minutes,
            ),
            *successful_login_after_failures(
                unique_events,
                self.config.suspicious_success_failure_threshold,
                self.config.suspicious_success_window_minutes,
            ),
            *unusual_login_time(
                unique_events,
                self.config.expected_login_start_hour_utc,
                self.config.expected_login_end_hour_utc,
            ),
            *privileged_activity(unique_events),
        ]
        return DetectionRunResult(
            processed_events=len(unique_events),
            candidates=tuple(candidates),
            alerts=tuple(score_candidates(candidates, self.config)),
        )


def _deduplicate_events(events: Iterable[DetectionEvent]) -> list[DetectionEvent]:
    seen: set[tuple[object, ...]] = set()
    unique: list[DetectionEvent] = []
    for event in events:
        fingerprint = (
            event.event_id,
            event.timestamp,
            event.source,
            event.event_type,
            event.username,
            event.source_ip,
            event.status,
        )
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        unique.append(event)
    return sorted(unique, key=lambda item: (item.timestamp, item.event_id))
