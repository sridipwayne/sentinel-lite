"""Pure detection-engine tests for Day 3."""

from datetime import UTC, datetime, timedelta

from backend.detection.engine import DetectionEngine
from backend.detection.features import extract_event_features
from backend.detection.rules import DetectionEvent
from backend.detection.scoring import severity_for_score

BASE_TIME = datetime(2026, 12, 30, 8, 0, tzinfo=UTC)


def make_event(
    event_id: int,
    minutes: int,
    event_type: str,
    username: str | None = "alice",
    source_ip: str | None = "192.0.2.10",
    status: str | None = None,
) -> DetectionEvent:
    return DetectionEvent(
        event_id=event_id,
        timestamp=BASE_TIME + timedelta(minutes=minutes),
        source="auth-service",
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        status=status,
    )


def test_repeated_failed_login_threshold_and_window() -> None:
    """Five failures inside five minutes trigger, but spread failures do not."""
    events = [make_event(index, index - 1, "failed_login") for index in range(1, 6)]
    result = DetectionEngine().run(events)
    assert "repeated_failed_login" in result.alerts[0].rule_ids
    assert result.alerts[0].event_count == 5

    outside_window = [
        make_event(index, index * 2, "failed_login") for index in range(1, 6)
    ]
    assert not any(
        "repeated_failed_login" in alert.rule_ids
        for alert in DetectionEngine().run(outside_window).alerts
    )


def test_brute_force_aggregates_multiple_usernames() -> None:
    """Ten failures from one IP trigger source-wide detection across accounts."""
    events = [
        make_event(index, 0, "failed_login", username=f"user{index % 2}")
        for index in range(1, 11)
    ]
    result = DetectionEngine().run(events)
    brute_force = [
        alert for alert in result.alerts if "brute_force_suspected" in alert.rule_ids
    ]
    assert len(brute_force) == 1
    assert brute_force[0].evidence["rule_evidence"][0]["targeted_usernames"] == [
        "user0",
        "user1",
    ]


def test_success_after_repeated_failures_is_critical() -> None:
    """A success after five same-identity failures produces a high-risk alert."""
    events = [make_event(index, index - 1, "failed_login") for index in range(1, 6)]
    events.append(make_event(6, 6, "successful_login"))
    result = DetectionEngine().run(events)
    suspicious = [
        alert
        for alert in result.alerts
        if "successful_login_after_failures" in alert.rule_ids
    ]
    assert len(suspicious) == 1
    assert suspicious[0].severity == "CRITICAL"
    assert any(
        evidence["preceding_failure_count"] == 5
        for evidence in suspicious[0].evidence["rule_evidence"]
        if "preceding_failure_count" in evidence
    )


def test_unusual_login_time_uses_utc_boundaries() -> None:
    """08:00 is expected and 20:00 is outside the half-open UTC window."""
    events = [
        make_event(1, 0, "successful_login"),
        make_event(2, 12 * 60, "successful_login"),
    ]
    result = DetectionEngine().run(events)
    unusual = [
        alert for alert in result.alerts if "unusual_login_time" in alert.rule_ids
    ]
    assert len(unusual) == 1
    assert unusual[0].evidence["rule_evidence"][0]["login_hour_utc"] == 20


def test_privileged_activity_is_observed_not_declared_malicious() -> None:
    """Explicit privileged mappings generate explainable medium-risk alerts."""
    result = DetectionEngine().run([make_event(1, 1, "privileged_activity")])
    privileged = [
        alert for alert in result.alerts if "privileged_activity" in alert.rule_ids
    ]
    assert len(privileged) == 1
    assert privileged[0].severity == "MEDIUM"
    assert "not inherently malicious" in privileged[0].description


def test_duplicate_events_do_not_inflate_counts() -> None:
    """Repeated copies of the same event ID are deduplicated."""
    event = make_event(1, 1, "failed_login")
    result = DetectionEngine().run([event, event, event])
    assert result.processed_events == 1
    assert not result.alerts


def test_scoring_boundaries_are_bounded_and_deterministic() -> None:
    """Severity mapping exactly follows the documented score bands."""
    assert [
        severity_for_score(score) for score in [0, 19, 20, 39, 40, 69, 70, 100]
    ] == [
        "LOW",
        "LOW",
        "MEDIUM",
        "MEDIUM",
        "HIGH",
        "HIGH",
        "CRITICAL",
        "CRITICAL",
    ]


def test_features_use_only_prior_authentication_events() -> None:
    """Feature counts do not include the current or future authentication event."""
    events = [
        make_event(1, 0, "failed_login"),
        make_event(2, 1, "successful_login"),
    ]
    features = extract_event_features(events)
    assert features[0]["failed_login_count"] == 0
    assert features[1]["failed_login_count"] == 1
    assert features[1]["successful_login_count"] == 0
