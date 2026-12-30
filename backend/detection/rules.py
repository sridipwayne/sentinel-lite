"""Pure detection rules over normalized event DTOs."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

AUTH_FAILURE_TYPES = {
    "failed_login",
    "login_failure",
    "authentication_failure",
    "auth_failure",
}
AUTH_SUCCESS_TYPES = {
    "successful_login",
    "login_success",
    "authentication_success",
    "auth_success",
}
PRIVILEGED_TYPES = {
    "privileged_activity",
    "privileged_user_activity",
    "admin_activity",
    "administrative_action",
}


@dataclass(frozen=True)
class DetectionEvent:
    """Database-independent normalized event used by detection rules."""

    event_id: int
    timestamp: datetime
    source: str
    event_type: str
    username: str | None = None
    source_ip: str | None = None
    status: str | None = None
    raw_event: dict[str, Any] | None = None

    @property
    def is_privileged(self) -> bool:
        """Return whether the normalized event maps to privileged activity."""
        return self.event_type in PRIVILEGED_TYPES


@dataclass(frozen=True)
class DetectionCandidate:
    """Explainable output from one pure detection rule."""

    rule_id: str
    category: str
    title: str
    description: str
    default_severity: str
    source_ip: str | None
    username: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    evidence: dict[str, Any]
    event_ids: tuple[int, ...]


def is_failed_login(event: DetectionEvent) -> bool:
    """Identify normalized failed authentication events."""
    return event.event_type in AUTH_FAILURE_TYPES or (
        event.event_type == "login" and event.status == "failure"
    )


def is_successful_login(event: DetectionEvent) -> bool:
    """Identify normalized successful authentication events."""
    return event.event_type in AUTH_SUCCESS_TYPES or (
        event.event_type == "login" and event.status == "success"
    )


def is_authentication(event: DetectionEvent) -> bool:
    """Identify either successful or failed authentication events."""
    return is_failed_login(event) or is_successful_login(event)


def repeated_failed_login(
    events: Iterable[DetectionEvent], threshold: int, window_minutes: int
) -> list[DetectionCandidate]:
    """Detect threshold failures grouped by username and source IP."""
    failures = [
        event
        for event in events
        if is_failed_login(event) and event.username and event.source_ip
    ]
    groups: dict[tuple[str, str], list[DetectionEvent]] = {}
    for event in failures:
        groups.setdefault((event.username or "", event.source_ip or ""), []).append(
            event
        )
    candidates: list[DetectionCandidate] = []
    window = timedelta(minutes=window_minutes)
    for (username, source_ip), group in sorted(groups.items()):
        ordered = sorted(group, key=lambda item: (item.timestamp, item.event_id))
        for index in range(threshold - 1, len(ordered)):
            current = ordered[index]
            in_window = [
                item
                for item in ordered[: index + 1]
                if current.timestamp - item.timestamp <= window
            ]
            if len(in_window) < threshold:
                continue
            first = in_window[0]
            candidates.append(
                DetectionCandidate(
                    rule_id="repeated_failed_login",
                    category="AUTHENTICATION_ABUSE",
                    title="Repeated failed login attempts",
                    description=(
                        "Repeated authentication failures for one account and "
                        "source IP "
                        "may indicate password guessing."
                    ),
                    default_severity="HIGH",
                    source_ip=source_ip,
                    username=username,
                    first_seen=first.timestamp,
                    last_seen=current.timestamp,
                    event_count=len(in_window),
                    evidence={
                        "threshold": threshold,
                        "window_minutes": window_minutes,
                        "failure_count": len(in_window),
                        "username": username,
                        "source_ip": source_ip,
                        "event_ids": [item.event_id for item in in_window],
                    },
                    event_ids=tuple(item.event_id for item in in_window),
                )
            )
            break
    return candidates


def brute_force_suspected(
    events: Iterable[DetectionEvent], threshold: int, window_minutes: int
) -> list[DetectionCandidate]:
    """Detect concentrated failures from one source IP across accounts."""
    failures = [event for event in events if is_failed_login(event) and event.source_ip]
    groups: dict[str, list[DetectionEvent]] = {}
    for event in failures:
        groups.setdefault(event.source_ip or "", []).append(event)
    candidates: list[DetectionCandidate] = []
    window = timedelta(minutes=window_minutes)
    for source_ip, group in sorted(groups.items()):
        ordered = sorted(group, key=lambda item: (item.timestamp, item.event_id))
        for index in range(threshold - 1, len(ordered)):
            current = ordered[index]
            in_window = [
                item
                for item in ordered[: index + 1]
                if current.timestamp - item.timestamp <= window
            ]
            if len(in_window) < threshold:
                continue
            first = in_window[0]
            usernames = sorted({item.username for item in in_window if item.username})
            candidates.append(
                DetectionCandidate(
                    rule_id="brute_force_suspected",
                    category="BRUTE_FORCE_SUSPECTED",
                    title="Concentrated authentication failures",
                    description=(
                        "A source IP generated many authentication failures in a short "
                        "window; this is a behavioural heuristic, not proof of attack."
                    ),
                    default_severity="HIGH",
                    source_ip=source_ip,
                    username=None,
                    first_seen=first.timestamp,
                    last_seen=current.timestamp,
                    event_count=len(in_window),
                    evidence={
                        "threshold": threshold,
                        "window_minutes": window_minutes,
                        "failure_count": len(in_window),
                        "targeted_usernames": usernames,
                        "source_ip": source_ip,
                        "event_ids": [item.event_id for item in in_window],
                    },
                    event_ids=tuple(item.event_id for item in in_window),
                )
            )
            break
    return candidates


def successful_login_after_failures(
    events: Iterable[DetectionEvent], threshold: int, window_minutes: int
) -> list[DetectionCandidate]:
    """Detect a success following repeated failures for the same identity."""
    ordered = sorted(events, key=lambda item: (item.timestamp, item.event_id))
    failures = [event for event in ordered if is_failed_login(event)]
    candidates: list[DetectionCandidate] = []
    window = timedelta(minutes=window_minutes)
    for success in ordered:
        if (
            not is_successful_login(success)
            or not success.username
            or not success.source_ip
        ):
            continue
        preceding = [
            event
            for event in failures
            if event.timestamp <= success.timestamp
            and success.timestamp - event.timestamp <= window
            and event.username == success.username
            and event.source_ip == success.source_ip
        ]
        if len(preceding) < threshold:
            continue
        relevant = preceding + [success]
        candidates.append(
            DetectionCandidate(
                rule_id="successful_login_after_failures",
                category="SUSPICIOUS_AUTHENTICATION_SUCCESS",
                title="Successful login after repeated failures",
                description=(
                    "A successful login followed repeated failures for the same "
                    "account and source IP; this may indicate compromised credentials, "
                    "but does "
                    "not establish compromise."
                ),
                default_severity="CRITICAL",
                source_ip=success.source_ip,
                username=success.username,
                first_seen=preceding[0].timestamp,
                last_seen=success.timestamp,
                event_count=len(relevant),
                evidence={
                    "preceding_failure_count": len(preceding),
                    "window_minutes": window_minutes,
                    "username": success.username,
                    "source_ip": success.source_ip,
                    "event_ids": [item.event_id for item in relevant],
                },
                event_ids=tuple(item.event_id for item in relevant),
            )
        )
    return candidates


def unusual_login_time(
    events: Iterable[DetectionEvent], start_hour: int, end_hour: int
) -> list[DetectionCandidate]:
    """Detect successful logins outside the configured UTC hour window."""
    candidates: list[DetectionCandidate] = []
    for event in sorted(events, key=lambda item: (item.timestamp, item.event_id)):
        hour = event.timestamp.astimezone(UTC).hour
        if not is_successful_login(event) or start_hour <= hour < end_hour:
            continue
        candidates.append(
            DetectionCandidate(
                rule_id="unusual_login_time",
                category="UNUSUAL_LOGIN_TIME",
                title="Successful login outside expected hours",
                description=(
                    "A successful login occurred outside the configured UTC window; "
                    "no user-specific behavioural baseline is applied."
                ),
                default_severity="MEDIUM",
                source_ip=event.source_ip,
                username=event.username,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                event_count=1,
                evidence={
                    "login_hour_utc": hour,
                    "expected_window_utc": f"{start_hour:02d}:00-{end_hour:02d}:00",
                    "event_ids": [event.event_id],
                },
                event_ids=(event.event_id,),
            )
        )
    return candidates


def privileged_activity(events: Iterable[DetectionEvent]) -> list[DetectionCandidate]:
    """Report explicitly mapped privileged activity without calling it malicious."""
    candidates: list[DetectionCandidate] = []
    for event in sorted(events, key=lambda item: (item.timestamp, item.event_id)):
        if not event.is_privileged:
            continue
        candidates.append(
            DetectionCandidate(
                rule_id="privileged_activity",
                category="PRIVILEGED_ACTIVITY",
                title="Privileged activity observed",
                description=(
                    "An explicitly mapped administrative event was observed; "
                    "administrative "
                    "activity is not inherently malicious."
                ),
                default_severity="MEDIUM",
                source_ip=event.source_ip,
                username=event.username,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                event_count=1,
                evidence={
                    "event_type": event.event_type,
                    "actor": event.username,
                    "source_ip": event.source_ip,
                    "event_ids": [event.event_id],
                },
                event_ids=(event.event_id,),
            )
        )
    return candidates
