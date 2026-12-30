"""Reusable, leakage-safe feature extraction for normalized events."""

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from backend.detection.rules import DetectionEvent, is_authentication, is_failed_login


def extract_event_features(events: Iterable[DetectionEvent]) -> list[dict[str, Any]]:
    """Extract deterministic per-event features using only prior events.

    Events are processed chronologically. Counts and unique-value features are
    therefore based on the prefix ending immediately before each event, avoiding
    future-event leakage for later machine-learning use.
    """
    ordered = sorted(events, key=lambda item: (item.timestamp, item.event_id))
    failed_count = 0
    success_count = 0
    auth_count = 0
    prior_auth_by_source: dict[str, set[str]] = {}
    prior_auth_by_user: dict[str, set[str]] = {}
    prior_auth_times: list[datetime] = []
    last_auth_time: datetime | None = None
    features: list[dict[str, Any]] = []
    for event in ordered:
        failure_ratio = failed_count / auth_count if auth_count else 0.0
        attempts_per_window = sum(
            1
            for prior_time in prior_auth_times
            if event.timestamp - prior_time <= timedelta(minutes=5)
        )
        source_users = prior_auth_by_source.get(event.source_ip or "", set())
        user_sources = prior_auth_by_user.get(event.username or "", set())
        features.append(
            {
                "event_id": event.event_id,
                "failed_login_count": failed_count,
                "successful_login_count": success_count,
                "authentication_failure_ratio": failure_ratio,
                "attempts_per_time_window": attempts_per_window,
                "unique_usernames_per_source_ip": len(source_users),
                "unique_source_ips_per_username": len(user_sources),
                "time_since_previous_authentication": (
                    (event.timestamp - last_auth_time).total_seconds()
                    if last_auth_time is not None and is_authentication(event)
                    else None
                ),
                "login_hour_utc": event.timestamp.astimezone(UTC).hour,
                "privileged_activity_indicator": event.is_privileged,
            }
        )
        if is_authentication(event):
            auth_count += 1
            last_auth_time = event.timestamp
            prior_auth_times.append(event.timestamp)
            if event.source_ip and event.username:
                prior_auth_by_source.setdefault(event.source_ip, set()).add(
                    event.username
                )
                prior_auth_by_user.setdefault(event.username, set()).add(
                    event.source_ip
                )
            if is_failed_login(event):
                failed_count += 1
            else:
                success_count += 1
    return features


def feature_schema() -> dict[str, str]:
    """Describe the stable feature names and their value types."""
    return {
        "failed_login_count": "int",
        "successful_login_count": "int",
        "authentication_failure_ratio": "float",
        "attempts_per_time_window": "int",
        "unique_usernames_per_source_ip": "int",
        "unique_source_ips_per_username": "int",
        "time_since_previous_authentication": "float | None",
        "login_hour_utc": "int",
        "privileged_activity_indicator": "bool",
    }
