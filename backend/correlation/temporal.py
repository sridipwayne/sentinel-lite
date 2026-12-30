"""Temporal relationship rules."""

from datetime import timedelta

from backend.correlation.entities import CorrelationAlert


def within_window(
    left: CorrelationAlert, right: CorrelationAlert, minutes: int
) -> bool:
    """Return whether two alert time ranges overlap the configured window."""
    left_start, left_end = left.normalized_times()
    right_start, right_end = right.normalized_times()
    if minutes < 0:
        raise ValueError("Correlation window cannot be negative")
    window = timedelta(minutes=minutes)
    return (
        max(left_start, right_start) <= min(left_end, right_end) + window
        or (left_end < right_start and right_start - left_end <= window)
        or (right_end < left_start and left_start - right_end <= window)
    )
