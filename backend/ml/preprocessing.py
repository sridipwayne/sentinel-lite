"""Stable numerical feature preparation for training and inference."""

from collections.abc import Sequence
from typing import Any

import numpy as np

from backend.detection.features import extract_event_features
from backend.detection.rules import DetectionEvent

FEATURE_NAMES: tuple[str, ...] = (
    "failed_login_count",
    "successful_login_count",
    "authentication_failure_ratio",
    "attempts_per_time_window",
    "unique_usernames_per_source_ip",
    "unique_source_ips_per_username",
    "time_since_previous_authentication",
    "login_hour_utc",
    "privileged_activity_indicator",
)


class FeaturePreparationError(ValueError):
    """Raised when event features cannot become a finite matrix."""


def events_to_matrix(events: Sequence[DetectionEvent]) -> np.ndarray:
    """Extract Day 3 features and convert them to the versioned matrix."""
    return feature_records_to_matrix(extract_event_features(events))


def feature_records_to_matrix(records: Sequence[dict[str, Any]]) -> np.ndarray:
    """Convert feature dictionaries using one fixed column order."""
    if not records:
        raise FeaturePreparationError("No feature records were provided")
    rows: list[list[float]] = []
    for record in records:
        row: list[float] = []
        for name in FEATURE_NAMES:
            value = record.get(name, 0.0)
            if value is None:
                value = 0.0
            if isinstance(value, bool):
                value = float(value)
            try:
                numeric = float(value)
            except (TypeError, ValueError) as error:
                raise FeaturePreparationError(
                    f"Feature {name} is not numeric"
                ) from error
            if not np.isfinite(numeric):
                raise FeaturePreparationError(f"Feature {name} is not finite")
            row.append(numeric)
        rows.append(row)
    matrix = np.asarray(rows, dtype=np.float64)
    if matrix.ndim != 2 or matrix.shape[1] != len(FEATURE_NAMES):
        raise FeaturePreparationError("Feature matrix has an invalid shape")
    return matrix


def feature_schema() -> dict[str, Any]:
    """Return the persisted schema contract for model compatibility checks."""
    return {
        "version": "event-features-v1",
        "names": list(FEATURE_NAMES),
        "missing_value_policy": "None becomes 0.0",
        "numeric_policy": "non-finite values are rejected",
    }
