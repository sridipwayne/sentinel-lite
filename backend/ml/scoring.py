"""Stable anomaly score calibration and classification."""

from typing import Any

import numpy as np

ANOMALY_NORMAL = "NORMAL"
ANOMALY_LOW = "LOW ANOMALY"
ANOMALY_MEDIUM = "MEDIUM ANOMALY"
ANOMALY_HIGH = "HIGH ANOMALY"


def calibrated_scores(
    raw_decision_scores: np.ndarray,
    reference_mean: float,
    reference_scale: float,
) -> np.ndarray:
    """Convert decision scores to stable 0-100 behavioural anomaly scores."""
    raw = np.asarray(raw_decision_scores, dtype=np.float64)
    if not np.all(np.isfinite(raw)):
        raise ValueError("Raw model scores must be finite")
    scale = max(abs(float(reference_scale)), 1e-9)
    anomaly_strength = -raw
    scores = 50.0 + 25.0 * ((anomaly_strength - float(reference_mean)) / scale)
    return np.clip(scores, 0.0, 100.0)


def classify_score(score: float, config: Any) -> str:
    """Classify a normalized score using configured thresholds."""
    if score >= config.medium_anomaly_threshold:
        return ANOMALY_HIGH
    if score >= config.low_anomaly_threshold:
        return ANOMALY_MEDIUM
    if score >= config.normal_score_threshold:
        return ANOMALY_LOW
    return ANOMALY_NORMAL
