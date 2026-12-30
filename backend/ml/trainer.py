"""Isolation Forest training and model metadata creation."""

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import numpy as np
from sklearn import __version__ as sklearn_version
from sklearn.ensemble import IsolationForest

from backend.detection.rules import DetectionEvent
from backend.ml.config import MLConfig
from backend.ml.model_registry import save_bundle
from backend.ml.preprocessing import FEATURE_NAMES, events_to_matrix, feature_schema


class TrainingDataError(ValueError):
    """Raised when available historical data cannot train the model."""


def train_isolation_forest(
    events: Sequence[DetectionEvent], config: MLConfig
) -> dict[str, Any]:
    """Train and persist a reproducible Isolation Forest model."""
    if len(events) < config.min_training_samples:
        raise TrainingDataError(
            f"At least {config.min_training_samples} events are required for training"
        )
    matrix = events_to_matrix(events)
    model = IsolationForest(
        n_estimators=config.n_estimators,
        contamination=config.contamination,
        random_state=config.random_state,
        n_jobs=config.n_jobs,
    )
    model.fit(matrix)
    raw_scores = model.decision_function(matrix)
    strengths = -np.asarray(raw_scores, dtype=np.float64)
    metadata: dict[str, Any] = {
        "model_version": config.model_version,
        "feature_schema_version": config.feature_schema_version,
        "feature_names": list(FEATURE_NAMES),
        "trained_at": datetime.now(UTC).isoformat(),
        "training_sample_count": int(matrix.shape[0]),
        "sklearn_version": sklearn_version,
        "configuration": {
            "n_estimators": config.n_estimators,
            "contamination": config.contamination,
            "random_state": config.random_state,
            "n_jobs": config.n_jobs,
        },
        "reference": {
            "anomaly_strength_mean": float(np.mean(strengths)),
            "anomaly_strength_scale": float(np.std(strengths)) or 1.0,
            "raw_decision_min": float(np.min(raw_scores)),
            "raw_decision_max": float(np.max(raw_scores)),
        },
        "feature_schema": feature_schema(),
        "training_summary": {
            "inlier_count": int(np.sum(model.predict(matrix) == 1)),
            "outlier_count": int(np.sum(model.predict(matrix) == -1)),
            "score_min": float(np.min(strengths)),
            "score_max": float(np.max(strengths)),
            "score_mean": float(np.mean(strengths)),
        },
    }
    save_bundle(model, metadata, config.model_dir)
    return metadata
