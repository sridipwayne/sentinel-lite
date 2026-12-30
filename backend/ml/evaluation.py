"""Descriptive evaluation utilities without unsupported labelled metrics."""

from typing import Any

import numpy as np


def summarize_predictions(
    predictions: list[Any], training_sample_count: int, contamination: float
) -> dict[str, Any]:
    """Summarize model behaviour without claiming classification accuracy."""
    scores = np.asarray([item.anomaly_score for item in predictions], dtype=np.float64)
    return {
        "training_sample_count": training_sample_count,
        "analyzed_sample_count": len(predictions),
        "configured_contamination": contamination,
        "inlier_count": sum(item.raw_prediction == 1 for item in predictions),
        "outlier_count": sum(item.raw_prediction == -1 for item in predictions),
        "score_distribution": {
            "min": float(np.min(scores)) if scores.size else None,
            "max": float(np.max(scores)) if scores.size else None,
            "mean": float(np.mean(scores)) if scores.size else None,
        },
        "label_metrics": "not computed: no ground-truth labels are used",
    }
