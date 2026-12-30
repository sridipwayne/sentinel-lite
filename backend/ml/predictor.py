"""Inference against a persisted, compatible Isolation Forest model."""

from collections.abc import Sequence
from dataclasses import dataclass

from backend.detection.rules import DetectionEvent
from backend.ml.config import MLConfig
from backend.ml.model_registry import ModelBundle, load_bundle
from backend.ml.preprocessing import events_to_matrix
from backend.ml.scoring import calibrated_scores, classify_score


@dataclass(frozen=True)
class MLPrediction:
    """Prediction and explainable score for one event."""

    event_id: int
    raw_prediction: int
    raw_decision_score: float
    anomaly_score: float
    classification: str
    model_version: str
    feature_values: dict[str, float]


def load_model(config: MLConfig) -> ModelBundle:
    """Load the application-owned compatible model bundle."""
    return load_bundle(
        config.model_dir, config.model_version, config.feature_schema_version
    )


def predict_events(
    events: Sequence[DetectionEvent], config: MLConfig, bundle: ModelBundle
) -> list[MLPrediction]:
    """Predict in one matrix call using the persisted model and calibration."""
    if not events:
        return []
    matrix = events_to_matrix(events)
    raw_predictions = bundle.model.predict(matrix)
    raw_scores = bundle.model.decision_function(matrix)
    reference = bundle.metadata["reference"]
    anomaly_scores = calibrated_scores(
        raw_scores,
        reference["anomaly_strength_mean"],
        reference["anomaly_strength_scale"],
    )
    names = bundle.metadata["feature_names"]
    return [
        MLPrediction(
            event_id=event.event_id,
            raw_prediction=int(raw_predictions[index]),
            raw_decision_score=float(raw_scores[index]),
            anomaly_score=float(anomaly_scores[index]),
            classification=classify_score(float(anomaly_scores[index]), config),
            model_version=bundle.metadata["model_version"],
            feature_values={
                name: float(matrix[index][column]) for column, name in enumerate(names)
            },
        )
        for index, event in enumerate(events)
    ]
