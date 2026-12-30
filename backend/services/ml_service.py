"""Application service for ML training, inference and alert integration."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.detection.rules import DetectionEvent
from backend.ingestion.models.event import Event
from backend.ml.config import MLConfig
from backend.ml.model_registry import ModelCompatibilityError
from backend.models.alert import Alert


class MLServiceError(RuntimeError):
    """Raised for safe, user-facing ML service failures."""


def train_from_database(database: Session, config: MLConfig) -> dict[str, Any]:
    """Train from stored normalized events and persist a trusted artifact."""
    from backend.ml.trainer import TrainingDataError, train_isolation_forest

    events = _load_detection_events(database)
    try:
        return train_isolation_forest(events, config)
    except (TrainingDataError, ValueError) as error:
        raise MLServiceError(str(error)) from error


def analyze_database(
    database: Session, config: MLConfig
) -> tuple[list[Any], dict[str, Any], int]:
    """Analyze all stored events and persist only new outlier alerts."""
    from backend.ml.evaluation import summarize_predictions
    from backend.ml.predictor import load_model, predict_events

    try:
        bundle = load_model(config)
    except ModelCompatibilityError as error:
        raise MLServiceError(str(error)) from error
    events = _load_detection_events(database)
    predictions = predict_events(events, config, bundle)
    summary = summarize_predictions(
        predictions,
        int(bundle.metadata["training_sample_count"]),
        config.contamination,
    )
    persisted = _persist_anomaly_alerts(database, events, predictions, config)
    return predictions, summary, persisted


def model_status(config: MLConfig) -> dict[str, Any]:
    """Return model metadata without loading arbitrary paths."""
    from backend.ml.predictor import load_model

    try:
        bundle = load_model(config)
    except ModelCompatibilityError as error:
        return {"available": False, "status": "unavailable", "message": str(error)}
    metadata = bundle.metadata
    return {
        "available": True,
        "status": "ready",
        "model_version": metadata["model_version"],
        "feature_schema_version": metadata["feature_schema_version"],
        "trained_at": metadata["trained_at"],
        "training_sample_count": metadata["training_sample_count"],
        "configuration": metadata["configuration"],
        "message": None,
    }


def _load_detection_events(database: Session) -> list[DetectionEvent]:
    rows = database.scalars(
        select(Event).order_by(Event.timestamp.asc(), Event.id.asc())
    ).all()
    result: list[DetectionEvent] = []
    for event in rows:
        timestamp = event.timestamp
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        result.append(
            DetectionEvent(
                event_id=event.id,
                timestamp=timestamp.astimezone(UTC),
                source=event.source,
                event_type=event.event_type,
                username=event.username,
                source_ip=event.source_ip,
                status=event.status,
                raw_event=event.raw_event,
            )
        )
    return result


def _persist_anomaly_alerts(
    database: Session,
    events: list[DetectionEvent],
    predictions: list[Any],
    config: MLConfig,
) -> int:
    event_by_id = {event.event_id: event for event in events}
    anomaly_predictions = [item for item in predictions if item.raw_prediction == -1]
    if not anomaly_predictions:
        return 0
    fingerprints = {
        _ml_fingerprint(item.event_id, item.model_version)
        for item in anomaly_predictions
    }
    existing = set(
        database.scalars(
            select(Alert.fingerprint).where(Alert.fingerprint.in_(fingerprints))
        ).all()
    )
    new_alerts: list[Alert] = []
    for prediction in anomaly_predictions:
        fingerprint = _ml_fingerprint(prediction.event_id, prediction.model_version)
        if fingerprint in existing:
            continue
        event = event_by_id[prediction.event_id]
        severity = _severity_for_ml_score(prediction.anomaly_score)
        new_alerts.append(
            Alert(
                rule_id="ml_isolation_forest",
                category="ML_BEHAVIORAL_ANOMALY",
                title="Behavioral anomaly detected",
                description=(
                    "The Isolation Forest identified an unusual behavioural pattern; "
                    "this is not a confirmed security attack."
                ),
                severity=severity,
                risk_score=round(prediction.anomaly_score),
                source_ip=event.source_ip,
                username=event.username,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                event_count=1,
                evidence={
                    "detection_type": "unsupervised_behavioral_estimate",
                    "anomaly_score": prediction.anomaly_score,
                    "classification": prediction.classification,
                    "raw_prediction": prediction.raw_prediction,
                    "raw_decision_score": prediction.raw_decision_score,
                    "model_version": prediction.model_version,
                    "event_id": prediction.event_id,
                    "feature_values": prediction.feature_values,
                },
                contributing_rules=["ml_isolation_forest"],
                status="OPEN",
                created_at=datetime.now(UTC),
                fingerprint=fingerprint,
            )
        )
        existing.add(fingerprint)
    try:
        database.add_all(new_alerts)
        database.commit()
    except SQLAlchemyError as error:
        database.rollback()
        raise MLServiceError("Unable to persist ML anomaly alerts") from error
    return len(new_alerts)


def _ml_fingerprint(event_id: int, model_version: str) -> str:
    payload = json.dumps(
        {"event_id": event_id, "model_version": model_version},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _severity_for_ml_score(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"
