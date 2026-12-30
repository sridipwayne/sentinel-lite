"""Pydantic contracts for ML training, analysis and status APIs."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class MLTrainResponse(BaseModel):
    """Training result and persisted model metadata."""

    status: str
    model_version: str
    feature_schema_version: str
    training_sample_count: int
    configuration: dict[str, Any]
    training_summary: dict[str, Any]
    trained_at: datetime


class MLStatusResponse(BaseModel):
    """Current availability and metadata of the trusted ML artifact."""

    available: bool
    status: str
    model_version: str | None = None
    feature_schema_version: str | None = None
    trained_at: datetime | None = None
    training_sample_count: int | None = None
    configuration: dict[str, Any] | None = None
    message: str | None = None


class MLPredictionResponse(BaseModel):
    """One event's ML prediction and explainable features."""

    event_id: int
    raw_prediction: int = Field(ge=-1, le=1)
    raw_decision_score: float
    anomaly_score: float = Field(ge=0, le=100)
    classification: str
    model_version: str
    feature_values: dict[str, float]


class MLAnalysisResponse(BaseModel):
    """Analysis summary and per-event predictions."""

    status: str
    analyzed_events: int
    anomaly_events: int
    model_version: str
    predictions: list[MLPredictionResponse]
    summary: dict[str, Any]
