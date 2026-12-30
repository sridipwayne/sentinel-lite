"""HTTP endpoints for optional ML anomaly detection."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.core.config import get_settings
from backend.core.database import get_db
from backend.ml.config import MLConfig
from backend.schemas.ml import MLAnalysisResponse, MLStatusResponse, MLTrainResponse
from backend.services.ml_service import (
    MLServiceError,
    analyze_database,
    model_status,
    train_from_database,
)

router = APIRouter(prefix="/api/v1/ml", tags=["machine-learning"])


def get_ml_config() -> MLConfig:
    """Return the application-owned ML configuration."""
    return MLConfig(model_dir=get_settings().model_directory)


@router.post("/train", response_model=MLTrainResponse)
def train_model(
    database: Annotated[Session, Depends(get_db)],
    config: Annotated[MLConfig, Depends(get_ml_config)],
) -> MLTrainResponse:
    """Train or retrain the trusted Isolation Forest model."""
    try:
        metadata = train_from_database(database, config)
    except MLServiceError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    return MLTrainResponse(
        status="trained",
        model_version=metadata["model_version"],
        feature_schema_version=metadata["feature_schema_version"],
        training_sample_count=metadata["training_sample_count"],
        configuration=metadata["configuration"],
        training_summary=metadata["training_summary"],
        trained_at=metadata["trained_at"],
    )


@router.post("/analyze", response_model=MLAnalysisResponse)
def analyze_model(
    database: Annotated[Session, Depends(get_db)],
    config: Annotated[MLConfig, Depends(get_ml_config)],
) -> MLAnalysisResponse:
    """Analyze stored events using the currently trusted model."""
    try:
        predictions, summary, _ = analyze_database(database, config)
    except MLServiceError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(error)
        ) from error
    return MLAnalysisResponse(
        status="completed",
        analyzed_events=len(predictions),
        anomaly_events=sum(item.raw_prediction == -1 for item in predictions),
        model_version=predictions[0].model_version
        if predictions
        else config.model_version,
        predictions=predictions,
        summary=summary,
    )


@router.get("/status", response_model=MLStatusResponse)
def get_model_status(
    config: Annotated[MLConfig, Depends(get_ml_config)],
) -> MLStatusResponse:
    """Report model availability without blocking application startup."""
    return MLStatusResponse(**model_status(config))
