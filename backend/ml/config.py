"""Configuration for the Isolation Forest anomaly detector."""

from dataclasses import dataclass
from pathlib import Path

from backend.core.config import PROJECT_ROOT


@dataclass(frozen=True)
class MLConfig:
    """Trusted, application-owned model configuration."""

    model_version: str = "isolation-forest-v1"
    feature_schema_version: str = "event-features-v1"
    n_estimators: int = 200
    contamination: float = 0.05
    random_state: int = 42
    n_jobs: int = -1
    min_training_samples: int = 50
    model_dir: Path = PROJECT_ROOT / "data" / "models"
    normal_score_threshold: int = 40
    low_anomaly_threshold: int = 60
    medium_anomaly_threshold: int = 80
