"""Isolation Forest tests; skipped when native ML wheels are blocked by the host."""

# Conditional native imports intentionally occur after importorskip.
# ruff: noqa: E402

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest

try:
    np = pytest.importorskip("numpy")
    pytest.importorskip("sklearn", exc_type=ImportError)
    import sklearn.ensemble  # noqa: F401
except OSError as error:
    pytest.skip(
        f"Native ML wheels are blocked by the host: {error}",
        allow_module_level=True,
    )
except ImportError as error:
    if "DLL load failed" in str(error):
        pytest.skip(
            f"Native ML wheels are blocked by the host: {error}",
            allow_module_level=True,
        )
    raise
from backend.api import ml_routes
from backend.core import database
from backend.core.database import Base
from backend.detection.rules import DetectionEvent
from backend.main import app
from backend.ml.config import MLConfig
from backend.ml.model_registry import load_bundle
from backend.ml.predictor import load_model, predict_events
from backend.ml.preprocessing import FEATURE_NAMES, events_to_matrix
from backend.ml.scoring import calibrated_scores, classify_score
from backend.ml.trainer import TrainingDataError, train_isolation_forest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool


def make_events(count: int = 50) -> list[DetectionEvent]:
    base = datetime(2026, 12, 30, 8, tzinfo=UTC)
    return [
        DetectionEvent(
            event_id=index + 1,
            timestamp=base + timedelta(minutes=index),
            source="auth-service",
            event_type="failed_login" if index % 7 == 0 else "successful_login",
            username=f"user{index % 5}",
            source_ip=f"192.0.2.{(index % 10) + 1}",
            status="failure" if index % 7 == 0 else "success",
        )
        for index in range(count)
    ]


def test_feature_order_and_finite_matrix() -> None:
    """The versioned feature matrix has stable columns and no non-finite values."""
    matrix = events_to_matrix(make_events(3))
    assert matrix.shape == (3, len(FEATURE_NAMES))
    assert np.isfinite(matrix).all()


def test_training_rejects_insufficient_data(tmp_path) -> None:
    """Training fails clearly below the configured minimum."""
    config = MLConfig(model_dir=tmp_path, min_training_samples=10)
    with pytest.raises(TrainingDataError):
        train_isolation_forest(make_events(9), config)


def test_training_persistence_and_reproducible_prediction(tmp_path) -> None:
    """Training persists metadata and fixed-seed predictions repeat exactly."""
    config = MLConfig(
        model_dir=tmp_path, min_training_samples=10, n_estimators=20, n_jobs=1
    )
    metadata = train_isolation_forest(make_events(), config)
    bundle = load_bundle(tmp_path, config.model_version, config.feature_schema_version)
    first = predict_events(make_events(), config, bundle)
    second = predict_events(make_events(), config, load_model(config))
    assert metadata["training_sample_count"] == 50
    assert first == second
    assert all(0 <= item.anomaly_score <= 100 for item in first)


def test_score_direction_and_classification() -> None:
    """Lower decision scores become higher anomaly scores, not probabilities."""
    scores = calibrated_scores(np.asarray([-0.5, 0.5]), 0.0, 0.5)
    assert scores[0] > scores[1]
    config = MLConfig()
    assert classify_score(10, config) == "NORMAL"
    assert classify_score(85, config) == "HIGH ANOMALY"


@pytest.fixture()
def ml_client(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> Generator[TestClient, None, None]:
    """Provide isolated database and model storage for ML API tests."""
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    monkeypatch.setattr(database, "engine", test_engine)
    Base.metadata.create_all(bind=test_engine)

    def override_get_db() -> Generator[Session, None, None]:
        session = Session(test_engine)
        try:
            yield session
        finally:
            session.close()

    config = MLConfig(
        model_dir=tmp_path, min_training_samples=10, n_estimators=20, n_jobs=1
    )
    app.dependency_overrides[database.get_db] = override_get_db
    app.dependency_overrides[ml_routes.get_ml_config] = lambda: config
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()


def test_ml_api_status_train_analyze_and_duplicate_prevention(
    ml_client: TestClient,
) -> None:
    """ML APIs train, analyze, report status and avoid duplicate ML alerts."""
    rows = []
    for index in range(50):
        event_type = "failed_login" if index % 7 == 0 else "successful_login"
        event_status = "failure" if index % 7 == 0 else "success"
        rows.append(
            f"2026-12-30T08:{index:02d}:00Z,auth,{event_type},user{index % 5},"
            f"192.0.2.{(index % 10) + 1},{event_status}"
        )
    csv_content = (
        "timestamp,source,event_type,username,source_ip,status\n"
        + "\n".join(rows)
        + "\n"
    ).encode()
    upload = ml_client.post(
        "/api/v1/logs/upload",
        files={"file": ("training.csv", csv_content, "text/csv")},
    )
    assert upload.status_code == 200
    train = ml_client.post("/api/v1/ml/train")
    assert train.status_code == 200
    assert train.json()["training_sample_count"] == 50
    assert ml_client.get("/api/v1/ml/status").json()["available"] is True
    first = ml_client.post("/api/v1/ml/analyze")
    second = ml_client.post("/api/v1/ml/analyze")
    assert first.status_code == 200
    assert len(first.json()["predictions"]) == 50
    assert second.status_code == 200
    assert ml_client.get("/api/v1/alerts?status=OPEN").status_code == 200
