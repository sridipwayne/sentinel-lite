"""Unit and API tests for Day 5 incident correlation."""

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from backend.core import database
from backend.core.database import Base
from backend.correlation.engine import CorrelationEngine
from backend.correlation.entities import CorrelationAlert
from backend.main import app
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool


@pytest.fixture()
def api_client(monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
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

    app.dependency_overrides[database.get_db] = override_get_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()


def alert(
    alert_id: int,
    minutes: int,
    *,
    user: str | None = "alice",
    ip: str | None = "192.0.2.10",
) -> CorrelationAlert:
    value = datetime(2026, 12, 30, 8, 0, tzinfo=UTC) + timedelta(minutes=minutes)
    return CorrelationAlert(
        alert_id, "AUTH", "Test alert", "HIGH", 70, value, value, ip, user, "rule", {}
    )


def test_shared_entity_and_temporal_window_correlate() -> None:
    result = CorrelationEngine().correlate([alert(1, 0), alert(2, 30)])
    assert len(result.incidents) == 1
    assert result.relationships[0].relationship_type == "shared_entity"


def test_unrelated_entities_are_separate() -> None:
    result = CorrelationEngine().correlate(
        [alert(1, 0), alert(2, 31, user="bob", ip="192.0.2.11")]
    )
    assert len(result.incidents) == 2
    assert all(0 <= incident.risk_score <= 100 for incident in result.incidents)


def test_correlation_api_is_idempotent(api_client: TestClient) -> None:
    csv = "timestamp,source,event_type,username,source_ip,status\n" + "".join(
        f"2026-12-30T08:0{i}:00Z,auth,failed_login,alice,192.0.2.10,failed\n"
        for i in range(5)
    )
    upload = api_client.post(
        "/api/v1/logs/upload", files={"file": ("events.csv", csv.encode(), "text/csv")}
    )
    assert upload.status_code == 200
    assert api_client.post("/api/v1/detection/run").status_code == 200
    first = api_client.post("/api/v1/incidents/correlate")
    second = api_client.post("/api/v1/incidents/correlate")
    assert first.status_code == second.status_code == 200
    assert first.json()["created_incidents"] >= 1
    assert second.json()["created_incidents"] == 0
    listed = api_client.get("/api/v1/incidents?severity=HIGH")
    assert listed.status_code == 200
    incident_id = listed.json()["incidents"][0]["id"]
    detail = api_client.get(f"/api/v1/incidents/{incident_id}")
    assert detail.json()["alert_count"] >= 1
    timeline = api_client.get(f"/api/v1/incidents/{incident_id}/timeline")
    assert timeline.status_code == 200
    assert timeline.json()["entries"]
    status_update = api_client.patch(
        f"/api/v1/incidents/{incident_id}/status", json={"status": "INVESTIGATING"}
    )
    assert status_update.status_code == 200
