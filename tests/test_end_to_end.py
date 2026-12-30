"""Synthetic end-to-end integration coverage for the release workflow."""

from collections.abc import Generator
from io import BytesIO

import pytest
from backend.core import database
from backend.core.database import Base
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


def test_complete_synthetic_pipeline(api_client: TestClient) -> None:
    csv = "timestamp,source,event_type,username,source_ip,status\n" + "".join(
        f"2026-12-30T08:0{index}:00Z,auth,failed_login,alice,192.0.2.50,failed\n"
        for index in range(5)
    )
    upload = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("demo.csv", BytesIO(csv.encode()), "text/csv")},
    )
    assert upload.status_code == 200
    assert upload.json()["accepted_records"] == 5
    assert api_client.get("/api/v1/logs").json()["total"] == 5

    detection = api_client.post("/api/v1/detection/run")
    assert detection.status_code == 200
    assert detection.json()["persisted_alerts"] >= 1
    assert api_client.get("/api/v1/alerts").json()["total"] >= 1

    correlation = api_client.post("/api/v1/incidents/correlate")
    assert correlation.status_code == 200
    incident = correlation.json()["incidents"][0]
    assert 0 <= incident["risk_score"] <= 100
    incident_id = incident["id"]
    assert api_client.get(f"/api/v1/incidents/{incident_id}").status_code == 200
    assert (
        api_client.get(f"/api/v1/incidents/{incident_id}/timeline").status_code == 200
    )
    updated = api_client.patch(
        f"/api/v1/incidents/{incident_id}/status",
        json={"status": "INVESTIGATING"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "INVESTIGATING"


def test_jsonl_and_invalid_uploads_are_handled_safely(api_client: TestClient) -> None:
    jsonl = (
        b'{"timestamp":"2026-12-30T08:00:00Z","source":"auth","event_type":"logout"}\n'
    )
    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("demo.jsonl", BytesIO(jsonl), "application/json")},
    )
    assert response.status_code == 200
    assert response.json()["accepted_records"] == 1

    invalid = api_client.post(
        "/api/v1/logs/upload",
        files={
            "file": ("demo.exe", BytesIO(b"not authorized"), "application/octet-stream")
        },
    )
    assert invalid.status_code == 415
