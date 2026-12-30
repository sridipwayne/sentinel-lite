"""API and ingestion tests for SENTINEL LITE."""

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
    """Provide an API client backed by a fresh in-memory SQLite database."""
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


def test_root_endpoint() -> None:
    """The root endpoint returns application metadata."""
    with TestClient(app) as client:
        response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "application": "SENTINEL LITE",
        "version": "1.0.0",
        "message": "Security event analysis platform",
    }


def test_health_endpoint() -> None:
    """The health endpoint reports a healthy service."""
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "application": "SENTINEL LITE",
        "version": "1.0.0",
    }


def test_health_response_structure() -> None:
    """The health response exposes exactly the documented fields."""
    with TestClient(app) as client:
        response = client.get("/health")

    assert set(response.json()) == {"status", "application", "version"}


def test_application_metadata() -> None:
    """FastAPI metadata matches the configured application identity."""
    assert app.title == "SENTINEL LITE"
    assert app.version == "1.0.0"


def test_valid_csv_upload_persists_events(api_client: TestClient) -> None:
    """A valid CSV is normalized and persisted."""
    content = (
        b"timestamp,source,event_type,username,source_ip,status\n"
        b"2026-12-30T08:00:00Z,auth,Successful Login,alice,192.0.2.1,success\n"
        b"2026-12-30T08:01:00Z,auth,Failed Login,bob,192.0.2.2,failed\n"
    )

    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.csv", BytesIO(content), "text/csv")},
    )

    assert response.status_code == 200
    assert response.json()["accepted_records"] == 2
    assert response.json()["rejected_records"] == 0
    listed = api_client.get("/api/v1/logs").json()
    assert listed["total"] == 2
    assert listed["events"][0]["event_type"] == "failed_login"


def test_valid_jsonl_upload(api_client: TestClient) -> None:
    """A JSONL upload accepts one JSON object per line."""
    content = (
        b'{"timestamp":"2026-12-30T08:00:00Z","source":"auth",'
        b'"event_type":"logout","status":"success"}\n'
    )

    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.jsonl", BytesIO(content), "application/json")},
    )

    assert response.status_code == 200
    assert response.json()["accepted_records"] == 1
    event = api_client.get("/api/v1/logs").json()["events"][0]
    assert event["timestamp"] == "2026-12-30T08:00:00Z"
    assert event["source_ip"] is None


def test_malformed_jsonl_reports_rejected_line(api_client: TestClient) -> None:
    """Malformed JSONL records are reported without exposing raw contents."""
    content = b'{"timestamp":"2026-12-30T08:00:00Z","source":"auth"}\nnot-json\n'

    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.jsonl", BytesIO(content), "application/json")},
    )

    body = response.json()
    assert response.status_code == 200
    assert body["accepted_records"] == 0
    assert body["rejected_records"] == 2
    assert {error["row"] for error in body["validation_errors"]} == {1, 2}
    assert "not-json" not in response.text


def test_invalid_csv_structure_returns_bad_request(api_client: TestClient) -> None:
    """Malformed CSV syntax is rejected before persistence."""
    content = b'timestamp,source,event_type\n"unterminated,auth,login\n'

    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.csv", BytesIO(content), "text/csv")},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Malformed CSV structure"


def test_empty_file_returns_bad_request(api_client: TestClient) -> None:
    """Empty uploads are rejected safely."""
    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.csv", BytesIO(b""), "text/csv")},
    )

    assert response.status_code == 400


def test_unsupported_format_returns_unsupported_media_type(
    api_client: TestClient,
) -> None:
    """Unsupported extensions are rejected without reading a filesystem path."""
    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.exe", BytesIO(b"content"), "application/octet-stream")},
    )

    assert response.status_code == 415


def test_oversized_file_returns_payload_too_large(api_client: TestClient) -> None:
    """Uploads over 5 MB are rejected while being read in bounded chunks."""
    response = api_client.post(
        "/api/v1/logs/upload",
        files={
            "file": ("events.csv", BytesIO(b"x" * (5 * 1024 * 1024 + 1)), "text/csv")
        },
    )

    assert response.status_code == 413


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("timestamp", "not-a-timestamp", "valid datetime"),
        ("source_ip", "not-an-ip", "valid IPv4 or IPv6 address"),
        ("source", "", "missing required field: source"),
    ],
)
def test_invalid_fields_are_rejected(
    api_client: TestClient, field: str, value: str, reason: str
) -> None:
    """Invalid timestamps, IP addresses and required fields are rejected."""
    content = (
        "timestamp,source,event_type,source_ip\n"
        "2026-12-30T08:00:00Z,auth,login,192.0.2.1\n"
    )
    if field == "timestamp":
        content = content.replace("2026-12-30T08:00:00Z", value)
    elif field == "source":
        content = content.replace(",auth,", f",{value},")
    else:
        content = content.replace("192.0.2.1", value)

    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.csv", BytesIO(content.encode()), "text/csv")},
    )

    body = response.json()
    assert body["accepted_records"] == 0
    assert body["rejected_records"] == 1
    assert reason in body["validation_errors"][0]["reason"]


def test_mixed_records_accept_valid_and_report_invalid(api_client: TestClient) -> None:
    """Partially valid uploads commit valid rows and report invalid rows."""
    content = (
        b"timestamp,source,event_type,source_ip\n"
        b"2026-12-30T08:00:00Z,auth,login,192.0.2.1\n"
        b"bad-time,auth,login,192.0.2.2\n"
    )

    response = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("mixed.csv", BytesIO(content), "text/csv")},
    )

    body = response.json()
    assert body["accepted_records"] == 1
    assert body["rejected_records"] == 1
    assert api_client.get("/api/v1/logs").json()["total"] == 1


def test_event_listing_pagination_and_validation(api_client: TestClient) -> None:
    """Event listing returns newest-first pages and validates pagination."""
    content = (
        b"timestamp,source,event_type\n"
        b"2026-12-30T08:00:00Z,auth,first\n"
        b"2026-12-30T09:00:00Z,auth,second\n"
        b"2026-12-30T10:00:00Z,auth,third\n"
    )
    api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.csv", BytesIO(content), "text/csv")},
    )

    response = api_client.get("/api/v1/logs?limit=2&offset=1")

    assert response.status_code == 200
    assert response.json()["total"] == 3
    assert [event["event_type"] for event in response.json()["events"]] == [
        "second",
        "first",
    ]
    assert api_client.get("/api/v1/logs?limit=0").status_code == 422


def test_detection_run_alert_filters_and_duplicate_prevention(
    api_client: TestClient,
) -> None:
    """Detection persists explainable alerts and is idempotent."""
    rows = [
        f"2026-12-30T08:0{index}:00Z,auth,failed_login,alice,192.0.2.10,failure"
        for index in range(5)
    ]
    content = (
        "timestamp,source,event_type,username,source_ip,status\n"
        + "\n".join(rows)
        + "\n"
    ).encode()
    upload = api_client.post(
        "/api/v1/logs/upload",
        files={"file": ("events.csv", BytesIO(content), "text/csv")},
    )
    assert upload.status_code == 200

    first_run = api_client.post("/api/v1/detection/run")
    second_run = api_client.post("/api/v1/detection/run")

    assert first_run.status_code == 200
    assert first_run.json()["persisted_alerts"] >= 1
    assert second_run.json()["persisted_alerts"] == 0
    assert second_run.json()["skipped_duplicates"] >= 1
    alerts = api_client.get("/api/v1/alerts?severity=HIGH&status=OPEN")
    assert alerts.status_code == 200
    assert alerts.json()["total"] >= 1
    alert_id = alerts.json()["alerts"][0]["id"]
    detail = api_client.get(f"/api/v1/alerts/{alert_id}")
    assert detail.status_code == 200
    assert detail.json()["evidence"]["contributing_rules"]
    assert api_client.get("/api/v1/alerts?severity=INVALID").status_code == 422


def test_alert_not_found(api_client: TestClient) -> None:
    """Unknown alert IDs return a clean 404 response."""
    assert api_client.get("/api/v1/alerts/999").status_code == 404
