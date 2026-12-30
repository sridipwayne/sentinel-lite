"""API tests for the initial SENTINEL LITE foundation."""

from backend.main import app
from fastapi.testclient import TestClient

client = TestClient(app)


def test_root_endpoint() -> None:
    """The root endpoint returns application metadata."""
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "application": "SENTINEL LITE",
        "version": "1.0.0",
        "message": "Security event analysis platform",
    }


def test_health_endpoint() -> None:
    """The health endpoint reports a healthy service."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "application": "SENTINEL LITE",
        "version": "1.0.0",
    }


def test_health_response_structure() -> None:
    """The health response exposes exactly the documented fields."""
    response = client.get("/health")

    assert set(response.json()) == {"status", "application", "version"}


def test_application_metadata() -> None:
    """FastAPI metadata matches the configured application identity."""
    assert app.title == "SENTINEL LITE"
    assert app.version == "1.0.0"
