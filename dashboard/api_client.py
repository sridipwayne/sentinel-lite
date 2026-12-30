"""Safe, centralized HTTP access to the SENTINEL LITE backend."""

from typing import Any

import requests

from dashboard.config import api_base_url


class DashboardAPIError(RuntimeError):
    """User-safe backend communication error."""


class APIClient:
    """Small requests client with timeouts and validated JSON responses."""

    def __init__(self, base_url: str | None = None, timeout: float = 10.0) -> None:
        self.base_url = (base_url or api_base_url()).rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        """Execute a request and return a JSON object or raise a safe error."""
        try:
            response = requests.request(
                method, f"{self.base_url}{path}", timeout=self.timeout, **kwargs
            )
        except requests.exceptions.Timeout as error:
            raise DashboardAPIError("The backend request timed out.") from error
        except requests.exceptions.RequestException as error:
            raise DashboardAPIError("The backend is unreachable.") from error
        try:
            payload = response.json()
        except ValueError as error:
            raise DashboardAPIError("The backend returned invalid JSON.") from error
        if not response.ok:
            detail = payload.get("detail", "The backend rejected the request.")
            raise DashboardAPIError(str(detail))
        if not isinstance(payload, dict):
            raise DashboardAPIError("The backend returned an unexpected response.")
        return payload

    def get(self, path: str, **params: Any) -> dict[str, Any]:
        return self.request("GET", path, params=params)

    def post(self, path: str) -> dict[str, Any]:
        return self.request("POST", path)

    def patch(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self.request("PATCH", path, json=payload)

    def health(self) -> dict[str, Any]:
        return self.get("/health")

    def events(self, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        return self.get("/api/v1/logs", limit=limit, offset=offset)

    def alerts(
        self, limit: int = 100, offset: int = 0, **filters: Any
    ) -> dict[str, Any]:
        return self.get("/api/v1/alerts", limit=limit, offset=offset, **filters)

    def incidents(
        self, limit: int = 100, offset: int = 0, **filters: Any
    ) -> dict[str, Any]:
        return self.get("/api/v1/incidents", limit=limit, offset=offset, **filters)

    def incident(self, incident_id: int) -> dict[str, Any]:
        return self.get(f"/api/v1/incidents/{incident_id}")

    def incident_timeline(self, incident_id: int) -> dict[str, Any]:
        return self.get(f"/api/v1/incidents/{incident_id}/timeline")

    def update_incident_status(self, incident_id: int, status: str) -> dict[str, Any]:
        return self.patch(f"/api/v1/incidents/{incident_id}/status", {"status": status})

    def ml_status(self) -> dict[str, Any]:
        return self.get("/api/v1/ml/status")

    def train_ml(self) -> dict[str, Any]:
        return self.post("/api/v1/ml/train")

    def analyze_ml(self) -> dict[str, Any]:
        return self.post("/api/v1/ml/analyze")

    def run_detection(self) -> dict[str, Any]:
        return self.post("/api/v1/detection/run")

    def correlate_incidents(self) -> dict[str, Any]:
        return self.post("/api/v1/incidents/correlate")
