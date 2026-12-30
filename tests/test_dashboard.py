"""Dashboard client and transformation tests."""

from unittest.mock import Mock, patch

import pytest
import requests
from dashboard.api_client import APIClient, DashboardAPIError
from dashboard.data import anomaly_counts, category_counts, risk_scores, severity_counts


def test_dashboard_transformations_handle_real_api_shapes() -> None:
    items = [
        {"severity": "HIGH", "category": "AUTH", "risk_score": 72},
        {"severity": "HIGH", "category": "AUTH", "risk_score": 40},
        {"severity": "LOW", "category": "ML", "risk_score": None},
    ]
    assert severity_counts(items) == {"HIGH": 2, "LOW": 1}
    assert category_counts(items) == {"AUTH": 2, "ML": 1}
    assert risk_scores(items) == [72, 40]
    assert anomaly_counts(
        [{"classification": "NORMAL"}, {"classification": "HIGH ANOMALY"}]
    ) == {"NORMAL": 1, "HIGH ANOMALY": 1}


def test_api_client_success_and_query_parameters() -> None:
    response = Mock(ok=True)
    response.json.return_value = {"events": [], "total": 0}
    with patch(
        "dashboard.api_client.requests.request", return_value=response
    ) as request:
        result = APIClient("http://backend.test").events(limit=25, offset=10)
    assert result["total"] == 0
    assert request.call_args.kwargs["params"] == {"limit": 25, "offset": 10}
    assert request.call_args.args[:2] == ("GET", "http://backend.test/api/v1/logs")


def test_api_client_handles_backend_error_invalid_json_and_connection() -> None:
    failed = Mock(ok=False)
    failed.json.return_value = {"detail": "Not found"}
    with patch("dashboard.api_client.requests.request", return_value=failed):
        with pytest.raises(DashboardAPIError, match="Not found"):
            APIClient().get("/missing")
    invalid = Mock(ok=True)
    invalid.json.side_effect = ValueError
    with patch("dashboard.api_client.requests.request", return_value=invalid):
        with pytest.raises(DashboardAPIError, match="invalid JSON"):
            APIClient().get("/invalid")
    with patch(
        "dashboard.api_client.requests.request", side_effect=requests.exceptions.Timeout
    ):
        with pytest.raises(DashboardAPIError, match="timed out"):
            APIClient().get("/timeout")
