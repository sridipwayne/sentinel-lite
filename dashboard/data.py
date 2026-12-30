"""Pure dashboard data transformations, kept testable without Streamlit."""

from collections import Counter
from typing import Any


def severity_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    return dict(Counter(str(item.get("severity", "UNKNOWN")) for item in items))


def category_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    return dict(Counter(str(item.get("category", "UNKNOWN")) for item in items))


def risk_scores(items: list[dict[str, Any]]) -> list[int]:
    return [
        int(item["risk_score"]) for item in items if item.get("risk_score") is not None
    ]


def anomaly_counts(predictions: list[dict[str, Any]]) -> dict[str, int]:
    return dict(
        Counter(str(item.get("classification", "UNKNOWN")) for item in predictions)
    )
