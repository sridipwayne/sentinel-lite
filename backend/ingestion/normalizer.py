"""Convert raw records into validated, normalized security events."""

import re
from typing import Any

from pydantic import ValidationError

from backend.ingestion.schemas.event import EventCreate


class EventNormalizationError(ValueError):
    """Raised when a raw record cannot become a safe normalized event."""


def normalize_event(raw_event: dict[str, Any]) -> EventCreate:
    """Validate and normalize one raw event without inventing missing data."""
    timestamp = raw_event.get("timestamp")
    source = _clean_required(raw_event.get("source"), "source")
    event_type = _normalize_token(raw_event.get("event_type"), "event_type")
    username = _clean_optional(raw_event.get("username"))
    source_ip = _clean_optional(raw_event.get("source_ip"))
    status = _normalize_status(raw_event.get("status"))
    try:
        return EventCreate(
            timestamp=timestamp,
            source=source,
            event_type=event_type,
            username=username,
            source_ip=source_ip,
            status=status,
            raw_event=raw_event,
        )
    except ValidationError as error:
        messages = "; ".join(item["msg"] for item in error.errors())
        raise EventNormalizationError(messages) from error


def _clean_required(value: Any, field_name: str) -> str:
    value = _clean_optional(value)
    if not value:
        raise EventNormalizationError(f"missing required field: {field_name}")
    return value


def _clean_optional(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    value = value.strip()
    return value or None


def _normalize_token(value: Any, field_name: str) -> str:
    cleaned = _clean_required(value, field_name)
    normalized = re.sub(r"[^a-z0-9]+", "_", cleaned.lower()).strip("_")
    if not normalized:
        raise EventNormalizationError(f"invalid {field_name}")
    return normalized[:100]


def _normalize_status(value: Any) -> str | None:
    cleaned = _clean_optional(value)
    if cleaned is None:
        return None
    aliases = {
        "ok": "success",
        "succeeded": "success",
        "successful": "success",
        "failed": "failure",
        "denied": "failure",
        "error": "failure",
    }
    normalized = re.sub(r"[^a-z0-9]+", "_", cleaned.lower()).strip("_")
    return aliases.get(normalized, normalized[:50]) or None
