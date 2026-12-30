"""Bounded-memory CSV and JSONL parsing for uploaded security logs."""

import csv
import io
import json
from dataclasses import dataclass
from pathlib import PurePath
from typing import Any

MAX_UPLOAD_SIZE = 5 * 1024 * 1024
MAX_RECORDS = 10_000
MAX_VALIDATION_ERRORS = 50
SUPPORTED_EXTENSIONS = {".csv", ".jsonl"}


class UnsupportedLogFormatError(ValueError):
    """Raised when an upload extension is not supported."""


class MalformedLogFileError(ValueError):
    """Raised when the file structure cannot be parsed safely."""


@dataclass(frozen=True)
class ParsedRecord:
    """A raw record and its source row or line number."""

    row: int
    value: dict[str, Any]


@dataclass(frozen=True)
class ParseIssue:
    """A concise parser-level validation issue."""

    row: int
    reason: str


def extension_for(filename: str | None) -> str:
    """Return a safe, lowercase extension without treating it as a path."""
    return PurePath(filename or "").suffix.lower()


def parse_log_content(
    filename: str | None, content: bytes
) -> tuple[list[ParsedRecord], list[ParseIssue]]:
    """Parse supported content into bounded raw records and parser issues."""
    extension = extension_for(filename)
    if extension not in SUPPORTED_EXTENSIONS:
        raise UnsupportedLogFormatError("Only .csv and .jsonl files are supported")
    if not content:
        raise MalformedLogFileError("The uploaded file is empty")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise MalformedLogFileError("The file must be valid UTF-8") from error
    if not text.strip():
        raise MalformedLogFileError("The uploaded file is empty")
    if extension == ".csv":
        return _parse_csv(text)
    return _parse_jsonl(text)


def _parse_csv(text: str) -> tuple[list[ParsedRecord], list[ParseIssue]]:
    stream = io.StringIO(text, newline="")
    try:
        reader = csv.DictReader(stream, strict=True)
        fieldnames = reader.fieldnames
        if not fieldnames or any(not field.strip() for field in fieldnames):
            raise MalformedLogFileError("CSV must contain a non-empty header")
        records: list[ParsedRecord] = []
        issues: list[ParseIssue] = []
        for row_number, row in enumerate(reader, start=2):
            if len(records) + len(issues) >= MAX_RECORDS:
                issues.append(ParseIssue(row_number, "record limit exceeded"))
                break
            if None in row or any(value is None for value in row.values()):
                issues.append(ParseIssue(row_number, "malformed CSV row structure"))
                continue
            records.append(ParsedRecord(row_number, dict(row)))
        return records, issues
    except csv.Error as error:
        raise MalformedLogFileError("Malformed CSV structure") from error


def _parse_jsonl(text: str) -> tuple[list[ParsedRecord], list[ParseIssue]]:
    records: list[ParsedRecord] = []
    issues: list[ParseIssue] = []
    for row_number, line in enumerate(text.splitlines(), start=1):
        if len(records) + len(issues) >= MAX_RECORDS:
            issues.append(ParseIssue(row_number, "record limit exceeded"))
            break
        if not line.strip():
            issues.append(ParseIssue(row_number, "blank JSONL line"))
            continue
        try:
            value = json.loads(line, parse_constant=_reject_nonstandard_json)
        except (json.JSONDecodeError, ValueError):
            issues.append(ParseIssue(row_number, "invalid JSON object"))
            continue
        if not isinstance(value, dict):
            issues.append(ParseIssue(row_number, "JSONL record must be an object"))
            continue
        records.append(ParsedRecord(row_number, value))
    return records, issues


def _reject_nonstandard_json(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")
