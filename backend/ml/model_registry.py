"""Trusted local persistence and compatibility checks for ML artifacts."""

import json
import os
import pickle
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

MODEL_FILENAME = "isolation_forest.joblib"
METADATA_FILENAME = "isolation_forest.metadata.json"


class ModelCompatibilityError(RuntimeError):
    """Raised when a stored model is missing or incompatible."""


@dataclass(frozen=True)
class ModelBundle:
    """Trusted model object and its validated metadata."""

    model: Any
    metadata: dict[str, Any]


def model_path(model_dir: Path) -> Path:
    """Return the application-owned model artifact path."""
    return model_dir / MODEL_FILENAME


def metadata_path(model_dir: Path) -> Path:
    """Return the application-owned metadata path."""
    return model_dir / METADATA_FILENAME


def save_bundle(model: Any, metadata: dict[str, Any], model_dir: Path) -> None:
    """Atomically replace the trusted model and metadata files."""
    model_dir.mkdir(parents=True, exist_ok=True)
    _atomic_write_joblib(model, model_path(model_dir))
    _atomic_write_json(metadata, metadata_path(model_dir))


def load_bundle(
    model_dir: Path, expected_model_version: str, expected_feature_schema: str
) -> ModelBundle:
    """Load the fixed trusted artifact after compatibility validation."""
    artifact = model_path(model_dir)
    metadata_file = metadata_path(model_dir)
    if not artifact.exists() or not metadata_file.exists():
        raise ModelCompatibilityError("No trained anomaly model is available")
    try:
        metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
        if metadata.get("model_version") != expected_model_version:
            raise ModelCompatibilityError("Stored model version is incompatible")
        if metadata.get("feature_schema_version") != expected_feature_schema:
            raise ModelCompatibilityError("Stored feature schema is incompatible")
        model = joblib.load(artifact)
    except ModelCompatibilityError:
        raise
    except (
        OSError,
        ValueError,
        TypeError,
        ImportError,
        AttributeError,
        EOFError,
        pickle.UnpicklingError,
        json.JSONDecodeError,
    ) as error:
        raise ModelCompatibilityError(
            "Stored anomaly model could not be loaded"
        ) from error
    return ModelBundle(model=model, metadata=metadata)


def _atomic_write_joblib(value: Any, target: Path) -> None:
    with tempfile.NamedTemporaryFile(
        mode="wb", dir=target.parent, prefix=f"{target.name}.", delete=False
    ) as temporary:
        temporary_path = Path(temporary.name)
        joblib.dump(value, temporary)
    os.replace(temporary_path, target)


def _atomic_write_json(value: dict[str, Any], target: Path) -> None:
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=target.parent,
        prefix=f"{target.name}.",
        delete=False,
    ) as temporary:
        temporary_path = Path(temporary.name)
        json.dump(value, temporary, indent=2, sort_keys=True)
        temporary.write("\n")
    os.replace(temporary_path, target)
