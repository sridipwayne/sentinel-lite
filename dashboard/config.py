"""Dashboard configuration."""

import os

DEFAULT_API_BASE_URL = "http://127.0.0.1:8000"


def api_base_url() -> str:
    """Return a normalized backend URL from the environment."""
    return os.getenv("SENTINEL_API_BASE_URL", DEFAULT_API_BASE_URL).rstrip("/")
