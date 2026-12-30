"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATABASE_PATH = PROJECT_ROOT / "data" / "sentinel_lite.db"


class Settings(BaseSettings):
    """Runtime settings for the SENTINEL LITE backend."""

    application_name: str = "SENTINEL LITE"
    application_version: str = "1.0.0"
    database_url: str = f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}"
    environment: str = "development"
    correlation_window_minutes: int = Field(default=30, ge=1, le=1440)
    model_directory: Path = PROJECT_ROOT / "data" / "models"

    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the cached application settings instance."""
    return Settings()
