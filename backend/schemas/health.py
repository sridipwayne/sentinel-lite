"""Schemas for service metadata and health responses."""

from pydantic import BaseModel, ConfigDict


class RootResponse(BaseModel):
    """Public application metadata returned by the root endpoint."""

    model_config = ConfigDict(extra="forbid")

    application: str
    version: str
    message: str


class HealthResponse(BaseModel):
    """Health status returned by the health endpoint."""

    model_config = ConfigDict(extra="forbid")

    status: str
    application: str
    version: str
