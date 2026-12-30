# SENTINEL LITE Architecture

## Day 1 foundation

SENTINEL LITE is organized as a modular FastAPI service so ingestion, detection,
correlation and dashboard capabilities can be added without restructuring the
application entry point.

```text
HTTP client
    |
    v
FastAPI application (backend/main.py)
    |
    +-- API routes (backend/api/)
    +-- Pydantic schemas (backend/schemas/)
    +-- Services (backend/services/)
    +-- SQLAlchemy models (backend/models/)
    +-- Database session dependency (backend/core/database.py)
    +-- Environment configuration (backend/core/config.py)
```

## Current boundaries

- `backend/api/` contains HTTP routing only.
- `backend/schemas/` defines validated API contracts.
- `backend/services/` is reserved for business workflows.
- `backend/models/` is reserved for SQLAlchemy persistence models.
- `backend/core/` owns configuration and shared infrastructure.
- SQLite is configured for local development; no tables are created on Day 1.

## Extension path

Future modules should keep parsing and normalization in services, persist domain
entities through models, expose stable contracts through schemas, and keep route
handlers thin. Synthetic or explicitly authorized logs are the only supported
input for future security analysis features.

