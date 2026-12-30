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
    +-- Ingestion pipeline (backend/ingestion/)
    |       +-- parser.py: bounded CSV/JSONL parsing
    |       +-- normalizer.py: safe event normalization
    |       +-- schemas/event.py: Pydantic contracts
    |       +-- services/log_service.py: transactional persistence
    |       +-- models/event.py: SQLAlchemy event model
    +-- Pydantic foundation schemas (backend/schemas/)
    +-- Database session dependency (backend/core/database.py)
    +-- Environment configuration (backend/core/config.py)
```

## Current boundaries

- `backend/api/` contains HTTP routing only.
- `backend/schemas/` defines validated API contracts.
- `backend/ingestion/parser.py` accepts only CSV and JSONL bytes and never
  writes uploaded files to disk.
- `backend/ingestion/normalizer.py` validates required fields, normalizes event
  types and statuses, validates IP addresses and converts timestamps to UTC.
- `backend/ingestion/services/log_service.py` commits all accepted events in a
  single transaction and rolls back on persistence failure.
- `backend/ingestion/models/event.py` stores normalized events with indexes for
  timestamp, event type, username and source IP.
- `backend/core/` owns configuration and shared infrastructure.
- SQLite is configured for local development; the `events` table is created at
  application startup.

## Upload flow

```text
UploadFile
   |
   v
64 KiB bounded read + 5 MB limit
   |
   v
CSV / JSONL parser (max 10,000 records)
   |
   v
Pydantic normalization and record-level errors
   |
   v
One SQLAlchemy transaction for accepted events
   |
   v
Ingestion summary response
```

## Extension path

Future modules should keep parsing and normalization in services, persist domain
entities through models, expose stable contracts through schemas, and keep route
handlers thin. Synthetic or explicitly authorized logs are the only supported
input for future security analysis features.

