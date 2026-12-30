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
    +-- Detection engine (backend/detection/)
    |       +-- rules.py: pure deterministic rule functions
    |       +-- features.py: leakage-safe reusable features
    |       +-- scoring.py: transparent risk and severity scoring
    |       +-- engine.py: rule orchestration
    +-- Correlation boundary (backend/correlation/)
    +-- Alert model and schemas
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
- The `alerts` table is created at startup and stores explainability evidence,
  contributing rules, risk score, severity and a unique duplicate fingerprint.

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

## Detection flow

```text
Normalized events
   |
   v
Database-independent DetectionEvent DTOs
   |
   v
Five deterministic rules
   |
   v
Overlapping evidence correlation
   |
   v
Unique rule weights + severity floor
   |
   v
Idempotent alert persistence
```

Detection rules do not depend on FastAPI request objects or SQLAlchemy sessions.
The database service adapts persisted events to DTOs, invokes the engine, and
persists only alerts whose deterministic fingerprints are new.

## Extension path

Future modules should keep parsing and normalization in services, persist domain
entities through models, expose stable contracts through schemas, and keep route
handlers thin. Synthetic or explicitly authorized logs are the only supported
input for future security analysis features.

