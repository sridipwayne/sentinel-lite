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
    |       +-- entities.py: database-independent entity extraction
    |       +-- temporal.py: bounded temporal relationship checks
    |       +-- relationships.py: explainable alert links
    |       +-- grouping.py: deterministic connected components
    |       +-- incident_scoring.py: bounded incident risk scoring
    |       +-- engine.py: correlation orchestration
    +-- Incident model, service, routes and schemas
    +-- ML pipeline (backend/ml/)
    |       +-- preprocessing.py: stable numerical feature matrix
    |       +-- trainer.py: Isolation Forest training
    |       +-- predictor.py: compatible model inference
    |       +-- scoring.py: score calibration and classification
    |       +-- model_registry.py: atomic trusted persistence
    +-- Pydantic foundation schemas (backend/schemas/)
    +-- Database session dependency (backend/core/database.py)
    +-- Environment configuration (backend/core/config.py)
    +-- Streamlit SOC dashboard (dashboard/)
            +-- api_client.py: HTTP-only backend integration
            +-- pages/: overview, events, alerts, incidents, ML and health views
            +-- components/: shared metrics, charts, tables, status and theme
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

## ML flow

```text
Normalized events
   |
   v
Day 3 leakage-safe feature extraction
   |
   v
Versioned finite numerical matrix
   |
   +--> train: Isolation Forest + reference metadata + Joblib artifact
   |
   +--> analyze: load compatible artifact + calibrated score
                         |
                         v
              ML behavioral anomaly alert
```

The optional ML artifact is not loaded during application startup. Training and
inference use the same feature schema and persisted calibration reference. ML
alerts use category `ML_BEHAVIORAL_ANOMALY` and never modify the original
deterministic rule risk score.

## Incident correlation flow

```text
Persisted alerts
   |
   v
Database-independent alert DTOs
   |
   +--> normalized username/source IP entities
   +--> 30-minute temporal relationship checks
   |
   v
Deterministic connected components
   |
   v
Bounded incident score + explainability evidence
   |
   v
Idempotent incident upsert + alert association
```

Incident persistence is handled by `backend/services/incident_service.py`, while
`backend/api/incident_routes.py` exposes correlation, investigation, lifecycle and
timeline operations. Status changes are explicit and validated; correlation does
not silently resolve or close incidents.

## Dashboard boundary

The Streamlit dashboard is a separate presentation client. `dashboard/api_client.py`
is the only integration boundary and uses configured HTTP requests with timeouts,
safe JSON parsing and user-safe errors. Dashboard code never imports backend ORM
models or opens the SQLite database. Consequential operations such as ML training,
analysis, detection, correlation and incident status updates call existing API
endpoints explicitly.

## Extension path

Future modules should keep parsing and normalization in services, persist domain
entities through models, expose stable contracts through schemas, and keep route
handlers thin. Synthetic or explicitly authorized logs are the only supported
input for future security analysis features.

