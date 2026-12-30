# SENTINEL LITE

**Security Event Analysis, Network Threat Intelligence & Event Logging**

SENTINEL LITE is a defensive cybersecurity monitoring platform for ingesting
security logs, identifying suspicious activity, detecting anomalies, correlating
events and presenting actionable security insights.

## Current implementation status

Day 1 foundation, Day 2 security log ingestion, Day 3 deterministic threat
detection, Day 4 Isolation Forest anomaly detection and Day 5 incident
correlation are complete. The backend now
accepts bounded CSV and JSONL uploads, validates and normalizes records into UTC
events, persists accepted events transactionally in SQLite, and exposes
paginated event listings. Detection runs are explainable and idempotent. ML
anomaly results are behavioural estimates and remain separate from deterministic
risk scoring. Correlation is deterministic, idempotent and based on shared users or
source IPs within a 30-minute window. Day 6 adds a functional Streamlit SOC
dashboard connected to these APIs; final release hardening remains planned for Day 7.

## Technology stack

- Python 3.11+
- FastAPI and Uvicorn
- Streamlit and Plotly
- Requests for dashboard API communication
- SQLite with SQLAlchemy 2.x
- Pydantic and pydantic-settings
- Pytest and FastAPI TestClient
- Ruff
- Scikit-learn, NumPy and Joblib for unsupervised anomaly detection

## Architecture overview

The backend separates routing, schemas, services, models and core infrastructure.
See [docs/architecture.md](docs/architecture.md) for the extension boundaries
and Day 1 design.

```mermaid
flowchart LR
    U[Authorized synthetic security logs] --> I[FastAPI ingestion]
    I --> DB[(SQLite events)]
    DB --> D[Rule detection]
    DB --> M[Isolation Forest ML]
    D --> A[(Alerts)]
    M --> A
    A --> C[Incident correlation]
    C --> N[(Incidents)]
    DB --> API[FastAPI APIs]
    A --> API
    N --> API
    API --> S[Streamlit SOC dashboard]
```

The dashboard communicates through HTTP only; it does not access the database or
backend ORM directly.

## Windows installation

From PowerShell:

```powershell
cd path\to\sentinel-lite
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

If Python 3.11 is not installed, Python 3.12+ is also supported. The project
requires Python 3.11 or newer.

## Configuration

Copy [.env.example](.env.example) to `.env` for local defaults. The backend
supports `DATABASE_URL`, `CORRELATION_WINDOW_MINUTES`, `MODEL_DIRECTORY`,
`APPLICATION_NAME`, `APPLICATION_VERSION` and `ENVIRONMENT`. The dashboard uses
`SENTINEL_API_BASE_URL` for its backend URL. Never commit `.env` or credentials.

## Start the backend

```powershell
uvicorn backend.main:app --reload
```

The service is available at `http://127.0.0.1:8000`.

## Start the SOC dashboard

In a second PowerShell window, from the repository root:

```powershell
$env:SENTINEL_API_BASE_URL = "http://127.0.0.1:8000"
streamlit run dashboard/app.py
```

Open `http://localhost:8501`. The dashboard uses the backend over HTTP and does
not access SQLite directly. Set `SENTINEL_API_BASE_URL` when the backend runs on a
different host or port.

## API documentation

With the backend running, open:

- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

Endpoints currently available:

- `GET /` — application metadata
- `GET /health` — service health status
- `POST /api/v1/logs/upload` — ingest a CSV or JSONL file
- `GET /api/v1/logs` — list normalized events with `limit` and `offset`
- `POST /api/v1/detection/run` — run deterministic detection rules
- `GET /api/v1/alerts` — list alerts with pagination and filters
- `GET /api/v1/alerts/{alert_id}` — retrieve alert evidence and scoring details
- `POST /api/v1/ml/train` — train or retrain the trusted Isolation Forest model
- `POST /api/v1/ml/analyze` — analyze stored events with the available model
- `GET /api/v1/ml/status` — inspect model availability and metadata
- `POST /api/v1/incidents/correlate` — correlate persisted alerts into incidents
- `GET /api/v1/incidents` — list incidents with severity, status and category filters
- `GET /api/v1/incidents/{incident_id}` — retrieve incident evidence and alerts
- `PATCH /api/v1/incidents/{incident_id}/status` — update incident lifecycle status
- `GET /api/v1/incidents/{incident_id}/timeline` — view related alerts and events

## Day 6 SOC dashboard

The dashboard provides these live pages:

- **Overview:** posture KPIs, event activity, severity/category/risk charts and recent alerts.
- **Event Explorer:** paginated normalized events, search and raw-event inspection.
- **Threat Alerts:** severity/status filters, search, evidence and contributing rules.
- **Incident Center:** incident filters, associated alerts, entities, evidence, timelines and status updates.
- **ML Monitor:** model metadata, training, analysis, anomaly distributions and model caveats.
- **System Health:** backend health, application version, ML availability and explicit database-check limitation.

All dashboard values originate from backend responses. Empty, unavailable and error
states are shown explicitly; ML training and incident status changes use the backend
APIs and require a deliberate button action.

See [docs/dashboard.md](docs/dashboard.md) for dashboard architecture and integration details.

For a repeatable reviewer walkthrough, see [docs/demo-guide.md](docs/demo-guide.md).

## Day 5 incident correlation

The correlation engine is database-independent and deterministic. It extracts
strong entities (normalized usernames and source IPs), applies a configurable
30-minute temporal window, creates connected components, and scores each incident
from 0–100 using the strongest alert, alert count, category diversity and entity
relationships. Every incident stores alert associations, affected entities,
scoring evidence and lifecycle status (`OPEN`, `INVESTIGATING`, `RESOLVED` or
`FALSE_POSITIVE`). Re-running correlation reuses existing associations rather than
creating duplicate incidents.

## Day 4 ML anomaly detection

Day 4 uses an unsupervised Scikit-learn Isolation Forest with `n_estimators=200`,
`contamination=0.05`, `random_state=42` and `n_jobs=-1` by default. It reuses
the Day 3 leakage-safe feature extraction and a fixed feature order. Training
requires at least 50 stored events by default.

The model's raw `decision_function` output is preserved as a diagnostic value;
because higher raw values are more normal, the implementation inverts and
calibrates it against the training reference mean and scale to create a stable
0–100 behavioural anomaly score. This score is not a probability and is not a
ground-truth attack label. Scores classify as NORMAL, LOW ANOMALY, MEDIUM
ANOMALY or HIGH ANOMALY.

Train and analyze from PowerShell:

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/ml/train
curl.exe -X POST http://127.0.0.1:8000/api/v1/ml/analyze
curl.exe http://127.0.0.1:8000/api/v1/ml/status
```

Model and metadata files are written under `data/models/`, excluded from Git,
and loaded only from those application-owned fixed paths. Joblib artifacts must
only be loaded from trusted sources.

## Day 3 detection engine

The rule engine is deterministic: identical normalized events and configuration
produce identical candidates, scores and duplicate fingerprints. It implements:

- Repeated failed login: 5 failures per username and source IP within 5 minutes;
  default HIGH.
- Brute-force suspected: 10 failures per source IP within 5 minutes; default
  HIGH and explicitly described as a heuristic.
- Successful login after repeated failures: 5 preceding failures for the same
  username and source IP within 15 minutes; default CRITICAL.
- Unusual login time: successful login outside 08:00–20:00 UTC; default MEDIUM.
- Privileged activity: explicitly mapped administrative event types; default
  MEDIUM and not automatically classified as malicious.

Risk scores range from 0 to 100. Unique rule weights are summed and capped at
100, then the rule’s documented default severity floor is applied. Bands are
LOW (0–19), MEDIUM (20–39), HIGH (40–69) and CRITICAL (70–100). See
[docs/detection-methodology.md](docs/detection-methodology.md) for details.

## Ingestion engine

Uploads are read in 64 KiB chunks and rejected above 5 MB. Only `.csv` and
`.jsonl` extensions are accepted, with a maximum of 10,000 records per upload.
Records are validated with Pydantic, timestamps are exposed as timezone-aware
UTC, event types and statuses are normalized, and supplied IP addresses are
validated. Accepted rows are committed as one transaction; rejected rows are
reported by row or line number without returning raw event contents.

Example upload from PowerShell:

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/logs/upload `
  -F "file=@data/samples/sample_logs.csv"
```

Example response shape:

```json
{
  "status": "completed",
  "filename": "sample_logs.csv",
  "total_records": 8,
  "accepted_records": 7,
  "rejected_records": 1,
  "ingestion_timestamp": "2026-12-30T08:30:00Z",
  "validation_errors": [{"row": 8, "reason": "..."}]
}
```

Synthetic datasets are available at `data/samples/sample_logs.csv`,
`data/samples/sample_logs.jsonl` and `data/samples/detection_demo.jsonl`. The
detection demo covers normal activity, repeated failures, source-wide
brute-force-like activity, a success after failures, unusual login time and
privileged activity. They contain no real credentials or sensitive logs.

## Testing and quality checks

```powershell
python -m pytest
ruff check .
ruff format --check .
```

The release validation suite includes backend regression, incident correlation,
dashboard API-client and end-to-end synthetic workflow tests. On the release
environment the suite reported `34 passed, 1 skipped`; the skip is the native ML
wheel test when Windows Application Control blocks scikit-learn DLL loading.

## Project structure

```text
sentinel-lite/
├── backend/       # FastAPI application and ingestion pipeline
│   └── ingestion/ # Parser, normalizer, event model, schemas and service
├── dashboard/     # Future dashboard application
├── data/samples/  # Synthetic or authorized sample logs
├── tests/         # Automated tests
├── docs/          # Architecture and engineering documentation
├── .env.example   # Safe local configuration template
├── requirements.txt
└── pyproject.toml
```

## Development roadmap

1. **Day 1:** Foundation and GitHub setup — complete
2. **Day 2:** Security log ingestion and normalization — complete
3. **Day 3:** Rule-based threat detection — complete
4. **Day 4:** Machine-learning anomaly detection — complete
5. **Day 5:** Incident correlation and risk scoring — complete
6. **Day 6:** Professional cybersecurity dashboard — complete
7. **Day 7:** Testing, polishing, documentation and final release

## Known limitations

- CSV and JSONL are the only supported formats.
- There is no authentication or authorization layer yet.
- Detection uses deterministic rules and does not yet learn user-specific
  behavioural baselines.
- ML results are unsupervised behavioural estimates and can produce false
  positives, especially without user-specific baselines.
- The dashboard currently displays the latest API page of data rather than a streaming event feed.
- The backend health endpoint does not independently verify database connectivity.

## Security disclaimer

SENTINEL LITE is for defensive monitoring, education and authorized security
analysis only. Do not use it for malware, credential theft, exploitation,
unauthorized network scanning, unauthorized access or offensive automation.
Future examples must use synthetic or explicitly authorized security logs.

## Release

The current portfolio release is **v0.1.0**. It is a stable demonstration
baseline, not a claim of commercial production readiness, penetration testing or
security certification. See [CHANGELOG.md](CHANGELOG.md) for release details.

