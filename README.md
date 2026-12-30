# SENTINEL LITE

**Security Event Analysis, Network Threat Intelligence & Event Logging**

SENTINEL LITE is a defensive cybersecurity monitoring platform for ingesting
security logs, identifying suspicious activity, detecting anomalies, correlating
events and presenting actionable security insights.

## Current implementation status

Day 1 foundation and Day 2 security log ingestion are complete. The backend now
accepts bounded CSV and JSONL uploads, validates and normalizes records into UTC
events, persists accepted events transactionally in SQLite, and exposes
paginated event listings. Detection, correlation and the dashboard remain
planned future work.

## Technology stack

- Python 3.11+
- FastAPI and Uvicorn
- SQLite with SQLAlchemy 2.x
- Pydantic and pydantic-settings
- Pytest and FastAPI TestClient
- Ruff

## Architecture overview

The backend separates routing, schemas, services, models and core infrastructure.
See [docs/architecture.md](docs/architecture.md) for the extension boundaries
and Day 1 design.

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

## Start the backend

```powershell
uvicorn backend.main:app --reload
```

The service is available at `http://127.0.0.1:8000`.

## API documentation

With the backend running, open:

- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

Endpoints currently available:

- `GET /` — application metadata
- `GET /health` — service health status
- `POST /api/v1/logs/upload` — ingest a CSV or JSONL file
- `GET /api/v1/logs` — list normalized events with `limit` and `offset`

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

Synthetic datasets are available at `data/samples/sample_logs.csv` and
`data/samples/sample_logs.jsonl`. They contain successful and failed logins,
logout, privileged activity and invalid examples; they contain no real
credentials or sensitive logs.

## Testing and quality checks

```powershell
python -m pytest
ruff check .
ruff format --check .
```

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
3. **Day 3:** Rule-based threat detection
4. **Day 4:** Machine-learning anomaly detection
5. **Day 5:** Incident correlation and risk scoring
6. **Day 6:** Professional cybersecurity dashboard
7. **Day 7:** Testing, polishing, documentation and final release

## Known limitations

- CSV and JSONL are the only supported formats.
- There is no authentication or authorization layer yet.
- Detection, anomaly analysis, event correlation and dashboard views are not
  implemented yet.

## Security disclaimer

SENTINEL LITE is for defensive monitoring, education and authorized security
analysis only. Do not use it for malware, credential theft, exploitation,
unauthorized network scanning, unauthorized access or offensive automation.
Future examples must use synthetic or explicitly authorized security logs.

