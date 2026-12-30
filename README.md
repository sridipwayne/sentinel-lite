# SENTINEL LITE

**Security Event Analysis, Network Threat Intelligence & Event Logging**

SENTINEL LITE is a defensive cybersecurity monitoring platform for ingesting
security logs, identifying suspicious activity, detecting anomalies, correlating
events and presenting actionable security insights.

## Day 1 status

The production-oriented foundation is complete: a structured FastAPI backend,
environment-based configuration, SQLite/SQLAlchemy session infrastructure,
health endpoints, automated API tests, Ruff configuration and project
documentation. Log ingestion, detection, correlation and the dashboard are
planned future work and are not presented as complete.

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

## Testing and quality checks

```powershell
python -m pytest
ruff check .
ruff format --check .
```

## Project structure

```text
sentinel-lite/
├── backend/       # FastAPI application, API, core, models, schemas, services
├── dashboard/     # Future dashboard application
├── data/samples/  # Synthetic or authorized sample logs
├── tests/         # Automated tests
├── docs/          # Architecture and engineering documentation
├── .env.example   # Safe local configuration template
├── requirements.txt
└── pyproject.toml
```

## Development roadmap

1. **Day 1:** Foundation and GitHub setup
2. **Day 2:** Security log ingestion and normalization
3. **Day 3:** Rule-based threat detection
4. **Day 4:** Machine-learning anomaly detection
5. **Day 5:** Incident correlation and risk scoring
6. **Day 6:** Professional cybersecurity dashboard
7. **Day 7:** Testing, polishing, documentation and final release

## Security disclaimer

SENTINEL LITE is for defensive monitoring, education and authorized security
analysis only. Do not use it for malware, credential theft, exploitation,
unauthorized network scanning, unauthorized access or offensive automation.
Future examples must use synthetic or explicitly authorized security logs.

