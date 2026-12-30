# SENTINEL LITE

### Security Event Analysis, Network Threat Intelligence & Event Logging

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Streamlit](https://img.shields.io/badge/dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Release](https://img.shields.io/badge/release-v0.1.0-blue)](CHANGELOG.md)

SENTINEL LITE is a defensive security monitoring and event-analysis platform
that ingests authorized security logs, normalizes events, applies explainable
rule-based detections, scores behavioural anomalies, correlates related alerts
into incidents, and presents investigation data through a Streamlit SOC
dashboard.

The project is designed as a reproducible portfolio demonstration of backend
engineering, detection engineering, applied machine learning, incident
intelligence and analyst-focused security UX. It is not an offensive security
tool, a managed SIEM, or a claim of commercial production readiness.

## Table of contents

- [Overview](#overview)
- [Problem statement](#problem-statement)
- [Key features](#key-features)
- [System architecture](#system-architecture)
- [Detection architecture](#detection-architecture)
- [Incident correlation workflow](#incident-correlation-workflow)
- [Technology stack](#technology-stack)
- [Project structure](#project-structure)
- [Installation and setup](#installation-and-setup)
- [API documentation](#api-documentation)
- [Detection methodology](#detection-methodology)
- [Machine-learning methodology](#machine-learning-methodology)
- [Risk scoring and severity](#risk-scoring-and-severity)
- [Incident management](#incident-management)
- [Testing and code quality](#testing-and-code-quality)
- [Security and responsible use](#security-and-responsible-use)
- [Screenshots](#screenshots)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)
- [Project information](#project-information)

## Overview

Security telemetry is useful only when it can be validated, prioritized and
investigated. SENTINEL LITE provides a deliberately inspectable pipeline:

1. Upload CSV or JSONL security logs.
2. Validate and normalize records into UTC events.
3. Persist events in SQLite through SQLAlchemy.
4. Run deterministic detection rules and persist explainable alerts.
5. Optionally train and run an Isolation Forest behavioural model.
6. Correlate alerts by strong entities and time windows.
7. Investigate events, alerts and incidents in the SOC dashboard.

All dashboard values originate from backend APIs. The dashboard does not import
backend ORM models or open the SQLite database directly.

## Problem statement

Security logs often contain useful evidence but lack a consistent analysis path.
Raw records may use inconsistent event names, timestamps or optional fields;
individual detections may be difficult to prioritize; and related alerts may be
spread across multiple detection rules.

SENTINEL LITE addresses this demonstration problem by combining:

- strict ingestion and normalization;
- transparent rule-based detection for known suspicious patterns;
- unsupervised anomaly scoring for unusual behaviour;
- bounded, explainable risk scoring;
- deterministic alert-to-incident correlation; and
- a centralized analyst interface.

## Key features

- **Bounded log ingestion:** CSV and JSONL uploads, UTF-8 validation, a 5 MB
  upload limit and a 10,000-record limit.
- **Normalized event storage:** UTC timestamps, normalized event types/statuses,
  validated IP addresses and transactional SQLite persistence.
- **Explainable detections:** repeated failures, source-wide brute force,
  suspicious authentication success, unusual login time and privileged activity.
- **Behavioural ML:** Scikit-learn Isolation Forest with fixed feature ordering,
  persisted calibration metadata and duplicate-safe anomaly alerts.
- **Incident intelligence:** username/source-IP entity extraction, temporal
  correlation, deterministic grouping, risk scoring and lifecycle states.
- **SOC dashboard:** overview, event explorer, alert center, incident center, ML
  monitor and system health pages built with Streamlit and Plotly.
- **Engineering quality:** typed modular Python, isolated tests, Ruff checks,
  synthetic demo data and documented Windows startup workflows.

## System architecture

```mermaid
flowchart LR
    Sources[Authorized security log sources] --> Ingest[FastAPI log ingestion]
    Ingest --> Validate[Validation and normalization]
    Validate --> DB[(SQLite events)]
    DB --> Rules[Rule-based detection]
    DB --> ML[ML anomaly detection]
    Rules --> Alerts[Alert management]
    ML --> Alerts
    Alerts --> Risk[Risk scoring]
    Risk --> Correlate[Incident correlation]
    Correlate --> API[FastAPI API layer]
    API --> Dashboard[Streamlit SOC dashboard]
    Dashboard --> Analyst[Security analyst]
```

The FastAPI application is assembled in `backend/main.py`. Routing is separated
from Pydantic schemas, services, SQLAlchemy models and pure detection/correlation
components. Application configuration is loaded from environment variables with
safe local defaults.

## Detection architecture

```mermaid
flowchart TD
    Events[Normalized events] --> Rules[Rule-based detection]
    Events --> Features[Chronological feature extraction]
    Features --> Preprocess[Finite ordered feature matrix]
    Preprocess --> Forest[Isolation Forest]
    Rules --> RuleAlerts[Rule alert generation]
    Forest --> MLAlerts[ML anomaly alert generation]
    RuleAlerts --> Risk[Risk analysis]
    MLAlerts --> Risk
    Risk --> Evidence[Explainability evidence]
```

Rule detection is deterministic and independent of FastAPI request objects. The
ML path reuses the leakage-safe event feature extractor, preserves raw model
diagnostics, and labels results as behavioural estimates rather than attack
probabilities.

## Incident correlation workflow

```mermaid
flowchart LR
    Alerts[Security alerts] --> Entities[Entity extraction]
    Entities --> Temporal[Temporal analysis]
    Temporal --> Relationships[Relationship analysis]
    Relationships --> Decision{Correlation decision}
    Decision -->|New group| Create[Incident creation]
    Decision -->|Existing group| Update[Incident update]
    Create --> Combined[Combined risk assessment]
    Update --> Combined
    Combined --> Investigation[Investigation and lifecycle management]
```

Alerts are related when they share a normalized username or source IP and fall
within the configured correlation window, which defaults to 30 minutes. Weak
fields such as severity alone do not create a relationship. Correlation reruns
are idempotent and preserve alert associations.

## Application data flow

```mermaid
flowchart TB
    Analyst[Security analyst] <--> Dashboard[Streamlit dashboard]
    Dashboard <--> API[FastAPI routes]
    API --> Services[Backend services]
    Services <--> Database[(SQLite + SQLAlchemy)]
    Services --> Detection[Detection engine]
    Services --> Anomaly[ML engine]
    Services --> Incident[Incident engine]
    Detection --> Database
    Anomaly --> Database
    Incident --> Database
```

State-changing operations such as detection, ML training/analysis, incident
correlation and incident status updates are performed through backend APIs.

## Technology stack

| Area | Implemented technology |
| --- | --- |
| Language | Python 3.11 or newer |
| API | FastAPI, Uvicorn, Pydantic |
| Configuration | pydantic-settings and environment variables |
| Persistence | SQLite and SQLAlchemy 2.x |
| Ingestion | Python CSV/JSON parsing, Pydantic validation |
| Detection | Pure Python rule engine and deterministic scoring |
| ML | NumPy, Scikit-learn Isolation Forest and Joblib |
| Dashboard | Streamlit, Plotly and Requests |
| Testing | Pytest and FastAPI TestClient |
| Quality | Ruff |
| Version control | Git and GitHub |

## Project structure

```text
sentinel-lite/
├── backend/
│   ├── api/                 # FastAPI route modules
│   ├── core/                # Settings, database engine and dependencies
│   ├── correlation/         # Pure alert relationship/grouping components
│   ├── detection/           # Rules, features, thresholds and scoring
│   ├── ingestion/           # Parsers, normalizers, schemas and event service
│   ├── ml/                  # Features, training, prediction and model registry
│   ├── models/              # SQLAlchemy alert and incident models
│   ├── schemas/             # API response contracts
│   └── services/            # Persistence adapters for detection, ML and incidents
├── dashboard/
│   ├── app.py               # Streamlit entry point
│   ├── api_client.py        # Centralized HTTP client
│   ├── components/          # Charts, tables, metrics, status and theme
│   └── pages/               # Overview, events, alerts, incidents, ML and health
├── data/samples/            # Synthetic demonstration datasets
├── docs/                    # Architecture and methodology documentation
├── tests/                   # Backend, dashboard and end-to-end tests
├── .env.example             # Safe configuration template
├── CHANGELOG.md             # Release history
├── LICENSE                  # MIT License
├── pyproject.toml           # Project metadata, pytest and Ruff settings
├── requirements.txt         # Runtime and development dependencies
└── uv.lock                 # Resolved dependency lock data
```

## Installation and setup

### Windows PowerShell

```powershell
git clone https://github.com/sridipwayne/sentinel-lite.git
cd sentinel-lite
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Python 3.11+ is required. The application creates the SQLite tables during
FastAPI startup; no separate migration command is currently required.

### Configuration

The backend reads `.env` from the repository root. Available settings include:

| Variable | Default | Purpose |
| --- | --- | --- |
| `APPLICATION_NAME` | `SENTINEL LITE` | Application identity |
| `APPLICATION_VERSION` | `1.0.0` | API metadata version |
| `ENVIRONMENT` | `development` | Runtime environment label |
| `DATABASE_URL` | Local SQLite file | Database connection URL |
| `CORRELATION_WINDOW_MINUTES` | `30` | Maximum correlation window, 1–1440 |
| `MODEL_DIRECTORY` | `data/models` | Application-owned ML artifact directory |
| `SENTINEL_API_BASE_URL` | `http://127.0.0.1:8000` | Dashboard backend URL |

Do not commit `.env`, credentials, model artifacts or local database files.

## Backend startup

From the activated virtual environment:

```powershell
uvicorn backend.main:app --reload
```

The backend listens at `http://127.0.0.1:8000` by default. Verify it at:

- `http://127.0.0.1:8000/`
- `http://127.0.0.1:8000/health`
- `http://127.0.0.1:8000/docs`

## Dashboard startup

Open a second PowerShell window, activate the same environment and run:

```powershell
cd path\to\sentinel-lite
.\.venv\Scripts\Activate.ps1
$env:SENTINEL_API_BASE_URL = "http://127.0.0.1:8000"
streamlit run dashboard/app.py
```

Open `http://localhost:8501`. The dashboard shows explicit connection, empty and
error states and does not fabricate statistics when the backend is unavailable.

## API documentation

Interactive OpenAPI documentation is available at `/docs`; ReDoc is available at
`/redoc` while the backend is running.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/` | Application metadata |
| `GET` | `/health` | Service health response |
| `POST` | `/api/v1/logs/upload` | Ingest CSV or JSONL logs |
| `GET` | `/api/v1/logs` | Paginated normalized events |
| `POST` | `/api/v1/detection/run` | Execute deterministic rules |
| `GET` | `/api/v1/alerts` | Paginated/filterable alerts |
| `GET` | `/api/v1/alerts/{alert_id}` | Alert evidence and scoring details |
| `POST` | `/api/v1/ml/train` | Train or retrain the Isolation Forest |
| `POST` | `/api/v1/ml/analyze` | Analyze stored events with the model |
| `GET` | `/api/v1/ml/status` | Model availability and metadata |
| `POST` | `/api/v1/incidents/correlate` | Correlate persisted alerts |
| `GET` | `/api/v1/incidents` | List/filter incidents |
| `GET` | `/api/v1/incidents/{incident_id}` | Incident details and associated alerts |
| `PATCH` | `/api/v1/incidents/{incident_id}/status` | Update incident lifecycle state |
| `GET` | `/api/v1/incidents/{incident_id}/timeline` | Chronological incident timeline |

## Detection methodology

The rule engine processes normalized events and emits explainable candidates:

| Rule | Default condition | Default severity |
| --- | --- | --- |
| Repeated failed login | 5 failures for one username/source IP within 5 minutes | HIGH |
| Brute-force suspected | 10 failures from one source IP within 5 minutes | HIGH |
| Successful login after failures | 5 preceding failures for the same identity within 15 minutes | CRITICAL |
| Unusual login time | Successful login outside 08:00–20:00 UTC | MEDIUM |
| Privileged activity | Explicit administrative event mapping | MEDIUM |

The rules do not block accounts, execute commands or perform network actions.
Brute-force and privileged-activity detections are behavioural indicators, not
proof of malicious intent. Details are documented in
[docs/detection-methodology.md](docs/detection-methodology.md).

## Machine-learning methodology

The ML subsystem uses an unsupervised Scikit-learn Isolation Forest with the
following defaults:

- `n_estimators=200`
- `contamination=0.05`
- `random_state=42`
- `n_jobs=-1`
- minimum training set: 50 events

The model reuses the chronological, leakage-safe feature extractor and a fixed
`event-features-v1` feature order. The raw `decision_function` value is retained;
the implementation inverts and calibrates it against training reference values
to produce a bounded 0–100 behavioural anomaly score. Classifications are
`NORMAL`, `LOW ANOMALY`, `MEDIUM ANOMALY` and `HIGH ANOMALY`.

Anomaly scores are not probabilities and are not ground-truth attack labels.
Joblib artifacts are loaded only from the configured application-owned model
directory and must be treated as trusted local files. See
[docs/ml-anomaly-detection.md](docs/ml-anomaly-detection.md).

## Risk scoring and severity

Rule-based risk uses unique contributing-rule weights capped at 100:

| Rule | Weight |
| --- | ---: |
| Repeated failed login | 25 |
| Brute-force suspected | 35 |
| Successful login after repeated failures | 45 |
| Unusual login time | 15 |
| Privileged activity | 15 |

Score bands are:

| Score | Severity |
| ---: | --- |
| 0–19 | LOW |
| 20–39 | MEDIUM |
| 40–69 | HIGH |
| 70–100 | CRITICAL |

Incident risk begins with the strongest alert score and adds bounded contributions
for additional alerts, category diversity and explainable entity relationships,
then caps the result at 100. Incident severity reflects the strongest severity
among its associated alerts.

## Incident management

Incidents begin in `OPEN`. Supported lifecycle values are:

- `OPEN`
- `INVESTIGATING`
- `RESOLVED`
- `FALSE_POSITIVE`

The API validates transitions and the dashboard requires an explicit action before
updating status. Incident details expose associated alerts, affected users/source
IPs, correlation evidence and a timeline containing related alerts and referenced
events. See [docs/incident-correlation.md](docs/incident-correlation.md).

## Testing and code quality

Run the checks from the repository root:

```powershell
python -m pytest
ruff check backend dashboard tests
ruff format --check backend dashboard tests
```

The last verified release environment reported **34 passed, 1 skipped**. The skip
is limited to native ML tests when Windows Application Control blocks the local
Scikit-learn DLL; it is not an application assertion. The suite covers backend
regression, detection, correlation, dashboard API-client behavior and the
synthetic end-to-end workflow.

## Security and responsible use

SENTINEL LITE is for defensive monitoring, education and authorized security
analysis only. Use synthetic or explicitly authorized logs. The project does not
implement malware, credential theft, exploitation, unauthorized network scanning,
unauthorized access or offensive automation.

Current security limitations include:

- no authentication or authorization layer;
- no independent database health endpoint;
- no formal penetration test or security certification;
- ML output is behavioural estimation and may produce false positives; and
- local Joblib artifacts must be trusted because deserialization can execute code.

## Screenshots

No screenshots are committed because genuine application captures should be taken
from a running local instance rather than fabricated. For a portfolio review,
capture these views after starting the backend, loading
`data/samples/detection_demo.jsonl`, running detection and correlating incidents:

1. **SOC overview:** KPI cards and severity/risk distributions.
2. **Event Explorer:** normalized events and event detail inspection.
3. **Threat Alert Center:** alert filters and explainability evidence.
4. **Incident Center:** associated alerts, correlation evidence and timeline.
5. **ML Monitor:** model metadata and anomaly score distribution after training.

## Roadmap

- [x] Foundation, SQLite and FastAPI service
- [x] CSV/JSONL ingestion and event normalization
- [x] Deterministic rule-based detection and alert persistence
- [x] Isolation Forest anomaly detection and model registry
- [x] Incident correlation, scoring and lifecycle management
- [x] Streamlit SOC dashboard
- [x] Release documentation and synthetic demo workflow
- [ ] Authentication and role-based authorization
- [ ] Streaming/event-bus ingestion
- [ ] Database migrations and production deployment profile
- [ ] Broader ML evaluation with an authorized labelled benchmark

## Contributing

Contributions should preserve the defensive scope and existing architecture.

1. Create a focused branch from `main`.
2. Use synthetic or explicitly authorized data only.
3. Add or update tests for behavioural changes.
4. Run Pytest and Ruff locally.
5. Update relevant documentation.
6. Submit a pull request describing the design, validation and limitations.

Do not include credentials, `.env` files, databases, local model artifacts or
unrelated generated files in a pull request.

## License

SENTINEL LITE is released under the [MIT License](LICENSE).

## Project information

- Repository: [sridipwayne/sentinel-lite](https://github.com/sridipwayne/sentinel-lite)
- Maintainer: `sridipwayne`
- Current release: `v0.1.0`
- Scope: defensive security event analysis and monitoring

For a guided demonstration, see [docs/demo-guide.md](docs/demo-guide.md). For the
full component design, see [docs/architecture.md](docs/architecture.md).
