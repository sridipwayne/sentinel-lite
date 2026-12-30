# SENTINEL LITE demonstration guide

This guide uses only the synthetic files under `data/samples/`. It does not
contact external security services and does not contain real credentials.

## 1. Install and configure

From PowerShell:

```powershell
cd C:\path\to\sentinel-lite
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

## 2. Start the services

Terminal 1:

```powershell
uvicorn backend.main:app --reload
```

Terminal 2:

```powershell
$env:SENTINEL_API_BASE_URL = "http://127.0.0.1:8000"
streamlit run dashboard/app.py
```

Open `http://localhost:8501` and keep `http://127.0.0.1:8000/docs` available
for API inspection.

## 3. Load synthetic events

The detection demo includes normal authentication, repeated failures, a
suspicious success, unusual login time and privileged activity:

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/logs/upload `
  -F "file=@data/samples/detection_demo.jsonl"
```

The API response should report accepted records and no sensitive raw content in
validation errors.

## 4. Run detection and inspect alerts

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/detection/run
curl.exe http://127.0.0.1:8000/api/v1/alerts
```

Open **Threat Alerts** in the dashboard to inspect categories, severity, risk,
evidence and contributing rules.

## 5. Train and analyze the ML model

The model requires at least 50 events by default. If the sample set is smaller,
the backend returns a clear validation error rather than claiming training
succeeded. With a sufficiently large authorized synthetic dataset:

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/ml/train
curl.exe -X POST http://127.0.0.1:8000/api/v1/ml/analyze
curl.exe http://127.0.0.1:8000/api/v1/ml/status
```

Use **ML Monitor** to review model metadata and anomaly distributions. Scores are
behavioural estimates, not attack probabilities.

## 6. Correlate incidents

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/incidents/correlate
curl.exe http://127.0.0.1:8000/api/v1/incidents
```

Use **Incident Center** to inspect associated alerts, entities, evidence and the
timeline. Status updates use the backend API:

```powershell
curl.exe -X PATCH http://127.0.0.1:8000/api/v1/incidents/1/status `
  -H "Content-Type: application/json" `
  -d "{\"status\":\"INVESTIGATING\"}"
```

## Expected demonstration outcome

The overview shows real event and alert counts, detection categories and risk
distributions. Related alerts appear in the Incident Center, and all stateful
operations are reflected by subsequent API responses.
