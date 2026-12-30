# SENTINEL LITE SOC dashboard

## Architecture

The dashboard is a Streamlit application under `dashboard/`. It communicates with
the FastAPI service over HTTP through `dashboard/api_client.py`; it never imports
SQLAlchemy models or reads SQLite directly.

## Navigation

- **Overview:** live KPIs and Plotly security posture charts.
- **Event Explorer:** paginated normalized events, search and raw event details.
- **Threat Alerts:** alert filters, evidence, risk and contributing rules.
- **Incident Center:** incident investigation, associated alerts, correlation
  evidence, timelines and lifecycle status updates.
- **ML Monitor:** model status, training, analysis and anomaly visualizations.
- **System Health:** backend health, version, ML availability and known health
  limitations.

## Configuration and startup

Start the backend first:

```powershell
uvicorn backend.main:app --reload
```

Then start the dashboard in a second terminal:

```powershell
$env:SENTINEL_API_BASE_URL = "http://127.0.0.1:8000"
streamlit run dashboard/app.py
```

The default API URL is `http://127.0.0.1:8000`. Override it with
`SENTINEL_API_BASE_URL`; no credentials or secrets are required by the dashboard.

## Data and safety

All counts, tables, charts and details originate from backend API responses. The
dashboard reports unavailable data instead of fabricating values. ML anomaly scores
are behavioural estimates, not attack probabilities. Use only synthetic or
explicitly authorized security logs.

## Known limitations

- The dashboard loads bounded API pages on demand; it is not a streaming SIEM feed.
- The current backend health contract does not independently expose database health.
- The ML page can request training, but the backend may reject it when the minimum
  training sample requirement is not met.
