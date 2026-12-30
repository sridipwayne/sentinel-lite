# Incident correlation and risk intelligence

Day 5 adds an explainable incident layer above persisted detection alerts.

## Correlation rules

Alerts are connected when they share a normalized username or source IP and their
time ranges are within the default 30-minute window. Weak fields such as severity,
category or rule name do not create a relationship by themselves. Connected
components are sorted by alert ID, making repeated runs deterministic.

## Risk scoring

An incident starts with its strongest alert risk score and receives bounded
increments for additional alerts, category diversity and entity relationships. The
result is capped at 100. Evidence records the alert IDs and scoring factors so the
dashboard can explain the result rather than present it as proof of compromise.

## Lifecycle

Incidents begin as `OPEN`. Investigators may move them to `INVESTIGATING`,
`RESOLVED` or `FALSE_POSITIVE`, and resolved/false-positive incidents can be
reopened. Correlation never silently closes an incident.

## API examples

```powershell
curl.exe -X POST http://127.0.0.1:8000/api/v1/incidents/correlate
curl.exe "http://127.0.0.1:8000/api/v1/incidents?severity=HIGH&status=OPEN"
curl.exe http://127.0.0.1:8000/api/v1/incidents/1/timeline
```

The implementation uses synthetic or explicitly authorized security data only.
