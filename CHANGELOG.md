# Changelog

## [0.1.0] - 2026-12-30

Initial portfolio release of SENTINEL LITE.

### Added

- FastAPI backend with SQLite and SQLAlchemy 2.x.
- Bounded CSV and JSONL security-log ingestion with normalization and validation.
- Explainable deterministic detection rules and alert persistence.
- Isolation Forest anomaly detection with trusted local artifact persistence.
- Deterministic entity/time-based incident correlation and lifecycle management.
- Streamlit/Plotly SOC dashboard with event, alert, incident, ML and health views.
- Automated backend, correlation, dashboard client and end-to-end tests.
- Architecture, detection, ML, incident, dashboard and demo documentation.

### Known limitations

- Authentication and authorization are not implemented.
- The dashboard is a bounded on-demand analyst view, not a streaming SIEM feed.
- ML scores are behavioural estimates and require sufficient training data.
- Native scikit-learn execution may be blocked by restrictive host application-control policies.
- This release is not penetration-tested or commercially certified.
