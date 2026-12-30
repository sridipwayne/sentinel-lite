"""Security command center overview."""

from dashboard.components.charts import activity, distribution, histogram
from dashboard.components.metric_cards import metric_cards
from dashboard.components.status import show_empty, show_error
from dashboard.data import category_counts, risk_scores, severity_counts


def render(client) -> None:
    import streamlit as st

    st.title("Security Command Center")
    st.caption("Live posture derived from SENTINEL LITE backend APIs")
    try:
        events = client.events(limit=1000)
        alerts = client.alerts(limit=1000)
        incidents = client.incidents(limit=1000)
        ml_status = client.ml_status()
    except Exception as error:
        show_error(str(error))
        return
    event_items, alert_items, incident_items = (
        events.get("events", []),
        alerts.get("alerts", []),
        incidents.get("incidents", []),
    )
    open_incidents = sum(
        item.get("status") in {"OPEN", "INVESTIGATING"} for item in incident_items
    )
    critical_alerts = sum(item.get("severity") == "CRITICAL" for item in alert_items)
    high_risk_incidents = sum(
        item.get("risk_score", 0) >= 70 for item in incident_items
    )
    metric_cards(
        [
            ("Total Events", events.get("total", len(event_items))),
            ("Total Alerts", alerts.get("total", len(alert_items))),
            ("Open Incidents", open_incidents),
            ("Critical Alerts", critical_alerts),
            ("High-Risk Incidents", high_risk_incidents),
            ("ML Model", "Ready" if ml_status.get("available") else "Unavailable"),
        ]
    )
    if not event_items and not alert_items and not incident_items:
        show_empty(
            "The backend is connected, but no security data has been ingested yet."
        )
        return
    left, right = st.columns(2)
    with left:
        activity(
            "Security event activity", [item.get("timestamp") for item in event_items]
        )
        distribution("Alert severity distribution", severity_counts(alert_items))
        distribution("Detection category distribution", category_counts(alert_items))
    with right:
        distribution("Incident severity distribution", severity_counts(incident_items))
        histogram("Alert risk score distribution", risk_scores(alert_items))
        recent = sorted(
            alert_items, key=lambda item: item.get("created_at", ""), reverse=True
        )[:5]
        st.subheader("Recent alerts")
        st.dataframe(recent, use_container_width=True, hide_index=True)
