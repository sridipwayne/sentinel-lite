"""Threat alert center."""

from dashboard.components.status import show_empty, show_error
from dashboard.components.tables import table


def render(client) -> None:
    import streamlit as st

    st.title("Threat Alert Center")
    severity = st.selectbox("Severity", ["All", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    alert_status = st.selectbox("Status", ["All", "OPEN", "ACKNOWLEDGED", "RESOLVED"])
    filters = {}
    if severity != "All":
        filters["severity"] = severity
    if alert_status != "All":
        filters["status"] = alert_status
    try:
        response = client.alerts(limit=1000, **filters)
    except Exception as error:
        show_error(str(error))
        return
    items = response.get("alerts", [])
    search = st.text_input("Search alert title, category, user or IP")
    if search:
        needle = search.lower()
        items = [
            item
            for item in items
            if needle
            in " ".join(
                str(item.get(key, ""))
                for key in ("title", "category", "username", "source_ip")
            ).lower()
        ]
    table(
        items,
        [
            "id",
            "title",
            "category",
            "severity",
            "risk_score",
            "source_ip",
            "username",
            "status",
        ],
    )
    if items:
        selected = st.selectbox("Inspect alert", [item["id"] for item in items])
        detail = next(item for item in items if item["id"] == selected)
        st.subheader(detail.get("title", "Alert"))
        st.write(detail.get("description", ""))
        st.json(
            {
                "evidence": detail.get("evidence", {}),
                "contributing_rules": detail.get("contributing_rules", []),
            }
        )
    elif not response.get("total"):
        show_empty()
