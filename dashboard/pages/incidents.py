"""Incident center and investigation controls."""

from dashboard.components.status import show_empty, show_error
from dashboard.components.tables import table


def render(client) -> None:
    import streamlit as st

    st.title("Incident Center")
    severity = st.selectbox("Severity", ["All", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    incident_status = st.selectbox(
        "Status", ["All", "OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]
    )
    category = st.text_input("Category filter")
    filters = {
        key: value
        for key, value in (
            ("severity", severity),
            ("status", incident_status),
            ("category", category),
        )
        if value and value != "All"
    }
    try:
        response = client.incidents(limit=1000, **filters)
    except Exception as error:
        show_error(str(error))
        return
    items = response.get("incidents", [])
    search = st.text_input("Search incident title or category")
    if search:
        needle = search.lower()
        items = [
            item
            for item in items
            if needle in f"{item.get('title', '')} {item.get('category', '')}".lower()
        ]
    table(
        items,
        [
            "id",
            "title",
            "category",
            "severity",
            "risk_score",
            "status",
            "alert_count",
            "last_seen",
        ],
    )
    if not items:
        show_empty()
        return
    selected = st.selectbox("Inspect incident", [item["id"] for item in items])
    try:
        detail = client.incident(selected)
    except Exception as error:
        show_error(str(error))
        return
    st.subheader(detail.get("title", "Incident"))
    st.write(detail.get("description", ""))
    st.write("Affected users:", ", ".join(detail.get("affected_users", [])) or "None")
    st.write("Source IPs:", ", ".join(detail.get("source_ips", [])) or "None")
    with st.expander("Correlation evidence"):
        st.json(detail.get("evidence", {}))
    st.write("Associated alerts")
    table(
        detail.get("alerts", []),
        ["id", "title", "severity", "risk_score", "username", "source_ip"],
    )
    st.write("Timeline")
    try:
        timeline = client.incident_timeline(selected)
        table(
            timeline.get("entries", []),
            [
                "timestamp",
                "item_type",
                "alert_id",
                "event_id",
                "event_type",
                "username",
                "source_ip",
            ],
        )
    except Exception as error:
        show_error(str(error))
    new_status = st.selectbox(
        "Update status",
        ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
        index=["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].index(
            detail.get("status", "OPEN")
        ),
    )
    if new_status != detail.get("status") and st.button(
        "Apply status change", type="primary"
    ):
        if st.session_state.get("last_status_request") == (selected, new_status):
            st.warning(
                "This status change was already submitted. Refresh before repeating it."
            )
        else:
            try:
                with st.spinner("Updating incident status..."):
                    client.update_incident_status(selected, new_status)
                st.session_state["last_status_request"] = (selected, new_status)
                st.success(
                    "Incident status updated. Refresh the page to reload the "
                    "investigation view."
                )
            except Exception as error:
                show_error(str(error))
