"""SENTINEL LITE professional SOC dashboard entry point."""

import streamlit as st

from dashboard.api_client import APIClient
from dashboard.components.status import show_connection
from dashboard.pages import (
    alerts,
    events,
    incidents,
    ml_monitor,
    overview,
    system_health,
)
from dashboard.theme import apply_theme


def main() -> None:
    st.set_page_config(
        page_title="SENTINEL LITE SOC",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    apply_theme()
    client = APIClient()
    st.sidebar.markdown("# SENTINEL LITE")
    st.sidebar.caption("Security Intelligence Platform")
    show_connection(client)
    page = st.sidebar.radio(
        "Navigation",
        [
            "Overview",
            "Event Explorer",
            "Threat Alerts",
            "Incident Center",
            "ML Monitor",
            "System Health",
        ],
    )
    st.sidebar.divider()
    st.sidebar.caption("Defensive monitoring · Authorized data only")
    pages = {
        "Overview": overview.render,
        "Event Explorer": events.render,
        "Threat Alerts": alerts.render,
        "Incident Center": incidents.render,
        "ML Monitor": ml_monitor.render,
        "System Health": system_health.render,
    }
    pages[page](client)


if __name__ == "__main__":
    main()
