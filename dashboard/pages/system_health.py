"""System health page."""

from datetime import UTC, datetime

from dashboard.components.status import show_error


def render(client) -> None:
    import streamlit as st

    st.title("System Health")
    if st.button("Refresh health"):
        st.rerun()
    try:
        health = client.health()
        ml = client.ml_status()
        st.success("Backend HTTP health: healthy")
        st.json(
            {
                "application": health.get("application"),
                "version": health.get("version"),
                "ml_model_available": ml.get("available"),
                "last_successful_refresh_utc": datetime.now(UTC).isoformat(),
            }
        )
        st.info(
            "Database connectivity is not independently exposed by the current "
            "backend health contract."
        )
    except Exception as error:
        show_error(str(error))
