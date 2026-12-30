"""Connection and status UI."""

import streamlit as st


def show_error(message: str) -> None:
    st.error(message)


def show_empty(message: str = "No data is available for the selected filters.") -> None:
    st.info(message)


def show_connection(client: object) -> None:
    try:
        health = client.health()  # type: ignore[attr-defined]
        st.sidebar.success(f"Backend connected · v{health.get('version', 'unknown')}")
    except Exception:
        st.sidebar.error("Backend unavailable")
