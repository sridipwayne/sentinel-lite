"""Event explorer page."""

from dashboard.components.status import show_empty, show_error
from dashboard.components.tables import table


def render(client) -> None:
    import streamlit as st

    st.title("Event Explorer")
    limit = st.selectbox("Page size", [25, 50, 100], index=1)
    offset = st.number_input("Offset", min_value=0, value=0, step=limit)
    try:
        response = client.events(limit=limit, offset=offset)
    except Exception as error:
        show_error(str(error))
        return
    items = response.get("events", [])
    search = st.text_input("Search event type, user, source IP or source")
    if search:
        needle = search.lower()
        items = [
            item
            for item in items
            if needle
            in " ".join(
                str(item.get(key, ""))
                for key in ("event_type", "username", "source_ip", "source")
            ).lower()
        ]
    st.caption(f"Showing {len(items)} of {response.get('total', 0)} events")
    table(
        items,
        ["id", "timestamp", "event_type", "username", "source_ip", "status", "source"],
    )
    if items:
        selected = st.selectbox("Inspect event", [item["id"] for item in items])
        detail = next(item for item in items if item["id"] == selected)
        with st.expander("Event details"):
            st.json(detail.get("raw_event", {}))
    elif not response.get("total"):
        show_empty()
