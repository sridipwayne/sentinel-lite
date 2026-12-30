"""Safe tabular rendering helpers."""

import streamlit as st


def table(items: list[dict], columns: list[str]) -> None:
    if not items:
        st.info("No records found.")
        return
    st.dataframe(
        [{column: item.get(column) for column in columns} for item in items],
        use_container_width=True,
        hide_index=True,
    )
