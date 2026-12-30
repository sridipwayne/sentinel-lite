"""Plotly charts with consistent semantics."""

from typing import Any

import plotly.express as px
import streamlit as st

from dashboard.theme import PALETTE


def distribution(title: str, counts: dict[str, int]) -> None:
    if not counts:
        st.info(f"No {title.lower()} data available.")
        return
    figure = px.bar(
        x=list(counts),
        y=list(counts.values()),
        labels={"x": "Category", "y": "Count"},
        title=title,
    )
    figure.update_layout(
        template="plotly_dark", paper_bgcolor="#172033", plot_bgcolor="#172033"
    )
    figure.update_traces(marker_color=[PALETTE.get(key, "#38BDF8") for key in counts])
    st.plotly_chart(figure, use_container_width=True)


def histogram(title: str, values: list[int]) -> None:
    if not values:
        st.info(f"No {title.lower()} data available.")
        return
    figure = px.histogram(
        x=values, nbins=10, labels={"x": "Score", "y": "Count"}, title=title
    )
    figure.update_layout(
        template="plotly_dark", paper_bgcolor="#172033", plot_bgcolor="#172033"
    )
    st.plotly_chart(figure, use_container_width=True)


def activity(title: str, timestamps: list[Any]) -> None:
    if not timestamps:
        st.info("No event activity available.")
        return
    figure = px.histogram(
        x=timestamps, title=title, labels={"x": "UTC timestamp", "y": "Events"}
    )
    figure.update_layout(
        template="plotly_dark", paper_bgcolor="#172033", plot_bgcolor="#172033"
    )
    st.plotly_chart(figure, use_container_width=True)
