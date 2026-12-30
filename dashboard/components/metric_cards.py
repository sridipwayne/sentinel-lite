"""Metric card rendering."""

import streamlit as st


def metric_cards(metrics: list[tuple[str, int | str]]) -> None:
    columns = st.columns(len(metrics))
    for column, (label, value) in zip(columns, metrics, strict=True):
        column.metric(label, value)
