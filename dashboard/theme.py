"""Shared dashboard design system."""

import streamlit as st

PALETTE = {
    "LOW": "#22C55E",
    "MEDIUM": "#F59E0B",
    "HIGH": "#F97316",
    "CRITICAL": "#EF4444",
}


def apply_theme() -> None:
    st.markdown(
        """
        <style>
        .stApp { background: #0B1120; color: #E5E7EB; }
        [data-testid="stSidebar"] {
            background: #111827; border-right: 1px solid #263449;
        }
        [data-testid="stMetric"] {
            background: #172033; border: 1px solid #263449;
            padding: 1rem; border-radius: 10px;
        }
        .block-container { max-width: 1450px; padding-top: 2rem; }
        h1, h2, h3 { color: #E5E7EB; }
        .soc-caption { color: #94A3B8; font-size: 0.9rem; }
        </style>
        """,
        unsafe_allow_html=True,
    )
