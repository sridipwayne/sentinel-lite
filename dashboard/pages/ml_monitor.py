"""ML monitoring page."""

from dashboard.components.charts import distribution, histogram
from dashboard.components.status import show_error
from dashboard.data import anomaly_counts


def render(client) -> None:
    import streamlit as st

    st.title("ML Monitor")
    try:
        status = client.ml_status()
    except Exception as error:
        show_error(str(error))
        return
    st.metric("Model status", status.get("status", "unknown"))
    if status.get("available"):
        st.json(
            {
                key: status.get(key)
                for key in (
                    "model_version",
                    "feature_schema_version",
                    "trained_at",
                    "training_sample_count",
                    "configuration",
                )
            }
        )
    else:
        st.warning(status.get("message", "No trained model is available."))
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Train or retrain model"):
            try:
                with st.spinner("Training model..."):
                    result = client.train_ml()
                st.success(
                    f"Model trained with {result.get('training_sample_count', 0)} "
                    "events."
                )
                st.json(result.get("training_summary", {}))
            except Exception as error:
                show_error(str(error))
    with col2:
        if st.button("Run ML analysis"):
            try:
                with st.spinner("Analyzing events..."):
                    result = client.analyze_ml()
                predictions = result.get("predictions", [])
                st.success(f"Analyzed {result.get('analyzed_events', 0)} events.")
                distribution("Anomaly classifications", anomaly_counts(predictions))
                histogram(
                    "Anomaly score distribution",
                    [int(item["anomaly_score"]) for item in predictions],
                )
                st.dataframe(predictions, use_container_width=True, hide_index=True)
            except Exception as error:
                show_error(str(error))
    st.caption("Anomaly scores are behavioural estimates, not attack probabilities.")
