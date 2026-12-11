"""Shared dataset and graph context for the active PathWise environment."""
import streamlit as st
from src.graph_engine import load_dataset, build_graph


@st.cache_data
def _load_default_dataset():
    return load_dataset()


def get_dataset():
    """Return the session's imported environment or the bundled default dataset."""
    active = st.session_state.get("pathwise_active_dataset")
    if isinstance(active, dict):
        return active
    return _load_default_dataset()


def get_context():
    """Build a graph from the currently selected environment."""
    data = get_dataset()
    return data, build_graph(data)


def identity_selector(identities, label="Compromised identity", key="identity_widget"):
    ids = [item.get("id") for item in identities if item.get("id")]
    by_id = {item.get("id"): item for item in identities if item.get("id")}
    if not ids:
        st.warning("No identities in the current dataset.")
        return None

    current = st.session_state.get(key, ids[0])
    if current not in ids:
        current = ids[0]

    selected = st.selectbox(
        label,
        ids,
        index=ids.index(current),
        key=key,
        format_func=lambda value: f"{by_id[value].get('name', value)} ({value})",
    )
    return by_id[selected]
