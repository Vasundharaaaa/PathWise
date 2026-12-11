"""Administrator-only local audit activity viewer."""

import json
import pandas as pd
import streamlit as st

from src.audit_log import get_events, record_event
from src.ui import page_header


def render_page():
    if st.session_state.get("role") != "admin":
        st.error("Administrator access is required to view the audit log.")
        return

    page_header(
        "Governance",
        "Audit activity",
        "Review recent application activity recorded by this local PathWise instance."
    )

    events = get_events(1000)

    if not events:
        st.info(
            "No audit events have been recorded yet. "
            "Page visits and report exports will appear here."
        )
        return

    frame = pd.DataFrame(events)

    for column in [
        "timestamp_utc",
        "actor",
        "action",
        "resource",
        "details"
    ]:
        if column not in frame:
            frame[column] = ""

    a, b, c = st.columns(3)

    a.metric("Recorded events", len(frame))
    b.metric("Unique actors", frame["actor"].nunique())
    c.metric("Event types", frame["action"].nunique())

    action_options = [
        "All"
    ] + sorted(
        frame["action"].dropna().astype(str).unique().tolist()
    )

    selected_action = st.selectbox(
        "Filter by event",
        action_options
    )

    filtered = (
        frame
        if selected_action == "All"
        else frame[frame["action"] == selected_action]
    )

    st.dataframe(
        filtered[
            [
                "timestamp_utc",
                "actor",
                "action",
                "resource",
                "details"
            ]
        ],
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Download audit log (JSON)",
        json.dumps(events, indent=2),
        file_name="pathwise_audit_log.json",
        mime="application/json"
    )

    st.download_button(
        "Download audit log (CSV)",
        filtered.to_csv(index=False),
        file_name="pathwise_audit_log.csv",
        mime="text/csv"
    )

    st.caption(
        "The audit trail is stored locally in data/runtime/audit_log.json. "
        "It is a demonstration log, not tamper-proof or centrally collected."
    )