
"""Enterprise-wide risk scoring and explainable identity risk profiles."""
import pandas as pd
import plotly.express as px
import streamlit as st

from src.graph_engine import get_reachable_assets
from src.risk_engine import assess_identity, explain_risk
from src.ui import page_header
from views.common import get_context, identity_selector


def render_page():
    data, graph = get_context()

    page_header(
        "Assessment",
        "Risk assessment",
        "Consistent 0-100 identity risk scoring with transparent exposure indicators",
    )

    identities = data.get("identities", [])

    if not identities:
        st.info(
            "No identities are available in this environment. "
            "Add identity records to perform a risk assessment."
        )
        return

    rows = []

    for identity in identities:
        identity_id = identity.get("id")

        if not identity_id:
            continue

        assessment = assess_identity(graph, identity_id)

        rows.append(
            {
                "Identity": identity.get("name", identity_id),
                "ID": identity_id,
                "Type": identity.get("type", "Unknown"),
                "Reachable assets": assessment["reachable_asset_count"],
                "High/Critical assets": assessment["sensitive_asset_count"],
                "Critical assets": assessment["critical_asset_count"],
                "Risk score": assessment["score"],
                "Risk level": assessment["level"],
            }
        )

    if not rows:
        st.info("No valid identity records were found.")
        return

    frame = pd.DataFrame(rows).sort_values(
        ["Risk score", "High/Critical assets"],
        ascending=False,
    )

    critical_count = sum(
        1 for row in rows if row["Risk level"] == "Critical"
    )
    high_count = sum(
        1 for row in rows if row["Risk level"] == "High"
    )
    exposed_count = sum(
        1 for row in rows if row["High/Critical assets"] > 0
    )

    metric_columns = st.columns(4)
    metric_columns[0].metric("Identities assessed", len(rows))
    metric_columns[1].metric("Critical risk", critical_count)
    metric_columns[2].metric("High risk", high_count)
    metric_columns[3].metric("Identities with sensitive exposure", exposed_count)

    st.subheader("Identity risk ranking")
    st.dataframe(
        frame,
        use_container_width=True,
        hide_index=True,
    )

    chart_frame = frame.sort_values("Risk score")

    fig = px.bar(
        chart_frame,
        x="Risk score",
        y="Identity",
        orientation="h",
        color="Risk level",
        hover_data=[
            "ID",
            "Reachable assets",
            "High/Critical assets",
            "Critical assets",
        ],
        range_x=[0, 100],
    )

    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        height=max(330, len(rows) * 34),
        margin=dict(l=5, r=5, t=15, b=5),
        xaxis_title="Identity risk score (0-100)",
        yaxis_title="",
    )

    st.plotly_chart(
        fig,
        use_container_width=True,
        config={"displayModeBar": False},
    )

    st.divider()
    st.subheader("Identity risk investigation")

    selected_identity = identity_selector(
        identities,
        label="Inspect identity",
        key="risk_identity_widget",
    )

    if selected_identity is None:
        return

    selected_id = selected_identity["id"]
    assessment = assess_identity(graph, selected_id)

    st.caption(assessment["disclaimer"])

    metrics = st.columns(4)
    metrics[0].metric(
        "Risk score",
        f"{assessment['score']}/100",
        assessment["level"],
    )
    metrics[1].metric(
        "All reachable assets",
        assessment["reachable_asset_count"],
    )
    metrics[2].metric(
        "High/Critical assets",
        assessment["sensitive_asset_count"],
    )
    metrics[3].metric(
        "Attack paths",
        assessment["attack_path_count"],
    )

    st.subheader("Asset exposure breakdown")

    reachable_assets = get_reachable_assets(graph, selected_id)
    details = explain_risk(graph, reachable_assets)

    if details:
        detail_frame = pd.DataFrame(details).rename(
            columns={
                "asset_id": "Asset ID",
                "asset": "Asset",
                "sensitivity": "Sensitivity",
                "contribution": "Exposure weight",
            }
        )

        st.dataframe(
            detail_frame,
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.success("No assets are reachable from this identity.")

    st.caption(
        "Exposure weight is a sensitivity contribution, not the 0-100 risk score."
    )

    st.subheader("Risk score components")

    components = pd.DataFrame(
        [
            {
                "Component": name.replace("_", " ").title(),
                "Contribution": value,
            }
            for name, value in assessment["components"].items()
        ]
    )

    st.dataframe(
        components,
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("**Risk indicators**")

    for indicator in assessment["indicators"]:
        st.write(f"• {indicator}")

    st.info(
        "The risk score is a transparent prioritisation heuristic. "
        "It is not a probability of compromise, a forecast, or an ML prediction. "
        "The same score and severity classification are used throughout "
        "the risk and attack-path pages."
    )
