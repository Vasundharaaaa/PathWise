
"""Attack path analysis with blast-radius and choke-point intelligence."""
from html import escape

import pandas as pd
import streamlit as st

from src.graph_engine import (
    get_reachable_assets,
    get_reachable_sensitive_assets,
    get_identity_blast_radius,
    get_attack_path_intelligence,
)
from src.risk_engine import assess_identity
from src.visualization import create_attack_graph
from src.styles import severity_color
from src.ui import (
    render,
    page_header,
    panel_head,
    badge,
    entity_glyph,
    entity_label,
)
from views.common import get_context, identity_selector


def render_page():
    data, graph = get_context()

    head_left, head_right = st.columns(
        [3, 1.2],
        vertical_alignment="bottom",
    )

    with head_left:
        page_header(
            "Analysis",
            "Attack path intelligence",
            "Trace identity-to-asset reachability, privilege transitions and shared choke points",
        )

    with head_right:
        selected_identity = identity_selector(
            data.get("identities", []),
            key="attack_path_identity_widget",
        )

    if selected_identity is None:
        st.info(
            "Attack path analysis requires at least one identity "
            "in the current environment."
        )
        return

    identity_id = selected_identity["id"]

    reachable_assets = get_reachable_assets(graph, identity_id)
    sensitive_assets = get_reachable_sensitive_assets(graph, identity_id)

    assessment = assess_identity(graph, identity_id)
    blast = get_identity_blast_radius(graph, identity_id)
    intelligence = get_attack_path_intelligence(graph, identity_id)
    paths = intelligence["paths"]

    k1, k2, k3, k4 = st.columns(4)

    k1.metric(
        "All reachable assets",
        len(reachable_assets),
    )
    k2.metric(
        "High/Critical assets",
        len(sensitive_assets),
    )
    k3.metric(
        "Sensitive attack paths",
        intelligence["path_count"],
    )
    k4.metric(
        "Identity risk",
        f"{assessment['score']}/100",
        assessment["level"],
    )

    highlighted = {
        (source, target)
        for item in paths
        for source, target in zip(item["path"], item["path"][1:])
    }

    left_panel, right_panel = st.columns(
        [2.2, 1],
        gap="small",
    )

    with left_panel:
        with st.container(key="panel_graph"):
            render(
                panel_head(
                    "Identity relationship graph",
                    f"{graph.number_of_nodes()} nodes · "
                    f"{graph.number_of_edges()} relationships",
                )
            )

            st.plotly_chart(
                create_attack_graph(
                    graph,
                    identity_id,
                    highlighted_edges=highlighted,
                ),
                use_container_width=True,
                config={"displaylogo": False},
            )

            st.caption(
                "Amber edges participate in at least one discovered path "
                "from the selected identity to a high- or critical-sensitivity asset."
            )

    with right_panel:
        with st.container(key="panel_inspector"):
            node_type = graph.nodes[identity_id].get("node_type", "")
            severity = assessment["level"]
            severity_css = severity_color(severity)

            render(
                panel_head("Identity intelligence")
                + '<div class="id-card">'
                + entity_glyph(selected_identity["name"], node_type)
                + "<div>"
                + f'<div class="id-name">{escape(selected_identity["name"])}</div>'
                + f'<div class="id-meta"><span class="chip">{escape(identity_id)}</span>'
                + f'{escape(entity_label(node_type))}</div>'
                + "</div></div>"
                + f'<div class="score" style="--sev:{severity_css}">'
                + "<div>"
                + f'<div class="score-num">{assessment["score"]}</div>'
                + '<div class="score-label">Identity risk score / 100</div>'
                + "</div>"
                + badge(severity + " risk", severity)
                + "</div>"
                + '<dl class="kv">'
                + f'<dt>All reachable assets</dt><dd>{len(reachable_assets)}</dd>'
                + f'<dt>High/critical assets</dt><dd>{len(sensitive_assets)}</dd>'
                + f'<dt>Critical assets</dt><dd>{len(blast["critical_assets"])}</dd>'
                + f'<dt>High assets</dt><dd>{len(blast["high_assets"])}</dd>'
                + f'<dt>Reachable roles</dt><dd>{len(blast["roles"])}</dd>'
                + "</dl>"
            )

            if sensitive_assets:
                asset_rows = ""

                for asset_id in sensitive_assets:
                    attributes = graph.nodes[asset_id]
                    sensitivity = str(
                        attributes.get("sensitivity", "unknown")
                    ).lower()

                    asset_rows += (
                        '<div class="row">'
                        + "<div>"
                        + f'<div class="row-title">{escape(attributes.get("name", asset_id))}</div>'
                        + f'<div class="row-sub">{escape(asset_id)}</div>'
                        + "</div>"
                        + badge(sensitivity.capitalize(), sensitivity)
                        + "</div>"
                    )

                render(
                    '<div class="section-label">'
                    "<span>Reachable high/critical assets</span>"
                    f'<span class="faint">{len(sensitive_assets)}</span>'
                    "</div>"
                    f'<div class="rows">{asset_rows}</div>'
                )
            else:
                render(
                    '<div class="empty">'
                    "No high- or critical-sensitivity assets are reachable "
                    "from this identity."
                    "</div>"
                )

    st.caption(assessment["disclaimer"])

    st.divider()
    st.subheader("Attack path evidence")

    if paths:
        for index, item in enumerate(paths, 1):
            names = [
                graph.nodes[node].get("name", node)
                for node in item["path"]
            ]

            with st.expander(
                f"Path {index} · {item['asset_name']} · "
                f"{item['sensitivity'].upper()}",
                expanded=index == 1,
            ):
                st.code(" → ".join(names))

                st.caption(
                    "Permission sequence: "
                    + " → ".join(item["permissions"])
                )

                st.caption(
                    f"Path length: {len(item['path']) - 1} relationships"
                )
    else:
        st.success(
            "No paths to high- or critical-sensitivity assets "
            "were discovered for this identity."
        )

    column_left, column_right = st.columns(2)

    with column_left:
        st.markdown("**Potential choke points**")

        if intelligence["choke_points"]:
            st.dataframe(
                pd.DataFrame(intelligence["choke_points"]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption(
                "No intermediate nodes appear across the discovered paths."
            )

    with column_right:
        st.markdown("**Blast-radius inventory**")

        inventory = [
            {
                "Category": "Roles",
                "Count": len(blast["roles"]),
                "Entities": ", ".join(
                    graph.nodes[node].get("name", node)
                    for node in blast["roles"]
                ) or "None",
            },
            {
                "Category": "Reachable identities",
                "Count": len(blast["identities"]),
                "Entities": ", ".join(
                    graph.nodes[node].get("name", node)
                    for node in blast["identities"]
                ) or "None",
            },
            {
                "Category": "Critical assets",
                "Count": len(blast["critical_assets"]),
                "Entities": ", ".join(
                    graph.nodes[node].get("name", node)
                    for node in blast["critical_assets"]
                ) or "None",
            },
            {
                "Category": "High assets",
                "Count": len(blast["high_assets"]),
                "Entities": ", ".join(
                    graph.nodes[node].get("name", node)
                    for node in blast["high_assets"]
                ) or "None",
            },
            {
                "Category": "Medium assets",
                "Count": len(blast["medium_assets"]),
                "Entities": ", ".join(
                    graph.nodes[node].get("name", node)
                    for node in blast["medium_assets"]
                ) or "None",
            },
            {
                "Category": "Low assets",
                "Count": len(blast["low_assets"]),
                "Entities": ", ".join(
                    graph.nodes[node].get("name", node)
                    for node in blast["low_assets"]
                ) or "None",
            },
        ]

        st.dataframe(
            pd.DataFrame(inventory),
            use_container_width=True,
            hide_index=True,
        )
