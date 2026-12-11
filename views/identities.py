"""Identity inventory with ownership, account posture and graph exposure."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from src.graph_engine import get_reachable_assets, get_identity_blast_radius
from src.risk_engine import assess_identity
from src.ui import page_header, entity_label
from views.common import get_context


def _status_label(value: str) -> str:
    return str(value or "Unknown").strip().title()


def render_page():
    data, graph = get_context()
    identities = data.get("identities", [])

    page_header(
        "Directory",
        "Identity management",
        "Review human and non-human identities, account posture and effective graph reach.",
    )

    if not identities:
        st.info("No identities are available in the current environment.")
        return

    c1, c2, c3 = st.columns([2, 1, 1])
    query = c1.text_input(
        "Search identities",
        placeholder="Name, ID, department, title or owner",
    )
    kind = c2.selectbox("Identity type", ["All", "user", "service_account"])
    status_filter = c3.selectbox("Account status", ["All", "Active", "Inactive", "Unknown"])

    rows = []
    for item in identities:
        identity_id = item.get("id", "")
        name = item.get("name", "Unknown identity")
        identity_type = item.get("type", "unknown")
        department = item.get("department", item.get("owner", "Unassigned"))
        title = item.get("job_title", "Not specified")
        status = _status_label(item.get("status", "Unknown"))

        searchable = " ".join([
            str(name), str(identity_id), str(identity_type),
            str(item.get("owner", "")), str(department), str(title),
        ]).lower()

        if kind != "All" and identity_type != kind:
            continue
        if status_filter != "All" and status != status_filter:
            continue
        if query and query.strip().lower() not in searchable:
            continue

        profile = assess_identity(graph, identity_id)
        reachable = get_reachable_assets(graph, identity_id)

        rows.append({
            "Name": name,
            "ID": identity_id,
            "Type": entity_label(identity_type),
            "Department": department,
            "Account status": status,
            "MFA": "Enabled" if item.get("mfa_enabled") is True else (
                "Disabled" if item.get("mfa_enabled") is False else "Unknown"
            ),
            "Reachable assets": len(reachable),
            "Risk score": profile["score"],
            "Risk level": profile["level"],
        })

    st.caption(
        f"{len(rows)} of {len(identities)} identities match the current filters. "
        "Identity attributes are synthetic demonstration data."
    )

    if not rows:
        st.info("No identities match these filters. Try changing the search or filters.")
        return

    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    selected_id = st.selectbox(
        "Open identity profile",
        [row["ID"] for row in rows],
        format_func=lambda key: next(row["Name"] for row in rows if row["ID"] == key),
        key="identity_management_profile",
    )
    identity = next(item for item in identities if item.get("id") == selected_id)
    blast = get_identity_blast_radius(graph, selected_id)
    profile = assess_identity(graph, selected_id)

    st.divider()
    st.subheader("Identity profile")
    st.markdown(f"### {identity.get('name', 'Unknown identity')}")
    st.caption(
        f"{selected_id} · {entity_label(identity.get('type', 'unknown'))} · "
        f"{identity.get('department', identity.get('owner', 'Unassigned'))}"
    )

    mfa_value = identity.get("mfa_enabled")
    mfa_label = "Enabled" if mfa_value is True else (
        "Disabled" if mfa_value is False else "Unknown"
    )
    status_label = _status_label(identity.get("status", "Unknown"))

    a, b, c, d = st.columns(4)
    a.metric("Risk index", f"{profile['score']}/100", profile["level"])
    b.metric("Account status", status_label)
    c.metric("MFA", mfa_label)
    d.metric("Reachable assets", profile.get("reachable_asset_count", 0))

    left, right = st.columns(2)
    with left:
        st.markdown("#### Directory attributes")
        st.write(f"**Department:** {identity.get('department', identity.get('owner', 'Unassigned'))}")
        st.write(f"**Job title:** {identity.get('job_title', 'Not specified')}")
        st.write(f"**Owner:** {identity.get('owner', 'Unassigned')}")
        st.write(f"**Last login:** {identity.get('last_login', 'Not available')}")
        st.write(f"**Data provenance:** {identity.get('data_source', 'Not specified')}")
    with right:
        st.markdown("#### Effective access")
        st.write(f"**Reachable nodes:** {blast.get('reachable_nodes', 0)}")
        st.write(f"**Reachable roles:** {len(blast.get('roles', []))}")
        st.write(f"**High/critical assets:** {len(blast.get('sensitive_assets', []))}")
        asset_names = [
            graph.nodes[node].get("name", node)
            for node in blast.get("assets", [])
            if node in graph
        ]
        st.write("**Reachable assets:** " + (", ".join(asset_names) if asset_names else "None"))

    st.markdown("#### Security indicators")
    for indicator in profile.get("indicators", []):
        st.write(f"• {indicator}")

    st.caption(
        "Risk is a graph-based heuristic prioritisation index, not a probability of compromise. "
        "MFA, account status and login attributes are synthetic and are not currently used "
        "to alter the graph risk score."
    )
