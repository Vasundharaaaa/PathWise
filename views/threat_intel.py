"""Evidence-aware threat intelligence with carefully qualified ATT&CK context."""
import pandas as pd
import streamlit as st

from src.graph_engine import get_attack_paths_to_assets
from src.ui import page_header
from views.common import get_context, identity_selector


# These are investigation references, not detections or technique attributions.
ATTACK_REFERENCES = [
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation / Defense Evasion",
        "why": "Relevant when an investigation establishes that legitimate account credentials were used by an unauthorized actor.",
        "evidence": "Authentication logs, sign-in anomalies, MFA events, source IP/device context and identity-provider audit records.",
        "fit": "Context only",
    },
    {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence / Privilege Escalation",
        "why": "Relevant when an investigation finds unauthorized changes to account permissions, groups, credentials or delegation.",
        "evidence": "Directory audit events, group-membership changes, role assignment history and cloud IAM change logs.",
        "fit": "Context only",
    },
    {
        "id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation / Defense Evasion",
        "why": "A useful investigative reference when telemetry shows abuse of an elevation mechanism. A graph edge alone does not establish this behavior.",
        "evidence": "Endpoint process telemetry, elevation events, privileged command execution and platform-specific audit logs.",
        "fit": "Context only",
    },
]


def render_page():
    data, graph = get_context()
    page_header(
        "Context",
        "Threat intelligence",
        "Review graph-based exposure scenarios and relevant MITRE ATT&CK investigation references.",
    )

    identity = identity_selector(
        data.get("identities", []),
        "Investigated identity",
        key="threat_identity",
    )
    if identity is None:
        st.info("Import or select an environment containing identities to begin.")
        return

    identity_id = identity["id"]
    paths = get_attack_paths_to_assets(graph, identity_id)
    privileged_permissions = {
        "can_escalate", "admin_access", "assume_role", "impersonate"
    }
    reachable_nodes = set()
    if identity_id in graph:
        import networkx as nx
        reachable_nodes = set(nx.descendants(graph, identity_id))

    escalation_edges = [
        {
            "From": graph.nodes[u].get("name", u),
            "To": graph.nodes[v].get("name", v),
            "Permission": attrs.get("permission", "unknown"),
            "Rationale": attrs.get("rationale", "No rationale supplied in dataset."),
        }
        for u, v, attrs in graph.edges(data=True)
        if u in reachable_nodes and v in reachable_nodes
        and attrs.get("permission") in privileged_permissions
    ]

    st.warning(
        "Evidence boundary: this environment contains identity relationships and asset metadata, "
        "not sign-in logs, endpoint telemetry or threat observations. The scenarios and ATT&CK "
        "references below are investigative context, not detected attacker activity or confirmed "
        "technique attribution."
    )

    c1, c2, c3 = st.columns(3)
    c1.metric("Sensitive attack paths", len(paths))
    c2.metric("Reachable privilege transitions", len(escalation_edges))
    c3.metric("Reachable high/critical assets", len({
        item.get("asset_id") for item in paths
    }))

    st.subheader("Identity exposure scenarios")
    if paths:
        st.caption(
            f"Potential paths associated with {identity.get('name', identity_id)}. "
            "A reachable path indicates modeled access, not proof of exploitation."
        )
        for index, item in enumerate(paths, start=1):
            names = [
                graph.nodes[node].get("name", node)
                for node in item.get("path", [])
            ]
            with st.expander(
                f"{index}. {item.get('asset_name', item.get('asset_id', 'Sensitive asset'))} "
                f"· {str(item.get('sensitivity', 'unknown')).upper()}",
                expanded=(index == 1),
            ):
                st.code(" → ".join(names) if names else "Path details unavailable")
                st.write(
                    "**Permission sequence:** "
                    + (" → ".join(item.get("permissions", [])) or "Not supplied")
                )
                st.caption(
                    "Scenario: if this identity were compromised, the modeled relationship "
                    "chain could expose the listed asset. No compromise is asserted."
                )
    else:
        st.success("No path to a high/critical asset was found for this identity in the active graph.")

    st.subheader("Privilege transition review")
    if escalation_edges:
        st.dataframe(
            pd.DataFrame(escalation_edges),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No reachable privilege-escalation relationship is present for this identity.")

    st.subheader("MITRE ATT&CK investigation references")
    st.caption(
        "Enterprise ATT&CK technique references are provided to guide evidence collection. "
        "They are not automatically assigned to this identity."
    )
    for technique in ATTACK_REFERENCES:
        with st.expander(
            f"{technique['id']} · {technique['name']} · {technique['fit']}"
        ):
            st.write(f"**Tactic context:** {technique['tactic']}")
            st.write(f"**Why investigate:** {technique['why']}")
            st.write(f"**Evidence to collect:** {technique['evidence']}")
            st.caption(
                "Mapping status: contextual reference only. The active dataset does not "
                "contain the telemetry needed to confirm this technique."
            )

    st.subheader("Investigation priorities")
    priorities = []
    if paths:
        priorities.append(
            "Review and validate the access grants on the displayed paths to high/critical assets."
        )
    if escalation_edges:
        priorities.append(
            "Verify whether the listed privilege transitions are business-approved and still required."
        )
    priorities.extend([
        "Correlate identity-provider sign-in and MFA events for the selected identity.",
        "Review directory/cloud audit history for recent role, group and permission changes.",
        "Collect endpoint and cloud control-plane telemetry before assigning ATT&CK techniques.",
    ])
    for item in priorities:
        st.markdown(f"- {item}")

    st.info(
        "PathWise currently performs graph-based exposure analysis. It does not ingest live threat "
        "feeds, SIEM alerts or endpoint events, and it does not claim real-time threat detection."
    )
