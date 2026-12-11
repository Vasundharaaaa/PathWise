"""PathWise application shell with page-visit audit events."""
import streamlit as st

from auth import require_login
from src.audit_log import record_event
from src.styles import apply_custom_styles
from views import (
    overview, attack_paths, identities, risk, remediation,
    threat_intel, reports, environment, audit,
)
from views.common import get_context

st.set_page_config(
    page_title="PathWise | Identity Security Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

apply_custom_styles()
st.logo("static/logo.svg", size="large")


def _tracked_page(page_name, render_function):
    """Return a page entrypoint that records navigation before rendering."""
    def _render():
        record_event("page_view", page_name, "Page opened")
        render_function()

    _render.__name__ = (
        f"render_{page_name.lower().replace(' ', '_').replace('&', 'and')}"
    )
    return _render


if require_login():
    pages = {
        "Security": [
            st.Page(
                _tracked_page("Overview", overview.render_page),
                title="Overview", icon=":material/space_dashboard:",
                url_path="overview", default=True,
            ),
            st.Page(
                _tracked_page("Identity management", identities.render_page),
                title="Identity management", icon=":material/group:",
                url_path="identities",
            ),
            st.Page(
                _tracked_page("Attack path analysis", attack_paths.render_page),
                title="Attack path analysis", icon=":material/conversion_path:",
                url_path="attack-paths",
            ),
            st.Page(
                _tracked_page("Risk assessment", risk.render_page),
                title="Risk assessment", icon=":material/analytics:",
                url_path="risk",
            ),
        ],
        "Response & intelligence": [
            st.Page(
                _tracked_page("Remediation centre", remediation.render_page),
                title="Remediation centre", icon=":material/shield:",
                url_path="remediation",
            ),
            st.Page(
                _tracked_page("Threat intelligence", threat_intel.render_page),
                title="Threat intelligence", icon=":material/travel_explore:",
                url_path="threat-intelligence",
            ),
        ],
        "Governance": [
            st.Page(
                _tracked_page("Reports & analytics", reports.render_page),
                title="Reports & analytics", icon=":material/description:",
                url_path="reports",
            ),
        ],
    }

    if st.session_state.get("role") == "admin":
        pages["Administration"] = [
            st.Page(
                _tracked_page("Environment & settings", environment.render_page),
                title="Environment & settings", icon=":material/settings:",
                url_path="environment",
            ),
            st.Page(
                _tracked_page("Audit activity", audit.render_page),
                title="Audit activity", icon=":material/history:",
                url_path="audit",
            ),
        ]

    # Every page uses this same active dataset and graph context.
    data, graph = get_context()
    env = data.get("environment") or {}
    environment_name = env.get("name") or "Unnamed environment"
    environment_source = st.session_state.get(
        "pathwise_active_environment_source",
        "Bundled default dataset",
    )

    st.sidebar.markdown("---")
    st.sidebar.caption("ACTIVE ENVIRONMENT")
    st.sidebar.markdown(f"**{environment_name}**")
    st.sidebar.caption(
        f"{graph.number_of_nodes()} nodes · "
        f"{graph.number_of_edges()} relationships"
    )
    st.sidebar.caption(f"Source: {environment_source}")

    st.navigation(pages, position="sidebar").run()
