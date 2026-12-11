"""Least-privilege remediation simulation and local action tracking."""
from __future__ import annotations

import json
import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

import networkx as nx
import pandas as pd
import streamlit as st

from src.graph_engine import (
    get_reachable_assets, get_reachable_sensitive_assets, get_attack_path_intelligence
)
from src.risk_engine import calculate_risk_score, classify_risk, calculate_risk_profile
from src.remediation_engine import optimize_remediation, validate_remediation
from src.visualization import create_attack_graph
from src.ui import page_header
from views.common import get_context, identity_selector


TRACKER_FILE = (
    Path(__file__).resolve().parents[1]
    / "data" / "runtime" / "remediation_tracker.json"
)
TRACKER_STATUSES = [
    "Proposed",
    "Accepted",
    "Completed externally",
    "Deferred",
]


def _load_tracker() -> list[dict]:
    """Load locally persisted tracking records; tolerate missing/corrupt files."""
    try:
        if not TRACKER_FILE.exists():
            return []
        payload = json.loads(TRACKER_FILE.read_text(encoding="utf-8"))
        return payload if isinstance(payload, list) else []
    except (OSError, json.JSONDecodeError, TypeError):
        return []


def _save_tracker(records: list[dict]) -> None:
    """Atomically persist tracker records to the local project data directory."""
    TRACKER_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = TRACKER_FILE.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(records, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    temporary.replace(TRACKER_FILE)


def _environment_key(data: dict) -> str:
    """Identify an environment by both its display name and dataset contents."""
    env = data.get("environment", {})
    name = str(env.get("name", "Unnamed environment"))
    canonical = json.dumps(data, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    fingerprint = hashlib.sha256(canonical).hexdigest()[:16]
    return f"{name}::{fingerprint}"


def _make_tracker_records(data: dict, identity: dict, result: dict) -> list[dict]:
    details = result.get("change_details", [])
    records = []
    for item in details:
        records.append({
            "record_id": uuid.uuid4().hex[:12],
            "environment": str((data.get("environment") or {}).get("name", "Unnamed environment")),
            "environment_key": _environment_key(data),
            "identity_id": identity["id"],
            "identity_name": identity.get("name", identity["id"]),
            "source": item.get("source"),
            "target": item.get("target"),
            "source_name": item.get("source_name", item.get("source", "")),
            "target_name": item.get("target_name", item.get("target", "")),
            "permission": item.get("permission", "unknown"),
            "disruption_cost": float(item.get("disruption_cost", 0)),
            "rationale": item.get("rationale", "Review unnecessary access relationship."),
            "status": "Proposed",
            "owner": "",
            "note": "",
            "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "updated_at_utc": datetime.now(timezone.utc).isoformat(),
        })
    return records


def _render_tracker(data: dict) -> None:
    st.divider()
    st.subheader("Remediation action tracker")
    st.caption(
        "Track recommendations locally. Updating a tracker status does not change permissions "
        "in a directory, cloud tenant or identity provider."
    )
    records = _load_tracker()
    current_environment = _environment_key(data)
    visible = [
        item for item in records
        if item.get("environment_key") == current_environment
    ]

    counts = {status: 0 for status in TRACKER_STATUSES}
    for item in visible:
        status = item.get("status", "Proposed")
        counts[status] = counts.get(status, 0) + 1

    cols = st.columns(4)
    for col, status in zip(cols, TRACKER_STATUSES):
        col.metric(status, counts.get(status, 0))

    if not visible:
        st.info("No remediation recommendations have been saved for this environment yet.")
        return

    frame = pd.DataFrame([
        {
            "Identity": item.get("identity_name"),
            "From": item.get("source_name"),
            "To": item.get("target_name"),
            "Permission": item.get("permission"),
            "Status": item.get("status", "Proposed"),
            "Owner": item.get("owner") or "Unassigned",
        }
        for item in visible
    ])
    st.dataframe(frame, use_container_width=True, hide_index=True)

    labels = {
        item["record_id"]: (
            f"{item.get('identity_name')} · {item.get('source_name')} → "
            f"{item.get('target_name')} · {item.get('permission')}"
        )
        for item in visible
    }
    selected_id = st.selectbox(
        "Update a tracked recommendation",
        options=list(labels),
        format_func=lambda key: labels[key],
        key="tracker_selected_record",
    )
    selected = next(item for item in visible if item["record_id"] == selected_id)

    left, right = st.columns(2)
    current_status = selected.get("status", "Proposed")
    status_index = TRACKER_STATUSES.index(
        current_status if current_status in TRACKER_STATUSES else "Proposed"
    )
    new_status = left.selectbox(
        "Status",
        TRACKER_STATUSES,
        index=status_index,
        key=f"tracker_status_{selected_id}",
    )
    owner = right.text_input(
        "Action owner",
        value=selected.get("owner", ""),
        key=f"tracker_owner_{selected_id}",
    )
    note = st.text_area(
        "Implementation / verification note",
        value=selected.get("note", ""),
        key=f"tracker_note_{selected_id}",
        height=80,
    )

    if st.button("Save tracker update", type="primary", key="save_tracker_update"):
        for item in records:
            if item.get("record_id") == selected_id:
                item["status"] = new_status
                item["owner"] = owner.strip()
                item["note"] = note.strip()
                item["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
                break
        try:
            _save_tracker(records)
            st.success("Remediation tracker updated.")
            st.rerun()
        except OSError as exc:
            st.error(f"Could not save the tracker file: {exc}")

    with st.expander("View selected recommendation details"):
        st.write(f"**Rationale:** {selected.get('rationale', 'Not supplied')}")
        st.write(f"**Disruption cost:** {selected.get('disruption_cost', 0)}")
        st.caption(f"Created: {selected.get('created_at_utc', 'Unknown')}")


def render_page():
    data, graph = get_context()
    page_header(
        "Response engineering",
        "Remediation workbench",
        "Optimise least-privilege changes, validate protected workflows and track recommendations.",
    )

    identity = identity_selector(
        data.get("identities", []),
        "Identity to contain",
        key="remediation_identity",
    )
    if identity is None:
        st.info("Import or select an environment containing identities to begin.")
        _render_tracker(data)
        return

    workflow_records = data.get("protected_workflows", [])
    workflow_by_id = {
        item["id"]: item for item in workflow_records if item.get("id")
    }
    default_ids = list(workflow_by_id)
    selected_workflow_ids = st.multiselect(
        "Protected business workflows",
        options=list(workflow_by_id),
        default=default_ids,
        format_func=lambda key: (
            f"{workflow_by_id[key].get('name', key)} · "
            f"{workflow_by_id[key].get('owner', 'Unassigned')}"
        ),
        key="remediation_workflow_selection",
    )
    workflows = [
        (workflow_by_id[key]["source"], workflow_by_id[key]["target"])
        for key in selected_workflow_ids
    ]

    before_assets = get_reachable_assets(graph, identity["id"])
    before_sensitive_assets = get_reachable_sensitive_assets(graph, identity["id"])
    before_score = calculate_risk_score(graph, before_assets)
    profile = calculate_risk_profile(graph, identity["id"])
    intelligence = get_attack_path_intelligence(graph, identity["id"])

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Asset exposure points", before_score)
    k1.caption(classify_risk(before_score) + " exposure")
    k2.metric("High / critical assets", len(before_sensitive_assets))
    k3.metric("Discovered paths", intelligence["path_count"])
    k4.metric("Heuristic risk index", f"{profile['score']}/100", profile["level"])
    st.caption(
        "The 0–100 index is a transparent prioritisation heuristic, not a probability of compromise."
    )

    c1, c2 = st.columns(2)
    max_changes = c1.slider(
        "Maximum permission changes", min_value=1, max_value=10, value=6
    )
    max_states = c2.select_slider(
        "Search budget",
        options=[1000, 5000, 10000, 25000, 50000],
        value=10000,
    )

    if st.button("Optimise remediation", type="primary", key="optimise_remediation"):
        with st.spinner(
            "Searching candidate permission cuts and validating protected workflows..."
        ):
            result = optimize_remediation(
                graph,
                identity["id"],
                workflows,
                max_changes=max_changes,
                max_search_states=max_states,
            )
        st.session_state["remediation_result"] = result
        st.session_state["remediation_context"] = (
            _environment_key(data),
            identity["id"],
            tuple(selected_workflow_ids),
        )

    result = st.session_state.get("remediation_result")
    context = st.session_state.get("remediation_context")
    expected_context = (
        _environment_key(data),
        identity["id"],
        tuple(selected_workflow_ids),
    )

    if result and context == expected_context:
        if result.get("status") != "success":
            st.error(result.get("message", "No valid remediation solution found."))
            st.caption(f"Search states explored: {result.get('search_states', 0)}")
        else:
            candidate = graph.copy()
            candidate.remove_edges_from(result.get("removed_edges", []))
            validation = validate_remediation(
                graph, candidate, identity["id"], workflows
            )
            after_assets = get_reachable_assets(candidate, identity["id"])
            after_score = calculate_risk_score(candidate, after_assets)
            after_profile = calculate_risk_profile(candidate, identity["id"])

            st.divider()
            st.subheader("Optimisation result")
            if validation["valid"]:
                st.success(
                    "Candidate graph passed independent containment and workflow validation. "
                    "No external system was modified."
                )
            else:
                st.error(
                    "Candidate graph failed validation. Do not use this recommendation."
                )

            a, b, c, d = st.columns(4)
            a.metric("Permission changes", result["changes_required"])
            b.metric("Total disruption cost", f"{result['objective_cost']:.1f}")
            c.metric(
                "Exposure points",
                after_score,
                delta=after_score - before_score,
                delta_color="inverse",
            )
            d.metric(
                "Heuristic risk index",
                f"{after_profile['score']}/100",
                delta=after_profile["score"] - profile["score"],
                delta_color="inverse",
            )
            st.caption(
                f"Algorithm: {result['algorithm']} · Search states: {result['search_states']} · "
                f"Optimal within configured search bound: "
                f"{'Yes' if result['optimal_within_bounds'] else 'Not proven'}"
            )

            details = result.get("change_details", [])
            if details:
                st.markdown("**Recommended permission changes**")
                change_frame = pd.DataFrame(details).rename(columns={
                    "source_name": "From",
                    "target_name": "To",
                    "permission": "Permission",
                    "disruption_cost": "Disruption cost",
                    "rationale": "Reason",
                })
                visible_columns = [
                    col for col in
                    ["From", "To", "Permission", "Disruption cost", "Reason"]
                    if col in change_frame.columns
                ]
                st.dataframe(
                    change_frame[visible_columns],
                    use_container_width=True,
                    hide_index=True,
                )

                if st.button(
                    "Save recommendations to action tracker",
                    type="primary",
                    key="save_remediation_plan",
                ):
                    existing = _load_tracker()
                    new_records = _make_tracker_records(data, identity, result)
                    existing_ids = {
                        (
                            item.get("environment_key", item.get("environment")), item.get("identity_id"),
                            item.get("source"), item.get("target"),
                        )
                        for item in existing
                    }
                    for item in new_records:
                        key = (
                            item["environment_key"], item["identity_id"],
                            item["source"], item["target"],
                        )
                        if key not in existing_ids:
                            existing.append(item)
                    try:
                        _save_tracker(existing)
                        st.success(
                            f"Saved {len(new_records)} proposed recommendation(s) "
                            "to the local action tracker."
                        )
                        st.rerun()
                    except OSError as exc:
                        st.error(f"Could not save recommendations: {exc}")
            else:
                st.info(
                    "No permission changes are necessary for the selected constraints."
                )

            workflow_rows = []
            for check in validation.get("workflow_checks", []):
                workflow = next(
                    (
                        item for item in workflow_records
                        if item.get("source") == check["source"]
                        and item.get("target") == check["target"]
                    ),
                    None,
                )
                workflow_rows.append({
                    "Workflow": workflow.get("name") if workflow else (
                        f"{check['source']} → {check['target']}"
                    ),
                    "Validation": "PASS" if check["preserved"] else "FAIL",
                })
            if workflow_rows:
                st.markdown("**Protected workflow validation**")
                st.dataframe(
                    pd.DataFrame(workflow_rows),
                    use_container_width=True,
                    hide_index=True,
                )

            st.markdown("**Before / after graph comparison**")
            left, right = st.columns(2)
            with left:
                st.caption("BEFORE · proposed edges highlighted")
                st.plotly_chart(
                    create_attack_graph(
                        graph,
                        identity["id"],
                        removed_edges=result.get("removed_edges", []),
                        height=420,
                    ),
                    use_container_width=True,
                    config={"displayModeBar": False},
                )
            with right:
                st.caption("AFTER · simulated candidate graph")
                st.plotly_chart(
                    create_attack_graph(
                        candidate, identity["id"], height=420
                    ),
                    use_container_width=True,
                    config={"displayModeBar": False},
                )

            st.caption(
                f"Containment: {'PASS' if validation['containment_pass'] else 'FAIL'} · "
                f"Protected workflows: {'PASS' if validation['workflow_pass'] else 'FAIL'} · "
                f"Remaining high/critical assets: {len(validation['remaining_assets'])}"
            )
            st.warning(
                "Simulation only. The application does not revoke permissions in a real "
                "directory or cloud tenant. 'Completed externally' is a manual tracking "
                "status and is not verified by PathWise."
            )
    else:
        st.info(
            "Choose the business workflows that must remain operational, then run the optimiser."
        )

    _render_tracker(data)
