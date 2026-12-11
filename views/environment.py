"""Environment inventory, dataset import and configuration."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

from src.graph_engine import validate_dataset, build_graph
from src.remediation_engine import DEFAULT_PERMISSION_COSTS
from src.risk_engine import (
    SENSITIVITY_WEIGHTS,
    DEFAULT_THRESHOLDS,
    PROFILE_THRESHOLDS,
)
from src.ui import page_header
from views.common import get_context


def _dataset_summary(dataset: dict, graph) -> dict:
    """Return grounded counts for the dataset that was actually imported."""
    return {
        "environment": (dataset.get("environment") or {}).get(
            "name", "Unnamed environment"
        ),
        "identities": len(dataset.get("identities", [])),
        "roles": len(dataset.get("roles", [])),
        "assets": len(dataset.get("assets", [])),
        "relationships": len(dataset.get("relationships", [])),
        "protected_workflows": len(dataset.get("protected_workflows", [])),
        "nodes": graph.number_of_nodes(),
        "edges": graph.number_of_edges(),
    }


def _validate_and_activate(dataset: dict, source_name: str) -> tuple[bool, str]:
    """Validate an imported dataset completely before session activation."""
    try:
        if not isinstance(dataset, dict):
            raise ValueError("Dataset root must be a JSON object.")

        # Normalise optional top-level collections without inventing records.
        dataset.setdefault("environment", {})
        if not isinstance(dataset["environment"], dict):
            raise ValueError("The environment field must be a JSON object.")
        dataset.setdefault("protected_workflows", [])
        if not isinstance(dataset["protected_workflows"], list):
            raise ValueError("protected_workflows must be a list.")

        validate_dataset(dataset)
        graph = build_graph(dataset)

        env = dataset["environment"]
        if not env.get("name"):
            env["name"] = Path(source_name).stem.replace("_", " ").title()
        env["imported_from"] = source_name
        env["imported_at_utc"] = datetime.now(timezone.utc).isoformat()

        summary = _dataset_summary(dataset, graph)

        # Activate only after parsing, validation and graph construction succeed.
        st.session_state["pathwise_active_dataset"] = dataset
        st.session_state["pathwise_active_environment_source"] = source_name
        st.session_state["pathwise_last_import_summary"] = summary
        st.session_state["pathwise_last_import_status"] = "success"
        return True, "Dataset validated and activated successfully."

    except Exception as exc:
        st.session_state["pathwise_last_import_status"] = "error"
        st.session_state["pathwise_last_import_error"] = str(exc)
        return False, str(exc)


def _csv_to_dataset(uploaded_file) -> dict:
    """Convert a CSV identity inventory; it does not fabricate access edges."""
    frame = pd.read_csv(uploaded_file)
    required = {"id", "name", "type"}
    missing = sorted(required - set(frame.columns))

    if missing:
        raise ValueError(
            "CSV is missing required columns: " + ", ".join(missing)
            + ". Required columns are id, name and type."
        )
    if frame.empty:
        raise ValueError("The CSV contains no identity rows.")

    for column in ("id", "name", "type"):
        if frame[column].isna().any() or frame[column].astype(str).str.strip().eq("").any():
            raise ValueError(f"CSV {column} values cannot be blank.")

    ids = frame["id"].astype(str).str.strip()
    if ids.duplicated().any():
        duplicates = sorted(ids[ids.duplicated(keep=False)].unique().tolist())
        raise ValueError("CSV contains duplicate identity IDs: " + ", ".join(duplicates))

    optional_columns = (
        "owner", "department", "job_title", "status", "mfa_enabled", "last_login"
    )
    identities = []

    for record in frame.to_dict(orient="records"):
        identity = {
            "id": str(record["id"]).strip(),
            "name": str(record["name"]).strip(),
            "type": str(record["type"]).strip(),
            "owner": "Unassigned",
            "data_source": "Imported CSV identity inventory",
        }
        for column in optional_columns:
            value = record.get(column)
            if value is None or pd.isna(value):
                continue
            if column == "mfa_enabled":
                if isinstance(value, bool):
                    identity[column] = value
                else:
                    normalized = str(value).strip().lower()
                    if normalized in {"true", "1", "yes", "enabled"}:
                        identity[column] = True
                    elif normalized in {"false", "0", "no", "disabled"}:
                        identity[column] = False
                    else:
                        raise ValueError(
                            f"Invalid mfa_enabled value for {identity['id']}: {value}"
                        )
            else:
                identity[column] = str(value).strip()
        if record.get("owner") is not None and pd.notna(record.get("owner")):
            identity["owner"] = str(record["owner"]).strip()
        identities.append(identity)

    return {
        "environment": {
            "name": "Imported CSV Identity Inventory",
            "classification": "User-imported identity inventory",
            "version": "1.0",
            "note": (
                "This CSV contains identity records only. Roles, assets and "
                "relationships are not inferred or fabricated. Import a complete "
                "PathWise JSON dataset for graph-based access-path analysis."
            ),
        },
        "identities": identities,
        "roles": [],
        "assets": [],
        "relationships": [],
        "protected_workflows": [],
    }


def render_page():
    """Render environment inventory, dataset import controls and model settings."""
    data, graph = get_context()
    page_header(
        "Administration",
        "Environment & settings",
        "Inspect the active dataset, upload an enterprise environment and review model assumptions.",
    )

    active_source = st.session_state.get(
        "pathwise_active_environment_source", "Bundled default dataset"
    )
    env = data.get("environment") or {}

    st.markdown("#### Active environment")
    st.write(f"**Name:** {env.get('name', 'Unnamed environment')}")
    st.write(f"**Classification:** {env.get('classification', 'Not specified')}")
    st.caption(f"Source: {active_source}")

    try:
        validate_dataset(data)
    except Exception as exc:
        st.error(f"The active dataset failed validation: {exc}")
        return

    a, b, c, d, e = st.columns(5)
    a.metric("Identities", len(data.get("identities", [])))
    b.metric("Roles", len(data.get("roles", [])))
    c.metric("Assets", len(data.get("assets", [])))
    d.metric("Relationships", len(data.get("relationships", [])))
    e.metric("Protected workflows", len(data.get("protected_workflows", [])))

    st.divider()
    st.markdown("#### Upload an enterprise dataset")
    st.caption(
        "For a complete adaptive security analysis, upload a PathWise JSON dataset "
        "containing identities, roles, assets and relationships. CSV is supported "
        "for identity inventory only and will not generate artificial access paths."
    )

    upload = st.file_uploader(
        "Choose a JSON enterprise dataset or CSV identity inventory",
        type=["json", "csv"],
        key="pathwise_environment_upload",
    )

    if upload is not None:
        st.caption(f"Selected: {upload.name} · {upload.size:,} bytes")
        if st.button("Validate and activate upload", type="primary", key="activate_environment"):
            try:
                if upload.name.lower().endswith(".json"):
                    imported = json.loads(upload.getvalue().decode("utf-8-sig"))
                else:
                    imported = _csv_to_dataset(upload)
                ok, message = _validate_and_activate(imported, upload.name)
                if ok:
                    record_details = st.session_state["pathwise_last_import_summary"]
                    from src.audit_log import record_event
                    record_event(
                        "environment_imported",
                        record_details["environment"],
                        f"{record_details['identities']} identities, "
                        f"{record_details['roles']} roles, {record_details['assets']} assets, "
                        f"{record_details['relationships']} relationships",
                    )
                    st.rerun()
                else:
                    st.error(f"Import rejected: {message}")
            except (UnicodeDecodeError, json.JSONDecodeError, pd.errors.ParserError, ValueError) as exc:
                st.error(f"Import rejected: {exc}")
            except Exception as exc:
                st.error(f"Import failed safely: {exc}")

    # Show the import result after rerun, so confirmation remains visible.
    summary = st.session_state.get("pathwise_last_import_summary")
    if summary:
        st.success(f"{summary['environment']} is now the active environment.")
        st.markdown("**Import summary**")
        x1, x2, x3, x4, x5 = st.columns(5)
        x1.metric("Identities loaded", summary["identities"])
        x2.metric("Roles loaded", summary["roles"])
        x3.metric("Assets loaded", summary["assets"])
        x4.metric("Relationships loaded", summary["relationships"])
        x5.metric("Protected workflows", summary["protected_workflows"])
        st.caption(
            f"Graph rebuilt: {summary['nodes']} nodes and {summary['edges']} directed edges. "
            "All application pages now read from this active session dataset."
        )

    if st.session_state.get("pathwise_active_dataset") is not None:
        if st.button("Return to bundled default dataset", key="reset_environment"):
            st.session_state.pop("pathwise_active_dataset", None)
            st.session_state.pop("pathwise_active_environment_source", None)
            st.session_state.pop("pathwise_last_import_summary", None)
            st.rerun()

    st.download_button(
        "Download active dataset",
        json.dumps(data, indent=2, ensure_ascii=False),
        file_name="pathwise_active_environment.json",
        mime="application/json",
    )

    st.divider()
    st.subheader("Asset sensitivity weights")
    st.json(SENSITIVITY_WEIGHTS)
    st.subheader("Asset exposure classification thresholds")
    st.json(DEFAULT_THRESHOLDS)
    st.subheader("Risk profile heuristic thresholds")
    st.json(PROFILE_THRESHOLDS)
    st.caption("Risk profiles are prioritisation heuristics, not probabilities or predictions.")
    st.subheader("Permission disruption cost model")
    st.json(DEFAULT_PERMISSION_COSTS)
    st.caption("Explicit remediation_cost values on dataset edges override these defaults.")

    st.subheader("Protected business workflows")
    workflows = data.get("protected_workflows", [])
    if workflows:
        for wf in workflows:
            st.write(
                f"**{wf.get('name', wf.get('id', 'Workflow'))}** · "
                f"{wf.get('owner', 'Unassigned')} · "
                f"{wf.get('source', '?')} → {wf.get('target', '?')}"
            )
    else:
        st.info("No protected workflows are defined in this environment.")

    st.info(
        "Uploaded environments are isolated to the current Streamlit session and "
        "are not persisted after the session ends. CSV imports contain identities "
        "only. Complete JSON imports are required for relationship-based attack-path "
        "analysis. No live identity provider is queried."
    )
