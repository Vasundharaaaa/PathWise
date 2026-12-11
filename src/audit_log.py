
"""Local JSON audit trail for PathWise demonstration activity.

This is a lightweight, session-independent demo log, not a tamper-proof SIEM.
"""
from __future__ import annotations

import json
import os
import uuid
import streamlit as st
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

AUDIT_PATH = Path("data/runtime/audit_log.json")


def _read_events() -> list[dict[str, Any]]:
    if not AUDIT_PATH.exists():
        return []

    try:
        payload = json.loads(
            AUDIT_PATH.read_text(encoding="utf-8")
        )
        return payload if isinstance(payload, list) else []

    except (OSError, json.JSONDecodeError):
        # Preserve malformed evidence rather than silently overwriting it.
        return []


def record_event(
    action: str,
    resource: str = "application",
    details: str = ""
) -> None:
    """Append a minimal activity record. Logging failures never break the UI."""

    try:
        AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)

        events = _read_events()

        events.append({
            "event_id": str(uuid.uuid4()),
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "actor": st.session_state.get(
                "username",
                os.environ.get("PATHWISE_ACTOR", "local-demo-user")
            ),
            "action": str(action)[:100],
            "resource": str(resource)[:160],
            "details": str(details)[:500],
        })

        # Keep the local demo log bounded.
        events = events[-5000:]

        temp_path = AUDIT_PATH.with_suffix(".tmp")

        temp_path.write_text(
            json.dumps(events, indent=2),
            encoding="utf-8"
        )

        temp_path.replace(AUDIT_PATH)

    except Exception:
        # Audit logging is best-effort in this local demonstration.
        return


def get_events(limit: int = 500) -> list[dict[str, Any]]:
    """Return newest events first."""

    events = _read_events()

    return list(
        reversed(
            events[-max(1, min(int(limit), 5000)):]
        )
    )
