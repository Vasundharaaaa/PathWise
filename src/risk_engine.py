
"""Explainable identity exposure scoring and risk indicators."""
from __future__ import annotations

import networkx as nx

from src.graph_engine import (
    get_reachable_assets,
    get_reachable_sensitive_assets,
    get_attack_path_intelligence,
    get_identity_blast_radius,
)

SENSITIVITY_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 1,
}

DEFAULT_THRESHOLDS = {
    "critical": 20,
    "high": 10,
    "medium": 5,
}

PROFILE_THRESHOLDS = {
    "critical": 75,
    "high": 50,
    "medium": 25,
}

ESCALATION_PERMISSIONS = {
    "can_escalate",
    "admin_access",
    "assume_role",
    "impersonate",
}


def calculate_risk_score(graph, reachable_assets, weights=None):
    """Legacy transparent exposure points, retained for compatibility."""
    weights = weights or SENSITIVITY_WEIGHTS

    return sum(
        weights.get(
            str(graph.nodes[asset].get("sensitivity", "low")).lower(),
            1,
        )
        for asset in reachable_assets
        if asset in graph
    )


def classify_risk(score, thresholds=None):
    """Classify legacy exposure points. New UI should use assess_identity()."""
    thresholds = thresholds or DEFAULT_THRESHOLDS

    if score >= thresholds["critical"]:
        return "Critical"
    if score >= thresholds["high"]:
        return "High"
    if score >= thresholds["medium"]:
        return "Medium"
    return "Low"


def explain_risk(graph, reachable_assets, weights=None):
    """Return auditable per-asset exposure contributions."""
    weights = weights or SENSITIVITY_WEIGHTS
    details = []

    for asset_id in sorted(reachable_assets):
        if asset_id not in graph:
            continue

        node = graph.nodes[asset_id]
        sensitivity = str(node.get("sensitivity", "unknown")).lower()

        details.append(
            {
                "asset_id": asset_id,
                "asset": node.get("name", asset_id),
                "sensitivity": sensitivity,
                "contribution": weights.get(sensitivity, 0),
            }
        )

    return details


def assess_identity(graph, identity_id):
    """Return the authoritative 0-100 identity risk assessment.

    Components:
      - Asset sensitivity: 0-40
      - Reachable privilege escalation relationships: 0-25
      - Reachable graph footprint: 0-20
      - Attack paths to high/critical assets: 0-15

    This is a transparent prioritisation heuristic, not breach probability.
    """
    if identity_id not in graph:
        return {
            "identity_id": identity_id,
            "score": 0,
            "level": "Low",
            "components": {
                "asset_sensitivity": 0,
                "privilege_escalation": 0,
                "blast_radius": 0,
                "path_volume": 0,
            },
            "indicators": ["Identity not found in the current graph"],
            "reachable_asset_count": 0,
            "sensitive_asset_count": 0,
            "critical_asset_count": 0,
            "high_asset_count": 0,
            "medium_asset_count": 0,
            "low_asset_count": 0,
            "reachable_node_count": 0,
            "attack_path_count": 0,
            "disclaimer": (
                "Heuristic prioritisation index (0-100), "
                "not a probability of compromise."
            ),
        }

    reachable_assets = get_reachable_assets(graph, identity_id)
    sensitive_assets = get_reachable_sensitive_assets(graph, identity_id)
    blast = get_identity_blast_radius(graph, identity_id)

    # Asset sensitivity contributes at most 40 points.
    asset_points = min(
        40.0,
        calculate_risk_score(graph, reachable_assets) * 1.5,
    )

    reachable_nodes = set(nx.descendants(graph, identity_id))

    escalation_edges = [
        (source, target)
        for source, target, attributes in graph.edges(data=True)
        if source in reachable_nodes | {identity_id}
        and target in reachable_nodes
        and str(attributes.get("permission", "")).lower()
        in ESCALATION_PERMISSIONS
    ]

    escalation_points = min(25.0, len(escalation_edges) * 8.0)

    blast_points = min(
        20.0,
        blast["reachable_nodes"] * 1.5,
    )

    intelligence = get_attack_path_intelligence(graph, identity_id)
    path_points = min(
        15.0,
        intelligence["path_count"] * 2.0,
    )

    raw_score = (
        asset_points
        + escalation_points
        + blast_points
        + path_points
    )

    score = int(round(min(100.0, raw_score)))

    if score >= PROFILE_THRESHOLDS["critical"]:
        level = "Critical"
    elif score >= PROFILE_THRESHOLDS["high"]:
        level = "High"
    elif score >= PROFILE_THRESHOLDS["medium"]:
        level = "Medium"
    else:
        level = "Low"

    indicators = []

    if blast["critical_assets"]:
        indicators.append(
            f"Reachability to {len(blast['critical_assets'])} critical asset(s)"
        )

    if blast["high_assets"]:
        indicators.append(
            f"Reachability to {len(blast['high_assets'])} high-sensitivity asset(s)"
        )

    if escalation_edges:
        indicators.append(
            f"{len(escalation_edges)} reachable privilege-escalation/admin relationship(s)"
        )

    if blast["reachable_nodes"] >= 5:
        indicators.append("Broad identity and role blast radius")

    if intelligence["path_count"] >= 3:
        indicators.append("Multiple discovered routes to sensitive assets")

    if not indicators:
        indicators.append("No elevated exposure indicators in the current graph")

    return {
        "identity_id": identity_id,
        "score": score,
        "level": level,
        "components": {
            "asset_sensitivity": round(asset_points, 1),
            "privilege_escalation": round(escalation_points, 1),
            "blast_radius": round(blast_points, 1),
            "path_volume": round(path_points, 1),
        },
        "indicators": indicators,
        "reachable_asset_count": len(reachable_assets),
        "sensitive_asset_count": len(sensitive_assets),
        "critical_asset_count": len(blast["critical_assets"]),
        "high_asset_count": len(blast["high_assets"]),
        "medium_asset_count": len(blast["medium_assets"]),
        "low_asset_count": len(blast["low_assets"]),
        "reachable_node_count": blast["reachable_nodes"],
        "attack_path_count": intelligence["path_count"],
        "disclaimer": (
            "Heuristic prioritisation index (0-100), "
            "not a probability of compromise."
        ),
    }


def calculate_risk_profile(graph, identity_id):
    """Backward-compatible alias for the authoritative identity assessment."""
    return assess_identity(graph, identity_id)
