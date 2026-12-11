
"""Identity graph modelling and attack-path intelligence.

The graph represents synthetic, directed access relationships. Reachability is
an exposure model, not proof that an attacker has performed an action.
"""
from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import networkx as nx

SENSITIVE_LEVELS = {"critical", "high"}
VALID_SENSITIVITIES = {"critical", "high", "medium", "low"}


def load_dataset(file_path: str | Path = "data/enterprise.json") -> dict[str, Any]:
    """Load and validate the synthetic enterprise dataset."""
    path = Path(file_path)
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    validate_dataset(data)
    return data


def validate_dataset(data: dict[str, Any]) -> None:
    """Validate required collections, node IDs and relationship references."""
    required = ("identities", "roles", "assets", "relationships")

    if not isinstance(data, dict):
        raise ValueError("Dataset must be a JSON object")

    if any(not isinstance(data.get(key), list) for key in required):
        raise ValueError(
            "Dataset must contain identities, roles, assets and relationships lists"
        )

    identifiers: set[str] = set()

    for collection in ("identities", "roles", "assets"):
        for item in data[collection]:
            if not isinstance(item, dict):
                raise ValueError(f"Every {collection} record must be an object")

            node_id = item.get("id")
            name = item.get("name")

            if not isinstance(node_id, str) or not node_id.strip():
                raise ValueError(f"Every {collection} record must include a valid id")

            if not isinstance(name, str) or not name.strip():
                raise ValueError(f"Every {collection} record must include a valid name")

            if node_id in identifiers:
                raise ValueError(f"Duplicate node ID: {node_id}")

            identifiers.add(node_id)

    for relationship in data["relationships"]:
        if not isinstance(relationship, dict):
            raise ValueError("Every relationship must be an object")

        source = relationship.get("source")
        target = relationship.get("target")

        if source not in identifiers or target not in identifiers:
            raise ValueError(
                f"Relationship references an unknown node: {relationship}"
            )

        if not relationship.get("permission"):
            raise ValueError(f"Relationship is missing a permission: {relationship}")

    workflows = data.get("protected_workflows", [])
    if not isinstance(workflows, list):
        raise ValueError("protected_workflows must be a list when provided")
    workflow_ids = set()
    for workflow in workflows:
        if not isinstance(workflow, dict):
            raise ValueError("Every protected workflow must be an object")
        source, target = workflow.get("source"), workflow.get("target")
        if source not in identifiers or target not in identifiers:
            raise ValueError(
                f"Protected workflow references an unknown node: {workflow}"
            )
        workflow_id = workflow.get("id")
        if workflow_id:
            if workflow_id in workflow_ids:
                raise ValueError(f"Duplicate protected workflow ID: {workflow_id}")
            workflow_ids.add(workflow_id)


def build_graph(data: dict[str, Any]) -> nx.DiGraph:
    """Build a directed graph while retaining evidence metadata on each edge."""
    validate_dataset(data)
    graph = nx.DiGraph()

    for identity in data["identities"]:
        graph.add_node(
            identity["id"],
            name=identity["name"],
            node_type=identity.get("type", "user"),
            owner=identity.get("owner", "Unassigned"),
        )

    for role in data["roles"]:
        graph.add_node(
            role["id"],
            name=role["name"],
            node_type="role",
        )

    for asset in data["assets"]:
        sensitivity = str(asset.get("sensitivity", "unknown")).lower()

        graph.add_node(
            asset["id"],
            name=asset["name"],
            node_type="asset",
            sensitivity=sensitivity,
            owner=asset.get("owner", "Unassigned"),
            description=asset.get("description", ""),
        )

    for relationship in data["relationships"]:
        graph.add_edge(
            relationship["source"],
            relationship["target"],
            permission=relationship["permission"],
            remediation_cost=relationship.get("remediation_cost"),
            rationale=relationship.get(
                "rationale", "Synthetic dataset relationship"
            ),
        )

    return graph


def find_attack_paths(
    graph: nx.DiGraph,
    source: str,
    target: str,
    cutoff: int = 10,
    max_paths: int = 250,
) -> list[list[str]]:
    """Find bounded simple directed paths between two known nodes."""
    if source not in graph or target not in graph or cutoff < 1 or max_paths < 1:
        return []

    try:
        paths = nx.all_simple_paths(
            graph,
            source=source,
            target=target,
            cutoff=cutoff,
        )
        return list(itertools.islice(paths, max_paths))
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return []


def get_reachable_assets(
    graph: nx.DiGraph,
    compromised_identity: str,
) -> list[str]:
    """Return every asset reachable from a potentially compromised identity."""
    if compromised_identity not in graph:
        return []

    descendants = nx.descendants(graph, compromised_identity)

    return sorted(
        node
        for node in descendants
        if graph.nodes[node].get("node_type") == "asset"
    )


def get_reachable_sensitive_assets(
    graph: nx.DiGraph,
    compromised_identity: str,
) -> list[str]:
    """Return only reachable high- and critical-sensitivity assets."""
    return sorted(
        asset_id
        for asset_id in get_reachable_assets(graph, compromised_identity)
        if str(graph.nodes[asset_id].get("sensitivity", "")).lower()
        in SENSITIVE_LEVELS
    )


def get_attack_paths_to_assets(
    graph: nx.DiGraph,
    compromised_identity: str,
    cutoff: int = 10,
    max_paths_per_asset: int = 100,
    include_all_assets: bool = False,
) -> list[dict[str, Any]]:
    """Return bounded path evidence to sensitive assets by default.

    Set include_all_assets=True when a caller explicitly needs paths to
    medium- and low-sensitivity assets as well.
    """
    if compromised_identity not in graph:
        return []

    asset_ids = (
        get_reachable_assets(graph, compromised_identity)
        if include_all_assets
        else get_reachable_sensitive_assets(graph, compromised_identity)
    )

    results: list[dict[str, Any]] = []

    for asset_id in asset_ids:
        for path in find_attack_paths(
            graph,
            compromised_identity,
            asset_id,
            cutoff,
            max_paths_per_asset,
        ):
            results.append(
                {
                    "asset_id": asset_id,
                    "asset_name": graph.nodes[asset_id].get("name", asset_id),
                    "sensitivity": graph.nodes[asset_id].get(
                        "sensitivity", "unknown"
                    ),
                    "path": path,
                    "permissions": [
                        graph.edges[source, target].get("permission", "relationship")
                        for source, target in zip(path, path[1:])
                    ],
                }
            )

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    return sorted(
        results,
        key=lambda item: (
            order.get(str(item["sensitivity"]).lower(), 4),
            len(item["path"]),
            item["asset_id"],
        ),
    )


def get_identity_blast_radius(
    graph: nx.DiGraph,
    identity_id: str,
) -> dict[str, Any]:
    """Summarise the reachable identity, role and asset footprint."""
    if identity_id not in graph:
        return {
            "identity_id": identity_id,
            "reachable_nodes": 0,
            "roles": [],
            "identities": [],
            "assets": [],
            "critical_assets": [],
            "high_assets": [],
            "medium_assets": [],
            "low_assets": [],
            "sensitive_assets": [],
        }

    reachable = nx.descendants(graph, identity_id)

    roles = sorted(
        node for node in reachable
        if graph.nodes[node].get("node_type") == "role"
    )

    identities = sorted(
        node for node in reachable
        if graph.nodes[node].get("node_type") in {"user", "service_account"}
    )

    assets = sorted(
        node for node in reachable
        if graph.nodes[node].get("node_type") == "asset"
    )

    critical = [
        node for node in assets
        if str(graph.nodes[node].get("sensitivity", "")).lower() == "critical"
    ]
    high = [
        node for node in assets
        if str(graph.nodes[node].get("sensitivity", "")).lower() == "high"
    ]
    medium = [
        node for node in assets
        if str(graph.nodes[node].get("sensitivity", "")).lower() == "medium"
    ]
    low = [
        node for node in assets
        if str(graph.nodes[node].get("sensitivity", "")).lower() == "low"
    ]

    return {
        "identity_id": identity_id,
        "reachable_nodes": len(reachable),
        "roles": roles,
        "identities": identities,
        "assets": assets,
        "critical_assets": critical,
        "high_assets": high,
        "medium_assets": medium,
        "low_assets": low,
        "sensitive_assets": sorted(critical + high),
    }


def get_attack_path_intelligence(
    graph: nx.DiGraph,
    identity_id: str,
    include_all_assets: bool = False,
) -> dict[str, Any]:
    """Compute path count, shortest path lengths and repeated path choke points."""
    paths = get_attack_paths_to_assets(
        graph,
        identity_id,
        max_paths_per_asset=250,
        include_all_assets=include_all_assets,
    )

    node_frequency: dict[str, int] = {}
    edge_frequency: dict[tuple[str, str], int] = {}
    shortest: dict[str, int] = {}

    for item in paths:
        asset_id = item["asset_id"]
        shortest[asset_id] = min(
            shortest.get(asset_id, 10**9),
            len(item["path"]) - 1,
        )

        for node in item["path"][1:-1]:
            node_frequency[node] = node_frequency.get(node, 0) + 1

        for edge in zip(item["path"], item["path"][1:]):
            edge_frequency[edge] = edge_frequency.get(edge, 0) + 1

    choke_points = sorted(
        (
            {
                "node_id": node,
                "name": graph.nodes[node].get("name", node),
                "path_frequency": count,
            }
            for node, count in node_frequency.items()
        ),
        key=lambda item: (-item["path_frequency"], item["name"]),
    )[:8]

    return {
        "paths": paths,
        "path_count": len(paths),
        "shortest_hops_by_asset": shortest,
        "choke_points": choke_points,
        "unique_edges_in_paths": len(edge_frequency),
    }
