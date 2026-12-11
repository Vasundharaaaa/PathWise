"""Risk-weighted least-privilege remediation using a bounded path-cut search.

The optimiser repeatedly finds a remaining path to a high/critical asset and
branches on removable edges along that path. It minimises total disruption cost,
then number of changes. Protected workflows are hard constraints.
"""
from __future__ import annotations

import networkx as nx

HIGH_RISK_LEVELS = {"critical", "high"}
REMOVABLE_PERMISSIONS = {"can_access", "can_escalate", "admin_access", "assume_role", "impersonate"}
DEFAULT_PERMISSION_COSTS = {
    "can_access": 3.0,
    "can_escalate": 8.0,
    "admin_access": 10.0,
    "assume_role": 9.0,
    "impersonate": 10.0,
}


def get_sensitive_assets(graph):
    return sorted(node for node, attrs in graph.nodes(data=True)
                  if attrs.get("node_type") == "asset"
                  and str(attrs.get("sensitivity", "")).lower() in HIGH_RISK_LEVELS)


def get_removable_edges(graph):
    return [(u, v) for u, v, attrs in graph.edges(data=True)
            if attrs.get("permission") in REMOVABLE_PERMISSIONS]


def edge_disruption_cost(graph, edge, permission_costs=None):
    """Read explicit per-edge cost, falling back to documented permission costs."""
    permission_costs = permission_costs or DEFAULT_PERMISSION_COSTS
    attrs = graph.edges[edge]
    explicit = attrs.get("remediation_cost")
    if explicit is not None:
        try:
            value = float(explicit)
            if value >= 0:
                return value
        except (TypeError, ValueError):
            pass
    return float(permission_costs.get(attrs.get("permission"), 5.0))


def workflow_is_preserved(graph, source, target):
    if source not in graph or target not in graph:
        return False
    if source == target:
        return True
    return nx.has_path(graph, source, target)


def validate_remediation(original_graph, candidate_graph, compromised_identity,
                         protected_workflows=None, sensitive_assets=None):
    """Independently verify containment and workflow preservation on candidate graph."""
    protected_workflows = protected_workflows or []
    sensitive_assets = sensitive_assets if sensitive_assets is not None else get_sensitive_assets(original_graph)
    if compromised_identity not in candidate_graph:
        return {"valid": False, "containment_pass": False, "workflow_pass": False,
                "blocked_assets": [], "remaining_assets": list(sensitive_assets),
                "workflow_checks": [], "errors": ["Compromised identity is absent from candidate graph"]}
    original_reachable = set(nx.descendants(original_graph, compromised_identity))
    originally_exposed = set(sensitive_assets).intersection(original_reachable)
    reachable = set(nx.descendants(candidate_graph, compromised_identity))
    remaining = sorted(asset for asset in sensitive_assets if asset in reachable)
    checks = [{"source": s, "target": t,
               "preserved": workflow_is_preserved(candidate_graph, s, t)}
              for s, t in protected_workflows]
    workflow_pass = all(item["preserved"] for item in checks)
    containment_pass = not remaining
    errors = []
    if not containment_pass: errors.append("One or more high/critical assets remain reachable")
    if not workflow_pass: errors.append("One or more protected workflows were disrupted")
    return {"valid": containment_pass and workflow_pass,
            "containment_pass": containment_pass, "workflow_pass": workflow_pass,
            "blocked_assets": sorted(originally_exposed - set(remaining)),
            "remaining_assets": remaining, "workflow_checks": checks, "errors": errors}


def optimize_remediation(graph, compromised_identity, protected_workflows=None,
                         max_changes=8, permission_costs=None, max_search_states=50000):
    """Find a minimum-disruption set of edge removals subject to hard constraints.

    Search is exact within the configured state/change bounds. If the bound is
    reached, the result is marked inconclusive rather than claiming optimality.
    """
    protected_workflows = list(protected_workflows or [])
    if compromised_identity not in graph:
        return {"status": "error", "message": "Unknown compromised identity"}
    for workflow in protected_workflows:
        if len(workflow) != 2 or workflow[0] not in graph or workflow[1] not in graph:
            return {"status": "error", "message": f"Invalid protected workflow: {workflow}"}
    if max_changes < 0 or max_search_states < 1:
        return {"status": "error", "message": "Search limits must be positive"}

    sensitive = get_sensitive_assets(graph)
    initial_validation = validate_remediation(graph, graph, compromised_identity, protected_workflows, sensitive)
    if initial_validation["valid"]:
        return {"status": "success", "changes_required": 0, "removed_edges": [],
                "objective_cost": 0.0, "algorithm": "bounded minimum-disruption path-cut search",
                "search_states": 1, "optimal_within_bounds": True,
                "validation": initial_validation, "protected_workflows_preserved": True}

    removable = set(get_removable_edges(graph))
    costs = {edge: edge_disruption_cost(graph, edge, permission_costs) for edge in removable}
    best = None
    states = 0
    visited = set()
    bound_hit = False

    def remaining_path(candidate):
        candidates = []
        for asset in sensitive:
            try:
                path = nx.shortest_path(candidate, compromised_identity, asset)
                candidates.append((len(path), asset, path))
            except (nx.NetworkXNoPath, nx.NodeNotFound):
                continue
        return min(candidates, default=None, key=lambda item: (item[0], item[1]))

    def search(selected, current_cost):
        nonlocal best, states, bound_hit
        if states >= max_search_states:
            bound_hit = True
            return
        states += 1
        if best is not None and current_cost > best[0][0] + 1e-9:
            return
        if len(selected) > max_changes:
            return
        key = frozenset(selected)
        if key in visited:
            return
        visited.add(key)

        candidate = graph.copy()
        candidate.remove_edges_from(selected)
        # Removing more edges cannot restore a workflow, so this prune is safe.
        if any(not workflow_is_preserved(candidate, s, t) for s, t in protected_workflows):
            return

        path_result = remaining_path(candidate)
        if path_result is None:
            validation = validate_remediation(graph, candidate, compromised_identity,
                                               protected_workflows, sensitive)
            if validation["valid"]:
                ordered = tuple(sorted(selected))
                objective = (round(current_cost, 8), len(selected), ordered)
                if best is None or objective < best[0]:
                    best = (objective, ordered, validation)
            return

        if len(selected) >= max_changes:
            return
        path = path_result[2]
        branch_edges = [edge for edge in zip(path, path[1:]) if edge in removable and edge not in selected]
        if not branch_edges:
            return
        branch_edges.sort(key=lambda edge: (costs[edge], edge[0], edge[1]))
        for edge in branch_edges:
            next_cost = current_cost + costs[edge]
            if best is not None and next_cost > best[0][0] + 1e-9:
                continue
            search(selected + (edge,), next_cost)

    search(tuple(), 0.0)
    if best is None:
        status = "inconclusive" if bound_hit else "no_solution"
        message = ("Search-state limit reached; increase the bound before relying on a result" if bound_hit
                   else "No valid remediation found within the configured change limit")
        return {"status": status, "message": message, "search_states": states,
                "optimal_within_bounds": False, "algorithm": "bounded minimum-disruption path-cut search"}

    _, edges, validation = best
    details = []
    for edge in edges:
        attrs = graph.edges[edge]
        details.append({"source": edge[0], "target": edge[1],
                        "source_name": graph.nodes[edge[0]].get("name", edge[0]),
                        "target_name": graph.nodes[edge[1]].get("name", edge[1]),
                        "permission": attrs.get("permission", "unknown"),
                        "disruption_cost": costs[edge],
                        "rationale": attrs.get("rationale", "Remove unnecessary access relationship")})
    return {"status": "success", "changes_required": len(edges), "removed_edges": list(edges),
            "change_details": details, "objective_cost": best[0][0],
            "algorithm": "bounded minimum-disruption path-cut search", "search_states": states,
            "optimal_within_bounds": not bound_hit, "validation": validation,
            "protected_workflows_preserved": validation["workflow_pass"]}
