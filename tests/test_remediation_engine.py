import networkx as nx
from src.graph_engine import build_graph, get_reachable_assets, load_dataset
from src.remediation_engine import optimize_remediation, validate_remediation


def test_alice_can_be_contained_while_preserving_business_workflows():
    data = load_dataset()
    graph = build_graph(data)
    workflows = [(w["source"], w["target"]) for w in data["protected_workflows"]]
    result = optimize_remediation(graph, "U001", workflows)
    assert result["status"] == "success"
    candidate = graph.copy()
    candidate.remove_edges_from(result["removed_edges"])
    validation = validate_remediation(graph, candidate, "U001", workflows)
    assert validation["valid"]
    assert not get_reachable_assets(candidate, "U001")
    assert set(validation["blocked_assets"]) == {"DB001", "SRV001", "CLD001"}
    assert result["objective_cost"] >= 0
    assert result["changes_required"] == len(result["removed_edges"])


def test_optimizer_uses_cost_not_only_number_of_edges():
    graph = nx.DiGraph()
    graph.add_node("U", node_type="user")
    graph.add_node("X", node_type="role")
    graph.add_node("A", node_type="asset", sensitivity="critical")
    graph.add_node("B", node_type="asset", sensitivity="critical")
    graph.add_node("V", node_type="user")
    graph.add_edge("U", "X", permission="can_access", remediation_cost=9)
    graph.add_edge("X", "A", permission="can_access", remediation_cost=1)
    graph.add_edge("X", "B", permission="can_access", remediation_cost=1)
    graph.add_edge("V", "A", permission="member")
    result = optimize_remediation(graph, "U", [("V", "A")])
    assert result["status"] == "success"
    assert result["objective_cost"] == 2
    assert set(result["removed_edges"]) == {("X", "A"), ("X", "B")}


def test_already_safe_identity_requires_no_changes():
    graph = nx.DiGraph()
    graph.add_node("U", node_type="user")
    graph.add_node("A", node_type="asset", sensitivity="critical")
    result = optimize_remediation(graph, "U")
    assert result["status"] == "success"
    assert result["changes_required"] == 0


def test_unknown_identity_returns_error():
    graph = nx.DiGraph()
    result = optimize_remediation(graph, "UNKNOWN")
    assert result["status"] == "error"


def test_invalid_protected_workflow_returns_error():
    graph = nx.DiGraph()
    graph.add_node("U", node_type="user")
    result = optimize_remediation(graph, "U", [("U", "MISSING")])
    assert result["status"] == "error"


def test_search_limit_does_not_claim_optimality_when_exhausted():
    graph = nx.DiGraph()
    graph.add_node("U", node_type="user")
    graph.add_node("A", node_type="asset", sensitivity="critical")
    graph.add_edge("U", "A", permission="can_access", remediation_cost=1)
    result = optimize_remediation(graph, "U", max_search_states=1)
    # A valid one-edge result may be found at the state limit; if not, it must be inconclusive.
    if result["status"] == "success":
        assert result["optimal_within_bounds"] is False
    else:
        assert result["status"] == "inconclusive"
