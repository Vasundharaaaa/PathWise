import json
from pathlib import Path
import pytest
from src.graph_engine import (build_graph, get_reachable_assets, find_attack_paths,
                              get_attack_paths_to_assets, get_identity_blast_radius,
                              validate_dataset)
from src.risk_engine import calculate_risk_score, classify_risk, calculate_risk_profile


def dataset():
    return json.loads(Path("data/enterprise.json").read_text(encoding="utf-8"))


def test_dataset_is_valid_and_graph_builds():
    data = dataset()
    validate_dataset(data)
    graph = build_graph(data)
    assert graph.number_of_nodes() == len(data["identities"])+len(data["roles"])+len(data["assets"])
    assert graph.number_of_edges() == len(data["relationships"])


def test_dangling_relationship_is_rejected():
    data = dataset()
    data["relationships"].append({"source":"U001", "target":"MISSING", "permission":"can_access"})
    with pytest.raises(ValueError): build_graph(data)


def test_alice_reaches_expected_sensitive_assets():
    graph = build_graph(dataset())
    reachable = get_reachable_assets(graph, "U001")
    assert {"DB001", "SRV001", "CLD001"}.issubset(set(reachable))


def test_attack_path_discovery_and_permissions():
    graph = build_graph(dataset())
    paths = get_attack_paths_to_assets(graph, "U001")
    assert paths
    assert any("can_escalate" in item["permissions"] for item in paths)
    assert find_attack_paths(graph, "U001", "DB001")


def test_blast_radius_and_risk_profile_are_bounded():
    graph = build_graph(dataset())
    blast = get_identity_blast_radius(graph, "U001")
    profile = calculate_risk_profile(graph, "U001")
    assert blast["critical_assets"]
    assert 0 <= profile["score"] <= 100
    assert "not a probability" in profile["disclaimer"]


def test_legacy_score_remains_explainable():
    graph = build_graph(dataset())
    score = calculate_risk_score(graph, get_reachable_assets(graph, "U001"))
    assert score >= 27
    assert classify_risk(score) in {"High", "Critical"}
