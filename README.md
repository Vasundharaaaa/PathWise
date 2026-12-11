<div align="center">

<img src="static/logo.svg" alt="PathWise logo" width="96" />

# PathWise

### Identity Security Intelligence Platform

**See the paths. Understand the exposure. Reduce the risk.**

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-%E2%89%A51.40-FF4B4B?logo=streamlit&logoColor=white)
![NetworkX](https://img.shields.io/badge/NetworkX-%E2%89%A53.2-4C72B0)
![Plotly](https://img.shields.io/badge/Plotly-%E2%89%A55.20-3F4F75?logo=plotly&logoColor=white)
![ReportLab](https://img.shields.io/badge/ReportLab-%E2%89%A54.0-C0392B)
![pytest](https://img.shields.io/badge/pytest-12%20tests-0A9EDC?logo=pytest&logoColor=white)
![Data](https://img.shields.io/badge/data-synthetic%20only-8C7BFF)

[Architecture](#architecture) · [Engineering](#engineering-deep-dive) · [Design decisions](#design-decisions-and-trade-offs) · [Dataset](#dataset-structure) · [Demo](#demonstration-walkthrough) · [Quick start](#quick-start) · [Limitations](#security-considerations-and-limitations)

</div>

**PathWise models an organisation's identities, roles, service accounts and assets as a directed graph, then answers two questions that a flat permission list cannot:** *what could this identity reach if it were compromised?* and *what is the cheapest set of permission removals that cuts that access without breaking work the business depends on?*

**The problem.** Access is granted indirectly. A user belongs to a role, the role can reach a service account, the service account holds another role, and that role can escalate to an administrator. No single grant looks dangerous, but the chain is. Cleaning it up is hard because removing the wrong grant stops payroll review or backup restores.

**The engineering idea.** Remediation is treated as a constrained optimisation, not a report. PathWise searches for the permission cuts that contain a selected identity at minimum disruption cost, treats protected business workflows as hard constraints, re-validates the result on a simulated graph, and reports `inconclusive` instead of success when its search budget runs out.

- **Identity graph** with typed nodes (user, service account, role, asset) and permission-annotated edges, built with NetworkX.
- **Attack-path discovery:** reachability, bounded path enumeration, blast radius and choke points.
- **Explainable 0–100 risk heuristic** with four capped, inspectable components.
- **Risk-optimised remediation:** bounded path-cut search with protected-workflow constraints and validation.
- **Reporting and governance:** PDF / JSON / CSV exports with a dataset SHA-256 fingerprint, and a local audit activity log.

> **Scope.** PathWise is a cybersecurity engineering demonstration running on a bundled **synthetic** dataset. It is not a production IAM product, it connects to no real identity provider, and it never changes real permissions. Remediation output is a simulated recommendation on an in-memory graph.

![PathWise attack path graph: Alice Morgan's modelled routes to high and critical assets, with her 74/100 risk profile](assets/screenshots/attack-path-graph.png)

*Attack path analysis for a synthetic identity (Alice Morgan, `U001`). Highlighted edges are her modelled routes to the Customer Database, Cloud Console and Backup Server. The side panel shows her heuristic risk profile (74/100, High) and reachable high/critical assets.*

---

## At a Glance

| | |
|---|---|
| **Question it answers** | "If this identity were compromised, what could it reach, and what is the cheapest safe way to cut that access?" |
| **Core data structure** | `networkx.DiGraph`: 30 nodes and 26 edges in the bundled dataset |
| **Risk model** | Explainable 0–100 heuristic from four capped components. Not a probability, not machine learning |
| **Remediation** | Bounded, cost-pruned path-cut search with hard workflow constraints and post-hoc validation |
| **Outputs** | Interactive graph views, PDF / JSON / CSV reports, local audit log |
| **Demo dataset** | Northstar Synthetic Enterprise: 13 identities · 8 roles · 9 assets · 26 relationships · 3 protected workflows |
| **Automated tests** | 12 `pytest` tests across the graph, risk and remediation engines |
| **Headline result** | For Alice Morgan with all 3 workflows protected: one change (`Developer → Backup Service`, cost 3.0) takes her heuristic score from 74 to 2 |

---

## Architecture

![PathWise System Architecture](assets/diagrams/architecture.png)

*How to read it: follow the layer numbers rather than the connectors. The presentation layer (1) fills the lower part, the data layer (2) is at the bottom, the analysis engines (3) are at the top centre and the outputs (4) in the middle. Layer 5, along the top right, holds supporting files, with dotted lines into the app.*

| Layer | Responsibility | Key files |
|---|---|---|
| **1. Presentation** | Streamlit entry point, page registration, demo sign-in, theme, and nine views that share one active dataset and graph | `app.py`, `auth.py`, `views/`, `src/styles.py`, `src/ui.py` |
| **2. Data ingestion and storage** | Loads the bundled dataset or a session upload, validates it, and holds local runtime records under `data/runtime/` | `data/enterprise.json`, `views/common.py`, `views/environment.py` |
| **3. Core security analysis** | Builds the NetworkX graph, then runs attack-path analysis, risk scoring and remediation optimisation with workflow validation | `src/graph_engine.py`, `src/risk_engine.py`, `src/remediation_engine.py` |
| **4. Visualisation and output** | Plotly graphs and charts, PDF / JSON / CSV reports, audit logging | `src/visualization.py`, `views/reports.py`, `src/audit_log.py` |
| **5. Supporting resources** | Tests, fonts, logo, Streamlit theme, dependency ranges | `tests/`, `static/`, `.streamlit/config.toml`, `requirements.txt` |

The graph, risk and remediation engines do not import Streamlit, so the algorithms are unit-testable without a UI. `views/common.py` is the seam between layers: every page calls `get_context()` to obtain the same active dataset and a graph built from it, so an uploaded environment flows through every page consistently.

### Data flow

![PathWise Data Flow](assets/diagrams/data-flow.png)

*How to read it: stages are numbered 1 to 6. Stages 1 and 2 (input, validation) sit at the bottom, and the long line up the left edge carries validated data to stage 3 at the top. From there the flow runs downward through analysis (4), remediation (5) and results (6) to the user.*

1. **Ingest.** A dataset enters from `data/enterprise.json` or from an upload in *Environment & settings*: a full JSON dataset, or a CSV identity inventory. A CSV produces identities only; PathWise does not invent roles, assets or relationships from it.
2. **Validate.** `validate_dataset()` rejects malformed input before anything is analysed: required collections must be lists; every node needs a non-empty `id` and `name`; IDs must be unique across identities, roles and assets; every relationship must reference known nodes and carry a `permission`; protected workflows must reference known nodes and have unique IDs. An invalid upload is never activated.
3. **Normalise.** Optional fields get defaults (owner falls back to `Unassigned`, a missing edge rationale to a generic note, asset sensitivity is lower-cased).
4. **Build the graph.** `build_graph()` creates the `DiGraph` of identity, role and asset nodes with permission edges.
5. **Analyse.** Reachability, path discovery, risk assessment and (on demand) remediation search all read the same graph.
6. **Present.** Results render as metrics, tables and Plotly graphs, and can be exported. Page views, dataset imports and report exports are written to the local audit log.

---

## Engineering Deep Dive

### Identity relationship graph

PathWise uses one `networkx.DiGraph`. Direction matters: an edge `A → B` means "A grants reach to B".

| Node type | Source | Attributes |
|---|---|---|
| `user`, `service_account` | `identities[]` | `name`, `node_type`, `owner` |
| `role` | `roles[]` | `name`, `node_type` |
| `asset` | `assets[]` | `name`, `node_type`, `sensitivity` (critical / high / medium / low), `owner`, `description` |

Each relationship becomes an edge with `permission` (for example `member`, `can_access`, `can_escalate`, `admin_access`), an optional `remediation_cost` and a human-readable `rationale`. Service accounts are ordinary nodes, which is what lets the graph express chains such as *user → role → service account → role → administrator*. The graph deliberately treats every permission type as traversable: it is a conservative exposure model, not a simulation of each platform's real semantics.

### Attack-path discovery and reachability

Two complementary computations run on the graph:

- **Reachability.** `nx.descendants()` returns everything reachable from an identity. Filtering by `node_type` gives reachable assets, roles and identities, and the blast-radius summary (reachable node count, assets split by sensitivity).
- **Path evidence.** `nx.all_simple_paths()` enumerates explicit routes. Enumeration is bounded by a hop cutoff (10) and a per-asset cap (100 by default, 250 for the intelligence summary), so a dense graph cannot cause unbounded work. By default only paths to **high and critical** assets are produced, sorted by sensitivity and then length. These caps truncate silently.

On top of the paths, `get_attack_path_intelligence()` records the shortest hop count per asset and how often each intermediate node and edge appears across paths. Nodes that recur on many paths are surfaced as **choke points**, which are good review candidates because one change there affects several routes. **Privilege transitions** are reachable edges whose permission is `can_escalate`, `admin_access`, `assume_role` or `impersonate`.

![Attack path evidence for Alice Morgan: permission sequences, choke points and blast-radius inventory](assets/screenshots/attack-path-evidence.png)

*Path evidence for the synthetic identity Alice Morgan: each path is shown with its permission sequence and length (Path 1 is five relationships long). Choke points are ranked by how many paths they appear on (Backup Operator, Backup Service and Developer each appear on all three), and the blast-radius inventory lists everything she can reach.*

> Reachability means "the modelled permissions allow this chain". It is exposure analysis, not evidence that anyone exploited anything.

### Risk scoring

`assess_identity()` returns a 0–100 score built from four capped components:

| Component | Range | Calculation (as implemented) |
|---|---|---|
| Asset sensitivity | 0–40 | Sum of reachable-asset weights (critical 10, high 7, medium 4, low 1) × 1.5, capped at 40 |
| Privilege escalation | 0–25 | Reachable escalation/admin edges × 8, capped at 25 |
| Blast radius | 0–20 | Reachable nodes × 1.5, capped at 20 |
| Path volume | 0–15 | Discovered paths to high/critical assets × 2, capped at 15 |

The total is rounded and clamped to 100. Levels: **Critical ≥ 75**, **High ≥ 50**, **Medium ≥ 25**, otherwise **Low**. The response also carries plain-language indicators (for example "Reachability to 2 critical asset(s)") and the disclaimer that this is not a probability of compromise.

<details>
<summary><strong>Worked example: Alice Morgan (U001) = 74 / High</strong></summary>

| Component | Inputs | Points |
|---|---|---|
| Asset sensitivity | Customer Database (10) + Cloud Console (10) + Backup Server (7) = 27 exposure points × 1.5 = 40.5, capped | **40** |
| Privilege escalation | 2 reachable edges (`can_escalate` Backup Operator → Administrator; `admin_access` Administrator → Cloud Admin) × 8 | **16** |
| Blast radius | 8 reachable nodes (3 roles, 2 identities, 3 assets) × 1.5 | **12** |
| Path volume | 3 paths to high/critical assets × 2 | **6** |
| **Total** | | **74 → High** |

After the recommended cut, the same function returns 2/100 (Low): only the Developer role remains reachable, contributing 1.5 blast-radius points.

</details>

![Risk assessment: identity risk ranking for all 13 synthetic identities](assets/screenshots/risk-assessment.png)

*Identity risk ranking on the 0–100 heuristic: 7 identities are High, 1 Medium, 5 Low and none Critical. Below the ranking, the page breaks a selected identity's score into its four components and per-asset exposure contributions.*

**What the score is not.** It is a transparent prioritisation heuristic for comparing identities inside one graph. It is not a probability of compromise and not a machine-learning prediction. The weights and caps are illustrative design choices that have not been calibrated against real incident data. Attributes such as MFA status and account status are displayed in the identity view but are **not** inputs to the score. A separate, simpler *asset exposure points* figure (the sum of reachable-asset weights; 27 for Alice) is shown with its own classification thresholds (Critical ≥ 20, High ≥ 10, Medium ≥ 5), so on some pages the same identity can read "Critical exposure" on that scale and "High" on the 0–100 scale. They are different instruments.

### Constrained remediation optimisation

![PathWise Remediation Workflow](assets/diagrams/remediation-workflow.png)

*How to read it: the left column is the search loop (find a remaining path, pick removable edges, apply a candidate), the top-right box is the workflow constraint check, and the right column is finalisation (cost, change count, validation). Two details differ slightly from the code: the box labelled "Branch-and-Bound Search" is a cost-pruned search rather than conventional branch-and-bound (see below), and the final "Inconclusive" box stands for both the `inconclusive` and `no_solution` statuses.*

**Goal.** For a selected, potentially compromised identity, find a set of permission edges to remove so that no high or critical asset remains reachable, while every protected workflow stays reachable, at minimum total disruption cost.

**Formulation**

- **Targets:** all assets with `high` or `critical` sensitivity.
- **Decision variables:** which removable edges to delete. Only `can_access`, `can_escalate`, `admin_access`, `assume_role` and `impersonate` edges are removable. `member` edges are never cut.
- **Hard constraints:** each protected workflow `(source, target)` must remain reachable in the candidate graph, and the identity must reach no high/critical asset.
- **Objective (lexicographic):** minimise total disruption cost, then number of changes, then a deterministic sort of the edge set as tie-break.
- **Costs:** each edge uses its dataset `remediation_cost` when present and valid, otherwise a default by permission (`can_access` 3, `can_escalate` 8, `admin_access` 10, `assume_role` 9, `impersonate` 10). These are illustrative policy weights, not measured business impact.

**The search, in pseudocode** (condensed from `src/remediation_engine.py`)

```text
search(selected_edges, cost):
    if states_used >= max_search_states: bound_hit = true; return
    states_used += 1
    if best exists and cost > best.cost: return              # cost pruning
    if len(selected_edges) > max_changes: return
    if selected_edges already visited: return                # duplicate-state pruning
    G' = G with selected_edges removed
    if any protected workflow is unreachable in G': return   # constraint pruning (monotonic)
    path = shortest path from identity to any high/critical asset in G'
    if no path:
        if validate_remediation(G, G') passes:
            keep as best by (cost, number of edges, sorted edges)
        return
    if len(selected_edges) == max_changes: return
    for edge in removable edges on path, cheapest first:
        if best exists and cost + edge.cost > best.cost: skip
        search(selected_edges + edge, cost + edge.cost)
```

**Why it is correct (and where the bounds are)**

- **Completeness.** Any valid solution must break every path to a sensitive asset, so it must remove at least one removable edge from whichever remaining path the search picks. Branching over exactly those edges cannot skip an optimal solution.
- **Safe constraint pruning.** Removing more edges can never restore reachability, so a candidate that already breaks a workflow can be discarded together with all its extensions.
- **Safe cost pruning.** Edge costs are non-negative, so extending a candidate cannot lower its cost. Ties with the incumbent are still explored so the change-count objective can break them.
- **Bounded.** The search stops at `max_changes` (UI default 6, range 1–10) and at a state budget (UI default 10,000; the engine's own defaults are 8 and 50,000). The result reports `optimal_within_bounds`, which is true only if the state budget was not exhausted.

**Result statuses**

| Status | Meaning |
|---|---|
| `success` | A validated solution was found. `optimal_within_bounds` says whether the search finished inside its budget |
| `inconclusive` | The state budget ran out **before any valid solution was found**. Reported as inconclusive, never as success |
| `no_solution` | The search finished with no valid solution inside the change limit, for example when containment and a workflow cannot both hold |
| `error` | Invalid input, such as an unknown identity, an unknown workflow node or non-positive limits |

If the identity already has no sensitive reach, the result is a success with zero changes. On the bundled data: a budget of 1 state returns `inconclusive`; a budget of 2 returns a valid solution flagged as *not* proven optimal; the default budget finishes in 3 states with the optimality flag set.

![Optimisation result for Alice Morgan: one recommended change, all protected workflows passing](assets/screenshots/remediation_success.png)

*Optimisation result for Alice Morgan with all three workflows protected: one permission change (`Developer → Backup Service`, `can_access`, cost 3), exposure points 27 → 0, heuristic index 74 → 2, "Optimal within configured search bound: Yes" after 3 search states, and workflow validation passing. The banner states that no external system was modified.*

The cut works because all three of Alice's paths share the prefix *Alice → Developer → Backup Service → Backup Operator*, and `Developer → Backup Service` is the cheapest removable edge on that shared prefix. The validation then confirms that Bob → Backup Server, Carol → Payroll Database and David → Source Code Repository are still reachable.

**Explaining it in an interview (60-second version).** "For one identity I repeatedly take the shortest remaining path to a sensitive asset and branch on which removable edge on that path to cut, cheapest first. Every valid solution must cut at least one edge on any remaining path, so this branching can't miss an optimal answer. I prune a branch if it breaks a protected workflow, because deleting more edges can't repair that, or if its cost already exceeds the best solution found. The objective is lowest total disruption cost, then fewest changes. The search is bounded, so the output says whether optimality was proven within the bound, and if the budget runs out before any solution is found it says 'inconclusive' rather than pretending. Finally, a separate validation function recomputes reachability on the candidate graph."

**Why it is not described as conventional branch-and-bound.** Classic branch-and-bound prunes using a lower bound on the cost still to come. This implementation prunes only on cost-so-far versus the best known solution, with no estimate of remaining cost. It is best described as a bounded, cost-pruned exhaustive path-cut search. A min-cut value could serve as such a lower bound (see [Future development](#future-development)).

### Protected workflow preservation

A protected workflow is a `(source, target)` pair from the dataset's `protected_workflows` list, for example *Carol Diaz must retain access to the Payroll Database*. In the UI, the user chooses which workflows to protect. During search, a workflow counts as preserved if the target is still reachable from the source in the candidate graph (`nx.has_path`). At the end, `validate_remediation()` re-checks containment and every workflow on the final candidate graph and returns a per-workflow PASS/FAIL list, the assets that were blocked, and any that remain reachable.

Two honest boundaries: "preserved" means *graph reachability still exists*, not that the same route or the same permission level is available; and "independent" validation means a separate function that recomputes reachability with the same graph primitives, so it catches search bugs but is not a separate oracle.

### Threat intelligence and MITRE ATT&CK

![Threat intelligence page with the evidence-boundary notice and exposure scenarios](assets/screenshots/threat-intelligence.png)

*The evidence-boundary banner is part of the page: the environment contains identity relationships and asset metadata, not sign-in logs, endpoint telemetry or threat observations. Each scenario is a modelled path with its permission sequence, labelled "No compromise is asserted."*

The page lists the selected identity's exposure scenarios, its reachable privilege transitions, and three MITRE ATT&CK **investigation references**: T1078 Valid Accounts, T1098 Account Manipulation and T1548 Abuse Elevation Control Mechanism. For each, it states why it could be relevant and what evidence an investigator would need to collect. The references are a fixed list and are not automatically assigned to identities. PathWise does not claim detected attacker activity or confirmed technique attribution, and it does not ingest threat feeds or SIEM alerts.

### Reporting and audit logging

**Reports.** The Reports page builds an assessment from the active dataset and offers a PDF (ReportLab), a full JSON assessment and an identity-risk CSV. Each export carries a SHA-256 fingerprint of the canonical dataset JSON (for the bundled dataset it begins `0688a216…`, and is reproducible from `json.dumps(data, sort_keys=True, ensure_ascii=False)`), plus the methodology and limitations text. A generated example for the synthetic dataset is in [`docs/sample-security-report.pdf`](docs/sample-security-report.pdf): summary counts by risk level, the identity ranking, priority observations, sensitive attack-path evidence, and the methodology and limitations.

**Audit log.** `src/audit_log.py` appends events to `data/runtime/audit_log.json`: `page_view`, `environment_imported`, `report_generated` and `report_downloaded`. Each record has an event ID, UTC timestamp, actor (the signed-in username), action, resource and details. The log keeps the most recent 5,000 events, is written through a temporary file and rename, and is best-effort so a logging failure never breaks the UI. An administrator-only page can filter it and export JSON or CSV.

![Audit activity page listing page views and report generation events for the admin user](assets/screenshots/audit-activity.png)

*Administrator view of the local audit log: recorded events, unique actors and event types, with a filterable table of timestamp, actor, action, resource and details.*

> The audit log is a **local demonstration record**. It is not tamper-proof, not centrally collected and not a substitute for a SIEM.

Proposed remediation changes can also be saved to a local action tracker (`data/runtime/remediation_tracker.json`) with statuses *Proposed*, *Accepted*, *Completed externally* and *Deferred*. Changing a status never changes a real permission.

<details>
<summary><strong>More views: overview, identity directory, remediation setup, reports</strong></summary>

![Overview dashboard: environment counts, exposure ranking and sensitive-asset reach](assets/screenshots/overview.png)

*Overview: environment inventory (13 identities, 8 roles, 9 assets, 26 relationships), an exposure ranking of every identity "if it were compromised", and how many identities can reach each sensitive asset.*

![Identity management: searchable directory with account posture and risk](assets/screenshots/identity-management.png)

*Identity management: searchable, filterable directory of human and service identities with account status, MFA flag, reachable assets, risk score and level. Attributes are synthetic.*

![Remediation workbench before optimisation: identity, protected workflows and search bounds](assets/screenshots/remediation.png)

*Remediation setup before running the optimiser: the identity to contain, the three selected protected workflows, current exposure metrics, and the two search bounds (maximum permission changes and search budget).*

![Reports and analytics: export controls and dataset fingerprint](assets/screenshots/reports.png)

*Reports: PDF regeneration, PDF / JSON / CSV downloads, and the SHA-256 fingerprint of the active dataset. Exports are generated from the active in-session dataset.*

</details>

---

## Design Decisions and Trade-offs

Each row gives the technical reason for a choice and what it costs. Read these as the reasoning the code supports; they are the points an interviewer is most likely to probe.

| Decision | Why | Trade-off |
|---|---|---|
| **Directed graph rather than permission tables** | Indirect access (identity → role → service → role → asset) becomes a reachability query instead of a manual join | `DiGraph` keeps one edge per ordered node pair, so two permissions between the same nodes collapse into one. A `MultiDiGraph` would preserve them |
| **All permission types are traversable** | Conservative: it over-approximates exposure rather than missing a chain | No conditions, expiry or group-nesting semantics, so it can report access that real policy would block |
| **Reachability plus path enumeration** | `descendants` is cheap and complete; `all_simple_paths` gives human-readable evidence and path counts for scoring | Path enumeration is exponential in the worst case, so it is capped (10 hops; 100 or 250 paths per asset) and truncates silently |
| **Capped heuristic score** | Every point traces to a named component and a documented cap, so it can be challenged and audited | Uncalibrated. The sensitivity component saturates at 40, which Alice, Bob, David and the Backup Service all reach, so top-end identities are separated only by the other components. In the demo data the highest score is 74, so the Critical band (≥ 75) is never exercised |
| **Cost first, then number of changes** | A cheap two-edge cut should beat an expensive one-edge cut. A unit test covers this; so does Bob (below) | Costs are illustrative policy weights, so the "optimal" answer is only as good as those weights |
| **Workflows are hard constraints, not penalties** | Breaking payroll review should be impossible, not merely expensive | If no cut satisfies everything, the answer is `no_solution` rather than a compromise |
| **Branch on edges of one remaining path** | Gives a completeness argument (every solution must hit that path) without enumerating all edge subsets | Still exponential in the worst case; mitigated by pruning and bounds |
| **Cost-pruned search with bounds** | Simple enough to explain, test and verify, and exact within its bounds | No lower bound, so it prunes less than true branch-and-bound. Large graphs would need an ILP or min-cut-based method |
| **`inconclusive` as a first-class result** | A budget that ends the search early must not look like an answer | The user has to widen the bound and re-run |
| **Only `can_access`, `can_escalate`, `admin_access`, `assume_role`, `impersonate` are removable** | Limits proposals to relationship grants | `member` edges are never proposed for removal, so the tool cannot suggest "remove this user from the role". It cuts role-level grants, which affect every member of that role, and that collateral impact is not priced |
| **Validation as a separate function** | Cross-checks the search result and is what the UI re-runs before showing success | Uses the same reachability primitives, so it is a consistency check, not an independent oracle |
| **Simulate only** | The tool recommends; humans change permissions | No closed loop, and the tracker records status only |
| **Local JSON audit log** | Zero infrastructure for a demo | Editable, bounded, best-effort, no locking. Not tamper-proof |
| **ATT&CK as references** | The dataset has relationships, not telemetry | No technique mapping, by design |
| **Graph rebuilt per page render** | Keeps every page consistent with the active dataset | Fine at 30 nodes. Not benchmarked beyond that |

### Why this is not simply a minimum-cut problem

Without workflow constraints, containing one identity *is* a minimum-cut problem: add a super-sink fed by every high/critical asset, give removable edges capacity equal to their disruption cost, give non-removable edges infinite capacity, and run max-flow. That is polynomial time and, on the bundled dataset, it returns the same answer as PathWise for Alice: the single edge `Developer → Backup Service` at cost 3.0.

PathWise searches instead because of the protected workflows. "Alice's access must be cut, but Carol must still reach the payroll database" is a **connectivity-preservation** requirement on the *remaining* graph. It is not a capacity, so a cut formulation cannot express it. Constraints of this kind generally make a cut problem harder than plain min-cut, which is why exact approaches tend to use integer programming or search; this README does not claim a hardness proof for this exact formulation.

A concrete example, run against the engine on the bundled graph (a what-if, not a UI scenario): add the requirement that Alice must keep reaching the Backup Service. The plain min-cut still returns `Developer → Backup Service`, which silently breaks that requirement. PathWise's search returns `no_solution` after 3 states, because any graph in which Alice still reaches the Backup Service also lets her reach the Backup Server through it. The same kind of infeasibility appears in the UI: select Bob Chen with all workflows protected and the optimiser reports no valid remediation, since his own *Backup restore operations* workflow requires access to a high-sensitivity asset he must be contained from. Deselect that workflow and it proposes three cuts costing 9.0 in total (`Backup Operator → Backup Server`, `Administrator → Customer Database`, `Cloud Admin → Cloud Console`), preferring them to a two-cut alternative costing 11.

The trade-off is honest: where there are no constraints, min-cut is the better algorithm. The search is used here because it supports constraints, explains each step, and reports infeasibility. Using a min-cut value as a lower bound is the natural next step.

---

## Dataset Structure

The bundled dataset is `data/enterprise.json` (environment name *Northstar Synthetic Enterprise*, classification *Synthetic demonstration dataset*, version 2.2).

| Collection | Count | Notes |
|---|---|---|
| `identities` | 13 | 9 users, 4 service accounts |
| `roles` | 8 | Developer, Backup Operator, Administrator, Finance Analyst, DevOps Engineer, Helpdesk Operator, Data Engineer, Cloud Read Only |
| `assets` | 9 | 4 critical, 3 high, 1 medium, 1 low |
| `relationships` | 26 | 13 `can_access`, 9 `member`, 3 `can_escalate`, 1 `admin_access`. 17 carry an explicit `remediation_cost` |
| `protected_workflows` | 3 | Backup restore operations (`U002 → SRV001`), Finance payroll review (`U003 → PAY001`), DevOps source maintenance (`U004 → SRC001`) |

<details>
<summary><strong>Record formats with real examples from the dataset</strong></summary>

```json
{ "id": "U001", "name": "Alice Morgan", "type": "user", "owner": "Engineering",
  "department": "Engineering", "job_title": "Senior Software Engineer",
  "status": "Active", "mfa_enabled": true, "last_login": "2026-12-10",
  "data_source": "Synthetic demonstration attribute" }
```
```json
{ "id": "R001", "name": "Developer" }
```
```json
{ "id": "DB001", "name": "Customer Database", "sensitivity": "critical",
  "owner": "Data Platform", "description": "Customer records and account data" }
```
```json
{ "source": "R002", "target": "R003", "permission": "can_escalate",
  "remediation_cost": 8,
  "rationale": "Backup operator role can escalate to administrator" }
```
```json
{ "id": "WF002", "name": "Finance payroll review", "source": "U003", "target": "PAY001",
  "owner": "Finance", "description": "Finance analyst must retain payroll database access" }
```

**Required for import:** `identities`, `roles`, `assets` and `relationships` as lists; each node needs a unique `id` and a non-empty `name`; each relationship needs `source`, `target` (known node IDs) and `permission`. `environment` and `protected_workflows` are optional. `sensitivity`, `remediation_cost`, `rationale`, `owner` and the identity attributes (`status`, `mfa_enabled`, `last_login`, and so on) are optional, but only `sensitivity`, `permission`, `remediation_cost` and the workflow pairs affect the analysis.

**CSV import** accepts an identity inventory with required columns `id`, `name` and `type`, and optional `owner`, `department`, `job_title`, `status`, `mfa_enabled` and `last_login`. It contains no relationships, so it supports the directory view but not path analysis.

</details>

Dataset attributes such as `mfa_enabled` and `status` are shown in the identity directory but do not feed the risk score.

---

## Demonstration Walkthrough

All values below were checked against the bundled dataset.

1. **Start and sign in** (see [Quick start](#quick-start)) as `admin` / `admin123`. After the "Access granted" screen, click **Enter secure workspace**.
2. **Overview.** Confirm 13 identities, 8 roles, 9 assets and 26 relationships. The highest heuristic score is 74 (Alice Morgan).
3. **Attack path analysis.** Select **Alice Morgan (U001)**. Expect 3 reachable assets, 3 sensitive attack paths and 74/100 High. Open *Path 1* to see `Alice Morgan → Developer → Backup Service → Backup Operator → Administrator → Customer Database`. The choke-point table ranks Backup Operator, Backup Service and Developer first (3 paths each).
4. **Risk assessment.** Select Alice and read the component breakdown: 40 + 16 + 12 + 6 = 74.
5. **Remediation workbench.** Select Alice, keep all three protected workflows, and leave the defaults (6 changes, 10,000 states). Click **Optimise remediation**. Expect one change (`Developer → Backup Service`, cost 3.0), 3 search states, exposure points 27 → 0, risk index 74 → 2, all three workflows PASS, and before/after graphs. Optionally save the recommendation to the action tracker.
6. **Constraint infeasibility.** Select **Bob Chen (U002)** with all workflows protected. Expect an error that no valid remediation was found. Deselect *Backup restore operations* and run again for a three-change, cost-9.0 result.
7. **Threat intelligence.** Select Alice: 3 scenarios, 2 privilege transitions, and the evidence-boundary banner.
8. **Reports.** Regenerate the PDF and download the JSON or CSV. The dataset SHA-256 shown begins `0688a216…`.
9. **Audit activity** (administrator only). Review the page views and report events you just generated.
10. **Sign in as `analyst` / `analyst123`** to see the same analysis pages without the Administration section.

Nothing in this flow modifies a real system. The "change" exists only on a copy of the in-memory graph. The longer presentation script and likely interviewer questions are in [`DEMO_GUIDE.md`](DEMO_GUIDE.md).

---

## Quick Start

### Requirements

- Git, and Python with the `py` launcher on Windows. Python 3.9 or newer is expected: the repository does not pin a version, but the minimum NetworkX and pandas versions in `requirements.txt` need 3.9+, and the source parses under Python 3.9 grammar. The engine test suite has been run on Python 3.13.
- A browser for the local Streamlit app. No database, API key or external service is needed.

### Install and run (Windows PowerShell)

```powershell
git clone https://github.com/Vasundharaaaa/PathWise.git
cd PathWise

py -m venv .venv
.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt

streamlit run app.py
```

Open the URL Streamlit prints, usually `http://localhost:8501`. If PowerShell blocks activation, run `.venv\Scripts\activate.bat` from Command Prompt instead. On macOS or Linux the standard equivalents are `python3 -m venv .venv` and `source .venv/bin/activate`; the project itself was developed and demonstrated on Windows.

### Demo sign-in

| Role | Username | Password | Access |
|---|---|---|---|
| Administrator | `admin` | `admin123` | All pages, including *Environment & settings* and *Audit activity* |
| Security analyst | `analyst` | `analyst123` | Security, response and reporting pages |

These hard-coded credentials are for local demonstration only. See [Security considerations](#security-considerations-and-limitations).

<details>
<summary><strong>Dependencies (<code>requirements.txt</code>)</strong></summary>

| Package | Range | Used for |
|---|---|---|
| `streamlit` | `>=1.40,<2.0` | Application shell, navigation, widgets |
| `networkx` | `>=3.2,<4.0` | Directed identity graph, reachability, path search |
| `pandas` | `>=2.1,<3.0` | Tables, CSV import and export |
| `plotly` | `>=5.20,<7.0` | Interactive graph and charts |
| `reportlab` | `>=4.0,<5.0` | PDF assessment generation |
| `pytest` | `>=8.0,<10.0` | Automated tests |

</details>

A `data/runtime/` folder is created on first use for the audit log and remediation tracker, and its contents are git-ignored.

---

## Testing

Run from the repository root (the tests read `data/enterprise.json` by relative path):

```powershell
pytest -q
```

There are 12 tests in `tests/test_graph_engine.py` and `tests/test_remediation_engine.py`.

| Area | What the tests check |
|---|---|
| Dataset and graph | The bundled dataset validates; node and edge counts match the dataset; a relationship to an unknown node is rejected |
| Reachability and paths | Alice reaches the Customer Database, Backup Server and Cloud Console; path discovery returns permission sequences including `can_escalate` |
| Risk | The score stays within 0–100 and carries the "not a probability" disclaimer; legacy exposure points stay explainable |
| Remediation | Alice is contained while all workflows stay reachable; cost, not just edge count, drives the choice; an already-safe identity needs no changes; unknown identities and invalid workflows return errors; an exhausted search budget never claims optimality |

Not covered by automated tests: the Streamlit views, sign-in, report generation, audit logging and exact risk-component values. No coverage percentage is claimed.

---

## Project Structure

```text
PathWise/
├── app.py                      # Streamlit entry point, navigation, audited page views
├── auth.py                     # Demo-only sign-in screen
├── requirements.txt
├── DEMO_GUIDE.md               # Presentation script and interview Q&A
├── .streamlit/config.toml      # Theme and static-serving configuration
├── data/
│   └── enterprise.json         # Synthetic Northstar enterprise dataset
├── src/
│   ├── graph_engine.py         # Validation, graph construction, reachability, attack paths
│   ├── risk_engine.py          # Explainable 0–100 heuristic and exposure points
│   ├── remediation_engine.py   # Bounded path-cut search and validation
│   ├── visualization.py        # Plotly relationship graph
│   ├── audit_log.py            # Local JSON audit activity log
│   ├── styles.py               # Theme and styling
│   └── ui.py                   # Shared UI components
├── views/
│   ├── common.py               # Shared dataset / graph context
│   ├── overview.py
│   ├── identities.py
│   ├── attack_paths.py
│   ├── risk.py
│   ├── remediation.py
│   ├── threat_intel.py
│   ├── reports.py
│   ├── environment.py          # Administrator: dataset import and model settings
│   └── audit.py                # Administrator: audit activity viewer
├── tests/
│   ├── test_graph_engine.py
│   └── test_remediation_engine.py
├── assets/
│   ├── diagrams/               # architecture, data-flow, remediation-workflow
│   └── screenshots/            # application captures used in this README
├── docs/
│   └── sample-security-report.pdf
└── static/
    ├── logo.svg
    └── fonts/                  # IBM Plex (license included)
```

---

## Security Considerations and Limitations

PathWise is a demonstration. It is **not production-ready** and should not be used to make decisions about a real environment.

| Area | Reality |
|---|---|
| **Data** | The bundled data is synthetic. Names, risk scores and costs describe a fictional company and are not real enterprise findings |
| **Authentication** | Two hard-coded demo accounts compared in plain text, with no hashing, lockout, MFA or session hardening. The admin/analyst split controls which pages appear; it is not an authorisation system. A real deployment would need an enterprise identity provider and server-side access control |
| **Permission changes** | None are ever applied. Remediation is simulated on a copy of the graph, and the tracker records status only |
| **Integrations** | None. No directory, cloud tenant or identity provider is queried. Imports are uploaded JSON or CSV files held in the current session only |
| **Audit log** | A local JSON file: bounded to 5,000 events, best-effort, read-modify-write without locking, and editable by anyone with file access. Not tamper-proof and not a SIEM |
| **Risk score** | A heuristic with illustrative, uncalibrated weights and caps. It ignores MFA and account status, treats all permission types as traversable, and compares identities only within one graph. It is not a probability of compromise |
| **Graph model** | A `DiGraph` collapses parallel permissions between the same nodes. Conditions, expiry and group nesting are not modelled. Path enumeration is capped and truncates silently |
| **Optimiser** | Exact only within its change limit and search budget. Costs are illustrative. Cutting a role-level edge affects every member of the role, and that impact is not priced. Not benchmarked on large graphs |
| **Validation** | Model-level only: it proves the candidate graph meets the stated constraints, not that a real tenant would behave the same way |
| **Threat intelligence** | ATT&CK entries are investigation references. Without telemetry PathWise detects no attacker activity and attributes no techniques |
| **Runtime** | Single-user local Streamlit process with no database, multi-tenancy or access isolation |

---

## Future Development

Possible directions, none of which are implemented today:

- Use a min-cut (max-flow) value as a lower bound and baseline, making the search a true branch-and-bound, or reformulate it as an integer program, and benchmark both on larger synthetic graphs.
- Price collateral impact (how many identities lose access to what) and allow membership removals as candidate changes.
- Model edge semantics (conditions, expiry, group nesting) and use a multigraph so parallel permissions are preserved.
- Add read-only connectors that import identity data from a real provider into the PathWise dataset format.
- Add tests that pin risk-score components, report generation and audit logging, and run the suite in CI.
- Replace demo sign-in with a real identity provider and server-side authorisation, and move audit records to an append-only or externally collected store.
- Calibrate risk weights and remediation costs with system owners, and incorporate signals such as MFA status and account activity.
- Map ATT&CK techniques only when real telemetry is supplied as evidence.

---

<div align="center">

**PathWise** · Python · NetworkX · Streamlit · Plotly · ReportLab
All data is synthetic. Not a production IAM product.

</div>
