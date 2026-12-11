<div align="center">

<img src="static/logo.svg" alt="PathWise logo" width="72" />

# PathWise

### Identity Security Intelligence Platform

**See the paths. Understand the exposure. Reduce the risk.**

![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-%E2%89%A51.40-FF4B4B?logo=streamlit&logoColor=white)
![NetworkX](https://img.shields.io/badge/NetworkX-%E2%89%A53.2-4C72B0)
![Plotly](https://img.shields.io/badge/Plotly-%E2%89%A55.20-3F4F75?logo=plotly&logoColor=white)
![Tests](https://img.shields.io/badge/tests-pytest-0A9EDC?logo=pytest&logoColor=white)
![Data](https://img.shields.io/badge/data-synthetic%20only-8C7BFF)

[Overview](#overview) · [Architecture](#architecture) · [Engineering](#engineering-deep-dive) · [Screenshots](#application-screenshots) · [Quick start](#quick-start) · [Limitations](#security-considerations-and-limitations)

</div>

![PathWise attack path analysis showing Alice Morgan's modelled routes to high and critical assets](assets/screenshots/attack-paths.png)

---

## Overview

PathWise is a graph-based identity security analysis platform. It models identities, roles, service accounts, assets and permission relationships as a directed graph, discovers the paths from an identity to sensitive assets, scores exposure with an explainable heuristic, and searches for the **lowest-disruption set of permission removals** that cuts those paths while keeping protected business workflows intact.

It is built in Python with NetworkX, Streamlit and Plotly, and runs on a bundled **synthetic** enterprise dataset (Northstar Synthetic Enterprise).

> **Scope.** PathWise is a cybersecurity engineering demonstration, not a production IAM product. It does not connect to any real identity provider (Active Directory, Entra ID, Okta, AWS IAM, etc.), and it never changes real permissions. Remediation output is a *simulated recommendation* on an in-memory graph.

### At a glance

| | |
|---|---|
| **Question it answers** | "If this identity were compromised, what could it reach, and what is the cheapest safe way to cut that access?" |
| **Core data structure** | `networkx.DiGraph` with typed nodes (user, service account, role, asset) and permission-annotated edges |
| **Risk model** | Explainable 0–100 heuristic built from four capped components. Not a probability, not ML |
| **Remediation** | Bounded branch-and-bound-style path-cut search with hard workflow constraints and independent validation |
| **Outputs** | Interactive graph views, PDF / JSON / CSV reports, local audit activity log |
| **Demo dataset** | 13 identities · 8 roles · 9 assets · 26 relationships · 3 protected workflows |
| **Automated tests** | 12 `pytest` tests across the graph, risk and remediation engines |

---

## The Problem

In most organisations, access is granted *indirectly*: a user belongs to a role, the role can reach a service account, the service account holds another role, and that role can escalate to an administrator. No single permission looks dangerous, but the chain is.

A flat permission list hides these chains, so two questions are hard to answer:

1. **Exposure:** if one identity is compromised, which sensitive assets become reachable, and through which relationships?
2. **Least-privilege cleanup:** which access can be removed to break those chains *without* breaking work people legitimately need?

The second question is the harder one. Removing the wrong edge can stop payroll review or backup restores. PathWise treats those business-critical flows as **hard constraints** rather than an afterthought.

## Why PathWise Matters

- **Relationships, not lists.** A directed graph makes indirect access (identity → role → service → role → asset) a first-class, queryable thing.
- **Prioritisation you can explain.** Every point in the risk score traces back to a named component and a documented cap, so a reviewer can challenge the number instead of trusting it.
- **Remediation that respects the business.** The optimiser is formulated as a constrained minimisation (cost first, change count second), and it refuses to report success it cannot verify.
- **Honest about evidence.** Reachability is modelled exposure, not proof of compromise. The ATT&CK view is investigative context, not detection.

---

## Capabilities

| Capability | What it does | Where |
|---|---|---|
| **Identity graph** | Validates a dataset and builds a directed graph with permission, cost and rationale metadata on edges | `src/graph_engine.py` |
| **Attack-path discovery** | Reachability, bounded simple-path enumeration, blast radius, repeated-node "choke point" analysis | `src/graph_engine.py` |
| **Explainable risk scoring** | 0–100 heuristic from four capped components, plus per-asset exposure points | `src/risk_engine.py` |
| **Constrained remediation** | Bounded path-cut search minimising disruption cost, then change count, with protected-workflow constraints | `src/remediation_engine.py` |
| **Before / after simulation** | Interactive Plotly graphs of the original graph and the simulated candidate graph | `src/visualization.py`, `views/remediation.py` |
| **Threat intelligence context** | Exposure scenarios, privilege-transition review, MITRE ATT&CK investigation references | `views/threat_intel.py` |
| **Reporting** | PDF (ReportLab), JSON and CSV exports with a SHA-256 fingerprint of the active dataset | `views/reports.py` |
| **Audit activity** | Local JSON activity log with an administrator-only viewer | `src/audit_log.py`, `views/audit.py` |
| **Environment import** | Session-scoped upload of a full JSON dataset, or a CSV identity inventory (identities only), validated before activation | `views/environment.py` |

---

## Architecture

![PathWise System Architecture](assets/diagrams/architecture.png)

PathWise is organised into five layers. The key design choice is that the **core analysis layer is pure Python with no Streamlit dependency in the graph, risk or remediation engines**, which keeps the algorithms unit-testable.

| Layer | Responsibility | Key files |
|---|---|---|
| **1. Presentation** | Streamlit entry point, page registration and navigation, demo sign-in, theming, nine views that share one active dataset and graph | `app.py`, `auth.py`, `views/`, `src/styles.py`, `src/ui.py` |
| **2. Data ingestion and storage** | Loads the bundled dataset or a session upload, validates it, and prepares the graph input. Local runtime records are written under `data/runtime/` | `data/enterprise.json`, `views/common.py`, `views/environment.py` |
| **3. Core security analysis** | Builds the NetworkX graph, then runs attack-path analysis, risk scoring and remediation optimisation. Workflow validation is part of remediation | `src/graph_engine.py`, `src/risk_engine.py`, `src/remediation_engine.py` |
| **4. Visualisation and output** | Plotly graph rendering, charts and metrics, PDF / JSON / CSV reports, audit logging | `src/visualization.py`, `views/reports.py`, `src/audit_log.py` |
| **5. Supporting resources** | Tests, fonts, logo, Streamlit theme config, dependency pins | `tests/`, `static/`, `.streamlit/config.toml`, `requirements.txt` |

`views/common.py` is the seam between layers: every page calls `get_context()` to obtain the *same* active dataset and a freshly built graph, so an uploaded environment flows through every view consistently.

### Data flow

![PathWise Data Flow](assets/diagrams/data-flow.png)

1. **Ingest.** A dataset enters from the bundled `data/enterprise.json` or from a user upload in *Environment and settings* (a full JSON dataset, or a CSV inventory that contains identities only; PathWise does not invent roles, assets or relationships from a CSV).
2. **Validate.** `validate_dataset()` rejects malformed input before anything is analysed: required collections must be lists, every node needs a non-empty `id` and `name`, IDs must be unique across identities, roles and assets, every relationship must reference known nodes and carry a `permission`, and protected workflows must reference known nodes with unique IDs. An invalid upload is never activated.
3. **Normalise.** Optional fields get safe defaults (for example `owner` falls back to `Unassigned`, a missing edge `rationale` falls back to a generic note, asset sensitivity is lower-cased).
4. **Build the graph.** `build_graph()` creates the `DiGraph`, with identity, role and asset nodes plus permission edges.
5. **Analyse.** Reachability and path discovery, risk assessment, and (on demand) remediation search all read the same graph.
6. **Present.** Results render as metrics, tables and Plotly graphs, and can be exported as PDF, JSON or CSV. Report exports, dataset imports and page views are written to the local audit log.

---

## Engineering Deep Dive

### Identity graph construction

PathWise uses a single `networkx.DiGraph`. Direction matters: an edge `A → B` means "A grants reach to B".

| Node type | Source | Attributes stored |
|---|---|---|
| `user`, `service_account` | `identities[]` | `name`, `node_type`, `owner` |
| `role` | `roles[]` | `name`, `node_type` |
| `asset` | `assets[]` | `name`, `node_type`, `sensitivity` (critical / high / medium / low), `owner`, `description` |

Each relationship becomes an edge carrying `permission` (for example `member`, `can_access`, `can_escalate`, `admin_access`), an optional `remediation_cost`, and a human-readable `rationale`. Service accounts are modelled as ordinary graph nodes, which is what lets the graph capture chains such as *user → role → service account → role → administrator*.

The bundled dataset has 30 nodes (13 + 8 + 9) and 26 edges, and a test asserts that the built graph's node and edge counts match the dataset.

### Attack-path discovery

Two complementary views are computed from the graph:

- **Reachability.** `nx.descendants()` gives everything reachable from an identity. Filtering by `node_type` yields reachable assets, roles and identities, and the *blast radius* summary (reachable node count, assets split by sensitivity).
- **Path evidence.** `nx.all_simple_paths()` enumerates explicit routes, bounded by a hop cutoff (default 10) and a per-asset path cap (100 by default, 250 for the intelligence summary) so dense graphs cannot cause unbounded enumeration. By default, paths are produced only for **high and critical** assets, and are sorted by sensitivity, then path length.

On top of the paths, `get_attack_path_intelligence()` records the shortest hop count per asset and counts how often each intermediate node and edge appears across paths. Nodes that recur on many paths are surfaced as **choke points**: these are good candidates for review because a single change there affects several routes.

The *privilege transitions* shown in the UI are reachable edges whose permission is one of `can_escalate`, `admin_access`, `assume_role` or `impersonate`.

> Reachability here means "the modelled permissions allow this chain". It is exposure analysis, not evidence that anyone exploited anything.

**Example (synthetic).** For Alice Morgan (`U001`) the engine finds three paths, for example:

```text
Alice Morgan → Developer → Backup Service → Backup Operator → Administrator → Customer Database
member → can_access → member → can_escalate → can_access
```

All three paths share the prefix *Alice → Developer → Backup Service → Backup Operator*, which is why those nodes appear as choke points.

### Explainable risk assessment

`assess_identity()` returns a 0–100 score built from four capped components:

| Component | Range | Calculation (as implemented) |
|---|---|---|
| Asset sensitivity | 0–40 | Sum of sensitivity weights of reachable assets (critical 10, high 7, medium 4, low 1) × 1.5, capped at 40 |
| Privilege escalation | 0–25 | Number of reachable escalation/admin edges × 8, capped at 25 |
| Blast radius | 0–20 | Number of reachable nodes × 1.5, capped at 20 |
| Path volume | 0–15 | Number of discovered paths to high/critical assets × 2, capped at 15 |

The total is rounded and clamped to 100. Levels: **Critical ≥ 75**, **High ≥ 50**, **Medium ≥ 25**, otherwise **Low**. The response also lists plain-language indicators (for example "Reachability to 2 critical asset(s)") alongside the component breakdown.

<details>
<summary><strong>Worked example: Alice Morgan (U001) = 74 / High</strong></summary>

| Component | Inputs | Points |
|---|---|---|
| Asset sensitivity | Customer Database (10) + Cloud Console (10) + Backup Server (7) = 27 exposure points × 1.5 = 40.5 → capped | **40** |
| Privilege escalation | 2 reachable edges (`can_escalate` Backup Operator → Administrator, `admin_access` Administrator → Cloud Admin) × 8 | **16** |
| Blast radius | 8 reachable nodes (3 roles, 2 identities, 3 assets) × 1.5 | **12** |
| Path volume | 3 paths to high/critical assets × 2 | **6** |
| **Total** | | **74 → High** |

</details>

**What this score is not.** It is a transparent prioritisation heuristic for *comparing identities inside one graph*. It is not a probability of compromise and not a machine-learning prediction. The weights and caps are illustrative design choices, not calibrated against real incident data. Attributes such as MFA status and account status are displayed in the identity view but are **not** inputs to the score.

A separate, simpler *asset exposure points* figure (the sum of reachable-asset weights, 27 for Alice) is also shown, with its own classification thresholds, so the heuristic can be cross-checked against its largest input.

### Risk-optimised remediation

![PathWise Remediation Workflow](assets/diagrams/remediation-workflow.png)

This is the most algorithmic part of the project. The goal: for a selected (potentially compromised) identity, find a set of permission edges to remove so that **no high or critical asset remains reachable**, while **every protected workflow still works**, at **minimum total disruption cost**.

#### Formulation

- **Targets:** all assets with `high` or `critical` sensitivity.
- **Decision variables:** which *removable* edges to delete. Only edges with permission `can_access`, `can_escalate`, `admin_access`, `assume_role` or `impersonate` are removable; plain `member` edges are never cut.
- **Hard constraints:** each protected workflow `(source, target)` must stay reachable in the candidate graph; the selected identity must reach no high/critical asset.
- **Objective (lexicographic):** minimise total disruption cost first, then the number of changes, then a deterministic sort of the edges as a tie-break.
- **Cost model:** each edge uses its dataset `remediation_cost` if present and valid, otherwise a default by permission (`can_access` 3, `can_escalate` 8, `admin_access` 10, `assume_role` 9, `impersonate` 10, unknown 5). These are illustrative policy weights, not measured business impact.

#### Search procedure

| Step | What happens |
|---|---|
| 1. Find a remaining path | On the current candidate graph, take the shortest path from the identity to any high/critical asset (ties broken by asset ID). If none exists, the candidate is a containment solution |
| 2. Identify removable edges | Collect the edges on that path whose permission is removable |
| 3. Generate candidates | Each such edge is one branch. Branches are ordered cheapest first |
| 4. Bounded search | Depth-first exploration, limited by *maximum permission changes* (UI default 6) and a *search-state budget* (UI default 10,000). Already-seen edge sets are skipped |
| 5. Reject workflow violations | If any protected workflow loses reachability in the candidate graph, the branch is pruned. This prune is safe because removing further edges can never restore reachability |
| 6. Minimise cost | Branches whose cost already exceeds the best known solution are pruned (a branch-and-bound bound) |
| 7. Secondary objective | Among equal-cost solutions, the one with fewer changes wins |
| 8. Independent validation | `validate_remediation()` recomputes reachability on the candidate graph and reports containment, per-workflow preservation, blocked assets and any remaining assets. The UI re-runs it before showing success |

**Why branching on one path is enough.** Any valid solution must break *every* path to a sensitive asset, so it must remove at least one removable edge from whichever remaining path was picked. Branching over exactly those edges therefore cannot skip an optimal solution (a hitting-set style argument). That is why the search is exact *within its bounds*.

#### Result states

| Status | Meaning |
|---|---|
| `success` | A validated solution was found. `optimal_within_bounds` is `true` only if the search budget was not exhausted |
| `inconclusive` | The search-state budget ran out **before** any valid solution was found. This is reported as inconclusive, never as success |
| `no_solution` | The search finished without finding a valid solution within the change limit (for example the workflows and containment cannot both be satisfied) |
| `error` | Invalid input, such as an unknown identity or workflow node |

If the identity already has no sensitive reach, the result is a success with zero changes.

#### Result on the bundled dataset

For Alice with all three workflows protected, the optimiser proposes **one** change, found in 3 search states:

| Change | Permission | Disruption cost |
|---|---|---|
| `Developer` → `Backup Service` | `can_access` | 3.0 |

Validation confirms that Customer Database, Backup Server and Cloud Console are no longer reachable from Alice, while Bob → Backup Server, Carol → Payroll Database and David → Source Code Repository all remain reachable. The cut works because all three of Alice's paths pass through that single, cheap edge.

#### Complexity and trade-offs

The state space can grow exponentially with graph size, which is why the search is bounded and why the bound is surfaced in the UI. A larger deployment would reformulate this as an integer program or a constrained min-cut problem (see [Future development](#future-development)). The current approach is deliberately simple enough to explain, test and verify.

### Threat intelligence context

The Threat intelligence page lists the selected identity's exposure scenarios (the modelled paths), its reachable privilege transitions, and three MITRE ATT&CK **investigation references** (T1078 Valid Accounts, T1098 Account Manipulation, T1548 Abuse Elevation Control Mechanism). Each reference states why it might be relevant and what evidence an investigator would need to collect.

The evidence boundary is explicit in the UI and in the code: the dataset contains relationships and asset metadata, not sign-in logs, endpoint telemetry or threat observations. PathWise therefore **does not claim detected attacker activity or confirmed technique attribution**, and it does not ingest threat feeds or SIEM alerts.

### Reporting and audit

- **Reports.** The Reports page builds an assessment from the active dataset and offers a PDF (ReportLab), a full JSON assessment and an identity-risk CSV. Each export includes a SHA-256 fingerprint of the canonical dataset JSON, and the methodology and limitations text is embedded in the report. A sample PDF is included at [`docs/sample-security-report.pdf`](docs/sample-security-report.pdf).
- **Audit activity.** `src/audit_log.py` appends events (page views, dataset imports, report exports) to `data/runtime/audit_log.json`, with event ID, UTC timestamp, actor, action, resource and details. The log is bounded to the most recent 5,000 events, written atomically through a temporary file, and logging is best-effort so a logging failure never breaks the UI. An administrator-only page can filter and export it as JSON or CSV.
- **Remediation tracker.** Proposed changes can be saved to a local tracker (`data/runtime/remediation_tracker.json`) with statuses such as *Proposed*, *Accepted*, *Completed externally* and *Deferred*. Changing a status does not change any real permission.

> The audit log is a **local demonstration record**. It is not tamper-proof, not centrally collected and not a substitute for a SIEM.

---

## Application Screenshots

All screenshots use the synthetic Northstar dataset, signed in as the demo administrator.

### 1. Overview Dashboard

![Overview Dashboard](assets/screenshots/overview.png)

Environment inventory (13 identities, 8 roles, 9 assets, 26 relationships) with an exposure ranking of every identity "if it were compromised" and a per-asset count of how many identities can reach it. Each bar is computed from the same `assess_identity()` function used elsewhere, so the numbers are consistent across pages.

### 2. Identity Management

![Identity Management](assets/screenshots/identity-management.png)

A searchable, filterable directory of human and service identities showing department, account status, MFA flag, reachable-asset count, risk score and level. Identity attributes are synthetic demonstration data, and the page says so.

### 3. Attack Path Analysis

![Attack Path Analysis](assets/screenshots/attack-paths.png)

The graph view for Alice Morgan: the Plotly relationship graph (users, service accounts, roles and assets by sensitivity) with her modelled routes highlighted, next to her blast-radius summary. The page also lists path evidence and repeated choke points.

### 4. Risk Assessment

![Risk Assessment](assets/screenshots/risk-assessment.png)

Identity risk ranking on the 0–100 heuristic. Below the ranking, the page breaks a selected identity's score into its four components and per-asset exposure contributions, so the number can be audited rather than taken on trust.

### 5. Remediation Workbench

![Remediation Workbench](assets/screenshots/remediation.png)

The setup state before optimisation: identity to contain, the three protected workflows selected, current exposure metrics, and the two search bounds (maximum permission changes and search budget). Running the optimiser then shows the proposed change, validation results and before/after graphs.

### 6. Threat Intelligence

![Threat Intelligence](assets/screenshots/threat-intelligence.png)

Exposure scenarios for the investigated identity, shown with the permission sequence for each path, under a prominent evidence-boundary notice. ATT&CK references below are investigative context only.

### 7. Reports and Analytics

![Reports and Analytics](assets/screenshots/reports.png)

Export controls for the PDF, JSON and CSV assessment, with the SHA-256 fingerprint of the active dataset and the active-environment summary in the sidebar.

---

## Demonstration Walkthrough

The full script, including likely interviewer questions, is in [`DEMO_GUIDE.md`](DEMO_GUIDE.md). A condensed version using Alice Morgan (`U001`, synthetic, risk 74/100 High):

1. **Overview.** Confirm the environment: 13 identities, 8 roles, 9 assets, 26 relationships, all synthetic.
2. **Attack path analysis.** Select Alice Morgan. Walk the chain *Alice → Developer → Backup Service → Backup Operator → Administrator → Cloud Admin → Cloud Console*, and the shorter routes to Backup Server and Customer Database. Note that this is modelled reachability, not proof of compromise.
3. **Risk assessment.** Show the four score components and state that the score is a prioritisation heuristic.
4. **Remediation workbench.** Keep all three protected workflows selected and click **Optimise remediation**. Expect one proposed removal (`Developer → Backup Service`, cost 3.0), validated containment, and all three workflows still reachable. Compare the before and after graphs.
5. **Reports.** Download the JSON or PDF assessment and point out the dataset fingerprint and the limitations text.

Nothing in this flow modifies a real system. The "change" exists only in a copy of the in-memory graph.

---

## Quick Start

### Requirements

- Windows PowerShell with the Python launcher (`py`), and Python 3.9 or newer (the minimum implied by the dependency ranges below)
- Git

### Install and run

```powershell
git clone https://github.com/Vasundharaaaa/PathWise.git
cd PathWise

py -m venv .venv
.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt

streamlit run app.py
```

Open the local URL printed by Streamlit, usually `http://localhost:8501`.

If PowerShell blocks virtual-environment activation, use Command Prompt instead: `.venv\Scripts\activate.bat`.

### Demo sign-in

| Role | Username | Password | Access |
|---|---|---|---|
| Administrator | `admin` | `admin123` | All pages, including *Environment and settings* and *Audit activity* |
| Security analyst | `analyst` | `analyst123` | Security, response and reporting pages |

These credentials are hard-coded for local demonstration only. See [Security considerations](#security-considerations-and-limitations).

### Dependencies

<details>
<summary><strong><code>requirements.txt</code> (6 packages)</strong></summary>

| Package | Range | Used for |
|---|---|---|
| `streamlit` | `>=1.40,<2.0` | Application shell, navigation, widgets |
| `networkx` | `>=3.2,<4.0` | Directed identity graph, reachability, path search |
| `pandas` | `>=2.1,<3.0` | Tables, CSV import and export |
| `plotly` | `>=5.20,<7.0` | Interactive graph and charts |
| `reportlab` | `>=4.0,<5.0` | PDF assessment generation |
| `pytest` | `>=8.0,<10.0` | Automated tests |

</details>

No database, API key or external service is required. A `data/runtime/` folder is created automatically on first use for the local audit log and remediation tracker, and its contents are git-ignored.

---

## Testing

```powershell
pytest -q
```

The suite has 12 tests in `tests/test_graph_engine.py` and `tests/test_remediation_engine.py`.

| Area | What the tests check |
|---|---|
| Dataset and graph | The bundled dataset validates; node and edge counts match the dataset; a relationship to an unknown node is rejected |
| Reachability and paths | Alice reaches the Customer Database, Backup Server and Cloud Console; path discovery returns permission sequences including `can_escalate` |
| Risk | The risk score stays within 0–100 and carries the "not a probability" disclaimer; the legacy exposure points stay explainable |
| Remediation | Alice can be contained while all protected workflows remain reachable; cost, not just edge count, drives the choice; an already-safe identity needs no changes; unknown identities and invalid workflows return errors; an exhausted search budget never claims optimality |

Not covered by automated tests: the Streamlit views, sign-in, reporting output and audit logging. No coverage percentage is claimed.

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
│   ├── remediation_engine.py   # Bounded path-cut search and independent validation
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
│   └── screenshots/            # seven application screenshots
├── docs/
│   └── sample-security-report.pdf
└── static/
    ├── logo.svg
    └── fonts/                  # IBM Plex (see included license)
```

---

## Security Considerations and Limitations

PathWise is a demonstration. It is **not production-ready**, and it should not be used to make decisions about a real environment.

| Area | Reality |
|---|---|
| **Data** | The bundled data is synthetic. Findings, names, risk scores and costs describe a fictional company and are not real enterprise findings |
| **Authentication** | Two hard-coded demo accounts (`admin` / `admin123`, `analyst` / `analyst123`), compared in plain text, with no password hashing, lockout, MFA or session hardening. The admin/analyst split controls which pages appear; it is not an authorisation system. A real deployment would need an enterprise identity provider and server-side access control |
| **Permission changes** | None are ever applied. Remediation is simulated on a copy of the graph, and the tracker records status only |
| **Integrations** | None. No identity provider, cloud tenant or directory is queried. Imports are limited to uploaded JSON or CSV files, held in the current session only |
| **Audit log** | A local JSON file. It is bounded, best-effort and trivially editable by anyone with file access, so it is not tamper-proof and not a SIEM |
| **Risk score** | A heuristic. Weights, caps and thresholds are illustrative and uncalibrated. It ignores attributes such as MFA and account status, treats all permission types as traversable, and compares identities only within one graph |
| **Graph model** | A `DiGraph` keeps one edge per ordered node pair, so two different permissions between the same nodes collapse into one. Edge conditions, time limits and group nesting semantics are not modelled |
| **Optimiser** | Exact only within its change limit and search budget, and its cost model is illustrative. It is practical for the demo graph but not benchmarked on large environments |
| **Threat intelligence** | ATT&CK entries are investigation references. Without telemetry, PathWise does not detect attacker activity or attribute techniques |
| **Single process** | A single-user local Streamlit app with no database, multi-tenancy or access isolation |

---

## Future Development

Possible directions, none of which are implemented today:

- Reformulate remediation as an integer linear program or constrained min-cut, and benchmark it against the bounded search on larger synthetic graphs.
- Model edge semantics (conditions, expiry, group nesting) and use a multigraph so parallel permissions are preserved.
- Add read-only connectors that import identity data from a real provider into the PathWise dataset format.
- Add tests that pin the risk-score components, plus tests for report generation and audit logging, and run the suite in CI.
- Replace demo sign-in with a real identity provider and server-side authorisation, and use an append-only or externally collected audit store.
- Calibrate risk weights and remediation costs with system owners, and incorporate signals such as MFA status and account activity.
- Map ATT&CK techniques only when real telemetry is supplied as evidence.

---

<div align="center">

**PathWise** · Python · NetworkX · Streamlit · Plotly · ReportLab
All data is synthetic. Not a production IAM product.

</div>
