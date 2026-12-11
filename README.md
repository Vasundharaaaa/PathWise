# Identity Analyzer

**Identity Security · Attack Path Intelligence · Risk-Optimised Remediation**

Identity Analyzer is a cybersecurity engineering demonstration that models synthetic enterprise identities, roles, permissions and assets as a directed graph. It discovers identity-to-asset reachability, explains exposure, profiles blast radius and searches for low-disruption permission changes while preserving selected business workflows.

> Scope: this is a local synthetic-data MVP. It is not a production IAM product, does not connect to real identity providers, and does not modify external permissions.

## Run locally (Windows PowerShell)

```powershell
cd identity-analyzer
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```

If PowerShell blocks environment activation, run the commands from Command Prompt instead:

```bat
.venv\Scripts\activate.bat
```

Open the local URL printed by Streamlit, usually `http://localhost:8501`.

## Demo credentials

- Administrator: `admin` / `admin123`
- Security analyst: `analyst` / `analyst123`

These credentials are hard-coded for a local demonstration only. The included session login is not production authentication. Replace it with an enterprise identity provider, secure password handling, MFA and server-side authorization before any real deployment.

## Modules

1. **Security overview**: environment inventory and identity exposure summary.
2. **Identity management**: searchable human and service identities, owner and effective reach.
3. **Attack path intelligence**: directed path evidence, reachable assets, blast radius and repeated path choke points.
4. **Risk assessment**: auditable sensitivity-weighted exposure points and a separate 0–100 heuristic profile.
5. **Remediation workbench**: bounded minimum-disruption path-cut search, protected workflow constraints, candidate graph simulation and independent validation.
6. **Threat intelligence context**: evidence display with conservative ATT&CK attribution. The current dataset intentionally remains unmapped because it has no adversary telemetry.
7. **Reports & analytics**: JSON and CSV exports, methodology, limitations and SHA-256 dataset fingerprint.
8. **Environment & settings**: dataset validation, weights, thresholds, cost model and protected workflows (administrator demo role).

## Remediation algorithm

The optimiser uses a bounded branch-and-bound style path-cut search:

1. Find a remaining shortest path from the selected identity to any high/critical asset.
2. Branch on removable permission edges along that path.
3. Reject any candidate that breaks a protected workflow. This is a safe monotonic prune because further edge removals cannot restore reachability.
4. Continue until no high/critical asset remains reachable.
5. Minimise total disruption cost, then number of changes, subject to the configured change and search-state limits.
6. Independently validate containment and every protected workflow on the resulting candidate graph.

A result reports whether optimality was proven within the configured search bound. If the search-state limit is exhausted before a valid solution is found, it returns **inconclusive**, not a false success.

The default disruption costs are illustrative policy weights, not measured business impact. Per-edge `remediation_cost` values in `data/enterprise.json` override the defaults. Real deployments would need owner-approved cost calibration and richer policy constraints.

## Scoring methodology

### Asset exposure points

Sum of sensitivity weights for reachable assets: critical = 10, high = 7, medium = 4, low = 1. Existing classification thresholds are defined in `src/risk_engine.py`.

### Heuristic risk profile (0–100)

A transparent prioritisation heuristic combines:
- Asset sensitivity contribution (0–40)
- Reachable privilege-escalation/admin relationships (0–25)
- Reachable graph blast radius (0–20)
- Discovered path volume (0–15)

This is **not** a probability of compromise, predictive model or ML score. It is intended to help compare synthetic identities using the stated assumptions.

## Tests

```powershell
pytest -q
```

The test suite covers dataset validation, graph construction, path discovery, blast-radius scoring, weighted remediation, protected workflow preservation, already-safe states, invalid input and search-bound behaviour.

## Project structure

```text
identity-analyzer/
├── app.py
├── auth.py
├── data/enterprise.json
├── src/
│   ├── graph_engine.py
│   ├── risk_engine.py
│   ├── remediation_engine.py
│   ├── visualization.py
│   ├── styles.py
│   └── ui.py
├── views/
│   ├── overview.py
│   ├── identities.py
│   ├── attack_paths.py
│   ├── risk.py
│   ├── remediation.py
│   ├── threat_intel.py
│   ├── reports.py
│   └── environment.py
└── tests/
```

## Limitations and next engineering steps

- Synthetic static dataset only; no AD, Entra ID, AWS IAM or Okta connector.
- Demo authentication only; no production identity, session hardening or role enforcement at API boundaries.
- Single-process Streamlit application; no database, audit event store or multi-tenant isolation.
- Optimiser is bounded and graph-size dependent; large environments need a formal optimisation backend (e.g. ILP/MILP or a dedicated min-cut formulation) and performance benchmarks.
- Risk weights and remediation costs require calibration with security and business owners.
- ATT&CK mapping requires logs or telemetry and explicit evidence; permission relationships alone do not establish adversary behaviour.

## Demonstration narrative

Use Alice (`U001`) as the potentially compromised identity. Show the path through Developer, Backup Service and Backup Operator to high/critical assets. In the remediation workbench, preserve all listed workflows, run the optimiser, inspect the cost-weighted permission change, and compare the original graph with the candidate graph. Confirm that Alice no longer reaches high/critical assets while Bob's backup operations, Carol's payroll review and David's source maintenance remain reachable.
