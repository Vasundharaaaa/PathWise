# Identity Analyzer — 5-minute technical demonstration

## Before the demonstration

1. Start the app with `streamlit run app.py` from the project directory.
2. Sign in as `admin` / `admin123`.
3. Keep the synthetic environment selected. Do not describe the demo credentials as production authentication.

## Recommended walkthrough

### 1. Overview (30 seconds)

Explain that the dataset models 13 identities, 8 roles, 9 assets and 28 directed permission relationships. Emphasise that all data is synthetic.

### 2. Attack path analysis (60 seconds)

Select **Alice Morgan (U001)**. Show the directed chain:

`Alice Morgan → Developer → Backup Service → Backup Operator → Administrator → Cloud Admin → Cloud Console`

Also point out the path to the Backup Server and Customer Database. Explain that reachability indicates potential exposure in the model, not proof of compromise.

### 3. Risk assessment (45 seconds)

Show the asset exposure points and the separate 0–100 heuristic profile. Explain the components: asset sensitivity, privilege transitions, graph blast radius and discovered path volume. State clearly that the profile is a prioritisation heuristic, not a breach probability or ML prediction.

### 4. Remediation workbench (90 seconds)

Keep all three protected workflows selected:

- Bob's backup restore operations (`U002 → SRV001`)
- Carol's finance payroll review (`U003 → PAY001`)
- David's DevOps source maintenance (`U004 → SRC001`)

Run **Optimise remediation**. The expected result for the included dataset is one proposed edge removal:

`Developer --[can_access]--> Backup Service`

Expected disruption cost: `3.0`.

The candidate graph should show Alice with no reachable high/critical assets, while all three protected workflows remain reachable. The workbench independently validates both conditions and shows the before/after graphs.

### 5. Reports and evidence (45 seconds)

Open Reports & Analytics. Explain the JSON/CSV exports, dataset SHA-256 fingerprint, scoring methodology and explicit limitations. Download the JSON assessment if asked for a tangible output.

## Strong engineering explanation

The optimiser performs a bounded path-cut search. It finds a remaining path to a high/critical asset, branches on removable permission edges on that path, rejects candidates that break protected workflows, and minimises total disruption cost before minimising the number of changes. It reports whether optimality was proven within the configured search bound.

## Likely interviewer questions

**Why use a graph?** Identity permissions are relational. A directed graph represents identity-to-role-to-service-to-asset reachability and exposes indirect access chains that a flat permission list can obscure.

**What is novel here?** The project combines path discovery with cost-weighted permission remediation and hard workflow-preservation constraints, followed by independent validation of the simulated graph.

**How do you know remediation is safe?** The candidate graph is checked for (1) no remaining route from the selected compromised identity to high/critical assets and (2) continued reachability for every selected protected workflow. This is a model-level proof under the dataset assumptions, not a guarantee about a real tenant.

**What are the limitations?** Synthetic static data, illustrative disruption costs, demo-only authentication, no external connectors, and bounded search. Larger deployments need cost calibration, telemetry, a secure identity integration, audit logging and optimisation benchmarking.

**Why is ATT&CK unmapped?** The dataset contains permissions, not adversary behaviour or telemetry. Mapping a technique without evidence would create a false security claim.

## Final check before presenting

- Run `pytest -q` and confirm all tests pass.
- Run the Streamlit application on the same machine/browser you will use.
- Rehearse the Alice remediation scenario once.
- Do not claim production readiness, real-world detection, AI/ML prediction or live permission revocation.
