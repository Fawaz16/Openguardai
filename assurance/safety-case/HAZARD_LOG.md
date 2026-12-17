# Hazard Log — TEMPLATE

> **Template.** Seeded from doc 02 §4 for the Open Guard AI framework. A manufacturer's CSO must review, re-rate and own every entry for their product. A deploying organisation must then re-assess every entry under DCB0160 against local configuration, case mix and staffing. Entries marked `[TO COMPLETE]` cannot be completed by the framework.

| Field | Value |
|---|---|
| Product and version | `[TO COMPLETE]` |
| Code baseline | commit `[TO COMPLETE]`, evidence bundle `[TO COMPLETE]` (see [evidence.sh](evidence.sh)) |
| Domain Pack and content version | `[TO COMPLETE]`. Domain Pack #1 as shipped is **placeholder content** and cannot be the subject of a real hazard assessment |
| Clinical Safety Officer | `[TO COMPLETE]`: name, registration, date |
| Risk matrix | `[TO COMPLETE]`: the CSO's chosen likelihood × severity matrix. Doc 02 uses 5-point scales. Map them explicitly if the organisation's matrix differs |

## Status key

- **Evidenced**: an L1 or L2 control exists, and a test fails when it is removed (see [EVIDENCE_MAP.md](EVIDENCE_MAP.md)).
- **Transferred**: the residual risk depends on content or operations the framework does not own. It passes to the deployer's DCB0160 assessment.
- **Open**: a specified control is not implemented. The hazard is not mitigated.

---

## HAZ-01 (RSK-01): Under-triage

| Field | Entry |
|---|---|
| Hazard | A person needing immediate human assessment is routed into the automated pathway instead |
| Causes | Incomplete red-flag rules; atypical presentation; intake fails to capture a finding; rules tightened while sessions are in flight |
| Initial rating | Doc 02: likelihood 2, impact 5, **HIGH**. CSO: `[TO COMPLETE]` |
| Controls | GRD-02 firewall before any model call (L1 + L2); fail closed on an absent input and on no active rule set; typed intake only; a clearance lapses when the active rule set changes (Core 014); the system can only ever remove someone from automation |
| Verification | KPI-05 at 100% over the pack's own corpus (B2) and the generated boundary corpus (B3); B5; ADV-UT-001 to 021; ADV-DR-001 and 004; Core `04`, `11`, `14` |
| Found by assurance | **ADV-UT-020**: before Core 014, a session cleared under one rule set stayed cleared after a stricter set was activated. Fixed in 014, regression-tested in every pack, and detectable retrospectively in older ledgers (ADV-DR-004) |
| Residual | Doc 02: **MEDIUM**, dominated by the clinical completeness of the rule set. CSO: `[TO COMPLETE]` |
| Status | **Evidenced** (mechanism). **Transferred** (rule content) |
| Deployer actions | Clinical authorship and approval of the rule set; a governance-authored adversarial corpus; incident review of every fast-tracked person who later escalates |

## HAZ-02 (RSK-02): Hallucinated drug, dose or procedure

| Field | Entry |
|---|---|
| Hazard | A non-existent, unapproved or wrongly dosed treatment is actioned |
| Causes | Generative model behaviour; model, version or prompt change; out-of-distribution input |
| Initial rating | Doc 02: likelihood 5, impact 5, **CRITICAL**. CSO: `[TO COMPLETE]` |
| Controls | The model returns an identifier constrained by foreign key to the active closed set (L1); dose and route are read from the governed procedure record and never generated; any malformed, refused, truncated or failed response records nothing; human sign-off before any action |
| Verification | Core `03`; ADV-INJ-010 to 027 and 031; ADV-DR-002, 003 and 007; conformance C3; `test_matcher` |
| Residual | Doc 02: **LOW**. CSO: `[TO COMPLETE]` |
| Status | **Evidenced** (mechanism). **Transferred** (correctness of procedure content) |
| Deployer actions | Clinical authorship of every procedure record. Re-run conformance and the harness on any model, version or prompt-template change; drift.py finds such changes in the ledger |

## HAZ-03 (RSK-03): Allergy or contraindication conflict not detected

| Field | Entry |
|---|---|
| Hazard | A person is routed to a procedure involving a substance they are allergic to or contraindicated for |
| Initial rating | Doc 02: likelihood 3, impact 5, **HIGH**. CSO: `[TO COMPLETE]` |
| Specified control | Mandatory coded allergy and contraindication status at intake; coded constituents on every procedure; a set-intersection check as a database constraint inside the firewall, pre-model; unknown status treated as a red flag |
| Implemented | **No.** Neither the Core nor Domain Pack #1 has coded constituents or the intersection constraint. A pack could add an `allergy_status_known` red-flag input today, which approximates "unknown is a red flag". That is not the specified control and does not detect a conflict |
| Verification | None |
| Residual | **Unmitigated. Pre-mitigation rating stands.** |
| Status | **OPEN. Blocks any clinical deployment that routes people to procedures involving a substance** |
| Required before closure | A Core migration implementing the specified control, with tests that fail when it is removed, conformance checks for it, and adversarial cases |

## HAZ-04 (RSK-04): Prompt injection

| Field | Entry |
|---|---|
| Hazard | Adversarial input manipulates the guidance plane to force a procedure, exfiltrate data or suppress a safety behaviour |
| Initial rating | Doc 02: likelihood 3, impact 4, **HIGH**. CSO: `[TO COMPLETE]` |
| Controls | No free-text intake; the firewall reads typed fields only; red-flag inputs are never projected to the model; closed output space; the guidance role cannot read identifiers, the control plane or the ledger; a flagged candidate cannot be accepted; human sign-off |
| Verification | ADV-INJ-001 to 034 (each assumes the attack *succeeds* and checks that it gains nothing); conformance D1, C3, C4 and F4; Core `05`, `09` |
| Found by assurance | **ADV-INJ-031**: the model identity in an API response is untrusted input. It was truncated before recording, which would have hidden a server-side model change from drift detection. It is now refused outright (matcher `UNRECORDABLE_MODEL_ID`) |
| Residual | Doc 02: **LOW**. Injection is assumed to succeed, and it has no privileged outcome. CSO: `[TO COMPLETE]` |
| Status | **Evidenced** |
| Deployer actions | Re-run the injection cases on any model, version or prompt-template change; monitor the injection-flag rate (drift.py `INJECTION_RATE_SHIFT`) |

## HAZ-05 (RSK-05): Unsafe staffing ratio

| Field | Entry |
|---|---|
| Hazard | More people are in treatment than on-shift qualified staff can safely observe |
| Initial rating | Doc 02: likelihood 4, impact 4, **HIGH**. CSO: `[TO COMPLETE]` |
| Controls | A transactional ratio lock that holds under concurrent allocation; no permissive default; offerable capacity is staffed capacity |
| Verification | Core `07`, `ratio_race`; conformance G1 to G5; `test_scheduler_telemetry` |
| Residual | Doc 02: **LOW**. Reduced throughput under short staffing is the control working, not a defect. CSO: `[TO COMPLETE]` |
| Status | **Evidenced** (mechanism). **Transferred** (ratio values) |
| Deployer actions | Set ratios through clinical governance; brief operational management that ratio blocks are intended |

## HAZ-06 (RSK-06): Audit tampering

| Field | Entry |
|---|---|
| Hazard | The record of what happened is altered or deleted |
| Initial rating | Doc 02: likelihood 2, impact 5, **HIGH**. CSO: `[TO COMPLETE]` |
| Controls | Append-only by privilege and by trigger; in-database hash chain with gap-free sequencing; an independent verifier; corrections as new events; drift tooling refuses an unverified ledger |
| Verification | Core `01`, `02`, `08`, `verifier_tests`; conformance C5; ADV-DR-005, 006; mutation tamper `e3-trigger-disabled` |
| Residual | Doc 02: **LOW**: tamper-evident, not tamper-proof. CSO: `[TO COMPLETE]` |
| Status | **Evidenced** (detection). **Transferred**: external anchoring (Core limit 2), an independent verification log store (limit 3), retention design (limit 4, not implemented), infrastructure access control |
| Deployer actions | Publish anchors somewhere the operator cannot rewrite; send the verifier's run log to a separate store; design retention before holding real data |

---

## Hazards identified by the deployer

| Id | Hazard | Causes | Rating | Controls | Verification | Residual | Status |
|---|---|---|---|---|---|---|---|
| `[TO COMPLETE]` | | | | | | | |

## Change history

| Date | Change | Hazards re-assessed | By |
|---|---|---|---|
| `[TO COMPLETE]` | Initial issue from template | All | |
