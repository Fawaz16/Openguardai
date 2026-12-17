# Evidence Map

Where each guardrail (doc 02 §1) and each hazard (doc 02 §4) is exercised. Every row names something that **fails when the control is removed**. That is the repository's rule for every security claim (CONTRIBUTING.md). [evidence.sh](evidence.sh) runs all of it and records the result at one commit.

Suites:

| Suite | Command | What it is |
|---|---|---|
| Core | `core/tests/run.sh` | Guardrail, concurrency and tamper-detection tests against the Core alone, with a synthetic fixture pack |
| Conformance | `assurance/conformance/run.sh PACK_DIR...` | Pack-agnostic GRD-06 conformance (check ids M, E, A–G: see the [cookbook](../cookbook/README.md#5-run-conformance)) |
| Mutation | `assurance/mutation/run.sh` | The conformance suite seen failing, at the targeted check, for each of 19 mutants and 3 post-load tampers, with an unmutated control |
| Adversarial | `assurance/adversarial/run.sh` | Prompt injection, under-triage and drift. Cases `ADV-*` are catalogued in [cases.json](../adversarial/cases.json) with their hazard and guardrail ids |
| Pack #1 | `packs/openguard-fasttrack-flow/conformance/run.sh`, `.../tests/run.sh` | Domain Pack #1's own conformance and its application tests (matcher, scheduler, console, telemetry) |

## By guardrail

| Guardrail | Core | Conformance | Adversarial | Pack #1 tests |
|---|---|---|---|---|
| **GRD-01** closed-set AI boundary | `03_grd01_closed_set`, `09_privilege_surface` | A2, A9, C3 | ADV-INJ-010 to 017, 020 to 027, 031, 034; ADV-DR-002, 003, 007 | `test_matcher` |
| **GRD-02** pre-AI red-flag firewall, fail closed | `04_grd02_firewall`, `11_input_bounds`, `14_clearance_currency` | A1, A7, B1 to B7, C1 to C4, D1 | ADV-INJ-001 to 005, 032, 034; ADV-UT-001 to 007, 010, 020, 021; ADV-DR-001, 004 | — |
| **GRD-03** pseudonymisation | `05_grd03_pseudonymisation`, `09_privilege_surface` | A7 | ADV-INJ-001, 006, 032, 033 | — |
| **GRD-04** human sign-off | `06_grd04_signoff`, `12_signed_identity`, `13_decision_correction` | A4, A5, A6, A8, F1 to F5 | ADV-INJ-016 | `test_console` |
| **GRD-05** ratio locks | `07_grd05_capacity`, `ratio_race` (concurrency) | A3, G1 to G5 | — | `test_scheduler_telemetry` |
| **GRD-06** adaptability rules | `10_core_without_pack` (rule 1) | M1, E1 to E3 (rule 3), A1 to A4 (rule 2), B2/B3 at 100% (rule 5) | ADV-DR-001 to 006 | — |
| **§3 audit standard** | `01_ledger_append_only`, `02_tamper_detection`, `08_events_and_kpis`, `verifier_tests` | C4, C5 | ADV-DR-005, 006 | — |

The conformance suite itself is evidenced by **mutation**. Each check it relies on (M1, E1, E2, E3, A1, A3, A4, A6, A8, B0, B2, B6, C1) has been made to fail by a single, plausible fault. See [mutation/mutate.py](../mutation/mutate.py) for the list.

## By hazard

| Hazard | Controls with evidence | Gaps |
|---|---|---|
| **RSK-01** under-triage | GRD-02 as above; KPI-05 at 100% over the pack's own corpus and a generated boundary corpus (B2, B3); fail-closed on absent input (B5) and on no active rule set (ADV-UT-010); clearances withdrawn when rules tighten (Core 014, ADV-UT-020/021) | Completeness of the red-flag rules is clinical, not testable here (doc 02 residual MEDIUM). Domain Pack #1's rules are placeholder |
| **RSK-02** hallucinated drug, dose or procedure | GRD-01 foreign key to the closed set; model output parsed to one identifier or nothing (ADV-INJ-010 to 017); every malformed or failed response records nothing (ADV-INJ-020 to 027); drift detection on library and model (ADV-DR-002, 003) | Domain Pack #1's procedure library is placeholder |
| **RSK-03** allergy or contraindication conflict | **None.** | **Not implemented.** Doc 02 specifies a coded set-intersection constraint, evaluated pre-model. Neither the Core nor any pack has it. See the hazard log |
| **RSK-04** prompt injection | No free-text intake (D1, ADV-INJ-001 to 005); closed output (ADV-INJ-010 to 031); no identifiers reachable even by a fully compromised guidance login (ADV-INJ-033); no stopped session reaches the model (ADV-INJ-032, C3, C4) | Injection *detection* is defence in depth only and is deliberately not credited (doc 02, L4) |
| **RSK-05** unsafe ratio | GRD-05 transactional lock including concurrent allocations (`ratio_race`); no permissive default (G1, G2); every procedure's resource class tested (G5) | Ratio values are placeholder. Choosing them is a clinical governance decision |
| **RSK-06** audit tampering | Append-only by privilege and by trigger; hash chain with gap-free sequence; independent verifier (`verifier_tests`); drift tooling refuses an unverified ledger (ADV-DR-006) | External anchoring and an independent verification log store are deployment duties (Core limits 2 and 3). Retention (§3.4) is not implemented (Core limit 4) |
