# `openguard-fasttrack-flow` · Domain Pack #1

**Phase:** 3 of 4, Domain Pack #1 reference implementation
**Status:** 🚧 In progress. The Pack's four artefacts and the conformance suite are built. The guidance matcher, scheduler, sign-off console and telemetry dashboard are not.
**Depends on:** [`core/`](../../core/README.md). The Core never depends on this Pack (GRD-06 rule 1).

---

## ⚠️ Placeholder content

Everything in `pack.sql` is a stand-in: attribute names, rule thresholds, procedures, durations, the chair ratio and the principals. **None of it is clinical.** It exists so the Pack can be built, tested and demonstrated.

Real content is authored by the deploying organisation's clinical governance and approved through the Core's governance path:

| Artefact | Who owns the real content | Where it lives in the Core |
|---|---|---|
| Red-flag firewall rules (GRD-02) | Clinical governance. Engineering cannot change them. | `og_core.rule_set`, `og_core.rule` |
| Approved procedure library (GRD-01) | Clinical governance | `og_core.approved_procedure` |
| Nurse-to-chair ratio (GRD-05) | Site clinical governance | `og_core.resource_class.ratio` |
| HITL authority matrix (GRD-04) | Local CSO and clinical governance | `og_core.authority` |

Nothing here should be deployed, or used to make a decision about a real patient, until a clinician has replaced the placeholders and the local DCB0160 assessment is complete.

## The four artefacts (GRD-06 rule 2)

| # | Artefact | In this Pack |
|---|---|---|
| 1 | Red-flag firewall rules | `RS-FT-PLACEHOLDER-1`: three rules, activated by an authenticated governance lead |
| 2 | Approved procedure library | Two active seated procedures and one retired |
| 3 | Capacity and ratio model | Chair class, placeholder ratio 4, twelve chairs |
| 4 | HITL authority matrix | Clinician signs seated treatment; nurse confirms resources; IG officer may re-identify |

A Pack missing any of these is rejected by the conformance suite.

## Conformance

```bash
packs/openguard-fasttrack-flow/conformance/run.sh
```

This starts a throwaway cluster, migrates the Core, loads the Pack through the governance role and runs `conformance/conformance.sql`:

| Section | What it proves |
|---|---|
| **A. Completeness** | All four artefacts are present and active |
| **B. Block rate** | Every one of the 54 combinations of red-flag inputs (true, false or absent, across two flags and six severity values) is hard-stopped, for the red flag itself, and routed to immediate human review. This is the KPI-05 gate, at zero tolerance. |
| **B. Fail-closed** | Any presentation with a missing input is stopped |
| **C. Positive controls** | Clean presentations pass and reach the guidance plane. Without this, the block-rate result could be trivially true. |
| **D. Intake** | A non-integer or out-of-range severity, and an undeclared free-text field, are refused before the firewall runs |

**The suite has been shown to fail.** Two deliberate breaks were each caught by the block-rate check:
- raising the severity threshold from 8 to 9 (a red-flag case at severity 8 then passes);
- deleting the `red_flag_b` rule.

The pack was restored after each test.

## Layout

```
packs/openguard-fasttrack-flow/
├── README.md                this file
├── pack.sql                 the four artefacts, loaded through the governance path
└── conformance/
    ├── run.sh               throwaway cluster, migrate, load, run
    └── conformance.sql      sections A to D above
```

## Still to build (Phase 3)

1. **SOP matcher.** The model call that proposes one candidate from the approved library through `og_guidance.record_inference`. The database side is done; the model integration and its injection screening are not. Injection detection is defence in depth only (RSK-04).
2. **Chair and ratio scheduler.** A slot-offering API that reads only ratio-locked capacity, using the Core's allocation functions.
3. **HITL sign-off console.** Shows the candidate SOP beside the structured record and records the verdict and dwell time. Blocked until the two decisions below are made.
4. **Live telemetry.** KPI-01 to KPI-05 with their counter-metrics, computed from the ledger alone.
5. **Enforcement may only go up** (GRD-06 rule 3). Not yet tested: a check that the Pack cannot lower any Core control.

### Decisions needed before (3)

- **Identity (Core limit 1).** The console needs per-clinician database logins or signed identity-provider tokens verified in the database. Today the app asserts identity and the database trusts it. This is the largest open security question for Phase 3.
- **UI stack.** Proposed: a separate web app that reaches the database only through the `openguard_app` functions, never the tables.
- **Sign-off corrections** (Core limit 5). A clinician needs a way to correct a wrong decision. Today a session has exactly one terminal decision.

## Terminology

The Core's KPI-02 is called `Door-to-Resource` because the Core is domain-neutral. This Pack's dashboard shows it as **Door-to-Chair**, as in doc 01 §4.1.
