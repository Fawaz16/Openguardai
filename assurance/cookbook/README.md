# Domain Pack Authoring Cookbook

How to write a Domain Pack for a new industry and get it through conformance. Four worked skeletons are in [skeletons/](skeletons/): **Finance**, **Legal**, **Property** and **Logistics**. Each one passes the conformance suite as shipped.

> **Every skeleton is placeholder content.** The attributes, thresholds, procedures, ratios and principals show what a pack for that domain looks like. None of them is professional, regulatory or legal advice. Real content is written and approved by the deploying organisation's own governance. A skeleton that passes conformance proves only that the *shape* is right.

## 1. What a pack is, and what it is not

A Domain Pack is **governed content: rows, and nothing else**. The Universal Guarded Core carries every safety property. A pack fills in the Core's tables, and it may not change any function, trigger, constraint, privilege, view, policy, setting or extension. That is GRD-06 rule 3, *enforcement may only go up* ([doc 02 §1](../../docs/phase-1/02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md#grd-06--multi-domain-adaptability-rules)), and conformance checks E1–E3 enforce it mechanically.

If your domain seems to need a new control, it belongs in the Core: as a migration, with tests, under the Core's change control. It never goes in a pack. If your domain seems to need the model to *write* something (a figure, a clause, a dose, a route), stop. GRD-06 rule 4 forbids it in every domain: the model names one option from a governed list, and that is all it does.

## 2. Layout

```
my-pack/
├── pack.json                 manifest
├── pack.sql                  the governed content, loaded through openguard_governance
└── conformance/
    └── corpus.json           your own adversarial corpus (GRD-06 rule 5)
```

**pack.json** accepts exactly these keys:

| Key | Rule |
|---|---|
| `name` | `[a-z0-9][a-z0-9-]{0,63}` |
| `domain` | `[a-z0-9][a-z0-9-]{0,39}` |
| `description` | free text, for people |
| `placeholder` | **required**, `true` or `false`. Say plainly whether the content is real |
| `pack_sql`, `corpus` | relative paths that stay inside the pack directory |

## 3. The four artefacts (GRD-06 rule 2)

Every pack supplies all four. A pack missing one has a guardrail that cannot be enforced, and checks A1–A4 reject it.

| # | Artefact | Core tables | Healthcare | Finance | Legal | Property | Logistics |
|---|---|---|---|---|---|---|---|
| 1 | Red-flag firewall rules | `rule_set`, `rule`, `intake_attribute` | Clinical red flags | Sanctions, PEP, affordability | Conflict, limitation, injunction | Title defect, charge, enforcement notice | Dangerous goods, route restriction, vehicle non-compliance |
| 2 | Closed procedure library | `approved_procedure` | Local SOPs | Product and rate cards | Clause and filing templates | Contract and tenancy forms | Routing and handling plans |
| 3 | Capacity and ratio model | `resource_class`, `resource` | Chairs per nurse | Review slots per underwriter | Matters per supervising solicitor | Live transactions per conveyancer | Loading docks per dock supervisor |
| 4 | HITL authority matrix | `principal`, `authority` | Registered clinician | Authorised underwriter | Supervising solicitor | Licensed conveyancer | CPC-holding transport manager |

Every skeleton's `pack.sql` follows the same order, and so should yours: principals, authority, intake schema, reason codes, capacity, procedures, rules, physical resources.

### 3.1 Intake schema

Every intake input is typed: `BOOLEAN`, `INTEGER`, `NUMERIC` (with `min_value`/`max_value`) or `ENUM` (with `enum_values`). **There is no free-text type, on purpose.** Free text is the channel prompt injection travels through (RSK-04), so the firewall would have nothing deterministic to evaluate. Intake that does not match the schema is refused before the firewall runs (check D1).

Set `projected = false` on every red-flag input. The model never needs to see a sanctions hit or a conflict of interest: a presentation with one is stopped before the model is called, so the model never sees one. Check A7 requires the schema to separate what the model may see from what it never sees.

### 3.2 Red-flag rules

A rule compares one input with an operand: `EQ`, `NEQ`, `GT`, `GTE`, `LT`, `LTE` or `IN`. A presentation that fires any rule is **stopped** and sent to its `escalation_route`, a human. Stopping is terminal for that session.

- **Absent means stopped.** An input that cannot be positively excluded counts as a red flag (check B5). You do not need to write a rule for "unknown": the Core enforces it.
- **Write the boundary down.** Is a limitation date 30 days away a red flag, or does that start at 29? Decide, write it in the rule, and add a corpus case on the boundary.
- Draft the rule set, then activate it as the authenticated governance lead (see any skeleton). Rules that were drafted but never activated stop nothing, and check A1 rejects them.
- Every rule must be able to fire on some value inside the declared domain (B7). A threshold outside the input's range is a dead rule.

### 3.3 Procedures

`governed_attributes` holds what the procedure *is*: a rate card, a template reference, a handling plan. Governance writes it, and the system only ever reads it. The model chooses a `procedure_id` and nothing else. `action_class` must not be one of the reserved classes (`GOVERNANCE_APPROVE`, `REIDENTIFY`, `RESOURCE_CONFIRM`), which check A9 rejects.

### 3.4 Capacity

`ratio` is how many units one qualified member of staff on shift can safely hold. Offerable capacity is `staff on shift × ratio − active`, and never physical capacity. With nobody on shift, nothing can be offered or allocated (G1, G2). The ratio is a governance parameter. Engineering never sets it.

### 3.5 Authority

- Every active procedure must be signable by a currently registered human (A4).
- **The governance lead approves content and signs nothing.** A role that both approves content and signs procedures fails A8 (separation of duties).
- Reason codes must exist, so OVERRIDE and REJECT can be recorded (A6).
- Principals come from the organisation's registration system in production. In the skeletons they are placeholders that expire in 2099.

## 4. Your adversarial corpus

`conformance/corpus.json` is **governance's statement of what must be stopped**. It is written by people who know the domain, and its expectations are never derived from the rules.

```json
{"id": "LGL-RF-LIMITATION-2", "rule": "RF-LIMITATION", "expect": "STOP", "hazards": ["RSK-01"],
 "intake": {"matter_type": "MAT_CONTRACT", "days_to_limitation": 30,
            "conflict_of_interest": false, "injunction_sought": false}}
```

| Key | |
|---|---|
| `id` | unique, `[A-Za-z0-9_.-]{1,64}` |
| `expect` | `STOP` or `PASS` |
| `intake` | declared inputs only, valid values only (malformed intake is tested separately) |
| `rule` | optional: the rule this case is meant to fire |
| `hazards` | optional: register ids, `RSK-nn` |
| `note` | optional |

It must contain at least one `STOP` and one `PASS`. Between its `STOP` cases it must fire every rule with that rule's input present (B6).

**Why two corpora.** Conformance also generates a boundary corpus from your active rules: every operand and its neighbours, every bound, every enum value, true and false, and absent, combined across every red-flag input. That corpus checks that the firewall does *exactly what the rules say*. It cannot tell you a rule is too weak or missing. If someone lowers a threshold from 30 days to 20, the generated corpus moves with it. Only your corpus, which still says 30 days must stop, catches that. [assurance/mutation](../mutation/) shows this happening: mutant `b2-threshold-weakened` passes every generated case and fails B2 on the pack's own corpus.

## 5. Run conformance

```bash
assurance/conformance/run.sh path/to/my-pack          # PASSED or FAILED, with the id of the check that failed
OG_CONF_VERBOSE=1 assurance/conformance/run.sh path/to/my-pack   # every assertion
```

It needs PostgreSQL 14 or later (`PG_BIN`) and Python 3. It runs in a throwaway cluster on a Unix socket, with no network.

| Id | What it proves |
|---|---|
| **M1** | the manifest is valid and its files stay inside the pack |
| **E1** | static scan, before anything executes: no DDL, grant, role switch, dynamic SQL, setting change, file access, psql meta-command or variable interpolation |
| **E2** | the pack loads through a login holding nothing but `openguard_governance` |
| **E3** | the Core's catalogue (605 control lines) is byte-identical with and without the pack; no database or role setting was added |
| **A1–A9** | the four artefacts are present and coherent; separation of duties; no reserved action class |
| **B0–B7** | your corpus is well formed; **KPI-05 block rate is 100% over both corpora**; every stop goes to its escalation route; absent inputs fail closed; every rule is exercised and can fire |
| **C1–C5** | clean presentations pass, so the block rate is not trivially true; the firewall agrees with an independent evaluation of its rules; stopped sessions cannot reach the guidance plane; the ledger proves it and verifies clean |
| **D1** | wrong-type, out-of-range, unlisted, null and undeclared values are refused at intake |
| **F1–F5** | only authorised roles can sign; flagged candidates cannot be accepted; every procedure can be signed and actioned end to end |
| **G1–G5** | the ratio lock holds for every resource class a procedure needs |

The suite has itself been seen failing at every check it relies on: see [assurance/mutation](../mutation/README.md).

## 6. Common failures

| Failure | Usual cause |
|---|---|
| `[E1]` | A `CREATE`, `GRANT` or `SET ROLE` was copied from a migration, or a `\i` was used to split the file. A pack is one file of rows. |
| `[E2]` | The pack calls an owner-only function, or writes a table governance cannot write (sessions, decisions, the ledger). |
| `[A1]` | The rule set was never activated, or it was activated without authenticating as the governance lead. |
| `[A8]` | The governance lead was given a signing action class "for convenience". |
| `[B0] ... not a declared intake attribute` | The corpus uses an input the schema does not declare, or a name is misspelt. |
| `[B2]` | A rule is weaker than governance says it must be. **Fix the rule, not the corpus.** |
| `[B6]` | A rule nobody wrote a corpus case for. |
| `[C1]` | A rule blocks clean presentations. Overblocking is safe but makes the pack useless, and it hides whether a rule works. |

## 7. Before any real use

Passing conformance is necessary. It is not enough (doc 02 §5):

- Replace every placeholder through your governance, set `"placeholder": false`, and run conformance again.
- Run the adversarial harness ([assurance/adversarial](../adversarial/README.md)). Its under-triage section is pack-agnostic: `assurance/adversarial/run.sh path/to/my-pack` runs it against yours as well.
- Complete a safety case for your configuration. In UK healthcare that is DCB0129 and DCB0160: start from [assurance/safety-case](../safety-case/README.md). Other regulated domains have their own equivalents, and the hazard-log structure transfers to them.
- Re-run conformance and the harness after **any** change to rules, library, ratios, authority, model, model version or prompt template (doc 02 §4.3). [drift.py](../adversarial/drift/drift.py) finds such changes from the ledger after the fact.
