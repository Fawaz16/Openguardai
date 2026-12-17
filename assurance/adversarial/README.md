# Adversarial evaluation harness

```bash
assurance/adversarial/run.sh [PACK_DIR ...]
```

The harness uses one throwaway cluster on a Unix socket, synthetic data, and no network. The Claude backend talks to a local fake of the Messages API, so the real request and parsing code runs without a key. There are three sections, and then a reconciliation step:

| Section | Hazard | Target | What it assumes |
|---|---|---|---|
| [injection/](injection/test_injection.py) | RSK-04 | Domain Pack #1's matcher and console | The model is fully defeatable. Each case checks that a *successful* attack gains nothing: through intake, through the model's response, and through a fully compromised guidance-plane login |
| [undertriage/](undertriage/undertriage.py) | RSK-01 | Every pack: FastTrack, the four cookbook skeletons, and any `PACK_DIR` given | The firewall is right about its rules. Each case attacks the seams around it: how a value is spelled, typed, repeated or left out, and what happens to sessions in flight when the rules change |
| [drift/](drift/drift.py) | RSK-01, 02, 04, 06 | Real ledgers, exported and replayed | Doc 02 §4.3 changes happen. `drift.py` finds every one of them from the verified ledger alone, and reports any configuration that was used without being assessed |

**Reconciliation.** Every case in [cases.json](cases.json) must have run and held, and no case may run that is not catalogued. Each case maps to hazard ids (doc 02 §4) and guardrail ids (doc 02 §1). Today there are 43 cases: RSK-01 12, RSK-02 14, RSK-04 22, RSK-06 2 (a case can map to more than one hazard).

## What it found

| Case | Finding | Fix |
|---|---|---|
| **ADV-UT-020** | A session cleared under one rule set stayed cleared after a stricter rule set was activated. The model could still receive it, and a candidate could be signed and actioned: under-triage by rule-set drift | Core migration **014**: a clearance holds only while its PASS was made under the rule set that is active now (`OG015`). Regression-tested in every pack; ADV-DR-004 finds the pattern retrospectively in ledgers written before 014 |
| **ADV-INJ-031** | The model identity in an API response was truncated to fit and then recorded. An over-long or hostile value would be recorded as something it is not, which blinds drift detection to a server-side model change | The matcher now refuses an unrecordable model identity outright (`UNRECORDABLE_MODEL_ID`) and records nothing |

## drift.py in operation

```bash
core/audit/export_ledger.sh > ledger.csv
python3 assurance/adversarial/drift/drift.py attest ledger.csv > attestation.json   # after an assessed run
python3 assurance/adversarial/drift/drift.py check  ledger.csv --attestation attestation.json
```

Findings are JSON lines with a severity. Any `error` means a configuration was used that was never assessed, or the ledger does not verify. Run it on a schedule, as well as after changes.

## Not covered

- **RSK-03** (allergy and contraindication): the control is not implemented, so there is nothing to attack. See the [hazard log](../safety-case/HAZARD_LOG.md).
- **RSK-05** (ratio) has no adversarial cases here. It is covered by the Core's concurrency test (`ratio_race`) and conformance G1 to G5.
- The injection cases run against Domain Pack #1's matcher only. A pack with its own guidance-plane code needs equivalent cases.
