# assurance/ — Phase 4: Assurance & Adaptation

Everything here exists to answer one question about the Core and any Domain Pack built on it: **how do you know?**

| Folder | Deliverable | Run |
|---|---|---|
| [conformance/](conformance/) | The pack-agnostic guardrail conformance suite (GRD-06 rule 5): manifest, enforcement-only-goes-up, the four artefacts, KPI-05 block rate at 100% over two corpora, intake, sign-off, capacity | `assurance/conformance/run.sh PACK_DIR...` |
| [mutation/](mutation/README.md) | The conformance suite seen failing at each check it relies on | `assurance/mutation/run.sh` |
| [adversarial/](adversarial/README.md) | The adversarial evaluation harness: prompt injection, under-triage, drift. 43 catalogued cases, each mapped to hazards and guardrails | `assurance/adversarial/run.sh [PACK_DIR...]` |
| [cookbook/](cookbook/README.md) | The Domain Pack authoring cookbook, with skeleton packs for Finance, Legal, Property and Logistics | — |
| [safety-case/](safety-case/README.md) | The DCB0129-aligned safety case template: report, hazard log, evidence map, and an evidence-bundle generator | `assurance/safety-case/evidence.sh OUTDIR` |
| [lib/](lib/) | Shared: the throwaway cluster, pack manifest and rule evaluation | — |

Everything runs in a throwaway PostgreSQL cluster on a Unix socket, with synthetic data and no network. It needs PostgreSQL 14 or later (`PG_BIN`) and Python 3 (standard library only). CI runs every suite on PostgreSQL 14, 16 and 17.

## What Phase 4 found

The harness was written to attack the Core and Domain Pack #1, and it found two real defects:

- **ADV-UT-020, under-triage by rule-set drift.** A session cleared under one rule set stayed cleared after a stricter set was activated. Fixed by Core migration **014** (clearance currency, `OG015`), with a regression case for every pack and retrospective detection in older ledgers.
- **ADV-INJ-031, an unrecordable model identity.** The matcher truncated the model id from an API response before recording it, which could blind drift detection. The matcher now refuses it.

## What Phase 4 does not do

- **RSK-03 (allergy and contraindication conflict) is not implemented.** Doc 02 specifies the control, and nothing here builds or tests it. The [hazard log](safety-case/HAZARD_LOG.md) records it as OPEN.
- The safety case is a template. The CSO's judgement and signature cannot be generated, and neither can DCB0160 on behalf of a deploying organisation.
- No efficacy claim. Every artefact in Domain Pack #1 and the skeletons is still placeholder.
