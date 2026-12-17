# DCB0129-aligned Safety Case Template

This folder is a **template**. It is not a completed safety case, a clinical risk management file, or a statement that any deployment is safe. Doc 02 §2.1 sets out who holds which duty:

- **DCB0129** binds the *manufacturer* of health IT. Anyone who builds a product on Open Guard AI is that manufacturer for their product, and needs a named Clinical Safety Officer (CSO), a clinical risk management system, a hazard log, a Clinical Safety Case Report and a safety closure.
- **DCB0160** binds the *deploying organisation*. Open Guard AI cannot complete DCB0160 for anyone (doc 02 §2.1, explicit obligation).

The template gives a manufacturer's CSO a head start. The hazards are already identified, every control is traced to the test that exercises it, and the evidence can be regenerated from any commit. Clinical judgement, the risk acceptability decision and the signature remain the CSO's.

> Check the structure against the **current** DCB0129 specification and implementation guidance published by NHS England before you rely on it. Standards are revised. This template follows the obligations doc 02 lists and does not quote clause numbers.

## Files

| File | What it is | Who completes it |
|---|---|---|
| [SAFETY_CASE_REPORT.md](SAFETY_CASE_REPORT.md) | The Clinical Safety Case Report, structured as DCB0129 expects. Sections the framework can evidence are pre-filled, and everything else is marked `[TO COMPLETE]` | Manufacturer's CSO |
| [HAZARD_LOG.md](HAZARD_LOG.md) | The hazard log seeded from doc 02 §4 (RSK-01 to RSK-06), with each control traced to its evidence and the open gaps stated | Manufacturer's CSO, then handed to the deployer for DCB0160 |
| [EVIDENCE_MAP.md](EVIDENCE_MAP.md) | Every guardrail and hazard mapped to the suites, test files, conformance checks and adversarial cases that exercise it | Maintained with the code |
| [evidence.sh](evidence.sh) | Runs every suite at the current commit and writes a dated evidence bundle with checksums | Run before each safety case issue |

## Producing an evidence bundle

```bash
assurance/safety-case/evidence.sh ~/safety-evidence        # needs PG_BIN, Python 3
```

The script writes `~/safety-evidence/<UTC timestamp>-<commit>/`, which contains each suite's full log, `SUMMARY.md` and `SHA256SUMS`. It refuses to run in a working tree with uncommitted changes, so every bundle can be traced to a single commit. Cite the bundle's directory name and the checksum of its `SUMMARY.md` in the report's §7.

## What the template cannot do for you

- Decide whether a residual risk is acceptable. That decision is the CSO's.
- Make placeholder content safe. Every artefact in Domain Pack #1 is placeholder. A safety case for a real deployment is a safety case for *its* rules, library, ratios and authority matrix.
- Close **RSK-03**. Doc 02 specifies a coded allergy and contraindication set-intersection control. **It is not implemented** in the Core or in Domain Pack #1. The hazard log says so, and no safety case built on this code may claim RSK-03 is mitigated until it is.
- Make an efficacy claim. Doc 01 §5 lists what must exist first: primary citations and a prospective evaluation design.
