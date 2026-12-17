# Clinical Safety Case Report — TEMPLATE

> **Template, DCB0129-aligned.** This is not a completed safety case. Sections the framework can evidence are pre-filled. Everything else is `[TO COMPLETE]` by the manufacturer's Clinical Safety Officer. Delete this notice only when every `[TO COMPLETE]` is resolved and the report is signed.

| | |
|---|---|
| Product | `[TO COMPLETE]` |
| Version / code baseline | `[TO COMPLETE]`: commit and evidence bundle |
| Report version and date | `[TO COMPLETE]` |
| Clinical Safety Officer | `[TO COMPLETE]` |
| Status | DRAFT |

## 1. Purpose

This report sets out the argument and evidence that `[product]` is acceptably safe for its intended use, as required of a manufacturer by DCB0129. It is supported by the hazard log ([HAZARD_LOG.md](HAZARD_LOG.md)) and the evidence bundle in §7.

## 2. Intended use and scope

**Built on:** the Open Guard AI Universal Guarded Core, with the Domain Pack(s) named below.

| | |
|---|---|
| Intended use | `[TO COMPLETE]`. For Domain Pack #1: front-door middleware that structures intake, runs a deterministic red-flag firewall, proposes one pre-approved local procedure, and allocates a resource class under staffing locks, with clinician sign-off before anything is actioned |
| Intended users | `[TO COMPLETE]` |
| Care settings | `[TO COMPLETE]` |
| Out of scope | Diagnosis, prescribing, triage override, discharge, any action without a named clinician's signature (doc 02 GRD-01, GRD-04) |
| Domain Pack and content version | `[TO COMPLETE]`. **The shipped Domain Pack #1 is placeholder content** and cannot be the subject of this report |
| MHRA SaMD position | `[TO COMPLETE]`. Doc 02 §2.3: the boundary depends on configuration. Re-confirm it for this configuration |

## 3. Clinical risk management system

`[TO COMPLETE]`: reference the manufacturer's clinical risk management plan, roles, competence of the CSO, and the hazard identification method used (for example structured what-if workshops with clinicians, or HAZOP).

Framework inputs:

- Hazards RSK-01 to RSK-06 identified in doc 02 §4.
- Change-control triggers in doc 02 §4.3. Each one requires conformance and the adversarial harness to be re-run, and named hazards to be re-assessed.

## 4. The safety argument

**Claim.** The system cannot, by its own action, cause the harms in the hazard log. Every safety-relevant decision is either deterministic and enforced in the database (L1/L2), or made by an authenticated, authorised human.

**Strategy.** The argument does not depend on the model behaving well. It assumes the model hallucinates and can be injected, and shows that neither failure has a consequential outcome:

| Sub-claim | Argument | Evidence |
|---|---|---|
| A red-flag presentation never reaches the model | The firewall runs first, is deterministic, reads typed inputs only, fails closed, and a clearance lapses when the rules change | HAZ-01 verification |
| The model can only name an approved procedure | Foreign key to the active closed set; anything else records nothing | HAZ-02 verification |
| A successful injection gains nothing | Closed output space; no identifiers reachable; flagged candidates cannot be accepted | HAZ-04 verification |
| Nothing is actioned without an authorised human | The signature is verified in the database; the authority matrix; separation of duties | Core `06`, `12`, `13`; conformance A4, A8, F1 to F5 |
| Staffing ratios cannot be exceeded | Transactional lock that holds under concurrency | HAZ-05 verification |
| The record cannot be silently altered | Append-only hash-chained ledger, independently verified | HAZ-06 verification |
| A Domain Pack cannot weaken any of the above | Pack is rows only, loaded by governance alone, Core catalogue identical with and without it; the checks themselves seen failing | Conformance M1, E1 to E3; mutation suite |

**Counter-evidence and limits.** `[TO COMPLETE]`, and keep at least these:

- **RSK-03 is not mitigated.** The specified allergy and contraindication control is not implemented (HAZ-03, status OPEN).
- RSK-01's residual risk depends on the clinical completeness of the red-flag rules, which no test here can establish.
- Signed identity defends against a compromised application, not a compromised identity provider (Core limit 1).
- Tamper evidence depends on external anchoring and an independent verification store that the deployer provides (Core limits 2 and 3).

## 5. Hazard summary

`[TO COMPLETE]`: the CSO's ratings. Doc 02's ratings are shown for reference.

| Hazard | Initial (doc 02) | Residual (doc 02) | Residual (CSO) | Status |
|---|---|---|---|---|
| HAZ-01 Under-triage | HIGH | MEDIUM | | Evidenced / transferred |
| HAZ-02 Hallucinated procedure | CRITICAL | LOW | | Evidenced / transferred |
| HAZ-03 Allergy conflict | HIGH | **unmitigated** | | **OPEN** |
| HAZ-04 Prompt injection | HIGH | LOW | | Evidenced |
| HAZ-05 Unsafe ratio | HIGH | LOW | | Evidenced / transferred |
| HAZ-06 Audit tampering | HIGH | LOW | | Evidenced / transferred |

## 6. Safety requirements transferred to the deployer (DCB0160)

These are conditions of safe use. The deploying organisation's CSO must accept each one explicitly.

1. Red-flag rules, the procedure library, ratios and the authority matrix are authored and approved by the deployer's clinical governance, and the pack passes conformance with its own adversarial corpus at 100% block rate.
2. Signed identity is switched on (`og_core.require_signed_identity()`), with the organisation's identity provider.
3. Ledger anchors are published outside the operator's control; the verifier's run log goes to a separate store.
4. Retention is designed before any real data is held (Core limit 4).
5. Conformance and the adversarial harness are re-run on every change listed in doc 02 §4.3, and drift.py is run over the ledger on a schedule.
6. Every fast-tracked person who later escalates is reviewed as an incident, and the review feeds rule-set revision.
7. A DPIA and Caldicott review are complete (doc 02 §5).
8. `[TO COMPLETE]`: anything further from the CSO's assessment.

## 7. Test and verification evidence

| | |
|---|---|
| Evidence bundle | `[TO COMPLETE]`: directory name from `evidence.sh`, and the SHA-256 of its `SUMMARY.md` |
| Commit | `[TO COMPLETE]` |
| PostgreSQL version | `[TO COMPLETE]` |
| All suites passed | `[TO COMPLETE]`: yes or no. **Any failure blocks issue** |

What each suite proves, and the trace from controls to tests: [EVIDENCE_MAP.md](EVIDENCE_MAP.md).

KPI-05 (red-flag block rate) must be **100%** over the deployed pack's own corpus and the generated boundary corpus. Any lower value blocks release (doc 01 §4, doc 02 §5).

## 8. Conclusion

`[TO COMPLETE]`: the CSO's statement of whether the residual risks are acceptable for the intended use, under the conditions in §6. This statement **cannot be made while HAZ-03 is OPEN** for any use that routes people to procedures involving a substance.

## 9. Sign-off

| Role | Name | Signature | Date |
|---|---|---|---|
| Clinical Safety Officer | | | |
| `[TO COMPLETE]` | | | |
