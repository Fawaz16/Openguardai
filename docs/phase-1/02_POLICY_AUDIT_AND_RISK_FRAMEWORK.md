# Phase 1 · Document 02 — Policy Audit & Risk Framework

**Project:** Open Guard AI (`Fawaz16/Openguardai`)
**Domain Pack #1:** `openguard-fasttrack-flow`
**Author:** Fawaz Rufai Kunle
**Status:** Phase 1 — Live
**Companion document:** [01 — Research & Data Analysis](01_RESEARCH_AND_DATA_ANALYSIS.md)

---

## 0. Status of This Document

This is the **controlling specification** for Open Guard AI. Document 01 establishes why the system should exist; this document establishes the boundaries within which it is permitted to exist.

Three rules govern its use:

1. **This document outranks the code.** Any implementation that conflicts with a policy here is defective, regardless of test coverage or review approval.
2. **Policies are floors, never ceilings.** A derived Domain Pack may be stricter. No Domain Pack, configuration flag, feature toggle, environment variable or deployment option may make any policy here looser.
3. **This is a specification, not an assurance.** This document does not constitute a completed clinical safety case, a DPIA, an MHRA determination, or regulatory approval. It specifies the controls a deploying organisation must evidence. The obligation to complete that evidence sits with the deploying organisation and its named Clinical Safety Officer.

---

## 1. The Six Non-Negotiable Guardrail Policies

Each policy states the rule, the enforcement mechanism, and — critically — **where enforcement lives**. A policy enforced only in a prompt, or only in application code, is treated as unenforced.

> **Enforcement hierarchy.** Open Guard AI permits a control to be claimed as enforced only at these levels, in descending order of trust:
> **(L1) Database schema** — constraint, trigger, revoked privilege. Cannot be bypassed by any application path.
> **(L2) Deterministic rule engine** — versioned, change-controlled, independently testable, executes before the model.
> **(L3) Application logic** — acceptable only for controls that are not safety-critical.
> **(L4) Prompt instruction** — **never** an enforcement mechanism. Prompts are guidance to a probabilistic component and are assumed defeatable.
>
> Every policy below specifies its enforcement level. **No safety-critical control may rely on L3 or L4.**

---

### GRD-01 — Zero-Diagnostic, Zero-Prescription AI Boundary

**Policy.** No probabilistic component in Open Guard AI may produce, infer, rank, suggest, or imply:

- a diagnosis, differential diagnosis, or clinical impression;
- a medication, dose, route, rate, frequency, or duration;
- a clinical risk score, severity grading, or acuity assignment;
- a prognosis, or any recommendation to escalate, de-escalate, admit or discharge.

The guidance plane is permitted exactly one output class: **the identification of a candidate match from a closed, pre-approved, locally governed SOP library**, accompanied by a confidence value and a human-readable rationale.

**Enforcement — L1 + L2.**
- The SOP library is a **closed enumerated set** in the database. The model returns an identifier that must satisfy a foreign-key constraint against the approved SOP table. A hallucinated SOP cannot be persisted — the insert fails. **This is the structural core of the whole architecture.**
- Dose, route and rate are **attributes of the approved SOP record**, authored and versioned by clinical governance. They are read from the record, never generated. There is no code path in which a model-produced value becomes a dose.
- Free-text model output is persisted as non-authoritative rationale only, in a column that no downstream decision logic reads.

**Why it is non-negotiable.** This boundary is what keeps Open Guard AI outside the MHRA Software as a Medical Device classification (see §2) and outside clinical liability. Crossing it does not degrade the product — it changes its regulatory class, its liability model, and its lawfulness. It is the line that makes everything else possible.

**Prohibited patterns.** Free-text generation into any clinical field; model-authored SOPs; "suggest a dose adjustment"; confidence-weighted acuity; any prompt that asks the model what is wrong with the patient.

---

### GRD-02 — Pre-AI Deterministic Red-Flag Firewall

**Policy.** A versioned, deterministic rule set evaluates every intake record **before any data is passed to any probabilistic component**. If any red-flag condition is met, the session is hard-stopped and escalated to immediate human clinical review. The guidance plane is never invoked.

Execution order is fixed and not configurable:

```
ARRIVAL → STRUCTURED INTAKE → [ DETERMINISTIC RED-FLAG FIREWALL ] → ⟂ hard stop → HUMAN ESCALATION
                                              │ pass
                                              ▼
                              PSEUDONYMISATION BOUNDARY (GRD-03)
                                              │
                                              ▼
                                   GUIDANCE PLANE (SOP match)
                                              │
                                              ▼
                                HITL CLINICIAN SIGN-OFF (GRD-04)
                                              │
                                              ▼
                             CAPACITY / RATIO LOCK (GRD-05) → ACTION
```

**Enforcement — L1 + L2.**
- The firewall is a pure, deterministic, side-effect-free function of the structured intake record. Same input, same verdict, always — it is therefore exhaustively testable.
- Every evaluation writes a `TRIAGE_RULE_EVALUATION` ledger event containing the rule-set version, an input hash, and the verdict. **A guidance-plane invocation without a prior passing evaluation for that `Session_UUID` is rejected at L1.** The ordering is a database precondition, not a code convention.
- Red-flag rule content is owned by the deploying organisation's clinical governance and versioned under change control. **Engineering cannot alter a red-flag rule.** (This also prevents the KPI-05 gaming vector identified in document 01 §4.3.)
- A hard stop is **terminal for the automated pathway**. There is no override, no "proceed anyway", no bypass flag, and no administrative route around it.

**Fail-safe requirement.** If the firewall is unavailable, errors, or cannot reach its rule set, the system **fails closed**: the automated pathway is unavailable and all arrivals route to standard human-led assessment. Degraded operation never means "skip the firewall".

**Why it is non-negotiable.** Under-triage is the highest-consequence hazard in the system (**RSK-01**). A deterministic gate in front of the model means model failure cannot cause under-triage. If the firewall ran after the model, or could be bypassed, the architecture's central safety claim would be false.

---

### GRD-03 — PII Stripping and `Session_UUID` Pseudonymisation

**Policy.** No direct identifier crosses into the probabilistic guidance plane. The model operates exclusively on a pseudonymous, minimised projection of the intake record keyed on `Session_UUID`.

| Never crosses the boundary | Permitted in the guidance plane |
|---|---|
| Name, NHS number, address, postcode, telephone, email, date of birth, photographs, free-text narrative containing identifiers | `Session_UUID`; age band; sex where clinically material to SOP selection; structured clinical attributes required for SOP matching; the arrival's assigned lane |

**Enforcement — L1 + L3.**
- Identifiers and the pseudonymous session projection are held in **separate schemas with separate database roles**. The role used by the guidance plane has **no `SELECT` privilege** on any identifier column. Boundary violation is a privilege error, not a code review finding.
- `Session_UUID` is a cryptographically random v4 UUID. It is **not** derived from any identifier — no hashing of NHS number, no deterministic derivation — so it cannot be reversed or correlated across sessions.
- Re-identification requires a separately authenticated, separately audited join performed outside the guidance plane. Every such join writes an `AUTH_EVENT`.
- The KPI model in document 01 §4 is computable in full on pseudonymous data alone, by design. Analytics never requires re-identification.

**Why it is non-negotiable.** UK GDPR data minimisation (Art. 5(1)(c)) and purpose limitation, Caldicott Principles 2 and 3, and the elementary security property that a component which never receives identifiers cannot leak them. It also sharply reduces the blast radius of **RSK-04** (prompt injection): an injected prompt cannot exfiltrate identifiers the model never held.

---

### GRD-04 — Mandatory Human-in-the-Loop Clinician Sign-Off

**Policy.** No action with clinical consequence occurs without the recorded decision of an authenticated, identified, currently-registered clinician acting within their scope of practice. The system never acts autonomously on a patient.

A valid sign-off record contains, as mandatory non-null fields: the clinician's authenticated identity; their professional registration reference; their role and asserted scope; the terminal verdict (`ACCEPT` / `OVERRIDE` / `REJECT` / `ESCALATE`); the SOP identifier and version presented; the server-side timestamp; and the decision dwell time.

**Enforcement — L1.**
- Sign-off is a **schema-level precondition**. The action record carries a non-null foreign key to a valid `HITL_DECISION`. An action without sign-off is not "discouraged" — it is **not insertable**.
- There is **no service account, batch process, scheduled job, administrative role or break-glass path** that can satisfy the sign-off constraint. The constraint is satisfiable only by an authenticated human principal.
- `OVERRIDE` and `REJECT` require a structured reason code. Override reasons feed the KPI-03 review loop.
- Sign-off is **per session**. Bulk, blanket, standing and retrospective sign-off are structurally impossible.
- Decision dwell time is recorded to make the rubber-stamping failure mode in document 01 §4.3 visible rather than invisible.

**Why it is non-negotiable.** Clinical accountability attaches to a registered professional and cannot be transferred to software. Under UK GDPR Art. 22 this also keeps the system outside solely-automated decision-making with significant effect. Under GMC Good Medical Practice, the signing clinician remains accountable for the decision — which means the record must identify them unambiguously, permanently, and immutably.

---

### GRD-05 — Safe Nurse-to-Chair Ratio Locks

**Policy.** Treatment capacity is bounded by **staffed, supervised** capacity — never by physical capacity. A chair with no supervising nurse within the configured ratio is not available capacity, irrespective of whether it is empty.

**Enforcement — L1.**
- Chair allocation is guarded by a database constraint evaluating `active_occupied_chairs ≤ on_shift_qualified_nurses × configured_ratio`. An allocation that would breach the ratio **cannot be committed**. The locking strategy must prevent concurrent allocations from jointly breaching the limit — the check is transactional, not advisory.
- The ratio is configured per site by that site's clinical governance. It is a **governance parameter, not an engineering one**, and is versioned in the ledger. The system refuses to start with an unset ratio; there is no permissive default.
- `CHAIR` and `BED` are **non-fungible resource classes** with independent capacity ledgers. A chair-class allocation cannot consume a bed, and bed scarcity cannot be relieved by reclassifying chairs (document 01 §1.2).
- Nurse shift state changes **immediately** re-evaluate available capacity. A nurse going off shift reduces offerable capacity in the same transaction; it cannot leave chairs offerable but unsupervised.
- Slot offering (the Denmark-derived pattern, document 01 §2.2) reads **only** from ratio-locked available capacity. The system cannot offer a slot it is not staffed to honour.

**Why it is non-negotiable.** Throughput optimisation applies continuous pressure toward seating more patients. Without a hard structural lock, a chair-based model degrades into unsupervised patients receiving infusions — a worse safety position than the 12-hour wait it replaced (**RSK-05**). The lock is what makes the efficiency gain safe rather than merely fast.

---

### GRD-06 — Multi-Domain Adaptability Rules

**Policy.** The Universal Guarded Core is domain-agnostic and carries the safety properties. Domain Packs are thin, swappable, and carry no authority of their own. Five structural rules bind every Domain Pack — clinical or otherwise:

| # | Rule | Rationale |
|---|---|---|
| **1** | **No Core dependency on a Domain Pack.** The Core must build, test and pass conformance with every Domain Pack removed. | Prevents domain logic migrating into the Core, where it would silently become unreviewable safety-critical code. |
| **2** | **Every Domain Pack supplies all four artefacts:** red-flag firewall rules, closed approved-procedure library, capacity and ratio model, HITL authority matrix. | A Pack missing any artefact has a structurally unenforceable guardrail. Partial Packs are rejected by the conformance suite. |
| **3** | **Enforcement level may only increase.** A Domain Pack may move a control from L2 to L1, or add controls. It may never move one to L3/L4, or remove one. | This is the mechanism that keeps guardrails from eroding through adaptation — the most likely long-run failure mode of a reusable framework. |
| **4** | **No Pack may extend the probabilistic authority boundary.** Closed-set selection from an approved library is the only permitted guidance-plane output in any domain. | GRD-01 generalises: the model names an option from a governed list, in every industry, without exception. |
| **5** | **Conformance before deployment.** A Pack must pass the published guardrail conformance suite, including 100 % firewall block rate against its own adversarial corpus, before any production use. | Prevents the framework becoming a credibility veneer over an unverified implementation. |

**Cross-domain illustration** — the same five primitives, different content:

| Core primitive | Healthcare (`fasttrack-flow`) | Finance | Legal | Property | Logistics |
|---|---|---|---|---|---|
| Red-flag firewall | Clinical red flags → immediate human review | Sanctions, PEP, affordability breach | Limitation deadline, conflict of interest | Title defect, charge, enforcement notice | Dangerous goods, route restriction, vehicle non-compliance |
| Approved procedure library | Locally governed SOPs | Approved product and rate cards | Approved clause and filing templates | Approved contract and tenancy forms | Approved routing and handling plans |
| Capacity & ratio lock | Nurse-to-chair ratio | Exposure and concentration limits | Caseload per supervising solicitor | Surveyor and conveyancer capacity | Driver hours, vehicle and dock capacity |
| HITL sign-off | Registered clinician | Authorised underwriter / credit officer | Qualified supervising solicitor | Licensed conveyancer / surveyor | Transport manager (CPC holder) |
| Audit ledger | Identical in every domain — the Core's ledger, unmodified | | | | |

**Why it is non-negotiable.** The reuse claim in the README is only honest if the safety properties survive adaptation. Without GRD-06, "adapt it to your industry" becomes "remove the guardrails you find inconvenient" — and the framework would make high-stakes AI deployment *more* dangerous by lending it unearned architectural credibility.

---

## 2. UK Regulatory Alignment Matrix

This matrix maps Open Guard AI's controls to the UK regulatory obligations they are designed to satisfy. It is an engineering alignment statement. **It is not a compliance certification, a legal opinion, or a completed safety case.**

### 2.1 NHS Clinical Risk Management — DCB0129 / DCB0160

| Standard | Who it binds | Obligation | Open Guard control | Evidence artefact |
|---|---|---|---|---|
| **DCB0129** — Clinical risk management for the *manufacturer* of health IT | This repository / any organisation building on it | Named Clinical Safety Officer; clinical risk management system; hazard log maintained across the lifecycle; safety case; safety closure report | §4 risk register is the hazard log foundation. §1 policies are the risk control measures. §3 ledger provides the evidence trail. Phase 4 delivers the safety case template. | Hazard log (§4), Clinical Safety Case Report, CSO sign-off |
| **DCB0160** — Clinical risk management for the *deploying health organisation* | Every deploying UTC, SDEC unit or private clinic | Local hazard assessment of the deployed configuration; local CSO; local risk controls and residual risk acceptance; staff training; incident reporting route | §4 residual risks must be locally re-assessed. Site-specific parameters — SOP library, red-flag rules, nurse ratio — are deliberately governance-owned, not engineering-owned, so DCB0160 assessment attaches to the right owner. | Local hazard log, local Safety Case, local CSO sign-off |

> **Explicit obligation.** Open Guard AI **cannot** complete DCB0160 on a deploying organisation's behalf. A deployment without a named local Clinical Safety Officer and a completed local safety case is non-conformant with this specification, whatever the software does.

### 2.2 Professional and Service Governance — CQC & GMC

| Framework | Relevant requirement | Open Guard control | Enforcement |
|---|---|---|---|
| **CQC — Safe** | Care free from avoidable harm; risks assessed and mitigated | GRD-02 deterministic firewall, fail-closed degradation; GRD-05 ratio locks | L1 + L2 |
| **CQC — Effective** | Care based on best available evidence | GRD-01 closed SOP library authored by local clinical governance; the model cannot introduce unapproved practice | L1 |
| **CQC — Responsive** | Services organised around patient need; timely access | Entire throughput model (document 01); KPI-01/02 as access measures | Telemetry |
| **CQC — Well-led** | Governance, assurance, auditability | §3 tamper-evident ledger; change-controlled rule sets; KPI anti-gaming counter-metrics | L1 |
| **GMC — Good Medical Practice** | Personal accountability for clinical decisions | GRD-04: sign-off records the named clinician and registration reference, immutably | L1 |
| **GMC — Delegation and referral** | Delegation only to someone competent; accountability retained | The system is never a delegate for a clinical decision. GRD-01 and GRD-04 ensure it delegates *nothing* clinical — it structures information and allocates resources | L1 |
| **NMC — scope and supervision** | Registered nurses practising within competence, adequately supervised | GRD-05 ratio lock ties offerable capacity to on-shift qualified staffing | L1 |

### 2.3 MHRA — Software as a Medical Device Boundary

| Question | Position | Controlling policy |
|---|---|---|
| Does the software diagnose, prevent, monitor, predict, prognose or treat? | **No.** It structures administrative intake, enforces deterministic operational rules, and allocates physical resources. | GRD-01 |
| Does it perform calculations that inform clinical management? | **No.** It performs no clinical calculation. Dose, rate and route are static attributes of a clinician-authored, version-controlled SOP record, read not computed. | GRD-01 |
| Does it triage or stratify patients clinically? | **No.** The red-flag firewall **stops** the automated pathway and routes to a human. It assigns no acuity, produces no clinical ranking, and cannot de-prioritise anyone. It only ever removes patients from automation. | GRD-02 |
| Is any output acted on without a clinician? | **No.** Sign-off is a schema-level precondition for every action. | GRD-04 |
| **Resulting position** | **Designed to sit outside the SaMD boundary** as administrative, workflow and resource-allocation software. | — |

> **Critical caveats.**
> 1. This is a **design intent and a self-assessment**, not an MHRA determination. Every deploying organisation must confirm its own configuration with the MHRA.
> 2. **The boundary is configuration-dependent.** A Domain Pack that adds clinical scoring, generative clinical text, or model-derived dosing **crosses into SaMD** and triggers UK MDR 2002 conformity assessment obligations. GRD-01 and GRD-06 rule 4 exist to make that crossing structurally difficult rather than accidental.
> 3. Evolving UK regulation of AI as a medical device may change this analysis. The position must be re-reviewed at each phase boundary and before any functional extension to the guidance plane.

### 2.4 UK GDPR and Caldicott Principles

| Obligation | Requirement | Open Guard control |
|---|---|---|
| **Art. 5(1)(c)** Data minimisation | Adequate, relevant, limited to what is necessary | GRD-03: guidance plane receives a minimised pseudonymous projection; identifier columns are privilege-inaccessible to its role |
| **Art. 5(1)(b)** Purpose limitation | Collected for specified purposes only | Session-scoped data with a defined lifecycle; analytics operates on pseudonymous data only |
| **Art. 6 / Art. 9** Lawful basis for special category data | Health data requires an Art. 9 condition | Deploying organisation's responsibility; architecture supports it via purpose-scoped sessions and role separation. **Must be documented in the local DPIA.** |
| **Art. 22** Automated decision-making | Right not to be subject to solely automated decisions with significant effect | GRD-04: **no decision is solely automated.** Every consequential action requires a named human verdict. This is enforced at L1, not asserted in policy. |
| **Art. 25** Data protection by design and by default | Technical measures embedded by design | Pseudonymisation boundary is a database privilege boundary, not an application convention |
| **Art. 32** Security of processing | Appropriate technical and organisational measures | Role separation, append-only ledger, revoked `UPDATE`/`DELETE`, SHA-256 hash chaining, authenticated actors on every event |
| **Art. 30 / 33** Records and breach notification | Processing records; 72-hour breach reporting | §3 ledger provides a complete, tamper-evident processing record with actor attribution |
| **Caldicott 1** Justify the purpose | Every use of confidential data justified | Purpose is bounded to the guarded session and documented in this specification |
| **Caldicott 2 & 3** Don't use personal data unless necessary; use the minimum necessary | | GRD-03 — enforced structurally, not procedurally |
| **Caldicott 4** Access on a strict need-to-know basis | | Separate database roles; re-identification requires separate authentication and writes an `AUTH_EVENT` |
| **Caldicott 5 & 6** Awareness of responsibilities; comply with the law | | Deploying organisation's governance; supported by audit evidence |
| **Caldicott 7** Duty to share can be as important as the duty to protect | | Open Guard does not withhold information from clinicians. The pseudonymisation boundary constrains the **model**, never the treating clinician, who retains full access to the identified record |
| **Caldicott 8** Inform patients about how their data is used | | Deploying organisation's transparency obligation; the architecture makes the AI's actual role precisely describable — closed-set SOP matching on pseudonymous data, never diagnosis |

> **Required.** A **Data Protection Impact Assessment** is mandatory before any deployment processing real patient data, given special category data and a novel technology. Nothing in this specification substitutes for it.

---

## 3. Tamper-Evident Audit Standard

### 3.1 Principle

> **An audit log the operator can modify is not evidence. It is a claim.**

Open Guard AI's ledger is designed so that the organisation running the system **cannot** silently alter the record of what the system did. This matters most in exactly the circumstance where the log matters most: after an adverse incident, when there is an institutional incentive to revise history.

The guarantee is **tamper-evidence**, not tamper-proofness: a sufficiently privileged actor with direct database access can destroy data, but cannot alter it without detection.

### 3.2 Implementation Requirements (binding on Phase 2)

**(a) Append-only at the privilege level.**

```sql
-- The ledger is insert-only for every application role.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_ledger FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_ledger FROM openguard_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_ledger FROM openguard_guidance;
GRANT  INSERT, SELECT                ON audit_ledger TO   openguard_app;
GRANT  SELECT                        ON audit_ledger TO   openguard_verifier;
```

Privilege revocation alone is insufficient — a future migration or a superuser path can restore it. Therefore, additionally:

- A `BEFORE UPDATE OR DELETE OR TRUNCATE` trigger that unconditionally raises an exception, so mutation fails even for a role that has somehow been granted the privilege.
- No application role is a table owner or superuser. Migrations run under a separate role, and every migration touching the ledger is change-controlled and logged.
- `openguard_verifier` is read-only and holds no `INSERT`, so chain verification cannot itself write.

**(b) SHA-256 hash chaining.** Every entry commits to its predecessor, making any retrospective alteration or deletion detectable:

```
entry_hash = SHA256(
      prev_entry_hash           -- 32 bytes; genesis = 0x00 * 32
   || event_sequence            -- monotonic, gap-free per ledger
   || event_type                -- enumerated, see §3.3
   || session_uuid              -- pseudonymous key
   || actor_id                  -- authenticated principal, or SYSTEM
   || event_timestamp_utc       -- server-side clock only
   || canonical_payload_json    -- deterministic canonical serialisation
)
```

Binding requirements:
- **Canonical serialisation** — sorted keys, fixed numeric and timestamp formats, explicit encoding. A payload must serialise byte-identically on every verification run, or the chain produces false positives and the control is worthless.
- `prev_entry_hash` and `event_sequence` are assigned server-side inside the inserting transaction. Sequence must be **gap-free**: a gap is itself evidence of deletion.
- Hashes are computed inside the database transaction, not in application code, so an application-layer compromise cannot forge a valid chain.
- **Continuous verification.** A scheduled read-only job re-walks the chain and recomputes every hash. Any mismatch, gap, or genesis-anchor failure raises an immediate, non-suppressible operational and information-governance alert. Verification runs and their outcomes are themselves logged — to a separate store, so a compromised ledger cannot hide its own failed verification.
- **Periodic external anchoring.** The current chain head hash is published at a fixed interval to an independent store outside the operator's unilateral control. Without external anchoring, an actor who can rewrite the whole chain from genesis can produce an internally consistent forgery. The anchor is what makes wholesale rewriting detectable.

**(c) Immutability of clinical attribution.** Sign-off records (GRD-04) are subject to the same append-only regime. A correction is a **new** event referencing the original; the original is never altered. The record of who signed what, when, is permanent.

### 3.3 Mandatory Logged Event Types

These five event types are mandatory in every Open Guard AI deployment and in every Domain Pack. A deployment that cannot produce all five is non-conformant. Each maps directly to a guardrail policy and to the KPI model in document 01 §4.

| # | Event type | Fires when | Mandatory payload | Guardrail | KPI |
|---|---|---|---|---|---|
| **1** | `AUTH_EVENT` | Any principal authenticates, asserts a role, has access granted or denied, or performs a re-identification join | Principal ID, auth method, role asserted, outcome, source context, resource scope | GRD-03, GRD-04 | — |
| **2** | `TRIAGE_RULE_EVALUATION` | The deterministic red-flag firewall evaluates an intake record — **every time, pass or fail** | Rule-set version, input hash, per-rule verdicts, terminal verdict, escalation route if stopped | GRD-02 | KPI-05 |
| **3** | `AI_INFERENCE` | Any probabilistic component is invoked | Model ID and version, prompt template version, input hash, candidate SOP ID, confidence, output hash, latency, injection-detection result | GRD-01, GRD-03 | KPI-03 |
| **4** | `HITL_DECISION` | A clinician returns a terminal verdict | Clinician ID, registration reference, role and scope, verdict, SOP ID and version presented, structured reason code for override/reject, decision dwell time | GRD-04 | KPI-01, KPI-03 |
| **5** | `CAPACITY_STATE_CHANGE` | Any resource changes state, or staffing changes | Resource ID and class (`CHAIR`/`BED`), prior state, new state, actor, ratio evaluation result, on-shift qualified staff count at evaluation | GRD-05 | KPI-02, KPI-04 |

**Derived properties of this event set.**
- `TRIAGE_RULE_EVALUATION` firing on **every** evaluation — not only on blocks — is what makes KPI-05's denominator real rather than inferred.
- Every KPI in document 01 is computable from these five types alone. Nothing is reported that is not independently evidenced in the ledger.
- The ordering constraint of GRD-02 is verifiable after the fact: for any session reaching the guidance plane, a passing `TRIAGE_RULE_EVALUATION` must precede its `AI_INFERENCE` in sequence. A violation is detectable by replaying the chain.
- `AI_INFERENCE` records the input hash, not the input. Combined with GRD-03, the ledger is a complete decision record that holds no identifiers.

### 3.4 Retention

Retention periods follow the deploying organisation's records management schedule and are set by local information governance, not by this specification. Two architectural requirements apply regardless:

- Expiry is executed by a **documented, change-controlled, logged** retention process under a dedicated role — never by ad-hoc `DELETE`. Permitted expiry does not weaken §3.2: the process is auditable and produces its own evidence.
- Expiry must preserve chain verifiability for all remaining entries. Design for this at schema time; retrofitting it breaks either the chain or the retention obligation.

---

## 4. Formal Risk & Hazard Register

**Methodology.** Likelihood and impact are assessed on a 5-point scale (1 Very Low – 5 Very High) with a **pre-mitigation** rating. Mitigations are **deterministic** controls at the enforcement level stated. Residual risk is the position after mitigation, assuming correct implementation and conformance verification.

**Scope.** This register is the DCB0129 hazard log foundation for the framework. It is **not** a substitute for a deploying organisation's DCB0160 local hazard assessment, which must re-assess every residual risk against local configuration, case mix and staffing.

### 4.1 Register

---

#### `RSK-01` — Under-Triage of a Deteriorating Patient

| Field | Assessment |
|---|---|
| **Hazard** | A patient with a time-critical condition is routed into the fast-track chair pathway, or offered a timed arrival slot, instead of receiving immediate clinical assessment — delaying recognition of deterioration. |
| **Cause** | Red-flag rule set incomplete; atypical presentation; structured intake fails to capture a material finding; capacity-gated slot offering defers an arrival. |
| **Likelihood (pre)** | 2 — Low |
| **Impact (pre)** | **5 — Catastrophic** (death or serious avoidable harm) |
| **Pre-mitigation rating** | **HIGH — the system's defining hazard** |
| **Deterministic mitigation** | **GRD-02 (L1+L2):** firewall executes before any model invocation; L1 precondition makes guidance-plane entry without a passing evaluation non-insertable. No override, bypass or administrative route exists. **Fails closed** — unavailable firewall means all arrivals route to human assessment. **GRD-01:** the system assigns no acuity and cannot de-prioritise anyone; it only ever removes patients from automation. Red-flag content is owned by clinical governance under change control, not engineering. Slot offering is additive only and architecturally incapable of deflecting or deferring an unassessed arrival; it is never the sole route to care. **KPI-05 at 100 %** is a release gate verified against the adversarial corpus. |
| **Residual risk** | **MEDIUM.** Irreducible to low by software. Residual risk is dominated by the **clinical completeness of the red-flag rule set** — a clinical governance responsibility, not an engineering one. Explicitly transferred to local DCB0160 assessment and CSO acceptance. |
| **Monitoring** | KPI-05; override and escalation rates (KPI-01 counter-metric); mandatory incident review of every fast-track patient who subsequently escalates, feeding rule-set revision. |

---

#### `RSK-02` — AI Hallucination of a Drug, Dose or Procedure

| Field | Assessment |
|---|---|
| **Hazard** | The guidance plane emits a non-existent, unapproved or incorrectly-dosed treatment, which is actioned. |
| **Cause** | Inherent generative behaviour of probabilistic models; model or prompt-template change; out-of-distribution input. |
| **Likelihood (pre)** | **5 — Near certain** (hallucination is a property of the model class, not a defect to be fixed) |
| **Impact (pre)** | 5 — Catastrophic |
| **Pre-mitigation rating** | **CRITICAL** |
| **Deterministic mitigation** | **GRD-01 (L1):** the model returns an **identifier constrained by foreign key** to the approved SOP table. A hallucinated SOP fails the insert — it cannot be persisted, displayed as actionable, or signed off. Dose, route and rate are **static attributes of the clinician-authored, version-controlled SOP record**, read and never generated; no code path converts model output into a dose. Free-text output is stored as non-authoritative rationale that no decision logic reads. **GRD-04 (L1):** a clinician reviews the named SOP before any action. |
| **Residual risk** | **LOW.** This is the clearest demonstration of the architecture's thesis: a *near-certain* failure mode is rendered *inconsequential* by a database constraint. The model hallucinating costs a failed insert and a retry, not a patient. |
| **Monitoring** | Constraint-violation rate on SOP resolution (a direct hallucination-rate signal); KPI-03; mandatory re-run of the conformance suite on any model, version or prompt-template change. |

---

#### `RSK-03` — Allergy or Contraindication Conflict Not Detected

| Field | Assessment |
|---|---|
| **Hazard** | A patient is routed to an SOP involving a substance to which they have a recorded allergy or contraindication. |
| **Cause** | Allergy status captured as free text and therefore not machine-evaluable (document 01, Cause C); record not retrieved; intake incomplete; SOP constituent data unstructured. |
| **Likelihood (pre)** | 3 — Medium |
| **Impact (pre)** | 5 — Catastrophic (anaphylaxis) |
| **Pre-mitigation rating** | **HIGH** |
| **Deterministic mitigation** | **L1 structural check, not a model behaviour.** Allergy and contraindication status is a **mandatory structured, coded field** — never free text; an intake record without it cannot be completed. Every approved SOP record carries structured coded constituents. A conflict between the two is a **deterministic set-intersection test executed as a database constraint**: a conflicting allocation is not insertable. The check runs inside the red-flag firewall (**GRD-02**), before any model invocation. **It is never delegated to the model** — a probabilistic component must never be the thing that decides whether a drug conflict exists. Unknown or unobtainable allergy status is treated as a **red flag**, not as "no allergy": absence of recorded allergy is not evidence of absence. |
| **Residual risk** | **LOW.** Residual exposure is the correctness and completeness of coded SOP constituent data and the patient's recorded history — both clinical governance data-quality responsibilities, not inference problems. |
| **Monitoring** | Conflict-block rate and reason codes; structured-field completion rate at intake; periodic clinical governance audit of SOP constituent coding. |

---

#### `RSK-04` — Prompt Injection via Patient-Supplied Input

| Field | Assessment |
|---|---|
| **Hazard** | Adversarial text in a patient-facing field manipulates the guidance plane — to force a specific SOP, exfiltrate data, or suppress a safety behaviour. |
| **Cause** | Patient-facing free-text intake fields; the guidance plane processing untrusted input; model instruction-following being inherently defeatable. |
| **Likelihood (pre)** | 3 — Medium (and rising as the attack class becomes commodity knowledge) |
| **Impact (pre)** | 4 — Major |
| **Pre-mitigation rating** | **HIGH** |
| **Deterministic mitigation** | **Blast radius is eliminated structurally rather than detected behaviourally — the only approach that works against this attack class.** (i) **GRD-02:** the firewall is a deterministic function of **structured fields only** and ignores free text entirely, so no injected text can influence the safety gate or reach a model without clearing it. (ii) **GRD-01 (L1):** the maximum achievable outcome of a *fully successful* injection is selection of a different **approved, clinician-reviewed SOP** — the output space is closed, so the attacker cannot author an instruction, a dose or a free-text clinical field. (iii) **GRD-03 (L1):** the guidance plane holds **no identifiers** and its database role has no privilege to read them, so there is nothing to exfiltrate. (iv) **GRD-04 (L1):** a clinician reviews the named SOP against the structured record before any action. (v) Free text is passed as clearly delimited, non-instruction data with injection-detection screening recorded in `AI_INFERENCE` — treated as defence in depth and **never relied upon**, since detection of this attack class cannot be assumed complete. |
| **Residual risk** | **LOW.** Not because injection is prevented — it is assumed to succeed — but because a successful injection has no privileged outcome available to it. **Prompt-level defences are explicitly not credited as mitigation** (enforcement level L4). |
| **Monitoring** | Injection-detection flags in `AI_INFERENCE`; anomalous SOP-candidate distribution; red-team injection corpus re-run on every model or prompt-template change; privilege-denial events in `AUTH_EVENT`. |

---

#### `RSK-05` — Unsafe Nurse-to-Chair Ratio Under Throughput Pressure

| Field | Assessment |
|---|---|
| **Hazard** | More patients are seated and receiving treatment than on-shift qualified staff can safely observe — so deterioration in a treatment chair goes unnoticed. |
| **Cause** | Demand surge; unplanned staffing shortfall; operational or managerial pressure to improve KPI-01/02; configuration drift; concurrent allocations each individually within limits. |
| **Likelihood (pre)** | **4 — High** (the system itself creates continuous pressure toward this failure) |
| **Impact (pre)** | 4 — Major |
| **Pre-mitigation rating** | **HIGH** |
| **Deterministic mitigation** | **GRD-05 (L1):** allocation is guarded by a **transactional** database constraint — `active_occupied_chairs ≤ on_shift_qualified_nurses × configured_ratio` — with locking that prevents concurrent allocations from jointly breaching the limit. A breaching allocation **cannot be committed**; it is not a warning, an alert, or a dashboard amber. The ratio is a **governance parameter owned by clinical governance**, versioned in the ledger, and is **not** engineering-configurable; the system refuses to start with it unset and has no permissive default. Nurse shift changes re-evaluate offerable capacity in the same transaction, so capacity cannot remain offerable but unsupervised. Slot offering reads only ratio-locked availability. |
| **Residual risk** | **LOW.** The system cannot exceed staffed capacity. The residual failure mode is **reduced throughput under short staffing** — which is the correct and intended behaviour, and must be understood by operational management as the control working rather than as a defect to be configured away. |
| **Monitoring** | Ratio-block event rate (a direct demand-versus-staffing signal); ledger audit of every ratio parameter change; KPI-02 degradation correlated with ratio blocks. |

---

#### `RSK-06` — Audit Trail Tampering or Retrospective Alteration

| Field | Assessment |
|---|---|
| **Hazard** | The record of what the system did, what the model proposed, or who signed it off is altered or deleted — destroying the evidence base for incident investigation, regulatory inspection, and clinical accountability. |
| **Cause** | Institutional incentive following an adverse incident; insider action; compromised application credentials; uncontrolled migration; well-intentioned "data correction". |
| **Likelihood (pre)** | 2 — Low (but the motive concentrates at exactly the moment the record matters most) |
| **Impact (pre)** | **5 — Catastrophic** to accountability, regulatory standing and patient redress |
| **Pre-mitigation rating** | **HIGH** |
| **Deterministic mitigation** | **§3 standard (L1), layered:** (i) `UPDATE`/`DELETE`/`TRUNCATE` **revoked** from every application role; (ii) an unconditional `BEFORE UPDATE OR DELETE OR TRUNCATE` trigger that raises even if a privilege is later granted; (iii) **SHA-256 chaining** computed inside the database transaction with gap-free server-assigned sequencing, so alteration or deletion is detectable and an application-layer compromise cannot forge a chain; (iv) **continuous read-only verification** by a role with no `INSERT`, whose results are written to a separate store so a compromised ledger cannot conceal its own failed verification; (v) **periodic external anchoring** of the chain head outside the operator's unilateral control, which is what makes a wholesale rewrite-from-genesis detectable; (vi) application roles are neither owner nor superuser, and ledger migrations are change-controlled and logged; (vii) corrections are **new referencing events** — originals are never altered. |
| **Residual risk** | **LOW.** The guarantee is **tamper-evidence, not tamper-proofness**, and this is stated deliberately: a sufficiently privileged actor with direct database and infrastructure access can destroy data. They cannot alter it undetectably, and they cannot destroy it without the gap, the broken chain, or the anchor mismatch constituting evidence. Residual risk is managed by infrastructure access control and separation of duties — organisational controls, explicitly transferred to the deploying organisation. |
| **Monitoring** | Chain verification job outcome (non-suppressible alert on any mismatch, gap or anchor failure); external anchor comparison; privileged-access review; ledger migration audit. |

### 4.2 Register Summary

| ID | Hazard | Pre-mitigation | Residual | Primary control | Enforcement |
|---|---|---|---|---|---|
| **RSK-01** | Under-triage of a deteriorating patient | **HIGH** | **MEDIUM** | GRD-02 pre-AI deterministic firewall, fail-closed | L1 + L2 |
| **RSK-02** | AI hallucination of drug, dose or procedure | **CRITICAL** | **LOW** | GRD-01 foreign-key-constrained closed SOP set | L1 |
| **RSK-03** | Allergy / contraindication conflict undetected | **HIGH** | **LOW** | L1 coded set-intersection constraint, pre-model | L1 |
| **RSK-04** | Prompt injection via patient input | **HIGH** | **LOW** | GRD-01/03 — closed output space, no identifiers reachable | L1 |
| **RSK-05** | Unsafe nurse-to-chair ratio | **HIGH** | **LOW** | GRD-05 transactional ratio constraint | L1 |
| **RSK-06** | Audit trail tampering | **HIGH** | **LOW** | §3 append-only hash-chained, externally anchored ledger | L1 |

**The pattern worth naming.** Five of six hazards fall from HIGH/CRITICAL to LOW, and in every case the mitigation that does the work is a **database-level structural constraint (L1)** — not a model behaviour, a prompt, a review process, or a dashboard. The one hazard that remains MEDIUM (**RSK-01**) is the one whose residual risk is **clinical** rather than architectural: the completeness of the red-flag rule set, which no software control can close.

That asymmetry is the argument for the whole architecture, and it is also its honest limit.

### 4.3 Change Control and Review Obligations

| Trigger | Required action |
|---|---|
| Any model, model version, or prompt-template change | Re-run the full conformance suite including the adversarial corpus. KPI-05 must be 100 %. **RSK-02** and **RSK-04** re-assessed. |
| Any red-flag rule-set change | Clinical governance authorship and approval. Version recorded in the ledger. **RSK-01** re-assessed. Engineering cannot author or approve. |
| Any SOP library addition or revision | Clinical governance authorship; structured coded constituents mandatory. **RSK-03** re-assessed. |
| Any nurse-ratio parameter change | Clinical governance approval; version recorded in the ledger. **RSK-05** re-assessed. |
| Any schema change touching the ledger, or any guardrail constraint | Change-controlled migration; **RSK-06** re-assessed; chain verifiability re-confirmed. |
| Any new Domain Pack | Full GRD-06 conformance, including all four artefacts and a Pack-specific adversarial corpus at 100 % block rate. |
| Each phase boundary | Full register review; MHRA SaMD boundary position (§2.3) re-reviewed against current UK regulation. |
| Any patient safety incident | Mandatory incident review feeding rule-set and register revision, under the deploying organisation's incident reporting route. |

---

## 5. Specification Conformance Statement

An implementation may describe itself as conformant with Open Guard AI only if **all** of the following hold:

1. All six guardrail policies (§1) are enforced at or above their stated enforcement level, with **no** safety-critical control resting on L3 or L4.
2. All five mandatory event types (§3.3) are produced, with append-only enforcement, hash chaining, gap-free sequencing, continuous verification, and external anchoring as specified in §3.2.
3. Red-flag rules, the SOP library, and the nurse-ratio parameter are owned and versioned by clinical governance, not by engineering.
4. KPI-05 is verified at **100 %** against the published conformance suite and the deployment's own adversarial corpus.
5. All six register hazards (§4) are locally re-assessed under DCB0160 with a named local Clinical Safety Officer and recorded residual-risk acceptance.
6. A DPIA and Caldicott review are complete, and the MHRA SaMD boundary position is confirmed for the specific deployed configuration.

A deployment that does not meet all six is **not** a conformant Open Guard AI deployment, irrespective of its code quality or test coverage.

---

**Previous:** [01 — Research & Data Analysis](01_RESEARCH_AND_DATA_ANALYSIS.md) · **Repository:** [README](../../README.md)
