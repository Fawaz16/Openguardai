# Open Guard AI

**Repository:** `Fawaz16/Openguardai`
**Architect:** Fawaz Rufai Kunle
**Phase:** 3 of 4 — Domain Pack #1 (**Built & tested**, placeholder content) · Phase 2 Built & tested · Phase 1 Live
**Licence:** MIT

---

## 1. What This Is

Open Guard AI is a **zero-trust reference architecture for AI in high-stakes operational environments**.

It exists to settle one engineering question that most "AI for regulated industries" projects get wrong:

> **A language model may suggest. It must never be the thing that decides.**

The architecture enforces that separation structurally rather than by prompt instruction. Probabilistic components (LLMs, matchers, rankers) are confined to a *guidance plane* that holds no authority. Every outcome that carries consequence — safety, eligibility, money, legal standing, resource allocation — is gated by a *deterministic control plane* built from database constraints, explicit rule evaluation, and mandatory human sign-off.

If the model is wrong, degraded, or adversarially manipulated, the guardrails still hold. That is the entire thesis.

### What this is not

- Not a diagnostic system.
- Not a clinical decision support tool, prescribing engine, or medical device.
- Not a replacement for an Electronic Patient Record (EPR), practice management system, or any system of record.
- Not a product. It is an architecture, a policy standard, and a reference implementation you are expected to fork and adapt.

---

## 2. Architecture: Universal Core + Domain Packs

```
Fawaz16/Openguardai
│
├── UNIVERSAL GUARDED CORE  ── domain-agnostic, reusable
│   ├── Deterministic Control Plane     (constraints, rules, capacity locks)
│   ├── Probabilistic Guidance Plane    (LLM / matcher — zero authority)
│   ├── Human-in-the-Loop Gate          (named accountable sign-off)
│   ├── Tamper-Evident Audit Ledger     (append-only, SHA-256 hash-chained)
│   └── Identity & Pseudonymisation     (Session_UUID boundary)
│
└── DOMAIN PACKS  ── thin, swappable, industry-specific
    └── openguard-fasttrack-flow        (Domain Pack #1 — Urgent Care Throughput)
```

### 2.1 The Universal Guarded Core

The Core is the part you keep. It is deliberately ignorant of any industry. It provides five primitives:

| Primitive | Responsibility | Why it is in the Core |
|---|---|---|
| **Deterministic Control Plane** | Encodes hard constraints as schema-level and rule-level invariants that cannot be argued with at runtime. | Every regulated domain has rules that must not be probabilistic. |
| **Probabilistic Guidance Plane** | Hosts the model. Produces *candidate* suggestions, confidence, and rationale. Writes nothing authoritative. | Isolating the model makes its failure survivable. |
| **Human-in-the-Loop (HITL) Gate** | Binds every consequential action to an authenticated, licensed, named human decision. | Accountability cannot be delegated to software. |
| **Tamper-Evident Audit Ledger** | Append-only event ledger with hash chaining; `UPDATE` and `DELETE` revoked at the database role level. | Regulators do not accept logs that the operator can rewrite. |
| **Identity & Pseudonymisation Boundary** | Strips direct identifiers before any data crosses into the guidance plane. The model sees `Session_UUID`, never a person. | Data minimisation must be architectural, not procedural. |

### 2.2 Domain Pack #1 — `openguard-fasttrack-flow`

**Problem:** a patient who needs a 45-minute IV fluid infusion or a single-dose medication — a treatment whose pathway is already fully determined — can wait 8 to 12 hours in a UK urgent care queue, because that patient is queued behind undifferentiated demand and allocated a resource (a horizontal trolley bed) they never needed.

**What the Domain Pack does:** it is **front-door middleware**. It structures arrival intake, runs a deterministic red-flag firewall, matches the presentation against a pre-approved local Standard Operating Procedure (SOP), and routes the patient to the correct *physical resource class* — a treatment chair rather than a bed — under capacity and staffing locks, with clinician sign-off before anything is actioned.

**What the Domain Pack explicitly does not do:** diagnose, prescribe, triage-override, discharge, or act without a named clinician's signature. Scope boundaries and the full hazard analysis are in [docs/phase-1/02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md](docs/phase-1/02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md).

**Target settings:** NHS Urgent Treatment Centres (UTCs), Same Day Emergency Care units, and independent GMC-licensed / CQC-registered private clinics.

---

## 3. Build-in-Public Roadmap

This repository is built in the open, in sequence. Policy and risk analysis ship **before** code — deliberately. In a regulated domain, the guardrail specification is the requirements document.

| Phase | Deliverable | Status |
|---|---|---|
| **Phase 1** | **Research, Policy & Risk Foundation** — root-cause analysis, global operational benchmarks, UK software gap analysis, KPI/telemetry definitions, six non-negotiable guardrail policies, UK regulatory alignment matrix, tamper-evident audit standard, formal risk register. | ✅ **Live Now** |
| **Phase 2** | **Universal Guarded Core** — deterministic PostgreSQL schema with the guardrails expressed as constraints and triggers; append-only hash-chained audit ledger with verification job; policy evaluation engine; pseudonymisation boundary; `Session_UUID` lifecycle. | ✅ **Built & tested** |
| **Phase 3** | **Domain Pack #1 Reference Implementation** (`openguard-fasttrack-flow`) — structured intake, deterministic red-flag firewall, SOP matcher in the guidance plane, chair-capacity and nurse-ratio scheduler, HITL clinician sign-off console, live telemetry against the Phase 1 KPIs. | ✅ **Built & tested** — matcher, scheduler, sign-off console, telemetry, signed identity and corrections; placeholder clinical content only |
| **Phase 4** | **Assurance & Adaptation** — adversarial evaluation harness (prompt injection, under-triage, drift), guardrail conformance test suite, DCB0129-aligned safety case template, and the Domain Pack authoring cookbook for Finance, Legal, Property and Logistics. | ✅ **Built & tested**: 43 adversarial cases held, conformance across five packs, the suite itself mutation-tested; found and fixed two defects; RSK-03 recorded as an open gap |

### Phase 2 — Universal Guarded Core, built

- **[core/](core/README.md)** — the six guardrails and the tamper-evident audit standard implemented as PostgreSQL constraints, triggers and privilege boundaries, with an independent ledger verifier. 403 test assertions across 16 suites, including concurrency and tamper-detection tests. Phase 3 added database-verified signed identity (`012`) and sign-off corrections (`013`); Phase 4 added clearance currency (`014`). Run `core/tests/run.sh`. Security policy and the Phase 2 Sentinel audit: [SECURITY.md](SECURITY.md).

### Phase 1 documents — live now

- **[01 — Research & Data Analysis](docs/phase-1/01_RESEARCH_AND_DATA_ANALYSIS.md)**
  Root-cause analysis of the 12-hour wait; operational benchmark models from the USA, Singapore and Denmark; UK existing-software gap table; five measurable telemetry KPIs.

- **[02 — Policy Audit & Risk Framework](docs/phase-1/02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md)**
  Six non-negotiable guardrail policies; UK regulatory alignment matrix (DCB0129/DCB0160, CQC, GMC, MHRA SaMD, UK GDPR, Caldicott); tamper-evident audit standard; formal six-point risk and hazard register.

---

## 4. How to Use & Adapt This Repo

### 4.1 If you want the architecture (most people)

1. **Read `docs/phase-1/02` first, not the code.** The guardrail policies are the specification. Code that satisfies them is interchangeable; code that violates them is unusable regardless of quality.
2. **Fork the repository.** Keep the Universal Guarded Core intact. The Core is the part that carries the safety properties.
3. **Delete `openguard-fasttrack-flow`.** It is Domain Pack #1, not a dependency. Nothing in the Core imports from it.
4. **Author your own Domain Pack.** A Domain Pack is four artefacts and nothing more:

   | Artefact | What you supply |
   |---|---|
   | **Red-flag firewall rules** | The deterministic conditions that must stop the pipeline before any model is invoked. In clinical care: sepsis indicators. In lending: sanctions and affordability breaches. In legal: limitation deadlines and conflicts of interest. |
   | **Approved procedure library** | Your pre-authorised SOPs. The model selects from this closed set; it never generates a new one. |
   | **Capacity and resource model** | The finite resources you allocate and the ratio locks that protect them (chairs per nurse, caseload per solicitor, exposure per underwriter). |
   | **HITL authority matrix** | Which authenticated, licensed role may sign off which action class — and what they are legally accountable for when they do. |

5. **Run the [conformance suite](assurance/cookbook/README.md#5-run-conformance)** (`assurance/conformance/run.sh your-pack/`) against your Domain Pack before any live deployment. Start from the [authoring cookbook](assurance/cookbook/README.md) and its skeletons. A Domain Pack that cannot pass the guardrail conformance tests is not a Domain Pack.

### 4.2 Adaptation rule — the one that matters

> **If adapting Open Guard AI to your industry requires you to relax a guardrail policy in `docs/phase-1/02`, you have mis-modelled your domain. Change the Domain Pack, never the Core.**

Guardrails are allowed to be *stricter* in a derived implementation. They are never allowed to be looser.

### 4.3 Mandatory conditions for any real-world deployment

This repository is an architecture and a reference implementation. It is **not** certified, assured, or deployment-ready on its own. Before any use involving real people's data or care, the deploying organisation is responsible for:

- Completing its own **DCB0160** clinical safety case with a named Clinical Safety Officer.
- Confirming with the **MHRA** that its specific configuration remains outside the Software as a Medical Device boundary — or completing conformity assessment if it does not.
- Completing a **Data Protection Impact Assessment** and Caldicott review.
- Validating every SOP in its approved procedure library against local clinical governance.
- Obtaining appropriate professional indemnity and regulatory sign-off (**CQC**, **GMC**, or sector equivalent).

Nothing in this repository transfers clinical, legal, or regulatory liability away from the deploying organisation.

---

## 5. Repository Layout

```
.
├── README.md
├── SECURITY.md            how to run it safely, how to report, known limits, audit history
├── CONTRIBUTING.md        the invariants a contribution must keep
├── .gitignore
├── .githooks/pre-commit   blocks secrets, keys and database dumps (enable: git config core.hooksPath .githooks)
├── .github/workflows/     CI: Core suite, Pack tests, conformance, mutation and adversarial harness on PostgreSQL 14/16/17, shellcheck, secret scan
├── docs/
│   └── phase-1/
│       ├── 01_RESEARCH_AND_DATA_ANALYSIS.md
│       └── 02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md
└── core/                  ← Universal Guarded Core (Phase 2)
    ├── README.md          guardrail-by-guardrail enforcement map, limits, exit criteria
    ├── migrate.sh         forward-only, checksum-tracked migration runner
    ├── migrations/        the deterministic control plane: ledger, governance, identity,
    │                      firewall, guidance surface, sign-off, capacity, KPIs
    ├── roles/             six NOLOGIN roles + the entire privilege surface in one file
    ├── audit/             independent ledger verifier, anchoring, scheduled verification job
    └── tests/             guardrail, concurrency and tamper-detection suites
packs/
└── openguard-fasttrack-flow/   Domain Pack #1: artefacts (placeholder), matcher, scheduler, console,
                                telemetry, conformance, demo
assurance/                     ← Phase 4
├── conformance/               pack-agnostic guardrail conformance suite (GRD-06 rule 5)
├── mutation/                  the conformance suite seen failing, check by check
├── adversarial/               prompt injection, under-triage and drift harness; drift.py
├── cookbook/                  Domain Pack authoring guide and four conforming skeletons
└── safety-case/               DCB0129-aligned template, hazard log, evidence map, evidence.sh
```

See [core/README.md](core/README.md) for the Core's scope boundary, its traceability back to the Phase 1 guardrail policies, and the Phase 2 exit criteria.

### Phase 3 — Domain Pack #1, built

- **[packs/openguard-fasttrack-flow/](packs/openguard-fasttrack-flow/README.md)** — the four pack artefacts (GRD-06 rule 2); the SOP matcher (Claude, constrained to the closed set, with a deterministic stub); the ratio-locked chair scheduler; the HITL sign-off console, where every signature carries a token the database verifies; and live telemetry from the ledger. Conformance includes the 100% block-rate gate and a proof that the Pack cannot lower any Core control (GRD-06 rule 3). All clinical content is placeholder.
- Try it: `packs/openguard-fasttrack-flow/demo.sh`. Test it: `conformance/run.sh` (22 assertions) and `tests/run.sh` (38 tests).

### Phase 4 — Assurance & Adaptation, built

- **[assurance/](assurance/README.md)**:
  - **[conformance/](assurance/conformance/)**: the pack-agnostic guardrail conformance suite (GRD-06 rule 5). KPI-05 must be 100% over two corpora: the pack's own, which governance writes, and a generated boundary corpus.
  - **[mutation/](assurance/mutation/README.md)**: the conformance suite seen failing at each check it relies on.
  - **[adversarial/](assurance/adversarial/README.md)**: the evaluation harness for prompt injection, under-triage and drift, with 43 cases catalogued against hazards and guardrails. It found two real defects. One was under-triage by rule-set drift, fixed by Core migration `014`. The other was an unrecordable model identity, now refused by the matcher.
  - **[cookbook/](assurance/cookbook/README.md)**: how to author a Domain Pack, with conforming skeletons for Finance, Legal, Property and Logistics.
  - **[safety-case/](assurance/safety-case/README.md)**: the DCB0129-aligned safety case template (report, hazard log, evidence map) and `evidence.sh`, which records every suite's result at one commit.
- **Open gap:** RSK-03 (allergy and contraindication conflict) is specified in doc 02 and **not implemented**. The hazard log records it as OPEN.

---

## 6. Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first: it lists the invariants a change must keep. The short version: every guardrail is enforced in the database or a deterministic rule engine, never in a prompt, and every security claim comes with a test that fails when the control is removed.

The most valuable contributions are adversarial:

- **Break a guardrail.** A failing test that makes the Core accept something it must refuse is the best contribution there is. Open it publicly; see [SECURITY.md](SECURITY.md).
- **Attack the risk register.** A hazard in `docs/phase-1/02` that is missing, under-rated, or inadequately mitigated.
- **Challenge the regulatory matrix and the KPIs.** A control mapped to the wrong standard, or a metric that can be gamed without improving patient flow, is a defect.

A vulnerability in the software itself (rather than a guardrail bypass) goes through the private channel in [SECURITY.md](SECURITY.md). Clinical, regulatory, and information-governance review is explicitly invited.

---

## 7. Licence & Attribution

Released under the **MIT Licence**.

```
Copyright (c) 2026 Fawaz Rufai Kunle
```

Open Guard AI — architecture, guardrail policy standard, and Domain Pack specification — originated by **Fawaz Rufai Kunle**. Attribution is required under the terms of the MIT Licence; see [LICENSE](LICENSE).

The MIT Licence grants permission to use, copy, modify and distribute this software. It grants **no** clinical, medical, legal, or regulatory warranty of any kind, and the limitation of liability in the licence text applies in full.
