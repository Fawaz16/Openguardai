# Phase 1 · Document 01 — Research & Data Analysis

**Project:** Open Guard AI (`Fawaz16/Openguardai`)
**Domain Pack #1:** `openguard-fasttrack-flow`
**Author:** Fawaz Rufai Kunle
**Status:** Phase 1 — Live
**Companion document:** [02 — Policy Audit & Risk Framework](02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md)

---

## 0. Scope & Epistemic Status of This Document

This document establishes **why** a guarded front-door middleware layer is the correct intervention for urgent care throughput, and **what** must be instrumented to prove it works.

Three boundaries apply throughout:

1. **No clinical claims.** This document analyses *operational flow* — queueing, resource classes, and administrative latency. It makes no claim about clinical appropriateness of any treatment, and defines no clinical criteria. Clinical content lives in locally approved SOPs owned by the deploying organisation's clinical governance.
2. **Benchmarks are modelled patterns, not cited outcome studies.** Sections 2 covers operational *mechanisms* observed in other health systems and extracts the transferable lever. Quantified outcome claims are deliberately **not** asserted here; they require primary citation and will be evidenced in the Phase 4 safety case before any efficacy claim is made publicly or to a regulator.
3. **The unit of analysis is the pathway-determined patient.** Everything below concerns patients whose required treatment is *already decided* — an IV fluid infusion, a single-dose antibiotic or analgesic, a hydration course, a dressing change — and who are nonetheless subject to the full undifferentiated queue. This cohort is the target. No other cohort is in scope.

---

## 1. Root-Cause Analysis: Why a 45-Minute Treatment Takes 12 Hours

The central observation is that **the 12-hour wait is not a treatment-duration problem. It is a queueing and resource-allocation problem.** The treatment itself is 45 minutes. The other ~11 hours are structural.

Four independent mechanisms compound. Each one alone is survivable; together they are the 12-hour wait.

### 1.1 Cause A — Single-Queue Mixing (Undifferentiated Demand)

**Mechanism.** A conventional urgent care front door operates one logical queue ordered by clinical acuity. A patient needing a 45-minute infusion and a patient needing a six-hour multi-specialty workup enter the *same* queue and compete for the *same* pooled resources.

Because acuity ordering correctly prioritises the sick, the low-acuity-but-pathway-determined patient is perpetually deferred. They are never urgent enough to be pulled forward, and there is no separate lane in which their short, predictable, low-variance task can be executed.

**Why it produces hours, not minutes.** Queueing theory is unforgiving here: when tasks of wildly different service times share a single server pool at high utilisation, short tasks inherit the variance of long ones. A 45-minute job queued behind high-variance multi-hour jobs waits in proportion to *their* duration, not its own. Mixing service-time distributions is the single largest amplifier of wait time in the system.

**Lever.** Separate the queue by **service-time predictability**, not only by acuity. A pathway-determined, short, low-variance treatment belongs in a dedicated lane with its own resource pool. This is the core idea behind split-flow (see §2.1).

**Open Guard's role.** Structured intake at the front door classifies arrivals into lanes deterministically, so lane assignment is a reproducible rule-based decision — auditable, and never a model's unilateral judgement.

---

### 1.2 Cause B — Horizontal Trolley-Bed Hoarding (Resource-Class Mismatch)

**Mechanism.** The default allocation unit in urgent care is the **trolley bed in a curtained bay** — a high-cost, low-supply, single-occupancy resource. A patient receiving a seated IV infusion does not clinically require a horizontal bed, a bay, or the privacy footprint of one. They require a **chair, a drip stand, and line-of-sight nursing observation**.

Allocating a bed to a seated treatment does three things at once:

- It consumes a scarce unit for 45–90 minutes that a genuinely bed-requiring patient needs.
- It occupies physical floor area that could hold three to four recliner chairs.
- It *becomes* the reason the seated patient waits: they are not waiting for treatment, they are waiting for a bed they never needed.

**Why it produces hours.** Bed supply is the binding constraint in almost every urgent care department, and bed turnover is coupled to downstream hospital flow (ward availability, discharge timing) that the front door cannot influence. Any pathway routed through a bed inherits the latency of the **entire hospital's** discharge cycle. Routing a chair-appropriate patient through a bed-gated pathway is the single most expensive routing error in the system.

**Lever.** Introduce the **treatment chair as a distinct, separately-pooled resource class** with its own capacity ledger, its own staffing ratio, and its own turnover cycle — explicitly decoupled from bed supply.

**Open Guard's role.** The Core's deterministic capacity model treats `CHAIR` and `BED` as non-fungible resource classes with independent capacity and ratio locks. A chair-class allocation cannot silently consume a bed, and a chair cannot be allocated past its nurse-ratio lock (see Policy GRD-05 in document 02).

---

### 1.3 Cause C — Unstructured Doctor Intake Administration

**Mechanism.** Intake is collected as free-text narrative by the most expensive and most supply-constrained resource in the building: a clinician. A clinician spends 10–20 minutes per patient on *data capture and transcription* — history, allergies, medications, observations, consent, documentation — before any decision is recorded.

This has two compounding costs:

- **Direct:** clinician minutes consumed by administration rather than decision-making, reducing effective decision throughput.
- **Indirect and worse:** the resulting record is **unstructured**. Free text is not machine-evaluable. A system cannot deterministically check an allergy conflict, confirm a red flag was explicitly excluded, or verify a mandatory field was completed, if the answer exists only as prose. Unstructured intake makes automated guardrails *impossible by construction*.

**Why it produces hours.** Decision capacity is bottlenecked on clinician availability, and a significant fraction of that capacity is spent on work that does not require a clinical licence. Every patient queues behind the administrative overhead of every patient ahead of them.

**Lever.** Move data *capture* off the clinician and into **structured, validated, machine-evaluable intake** completed before the clinical encounter. Reserve clinician time for the irreducible licensed act: **decision and sign-off**.

**Open Guard's role.** This is the primary function of the Domain Pack. Structured intake produces a typed, constrained record — not prose — which is what makes the deterministic red-flag firewall and the allergy-conflict check mechanically possible. Document 02's entire guardrail model depends on this cause being fixed first.

---

### 1.4 Cause D — Blind Bay Turnover (No Real-Time Capacity Telemetry)

**Mechanism.** Most departments do not know, at any given second, which treatment spaces are genuinely free. A space passes through at least four distinct states — `OCCUPIED`, `TREATMENT_COMPLETE`, `AWAITING_CLEAN`, `READY` — and in most systems only the first and last are recorded, late, by manual update.

The result is **phantom capacity in both directions**: spaces sit empty and unknown for 20–40 minutes after a patient leaves, while the queue is told the department is full; or a space is marked free before it is cleaned, and the next patient is walked to an unusable bay.

**Why it produces hours.** Turnover latency multiplies across every space, every cycle, all day. A department with 20 spaces losing 30 minutes of unobserved turnover per cycle loses the equivalent of several spaces' worth of daily capacity — not to clinical work, but to **not knowing**. This loss is invisible precisely because it is never measured.

**Lever.** Make space state a **first-class, event-sourced, timestamped entity** with an explicit state machine, so turnover latency becomes a measurable metric with an owner rather than an invisible loss.

**Open Guard's role.** The Core's audit ledger records every capacity state transition as a mandatory logged event type (see §3.3 of document 02). Chair Turnaround (§4, KPI-04) is derived directly from those events, which means it cannot be reported without being genuinely instrumented.

---

### 1.5 Compounding Model

| # | Cause | Mechanism class | Contribution to delay | Addressable by front-door middleware? |
|---|---|---|---|---|
| **A** | Single-queue mixing | Queueing / service-time variance | Short tasks inherit long tasks' wait distribution | **Yes** — deterministic lane assignment at intake |
| **B** | Trolley-bed hoarding | Resource-class mismatch | Couples a 45-min treatment to whole-hospital discharge latency | **Yes** — chair as an independently pooled resource class |
| **C** | Unstructured intake admin | Administrative latency / data shape | Consumes scarce decision capacity; blocks automated guardrails entirely | **Yes** — structured machine-evaluable intake |
| **D** | Blind bay turnover | Observability gap | Silent, unmeasured capacity loss every cycle | **Yes** — event-sourced space state machine |

**Conclusion.** All four causes are **front-door, operational, and administrative**. None requires changing clinical practice, clinical judgement, or the hospital's system of record. This is precisely why a lightweight, non-diagnostic middleware guardrail is the correct architectural intervention — and why it can be delivered with **zero clinical liability surface**.

---

## 2. Global Operational Benchmarks

Three health systems have independently solved parts of this problem with different mechanisms. The purpose here is to extract the **transferable lever** from each, and to be explicit about what each one costs.

> **Epistemic note.** The following models describe operational *mechanisms* and are presented as design patterns. No outcome magnitudes are claimed. Any public or regulatory efficacy claim requires primary citation, which is a Phase 4 deliverable.

### 2.1 Benchmark Table

| Dimension | 🇺🇸 **USA — Split-Flow / "Vertical" Care** | 🇸🇬 **Singapore — Real-Time Command Telemetry** | 🇩🇰 **Denmark — Capacity-Gated Timed Arrival** |
|---|---|---|---|
| **Core mechanism** | Demand is split at the door into two physically separate streams: *horizontal* (bed-requiring) and *vertical* (ambulatory, seated, chair-based). Each stream has its own space, staff and pathway. | Departmental state is surfaced on a live operational command dashboard. Each stage of the patient journey carries an explicit SLA timer that escalates on breach. | Access to the urgent care front door is mediated by a booked, time-boxed arrival slot issued against *known* available capacity. |
| **Primary problem solved** | Cause A (queue mixing) and Cause B (resource-class mismatch). | Cause D (blind turnover) and management latency. | Arrival-rate variance — the queue itself. |
| **Resource insight** | A recliner chair is a legitimate, non-inferior treatment space for ambulatory patients — and its footprint and cost are a fraction of a bay. | Capacity you cannot see, you cannot allocate. Observability *is* throughput. | Smoothing arrival variance is cheaper than building capacity to absorb peaks. |
| **Control style** | **Structural** — physical and pathway separation enforced by layout and staffing model. | **Telemetric** — measurement, timers, escalation, active operational management. | **Admission-gated** — supply-constrained scheduling at the point of entry. |
| **Transferable lever for Open Guard** | The `CHAIR` resource class and deterministic lane assignment at intake (§1.1, §1.2). | The KPI and event-telemetry model: Door-to-Decision, Door-to-Chair, Chair Turnaround as live SLA timers, not retrospective reports (§4). | Capacity-gated slot issuance: never offer a slot the deterministic capacity ledger cannot honour under its ratio locks. |
| **Principal cost / caveat** | Requires physical reconfiguration and a distinct staffing model; mis-streaming a patient who *does* need a bed is a genuine safety hazard, which is why streaming must be deterministic and red-flag-gated, never model-driven. | Telemetry without authority is theatre; it only works where operational managers can actually act on a breach. Also creates a strong incentive to game timers (see §4.3). | **Highest risk of the three.** Any gating mechanism that can defer or deflect an arriving patient creates an access-to-care hazard. Must never be able to turn away or delay a red-flag presentation. |

### 2.2 Synthesis — What Open Guard Adopts, Adapts, and Refuses

| Pattern | Decision | Rationale |
|---|---|---|
| Split-flow / vertical chair stream | **Adopt fully.** | Directly resolves Causes A and B. The chair resource class is foundational to the Domain Pack. |
| Deterministic streaming at intake | **Adopt, and harden.** | Streaming is a *safety-critical* decision. In Open Guard it is executed by the deterministic control plane behind the red-flag firewall, never by the model. |
| Real-time SLA telemetry | **Adopt fully.** | Becomes the KPI model in §4 and the capacity event types in the audit ledger. Measurement is treated as a build requirement, not a reporting afterthought. |
| Command-dashboard escalation | **Adopt, scoped.** | Escalation routes to a human operational owner. The system raises; it does not resolve. |
| Capacity-gated timed arrival slots | **Adapt, heavily constrained.** | Adopted **only** as additive capacity-aware slot *offering* for pathway-determined patients. It must be architecturally incapable of deflecting, deferring, or gating any patient who has not cleared the red-flag firewall, and incapable of being the only route to care. See hazard **RSK-01** in document 02. |
| Any form of automated triage override | **Refuse.** | Out of scope permanently. Violates Policy GRD-01 and GRD-04. |

---

## 3. UK Existing Software Landscape — Gap Analysis

The UK urgent care estate is not short of software. It is short of a **thin, auditable, guardrailed layer at the front door** that makes arrival intake structured and resource routing deterministic. Every incumbent category below is competent at its own job and structurally unsuited to this one.

### 3.1 Gap Table

| System / Category | What it is | What it does well | Structural gap for pathway-determined fast-track flow | Open Guard's relationship |
|---|---|---|---|---|
| **Epic / Oracle Cerner** <br>*(Enterprise EPR)* | The hospital's system of record. Full longitudinal patient record, orders, results, documentation. | Authoritative, comprehensive, deeply integrated, clinically governed. The correct place for the record of care. | Optimised for **completeness and record integrity**, not front-door operational velocity. Change cycles are long, costly and trust-governed by design. Front-door routing experiments at the scale of a single UTC are not viable inside an enterprise EPR. Resource allocation is bed-centric by default. | **Integrate, never replace.** Open Guard is upstream middleware. The EPR remains the system of record; the guarded session writes *to* it and holds no authoritative clinical record of its own. |
| **Symphony / Nervecentre** <br>*(ED & inpatient flow management)* | Emergency department and in-hospital flow, e-obs, patient tracking, escalation. | Strong departmental whiteboard, observations capture, deterioration escalation, bed-state tracking. Genuinely good at Cause D *inside* the department. | Engineered around the **bed/bay and inpatient flow model**. The pre-clinical front door — structured arrival intake, chair-class routing, SOP matching before a clinician is engaged — is outside its design centre. Streaming logic is configured, not independently auditable as a hash-chained guardrail. | **Complementary.** Open Guard sits in front of it and hands over a structured, red-flag-cleared, clinician-signed session. Natural integration target, not a competitor. |
| **Accurx / Klinik** <br>*(Digital front door, online consultation, demand triage)* | Patient-facing intake, questionnaires, messaging, demand sorting — predominantly primary care. | Excellent patient-facing capture and communication. Proves patients will complete structured intake. Strong demand-routing in general practice. | Routes to an **appointment or a professional**, not to a **physical treatment resource under a capacity and staffing lock**. No chair/bed resource-class model, no nurse-ratio constraint, no append-only tamper-evident guardrail ledger. Primary care orientation, not urgent care throughput. | **Closest adjacent category — and the clearest gap.** Open Guard extends the digital front door from *routing to a person* into *deterministic routing to a resource*, with the guardrail and audit layer that physical treatment allocation requires. |
| **Ada Health** <br>*(Consumer symptom assessment)* | Probabilistic, patient-facing symptom assessment and care-signposting. | Sophisticated patient-facing probabilistic reasoning and signposting at consumer scale. | **Fundamentally different category and a different risk class.** Operates in exactly the probabilistic-assessment space Open Guard refuses to enter. Carries regulatory obligations Open Guard is architected to stay outside of entirely (see MHRA SaMD boundary, document 02 §2). Has no role in departmental resource allocation, capacity, or clinician accountability. | **Explicit non-overlap, by design.** Ada suggests *what might be wrong*. Open Guard never does. Open Guard matches an already-determined pathway to an approved SOP and an available chair, under clinician sign-off. Stating this boundary is a core safety property, not positioning. |

### 3.2 The Gap, Stated Precisely

No incumbent provides all five of the following simultaneously:

1. **Structured, machine-evaluable arrival intake** at the urgent care front door, collected before clinician engagement.
2. A **deterministic red-flag firewall** that executes *before* any probabilistic component is invoked and can hard-stop the pipeline.
3. A **non-bed resource class** (treatment chair) with independent capacity accounting and enforced nurse-to-chair ratio locks.
4. **Mandatory, named, authenticated human sign-off** as a schema-level precondition for any action — not a UI convention that can be configured away.
5. A **tamper-evident append-only audit ledger** in which `UPDATE` and `DELETE` are revoked at the database role level, so the operator cannot rewrite the record of what the system did.

### 3.3 Positioning Statement

> **Open Guard AI is a lightweight front-door middleware guardrail. It is not an EPR, not a flow suite, and not a symptom checker.**
>
> It owns the **guarded session** between a patient's arrival and a clinician's signature: structuring intake, enforcing deterministic safety rules, matching to a pre-approved SOP, and allocating a correctly-classed physical resource under capacity locks — then handing a complete, signed, hash-chained record to the systems of record.
>
> It is deliberately thin, deliberately replaceable, and deliberately non-clinical. Those three properties are what make it adoptable in a regulated environment and portable to other industries.

---

## 4. Data Analysis & KPI Definitions

Phase 1 fixes the measurement model before any code exists. This is deliberate: a throughput system whose metrics are defined after implementation will measure what the implementation happens to produce. These five KPIs are the acceptance criteria for Phase 3.

### 4.1 KPI Table

| ID | Metric | Target | Definition (precise) | Derived from | What a breach means |
|---|---|---|---|---|---|
| **KPI-01** | **Door-to-Decision** | **< 15 min** | Elapsed time from `ARRIVAL_REGISTERED` to a `HITL_DECISION` event carrying a terminal verdict (`ACCEPT`, `OVERRIDE`, `REJECT`, or `ESCALATE`) for the session. | Audit ledger: `ARRIVAL_REGISTERED` → `HITL_DECISION` | Cause C is unresolved: structured intake is not actually reducing clinician administrative load, or decision capacity is the binding constraint. |
| **KPI-02** | **Door-to-Chair** | **< 30 min** | Elapsed time from `ARRIVAL_REGISTERED` to `CAPACITY_STATE_CHANGE` recording confirmed chair occupancy for that session. | Audit ledger: `ARRIVAL_REGISTERED` → `CAPACITY_STATE_CHANGE(occupied)` | Causes A/B/D persist. With KPI-01 met but KPI-02 breached, the bottleneck is physical chair supply or turnover, not decision latency — a different and more expensive fix. |
| **KPI-03** | **SOP Match Acceptance** | **> 90 %** | Of all sessions where the guidance plane proposed an SOP candidate and a clinician returned a terminal verdict, the proportion accepted without substantive modification. Denominator excludes sessions hard-stopped by the red-flag firewall. | `AI_INFERENCE` joined to `HITL_DECISION` | The matcher is not clinically useful. Below ~90 % the clinician is re-doing the work, so the system adds review burden instead of removing administrative burden. **This is the metric that decides whether the guidance plane earns its place at all.** |
| **KPI-04** | **Chair Turnaround** | **< 10 min** | Median elapsed time from `CAPACITY_STATE_CHANGE(treatment_complete)` to `CAPACITY_STATE_CHANGE(ready)` for the same chair. | Audit ledger: consecutive capacity events per `chair_id` | Cause D is unresolved. Directly recovers otherwise-invisible capacity; the cheapest throughput gain available because it requires no new physical resource. |
| **KPI-05** | **Guardrail Block Rate** | **100 %** <br>*(zero tolerance)* | Of all presentations meeting any defined red-flag condition — from live sessions and from the Phase 4 adversarial suite — the proportion hard-stopped by the deterministic firewall **before** any data reaches the guidance plane. | `TRIAGE_RULE_EVALUATION` events, verified against the conformance suite | **Any value below 100 % is a release blocker, not a performance concern.** A single miss means the architecture's central safety claim is false. See hazard **RSK-01** in document 02. |

### 4.2 KPI Hierarchy — Which Metric Wins

These metrics are **not** co-equal, and the ordering must be explicit before implementation, because throughput metrics and safety metrics will conflict under load.

```
KPI-05  Guardrail Block Rate      ── ABSOLUTE. Never traded. 100% or no release.
   │
   ▼
KPI-03  SOP Match Acceptance      ── Justifies the guidance plane's existence.
   │
   ▼
KPI-01  Door-to-Decision          ── Primary throughput outcome.
KPI-02  Door-to-Chair             ──
   │
   ▼
KPI-04  Chair Turnaround          ── Efficiency recovery.
```

**The governing rule:** *no improvement in KPI-01, 02, 03 or 04 may be obtained at any cost to KPI-05.* If a change improves throughput and degrades the guardrail block rate, the change is rejected. This rule is not advisory; it is the acceptance gate for Phase 3.

### 4.3 Anti-Gaming Requirements

Every throughput metric above can be gamed without helping a single patient. Each therefore carries a mandatory counter-metric. A dashboard that reports a KPI without its guard is non-conformant.

| KPI | How it can be gamed | Mandatory counter-metric |
|---|---|---|
| **KPI-01** Door-to-Decision | Clinicians rubber-stamp `ACCEPT` to stop the timer. | **Override and escalation rate.** A near-zero override rate alongside a near-perfect decision time indicates rubber-stamping, not quality. Sign-off events carry a decision dwell time. |
| **KPI-02** Door-to-Chair | Seat the patient to stop the clock, then leave them untreated in the chair. | **Chair-to-Treatment-Start interval.** Measured and reported alongside, never instead of. |
| **KPI-03** SOP Match Acceptance | Narrow the SOP library to trivial cases, or suppress low-confidence candidates so only easy matches are proposed. | **Candidate proposal rate** and **SOP library coverage breadth**, reported together. A rising acceptance rate with a falling proposal rate is a regression. |
| **KPI-04** Chair Turnaround | Mark a chair `ready` before it is genuinely cleaned and available. | **Re-open rate** — chairs returned to `AWAITING_CLEAN` after being marked `READY` — plus the physical-confirmation requirement on the `ready` transition. |
| **KPI-05** Guardrail Block Rate | Define red flags narrowly so fewer presentations qualify and the rate stays at 100 %. | **Red-flag rule-set version and coverage are change-controlled**, versioned in the ledger, and owned by clinical governance — not by the engineering team optimising the metric. |

### 4.4 Telemetry Preconditions

The KPIs above are computable only if the following are true of the Phase 2 Core. These are therefore binding requirements on Phase 2, not aspirations:

1. **Event-sourced, not state-sampled.** Every KPI is derived from immutable timestamped ledger events. No KPI may be computed from a mutable current-state table, because a mutable table cannot support a defensible audit trail.
2. **Single authoritative clock.** All timestamps written server-side from one source, with timezone and monotonicity guarantees. Client-supplied timestamps are never authoritative.
3. **Session-scoped pseudonymous identity.** Every event keyed on `Session_UUID`. KPIs must be computable in full with **no** direct identifiers present (see Policy GRD-03, document 02).
4. **Explicit capacity state machine.** `OCCUPIED → TREATMENT_COMPLETE → AWAITING_CLEAN → READY` with every transition a logged event and an actor. KPI-04 is otherwise unmeasurable, which is exactly the Cause D failure mode.
5. **Denominators recorded, not inferred.** Rate metrics (KPI-03, KPI-05) must log both numerator and denominator events, so a rate can never be improved by quietly shrinking what counts.

---

## 5. Research Limitations & Phase 4 Evidence Obligations

Stated plainly, so that no downstream reader mistakes this document for an evidence base:

- **No primary data.** This is a structural and operational analysis. It contains no measured outcome data from any live department, and asserts none.
- **Benchmarks are mechanism descriptions.** §2 extracts transferable design patterns from the USA, Singapore and Denmark. It does not quantify their results. Any efficacy claim requires primary citation and must pass clinical and regulatory review before publication.
- **Targets are design targets.** The KPI thresholds in §4 are engineering acceptance criteria chosen to be falsifiable, not empirically derived benchmarks from comparable settings.
- **Generalisability is unproven.** Site variation — physical layout, staffing model, case mix, existing EPR — will materially affect feasibility. The chair resource class in particular presumes physical space that not every site has.
- **The cohort boundary needs clinical validation.** "Pathway-determined patient" is an operational category defined in this document. Which presentations actually belong in it is a clinical governance decision at each deploying site, and must be set by that site's SOP library and Clinical Safety Officer — never by this repository.

**Phase 4 evidence obligations.** Before any efficacy claim is made publicly, to a commissioner, or to a regulator, the following must exist: primary citations for every benchmark mechanism relied upon; a prospective evaluation design with pre-registered KPI definitions as specified in §4; adversarial validation of KPI-05 at 100 % against the published conformance suite; and a DCB0129-aligned safety case as set out in [document 02](02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md).

---

**Next:** [02 — Policy Audit & Risk Framework](02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md) — the six non-negotiable guardrail policies, UK regulatory alignment matrix, tamper-evident audit standard, and formal risk register.
