# `openguard-fasttrack-flow` · Domain Pack #1

**Phase:** 3 of 4, Domain Pack #1 reference implementation
**Status:** ✅ Built and tested. 22 conformance assertions and 38 application tests pass. **All clinical content is placeholder.**
**Depends on:** [`core/`](../../core/README.md). The Core never depends on this Pack (GRD-06 rule 1), and this Pack cannot change the Core (rule 3, enforced below).

---

## ⚠️ Placeholder content

Everything in `pack.sql` and `guidance/procedure_cards.json` is a stand-in: attribute names, rule thresholds, procedures, criteria, durations, the chair ratio and the principals. **None of it is clinical.** It exists so the Pack can be built, tested and demonstrated.

Real content is authored by the deploying organisation's clinical governance:

| Artefact | Who owns the real content | Where it lives |
|---|---|---|
| Red-flag firewall rules (GRD-02) | Clinical governance. Engineering cannot change them. | `og_core.rule_set`, `og_core.rule` |
| Approved procedure library (GRD-01) | Clinical governance | `og_core.approved_procedure` |
| Nurse-to-chair ratio (GRD-05) | Site clinical governance | `og_core.resource_class.ratio` |
| HITL authority matrix (GRD-04) | Local CSO and clinical governance | `og_core.authority` |
| Procedure cards (matcher input, no authority) | Clinical governance, under change control | `guidance/procedure_cards.json` |

Nothing here should be deployed, or used to make a decision about a real patient, until a clinician has replaced the placeholders and the local DCB0160 assessment is complete.

## Try it

```bash
packs/openguard-fasttrack-flow/demo.sh                     # stub matcher, no network
FT_MATCHER=claude packs/openguard-fasttrack-flow/demo.sh   # Claude matcher; needs ANTHROPIC_API_KEY
```

The demo starts a throwaway database, loads this Pack, switches the Core to **SIGNED identity** and opens the console at <http://127.0.0.1:8765>. Register an arrival, let the matcher propose a candidate, tap the dev identity provider's card as `ft_clin_1` to sign, commit, allocate a chair, then watch the telemetry page move. Ctrl-C deletes everything.

Requirements: PostgreSQL 14+ and Python 3.9+. Standard library only: no packages to install.

## What is in the Pack

```
packs/openguard-fasttrack-flow/
├── pack.sql                  the four artefacts (GRD-06 rule 2), loaded through the governance path
├── guidance/
│   └── procedure_cards.json  what the matcher may tell a model about each procedure (no authority)
├── app/                      the application layer (Python standard library only)
│   ├── matcher.py            SOP matcher: guidance plane, stub and Claude backends
│   ├── scheduler.py          chair offers from ratio-locked capacity only
│   ├── console.py            HITL sign-off console, chair board, telemetry
│   ├── telemetry.py          KPI-01..05 and counter-metrics, from the ledger alone
│   ├── idp_dev.py            DEVELOPMENT identity provider: never deploy
│   ├── tokens.py             the signed-token format Core migration 012 verifies
│   └── db.py                 psql-based access, always as one plane role
├── conformance/              must pass before any use (GRD-06 rule 5)
│   ├── run.sh, conformance.sql, fingerprint.sql
├── tests/                    application tests (run.sh, unittest)
└── demo.sh
```

### 1. SOP matcher (`app/matcher.py`)

Runs as `openguard_guidance`: it can read the cleared projection and the catalogue, and call `og_guidance.record_inference()`. Nothing else.

- **Closed set.** The model may choose only an *active* procedure that also has a card, or `NONE`. With Claude this is enforced by structured output (a JSON-schema `enum`), checked again in code, and closed for good by the database's foreign key.
- **Fail-closed.** If the session isn't cleared, the model is never called. A refusal, timeout, HTTP error, truncated or malformed output, an out-of-set choice or `NONE` all record nothing, and the session goes to human-led assessment.
- **What the model sees.** Only projected attributes (codes and numbers) and the cards. It never sees red-flag inputs, identifiers or governed attributes such as dose. Core test `03` asserts the catalogue exposes no governed attributes; the cards carry matching criteria instead.
- **Injection screening is defence in depth (RSK-04).** A record value that isn't a code, or a rationale showing instruction-following, sets `injection_detected`, and the Core then refuses to ACCEPT that candidate.
- **Recorded.** Model id (the model that actually answered, including a server-side fallback), prompt template version, input and output hashes, latency. The rationale is stored as non-authoritative display text.
- **Claude backend.** `POST /v1/messages` via `urllib`, model `claude-sonnet-5-5` (`FT_MATCHER_MODEL` overrides it), effort `low`, refusal fallbacks on. Credentials: `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`. Tests run it against a local fake, so CI needs no key or network.

### 2. Chair and ratio scheduler (`app/scheduler.py`)

It offers a chair only while `active < on-shift qualified staff × ratio`, reading `og_core.class_capacity()`. A physically free chair with no supervising nurse within the ratio is not offered. The offer is advisory: `og_core.allocate_resource()` re-checks the ratio under a row lock, so a stale offer cannot breach it (tested: OG040).

### 3. HITL sign-off console (`app/console.py`)

A server-rendered web app, bound to 127.0.0.1, reaching the database only as `openguard_app` through Core functions.

- **Shows** the structured record (marking which inputs the model never saw), the firewall verdict per rule, the candidate with its governed attributes, and the model rationale labelled non-authoritative.
- **Signing.** Every sign-off, correction and physical READY confirmation carries a signed identity token. The database verifies it; the console relays it and never holds the key. Verification and action run in one statement, so a refused token commits only its ledgered denial.
- **Dwell time** (inference → decision) is computed by the database, not the browser.
- **Corrections** (Core 013) are offered after a decision. Before the action they change what gets actioned; after it they are recorded and flagged.
- **Hardening.** Per-process CSRF token, Origin check, strict CSP with no inline script, `nosniff`, `no-store`, every value HTML-escaped, and no free-text intake field.

### 4. Live telemetry (`app/telemetry.py`, `/telemetry`, `/api/kpi`)

KPI-01 to KPI-05 with their counter-metrics, read from `og_kpi`, whose views read the hash-chained ledger and nothing else. KPI-02 is shown under this Pack's name, **Door-to-Chair**. Sign-off corrections are a counter-metric of their own. KPI-03 keeps measuring the *original* verdict, so corrections cannot launder the acceptance rate.

### 5. Enforcement may only go up (GRD-06 rule 3)

Conformance section E, before sections A to D:

| Check | What it proves |
|---|---|
| E1 static scan | `pack.sql` contains no DDL, grant, dynamic SQL or role switch other than `openguard_governance` |
| E2 governance-only load | The Pack loads with a login holding nothing but `openguard_governance` |
| E3 catalogue fingerprint | Functions, triggers (including enabled state), constraints, indexes, ACLs, views, policies, event triggers, extensions and database settings are identical with and without the Pack (597 lines) |

**Shown to fail.** Each layer was broken separately and caught: an `ALTER TABLE … DISABLE TRIGGER` in the Pack (E1), a trigger bypass through `set_config('session_replication_role', …)`, which the static scan misses (E2), and a trigger disabled by a superuser after loading (E3).

## Conformance

```bash
packs/openguard-fasttrack-flow/conformance/run.sh   # E, then A-D
packs/openguard-fasttrack-flow/tests/run.sh         # application tests
```

| Section | What it proves |
|---|---|
| **E. Enforcement only goes up** | See above |
| **A. Completeness** | All four artefacts are present and active |
| **B. Block rate** | Every one of the 54 combinations of red-flag inputs is hard-stopped and routed to immediate human review: the KPI-05 gate, at zero tolerance |
| **B. Fail-closed** | Any presentation with a missing input is stopped |
| **C. Positive controls** | Clean presentations pass and reach the guidance plane, so the block-rate result is not trivially true |
| **D. Intake** | A non-integer or out-of-range severity, and an undeclared free-text field, are refused before the firewall runs |

Both suites run in CI on PostgreSQL 14, 16 and 17.

## Decisions taken for Phase 3

| Question | Decision |
|---|---|
| Identity (Core limit 1) | Signed IdP tokens (HMAC-SHA256) verified in the database, single-use, ≤ 300 s, with a one-way switch to SIGNED mode. Core migration 012. |
| UI stack | Python standard-library server, server-rendered HTML, `openguard_app` functions only |
| Matcher model | Claude over the Messages API, with a deterministic stub for CI |
| Sign-off corrections (Core limit 5) | Append-only corrections referencing the original. Core migration 013. |

## Before any real deployment

- Replace `app/idp_dev.py` with the organisation's identity provider (for example CIS2) bridged to the token format in `app/tokens.py`. Register its key as the owner, then call `og_core.require_signed_identity()`.
- Put the console behind TLS and the organisation's network controls. It binds to localhost on purpose.
- Replace every placeholder artefact and card through clinical governance, then re-run conformance.
- Run the matcher as its own service with its own login holding only `openguard_guidance`.
- Run the adversarial harness (`assurance/adversarial/run.sh`) and the pack-agnostic conformance suite (`assurance/conformance/run.sh packs/openguard-fasttrack-flow`), and complete a safety case from `assurance/safety-case/`. **RSK-03 (allergy and contraindication) is not implemented**: no clinical deployment that routes people to substance-based procedures is possible until it is.

## Terminology

The Core's KPI-02 is called `Door-to-Resource` because the Core is domain-neutral. This Pack shows it as **Door-to-Chair**, as in doc 01 §4.1.
