# `core/`: the Universal Guarded Core

**Phase:** 2 of 4, Universal Guarded Core
**Status:** ✅ Built and tested. 403 assertions across 16 suites, all passing. Phase 3 added signed identity (012) and sign-off corrections (013); Phase 4 added clearance currency (014). Security audit: [SECURITY.md](../SECURITY.md#audit-history).
**Specification:** [docs/phase-1/02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md](../docs/phase-1/02_POLICY_AUDIT_AND_RISK_FRAMEWORK.md)

---

## 1. What lives here

`core/` is the domain-agnostic half of Open Guard AI, the part a fork keeps. It contains no clinical logic, no SOPs and no urgent-care vocabulary. It doesn't reference Domain Pack #1, and a test (`10_core_without_pack`) checks that no Core function body names a domain concept.

The Core makes the Phase 1 guardrails **structural**. Each one is a PostgreSQL constraint, trigger or privilege boundary, so it holds when the model is wrong, degraded or adversarially manipulated. It also holds when the application has a bug, and against the table owner and superusers wherever PostgreSQL allows that.

> A language model may suggest. It must never be the thing that decides.

## 2. Run it

Requirements: PostgreSQL 14+ (tested on 16.3) and Python 3.9+ (standard library only). No extensions are needed.

```bash
core/tests/run.sh                  # full suite against a throwaway cluster
PGDATABASE=mydb core/migrate.sh    # apply the Core to a database (libpq env vars)
core/audit/verify.sh --anchors anchors.jsonl --run-log runs.jsonl   # scheduled verification job
```

`run.sh` creates a temporary cluster that listens only on a Unix socket in a temp directory, applies the Core, runs every suite in a fresh database, and deletes the cluster on exit. Set `PG_BIN` if `psql` isn't on your `PATH`; Postgres.app is detected automatically.

## 3. How each guardrail is enforced

Phase 1 permits a control to be claimed as enforced only at **L1** (database schema) or **L2** (deterministic rule engine). Every safety-critical control below is L1.

| Guardrail | Mechanism | Binds the owner / superuser? | Suite |
|---|---|---|---|
| **GRD-01** Closed-set guidance | `ai_inference` has a foreign key into `approved_procedure`, so a hallucinated candidate fails on insert. Governed attributes are immutable and reached only by the owner role. The rationale column is read by no decision logic (checked against the catalogue). | FK: yes · immutability: trigger | `03` |
| **GRD-02** Pre-AI firewall | A deterministic rule engine over typed intake. It fails closed when an attribute is absent, when no rule set is active, or on any error. A STOP is terminal. The guidance plane can read only sessions that passed, and a forged PASS is rejected by trigger. Rules are editable only as DRAFT and activated by an authenticated approver. | trigger: yes | `04` |
| **GRD-03** Pseudonymisation | Identifiers sit in `og_ident`, where the guidance role has no USAGE. Intake has no text type, so free text can't carry identifiers. `Session_UUID` is random v4. Re-identification goes through one authorised, coded-purpose, fully logged function. Authentication can't be forged with a session variable. | privilege | `05` |
| **GRD-04** Human sign-off | `action.decision_id` is NOT NULL with a foreign key. The sign-off trigger requires an authenticated human with a current registration and authority for the action class, and attribution is taken from the principal record. Rules: one decision per session, one decision per authentication (no bulk sign-off), and no ACCEPT on an injection-flagged candidate. | trigger: yes, no break-glass | `06` |
| **GRD-05** Ratio locks | The allocation trigger locks the class row and checks `active ≤ staff × ratio`. An unset ratio refuses allocation. Classes are non-fungible. A staffing change re-evaluates the ratio and logs BREACH instead of hiding it. The state machine requires a named person to confirm READY. | trigger: yes | `07`, `ratio_race` |
| **Signed identity** (012) | The identity provider signs a short-lived, single-use HMAC-SHA256 token; `og_core.authenticate_token()` verifies it in the database. Keys are readable by the owner only. ASSERTED → SIGNED is a one-way switch, and in SIGNED mode `authenticate()` refuses every call. | trigger + privilege | `12` |
| **Sign-off corrections** (013, §3.2(c)) | A correction is an append-only record that references the original and is held to the sign-off standard. Actions follow the decision in force. One authentication signs one thing. | trigger: yes | `13` |
| **Clearance currency** (014, GRD-02) | A clearance holds only while its PASS was made under the rule set that is ACTIVE now, with the same content hash. Otherwise the session leaves the guidance projection, and inference, ACCEPT/OVERRIDE and actions refuse it (`OG015`). Found by the Phase 4 harness (ADV-UT-020). | trigger + definer check | `14` |
| **Input bounds** (Sentinel audit) | Every argument to `authenticate()`, which runs before authentication and logs denials permanently, is shape-checked and bounded; a malformed value is stored only as its SHA-256. | function + table CHECK | `11` |
| **GRD-06** Core/Pack boundary | The Core builds, runs and fails safe with no pack loaded. | n/a | `10` |
| **§3.2** Tamper-evident ledger | REVOKE plus a trigger on UPDATE, DELETE and TRUNCATE. SHA-256 chaining is computed in-transaction, with a gap-free sequence. Canonical JSON is verified byte-identical across two implementations. There is an in-database verifier and an independent Python verifier with external anchors, and verification runs are logged outside the ledger. | trigger; detection where a superuser bypasses it | `01`, `02`, `verifier_tests` |
| **§3.3** Mandatory events | All five types are emitted by triggers in the same transaction as the record. No role can call `append_event` directly. | trigger: yes | `08` |
| **Doc 01 §4** KPIs | KPI-01 to KPI-05 and their counter-metrics are computed from ledger events alone, with no identifiers. | n/a | `08` |

### How we know the tests can fail

A suite that has never failed proves nothing. During development each guardrail was deliberately broken in a copy of the database, and the suite was confirmed to catch it. Mutations included dropping the sign-off trigger, making the firewall fail open on a missing attribute, granting the guidance role access to identifiers, weakening only the ratio arithmetic, and letting the hash function ignore the payload.

Every mutation was caught. The most informative was removing a single `FOR UPDATE` from the ratio lock: 16 concurrent allocations then all succeeded against a limit of 4, and `ratio_race` failed.

## 4. Layout

```
core/
├── migrate.sh             Applies roles, then migrations (forward-only, checksum-tracked), then grants.
├── migrations/            The deterministic control plane, in order:
│   ├── 001_foundation     schemas, default-deny function privileges, error catalogue
│   ├── 002_audit_ledger   append-only hash-chained ledger, canonical JSON, verify_chain()
│   ├── 003_governance     principals, authentication binding, authority matrix, governed content
│   ├── 004_identity_intake  pseudonymisation boundary, Session_UUID, typed intake, re-identification
│   ├── 005_firewall       red-flag rule engine (GRD-02)
│   ├── 006_guidance       the guidance plane's entire surface (GRD-01)
│   ├── 007_hitl           sign-off and actions (GRD-04)
│   ├── 008_capacity       resources, state machine, ratio locks (GRD-05)
│   ├── 009_kpi            KPIs from the ledger alone
│   ├── 010_truncate_guards  statement-level guards for every append-only table
│   ├── 011_input_bounds   bounds every pre-authentication input that reaches the ledger
│   ├── 012_signed_identity  HMAC-signed IdP tokens verified in-database; ASSERTED -> SIGNED ratchet
│   ├── 013_decision_correction  append-only sign-off corrections; actions follow the decision in force
│   └── 014_clearance_currency   a clearance lapses when the rule set that gave it is no longer active
├── roles/
│   ├── roles.sql          six NOLOGIN roles (cluster-level, idempotent)
│   └── grants.sql         the entire privilege surface, in one reviewable file
├── audit/
│   ├── verify_ledger.py   independent verifier (stdlib only) with anchor checks
│   ├── verify.sh          the scheduled job: both verifiers, non-zero exit on any finding
│   ├── export_ledger.sh   CSV export as the read-only verifier role
│   └── anchor.sh          prints the chain head to publish externally
├── lib/pg_env.sh          locates PostgreSQL binaries
└── tests/
    ├── run.sh             the suite runner
    ├── sql/               guardrail invariant tests, one file per guardrail
    ├── concurrency/       parallel allocations against the ratio lock
    ├── verifier/          independent verifier, tamper and anchor cases
    ├── fixtures/          a synthetic, non-clinical test pack
    └── lib/helpers.sql    assertion harness (installed in test databases only)
```

Migrations are numbered SQL files rather than per-concern folders because they form one ordered, transactional sequence against one database. `migrate.sh` records each file's SHA-256 and refuses to continue if an applied file is later edited.

## 5. Roles

| Role | Can | Cannot |
|---|---|---|
| `openguard_owner` | Own all objects; run migrations | Log in (NOLOGIN); mutate any append-only record (blocked by trigger) |
| `openguard_app` | Call the control-plane functions; read operational state | Write any table directly, read identifiers, call `append_event` |
| `openguard_guidance` | Read the cleared projection and catalogue; call `record_inference` | Anything else: one function, two views |
| `openguard_governance` | Write governed content (rules, procedures, authority, ratios) | Touch sessions, decisions or the ledger; edit an active rule set |
| `openguard_verifier` | Read the ledger and KPIs | Write anything, including through a definer function |
| `openguard_reidentifier` | Call the audited `reidentify()` | SELECT identifiers directly |

Errors carry custom SQLSTATEs (`OG001` to `OG071`), catalogued in `migrations/001_foundation.sql` (with `OG071` added in 012, `OG032` in 013 and `OG015` in 014), so callers and tests can tell exactly which guard fired.

## 6. Limits and deliberate deviations

These are stated plainly so nobody mistakes the Core for more than it is.

1. **Identity is verified only in SIGNED mode.** *(Closed by 012, once switched on.)* With an identity key registered and `og_core.require_signed_identity()` called, every guard needs a token the database has verified; a compromised `openguard_app` login can no longer assert a principal. The Core still starts in ASSERTED mode so it can be built and tested without an IdP. What remains: a compromised application holding a fresh token chooses what that one authentication signs, and a compromised IdP can issue any token.
2. **Superusers can bypass triggers.** That is inherent to PostgreSQL. The guarantee is tamper *evidence*: the chain detects alteration, and only an **external anchor** detects a consistent rewrite of the whole chain or truncation of its tail. `anchor.sh` prints the head. Publishing it somewhere the operator can't rewrite is a deployment responsibility, and nothing here does it for you.
3. **The verification run log is a file.** §3.2(b) requires a store separate from the ledger. A deployment must point `--run-log` at a sink the database operator can't edit.
4. **Retention (§3.4) is not implemented.** Expiry that preserves chain verifiability, such as checkpointed segments, has to be designed before any real data is held.
5. **Corrections after an action do not undo it.** *(Corrections themselves: closed by 013.)* A correction made after the action was committed is recorded and flagged `after_action`, but the action stands: reversing something that may already have happened physically is a human act.
6. **KPI-05 shows integrity, not the true block rate.** The ledger proves the firewall acted consistently with its rules and that no stopped session reached the model. Proving a 100% block rate needs ground truth. Phase 4 supplies it per pack: `assurance/conformance` requires 100% over the pack's own corpus and a generated boundary corpus, and `assurance/adversarial` attacks the seams around the firewall. That ground truth is only as complete as the corpus governance writes.
7. **Ledger appends are serialised.** A transaction-scoped advisory lock keeps the sequence gap-free, which caps write throughput and requires READ COMMITTED callers. That is the right trade-off for urgent-care volumes, but it has not been load-tested.
8. **Stricter than specified, where §3.2 left room** (GRD-06 permits stricter):
   - Hash fields are length-prefixed rather than plainly concatenated, which removes boundary ambiguity.
   - `openguard_app` has no INSERT on the ledger; events come only from Core triggers.
   - Re-identification purposes must be codes, never free text.

## 7. Phase 2 exit criteria

| Criterion | Status |
|---|---|
| The schema rejects a consequential write that lacks a valid HITL sign-off, at the database level | ✅ `06`, including direct superuser inserts |
| The ledger rejects UPDATE, DELETE and TRUNCATE by privilege and by trigger, under every application role | ✅ `01` |
| The verifier detects an induced alteration, deletion and genesis-anchor failure, each under test | ✅ `02`, plus re-hashed forgeries, backdating, truncation and consistent rewrites (`verifier_tests`) |
| All five mandatory event types are emitted in-transaction, and every KPI is computable from the ledger alone | ✅ `08` |
| A passing red-flag evaluation provably precedes any guidance-plane invocation, and a violation is detectable by chain replay | ✅ `04`, `02` |
| No identifier reaches the guidance plane in any test path | ✅ `05`, `09` |
