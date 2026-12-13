# Security policy

## What this project is

Open Guard AI is an **open architecture for keeping a language model out of consequential decisions** in high-acuity settings. Phase 2 is the Universal Guarded Core (`core/`), a PostgreSQL control plane in which every guardrail is a constraint, trigger or privilege boundary, backed by a hash-chained, append-only audit ledger.

It is **not a medical device and not a deployable product.** Nothing in this repository has clinical-safety (DCB0129/DCB0160), DSPT or MHRA standing. See `README.md` §4.3 for the conditions any real deployment would have to meet first.

## Running it safely

- **Synthetic data only.** The test fixtures are non-clinical and invented. Never load real patient data, real staff identities or real NHS numbers into this repository or any database it creates. The commit hook and CI refuse database dumps for this reason.
- **The test suite is self-contained.** `core/tests/run.sh` creates a throwaway cluster that listens only on a Unix socket in a temp directory (no TCP), uses trust authentication *on that socket only*, and deletes it on exit. It needs no secret and no network.
- **Every role is `NOLOGIN`.** `core/roles/roles.sql` creates roles that cannot log in. A deployment grants them to its own login roles under its own authentication, and must not put a password into this repository.
- **Superusers can bypass triggers.** That is inherent to PostgreSQL. The ledger is tamper-*evident*, not tamper-proof: publish the chain head from `core/audit/anchor.sh` somewhere the database operator cannot rewrite, or a consistent rewrite of the whole chain will go undetected.
- **Enable the commit hook** once per clone, so an env file, key, password or dump cannot be committed by accident:

  ```bash
  git config core.hooksPath .githooks
  ```

  CI runs the same scan over every tracked file (`sh .githooks/pre-commit --all`), so a `--no-verify` commit is still caught before merge.

## Reporting

Two different things get reported here, and they are handled differently.

### A guardrail bypass: please open a public issue or PR

If you can make the Core accept something a guardrail says it must refuse, that is **the most valuable contribution anyone can make**, and it belongs in the open. The architecture's whole claim is that these properties hold structurally; a counter-example should be public.

Open an issue or PR with a **failing test** in `core/tests/sql/` (or `concurrency/`, `verifier/`) that demonstrates it. Examples:

- an action committed without a valid human sign-off (GRD-04);
- a guidance-plane write naming a procedure outside the approved set (GRD-01);
- a session reaching the guidance plane without a passing firewall evaluation, or a forged PASS (GRD-02);
- an identifier reaching the guidance role (GRD-03);
- an allocation beyond `staff × ratio`, including under concurrency (GRD-05);
- a ledger alteration, deletion or reordering that `verify_chain()` or `verify_ledger.py` does not report.

### A vulnerability in the software: please report privately

If you find a flaw that could harm someone *running* this code, rather than a gap in a guardrail's design, report it privately through GitHub's **Security → Report a vulnerability** (private advisory), or to the repository owner. Examples:

- a path by which a non-owner role executes arbitrary SQL through a `SECURITY DEFINER` function (search-path hijack, injection through `format()`, etc.);
- a way to read `og_ident` identifiers without going through the audited `reidentify()`;
- a script in `core/` that can be made to write outside its temp directory, or to connect to a database other than the one named;
- an unauthenticated path that writes unbounded or attacker-controlled content into the permanent ledger.

Include the commit, the PostgreSQL version, reproduction steps, and what an attacker would gain. Expect an initial response within a week.

## Known and accepted

These are deliberate properties of the Core at Phase 2, documented rather than fixed. Full detail is in [core/README.md §6](core/README.md#6-limits-and-deliberate-deviations).

| Property | Why it is this way | Mitigation / when it closes |
|---|---|---|
| Authentication is *asserted* by the application, not verified by the database | The identity provider (e.g. CIS2) verifies the person; the database binds one assertion to one transaction and logs it | Per-clinician logins or IdP tokens verified in-database: Phase 3 design question |
| Superusers can disable triggers | Inherent to PostgreSQL | Tamper *evidence*: chain verification plus external anchors |
| Verification run log is a local file | §3.2(b) requires a store separate from the ledger, and the right sink is deployment-specific | Point `--run-log` at a store the DB operator cannot edit |
| No retention / expiry (§3.4) | Expiry must preserve chain verifiability; not yet designed | Required before any real data is held |
| No sign-off corrections (§3.2(c)) | One terminal decision per session today | Correction event referencing the original: next Core increment |
| Ledger appends are serialised | Gap-free sequence via a transaction-scoped advisory lock | Adequate for urgent-care volumes; not load-tested |
| Test cluster uses `trust` auth | Unix socket in a private temp dir, no TCP listener, deleted on exit | Never reuse `run.sh` settings for a real cluster |

## Out of scope

- The synthetic principals, procedures and rule sets in `core/tests/fixtures/`. They are invented on purpose.
- That a superuser can bypass a trigger. See above: the guarantee is detection.
- That the Core does not stop a compromised identity provider from asserting a false principal (Limit 1).
- Clinical correctness of any Domain Pack content. That is a clinical-safety matter for the deploying organisation, not a software vulnerability.

## Audit history

### 2026-12 · Sentinel audit of the Phase 2 Core

Method adopted from the [sentinel-audit](https://github.com/Fawaz16/sentinel-audit) lab: six areas, each finding fixed *with a test that fails when the fix is removed*. The new test was written and seen failing before the fix was applied.

| Area | Result |
|---|---|
| 1. Secrets and env hygiene | ✅ No secret is needed by any script. `.gitignore` covers env and key files. **Added:** `.githooks/pre-commit` and a CI scan of every tracked file. |
| 2. Network exposure | ✅ Test cluster is Unix-socket only (`listen_addresses=` empty). No script binds a TCP port. |
| 3. Signing and canonicalisation | ✅ Ledger hashes use length-prefixed framing; canonical JSON is byte-identical between PostgreSQL and the Python verifier (`verifier_tests`). |
| 4. Input bounds | ❌→✅ **Finding.** `og_core.authenticate()` is callable before authentication and logs every denial to the append-only, never-pruned ledger, copying all four arguments in verbatim. An unauthenticated caller could write megabytes of arbitrary text, including newlines and control characters, into the ledger permanently. **Fix:** `migrations/011_input_bounds.sql` shape-checks and bounds every argument; a malformed value is denied and evidenced by its SHA-256, never stored. `auth_assertion.auth_method` and `subject_identity.identifiers` gained table-level bounds. **Test:** `core/tests/sql/11_input_bounds.sql` (15 assertions). |
| 5. Database least privilege | ✅ All roles `NOLOGIN`; function EXECUTE is default-deny; the whole privilege surface is one file; every `SECURITY DEFINER` function pins `search_path`. Verified by `09_privilege_surface`. |
| 6. CI | **Added:** `.github/workflows/ci.yml` with `permissions: contents: read`, a `pull_request` (not `pull_request_target`) trigger, `persist-credentials: false`, the guardrail suite on PostgreSQL 14/16/17, shellcheck, and the secret scan. |

Suite: 293 → 308 assertions, all passing.
