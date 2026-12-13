# Contributing

Thank you for looking. Open Guard AI makes one claim: **a language model may suggest, but it must never be the thing that decides.** Contributions are judged by whether they make that claim more true, or show where it is false.

## Set up

```bash
git config core.hooksPath .githooks   # once per clone: blocks secrets, keys and dumps
core/tests/run.sh                     # PostgreSQL 14+ and Python 3.9+; no other dependency
```

## Invariants

These are not up for casual revision. A PR that weakens one will be declined, however convenient it is.

1. **Every guardrail is enforced at L1 or L2.** That means a database constraint, trigger or privilege (L1), or a deterministic rule engine (L2). A control implemented by adding text to a system prompt, or by asking the model to behave, is not a control and will be declined.
2. **Every security claim gets a test, ideally one that fails when you remove the control.** Before you open the PR, break your own fix in a scratch copy and confirm the test goes red. A test that has never failed proves nothing (see `core/README.md`, "How we know the tests can fail").
3. **The ledger is append-only and the hash format is frozen.** No migration may update, delete or truncate ledger rows, or change how `entry_hash` is computed. A format change needs a versioned successor and a verifier that understands both.
4. **Migrations are forward-only.** Never edit an applied file in `core/migrations/`; `migrate.sh` refuses changed checksums. Add the next numbered file instead.
5. **The Core stays domain-agnostic.** No clinical, SOP or Domain Pack vocabulary in `core/` (`10_core_without_pack` checks this).
6. **The privilege surface lives in one file.** All grants go in `core/roles/grants.sql`. Every `SECURITY DEFINER` function sets `search_path = pg_catalog, pg_temp`.
7. **Unauthenticated input to a permanent store is bounded.** Anything that can reach the ledger or `og_ident` before authentication is shape-checked and length-bounded, and a malformed value is recorded as a hash, never verbatim.
8. **Synthetic data only.** No real patient data, staff identities or database dumps, ever.

## What is most valuable

In order:

1. **A guardrail bypass with a failing test.** See [SECURITY.md](SECURITY.md#a-guardrail-bypass-please-open-a-public-issue-or-pr). This is the best contribution there is.
2. **A missing or under-rated hazard** in the risk register (`docs/phase-1/02`), or a control mapped to the wrong standard.
3. **A gameable KPI.** A metric that can improve without patient flow improving is a defect.
4. **Closing a documented limit** in `core/README.md` §6, with tests.

Clinical, regulatory and information-governance review is explicitly invited. Open an issue that references the document and section.

## Before you open a PR

- `core/tests/run.sh` passes locally.
- New behaviour has a test, and you have seen that test fail without your change.
- `sh .githooks/pre-commit --all` is clean.
- Errors raised by new guards use a catalogued `OG0xx` SQLSTATE (`core/migrations/001_foundation.sql`).

Reporting a vulnerability in the software itself (rather than a guardrail bypass)? Use the private channel in [SECURITY.md](SECURITY.md).
