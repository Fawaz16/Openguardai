# Mutation tests for the conformance suite

```bash
assurance/mutation/run.sh
```

A conformance suite that has never been seen failing proves nothing. This suite builds mutants of the Legal skeleton, each breaking exactly one thing, and requires conformance to reject every mutant **at the check it targets**. A mutant rejected by some other check fails the run, because the targeted check never had to work. An unmutated copy must pass, so every rejection is caused by its mutation and not by the copying.

```
python3 assurance/mutation/mutate.py list
```

| Kind | Mutants | Must fail at |
|---|---|---|
| Manifest | path escapes the pack; placeholder status unstated | M1 |
| Static scan | DDL; a `\!` shell escape; GRANT inside a DO body; `set_config('session_replication_role', ...)`; `SET ROLE openguard_owner` | E1 |
| Privilege | a call to an owner-only function the scan has no reason to know | E2 |
| Artefacts | rules never activated; no physical capacity; nobody may sign; no reason codes; the approver may also sign | A1, A3, A4, A6, A8 |
| Corpus | an off-schema input; a rule the corpus names but the pack dropped | B0 |
| Block rate | a threshold weakened from 30 to 20 days; a rule dropped, with a corpus that names no rules | B2 |
| Coverage | a rule no corpus case fires | B6 |
| Over-blocking | a rule that also stops clean cases | C1 |
| Superuser tampers after load | a definer function weakened; ledger triggers disabled; a role setting that turns triggers off | E3 |

The run also checks that the shell-escape mutant's marker file was never created. E1 has to reject the file *before* psql executes it.

**Found while writing it:** dropping a rule from a pack whose corpus names that rule is already caught at B0, before B2 runs. Both paths are kept as mutants, so each check is proven on its own.
