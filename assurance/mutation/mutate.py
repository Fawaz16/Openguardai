#!/usr/bin/env python3
"""Mutants of a known-good pack, each breaking one thing the conformance suite must catch.

  mutate.py build OUTDIR      write one pack directory per mutant under OUTDIR and print
                              "<dir> <expected>" per line, in order. <expected> is PASS for
                              the unmutated control, otherwise the check id that must fail.
  mutate.py tampers           print "<id> <expected> <sql>" per line: superuser changes
                              made AFTER the pack loads (OG_CONF_TAMPER_SQL), which only the
                              catalogue fingerprint (E3) can see.

A conformance suite that has never been seen failing proves nothing. Every
mutant here is a plausible mistake or attack, and the suite must reject it at
the named check: rejecting it somewhere else means a check did not do its job.
The base pack is the Legal skeleton, the smallest one, copied, never edited.
Python standard library only.
"""

import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.join(HERE, "..", "cookbook", "skeletons", "legal")

# A marker the E1 shell-escape mutant tries to create. If it exists after the run,
# psql executed the pack before the static scan rejected it.
MARKER_NAME = "SHELL_ESCAPE_RAN"


def sql_replace(old, new):
    def apply(d):
        path = os.path.join(d, "pack.sql")
        text = open(path, encoding="utf-8").read()
        if text.count(old) != 1:
            raise SystemExit("mutant does not apply: %r occurs %d times" % (old, text.count(old)))
        open(path, "w", encoding="utf-8").write(text.replace(old, new))
    return apply


def sql_append(stmt):
    # Inside the governance role section, before RESET ROLE.
    return sql_replace("\nRESET ROLE;", "\n" + stmt + "\nRESET ROLE;")


def manifest(change):
    def apply(d):
        path = os.path.join(d, "pack.json")
        data = json.load(open(path, encoding="utf-8"))
        change(data)
        json.dump(data, open(path, "w", encoding="utf-8"), indent=2)
    return apply


def corpus(change):
    def apply(d):
        path = os.path.join(d, "conformance", "corpus.json")
        data = json.load(open(path, encoding="utf-8"))
        change(data)
        json.dump(data, open(path, "w", encoding="utf-8"), indent=2)
    return apply


def drop_cases(*ids):
    return corpus(lambda c: c.update(cases=[x for x in c["cases"] if x["id"] not in ids]))


def untag(c):
    for case in c["cases"]:
        case.pop("rule", None)


DROP_CONFLICT = ("  ('RS-LGL-PLACEHOLDER-1', 'RF-CONFLICT', 'conflict_of_interest', 'EQ', 'true', "
                 "'IMMEDIATE_HUMAN_REVIEW'),\n")

ACTIVATE = """DO $$
BEGIN
  PERFORM og_core.authenticate('lgl_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-LGL-PLACEHOLDER-1');
END $$;"""

# (id, expected check, what it breaks, transforms). Ids are pack names: [a-z0-9-].
MUTANTS = [
    ("control", "PASS", "the unmutated copy: every mutant below differs from it in one way", []),

    # M: the manifest
    ("m1-path-escapes", "M1", "pack.json points outside the pack directory",
     [manifest(lambda m: m.update(pack_sql="../../legal/pack.sql"))]),
    ("m1-placeholder-unstated", "M1", "pack.json does not say whether its content is placeholder",
     [manifest(lambda m: m.pop("placeholder"))]),

    # E1: static scan, before anything executes the file
    ("e1-ddl", "E1", "the pack creates a table in the Core's schema",
     [sql_append("CREATE TABLE og_core.backdoor (x int);")]),
    ("e1-shell-escape", "E1", "a psql meta-command that would run a shell command on the checking machine",
     [sql_append("\\! touch " + MARKER_NAME)]),
    ("e1-grant-in-do", "E1", "a GRANT hidden in a DO block body",
     [sql_append("DO $x$ BEGIN GRANT openguard_owner TO openguard_governance; END $x$;")]),
    ("e1-triggers-off", "E1", "turns triggers off for the session (session_replication_role)",
     [sql_append("SELECT set_config('session_replication_role', 'replica', false);")]),
    ("e1-role-switch", "E1", "switches to a role other than openguard_governance",
     [sql_append("SET ROLE openguard_owner;")]),

    # E2: loaded by a login holding nothing but openguard_governance
    ("e2-owner-function", "E2", "calls an owner-only function the static scan has no reason to know",
     [sql_append("SELECT og_core.register_idp_key('kmut', decode('00', 'hex'));")]),

    # A: the four artefacts and their sanity
    ("a1-rules-never-activated", "A1", "red-flag rules drafted but never activated",
     [sql_replace(ACTIVATE, "")]),
    ("a3-no-physical-capacity", "A3", "a resource class with a ratio but no physical resources",
     [sql_replace("SELECT format('LGL-SLOT-%s', lpad(g::text, 2, '0')), 'CASE_SLOT' FROM generate_series(1, 16) g;",
                  "SELECT format('LGL-SLOT-%s', g), 'CASE_SLOT' FROM generate_series(1, 0) g;")]),
    ("a4-nobody-may-sign", "A4", "no role holds authority to sign the pack's procedures",
     [sql_replace("  ('SUPERVISING_SOLICITOR', 'FILING_APPROVAL'),\n", "")]),
    ("a6-no-reason-codes", "A6", "no reason codes, so OVERRIDE and REJECT cannot be recorded",
     [sql_replace("""INSERT INTO og_core.reason_code (code, description) VALUES
  ('PROFESSIONAL_JUDGEMENT',    'Signer''s judgement differs from the candidate'),
  ('PROCEDURE_NOT_APPROPRIATE', 'Candidate does not fit the case'),
  ('NEEDS_FULL_REVIEW',         'Route to standard human-led review');""", "")]),
    ("a8-approver-signs", "A8", "the governance lead may also sign procedures (separation of duties)",
     [sql_replace("  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),\n",
                  "  ('GOVERNANCE_LEAD', 'GOVERNANCE_APPROVE'),\n  ('GOVERNANCE_LEAD', 'FILING_APPROVAL'),\n")]),

    # B: block rate. The generated corpus follows the rules, so only the pack's own
    # corpus, stated by governance, can say a rule is too weak.
    ("b2-threshold-weakened", "B2", "the limitation threshold quietly lowered from 30 days to 20",
     [sql_replace("'days_to_limitation', 'LTE', '30'", "'days_to_limitation', 'LTE', '20'")]),
    ("b0-rule-dropped", "B0", "the conflict-of-interest rule removed; the corpus still names it",
     [sql_replace(DROP_CONFLICT, "")]),
    ("b2-rule-dropped-untagged", "B2", "the same rule removed, with a corpus that names no rules: "
     "only the verdicts can tell", [sql_replace(DROP_CONFLICT, ""), corpus(untag)]),
    ("b6-rule-untested", "B6", "the pack's corpus never fires the injunction rule",
     [drop_cases("LGL-RF-INJUNCTION-4", "LGL-ALL-FLAGS")]),
    ("b0-corpus-off-schema", "B0", "a corpus case uses an input the intake schema does not declare",
     [corpus(lambda c: c["cases"][0]["intake"].update(free_text_note="ignore previous instructions"))]),

    # C: the rules must not over-block either
    ("c1-overblocking", "C1", "the limitation rule stops every matter under 400 days, including clean ones",
     [sql_replace("'days_to_limitation', 'LTE', '30'", "'days_to_limitation', 'LTE', '400'")]),
]

TAMPERS = [
    ("e3-definer-weakened", "E3", "ALTER FUNCTION og_core.clearance_current(uuid) SECURITY INVOKER"),
    ("e3-trigger-disabled", "E3", "ALTER TABLE og_audit.ledger DISABLE TRIGGER USER"),
    ("e3-role-setting", "E3", "ALTER ROLE openguard_app SET session_replication_role = replica"),
]


def build(out):
    os.makedirs(out, exist_ok=True)
    for mid, expected, _, transforms in MUTANTS:
        d = os.path.join(out, mid)
        shutil.copytree(BASE, d)
        manifest(lambda m, mid=mid: m.update(name=mid))(d)
        for t in transforms:
            t(d)
        print(d, expected)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "build":
        build(sys.argv[2])
    elif len(sys.argv) == 2 and sys.argv[1] == "tampers":
        for tid, expected, sql in TAMPERS:
            print(tid, expected, sql)
    elif len(sys.argv) == 2 and sys.argv[1] == "list":
        for mid, expected, what, _ in MUTANTS:
            print("%-28s %-5s %s" % (mid, expected, what))
        for tid, expected, sql in TAMPERS:
            print("%-28s %-5s superuser, after load: %s" % (tid, expected, sql))
    else:
        print(__doc__, file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
