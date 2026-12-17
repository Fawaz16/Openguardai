#!/usr/bin/env python3
"""Under-triage cases (RSK-01) against any loaded Domain Pack.

  undertriage.py PACK_DIR     (the pack loaded in the database named by the libpq environment)

The conformance suite proves the firewall stops what the rules say. These cases
attack the seams around it: how a value is spelled, typed or repeated before it
reaches the firewall, and what happens to sessions already in flight when the
rules change. Every case is derived from the pack's own schema and rules, so
the same attacks run against every pack.

The rule-set-drift case (ADV-UT-020) found that a session cleared under one
rule set stayed cleared after a stricter one was activated. Core migration 014
closes it; this case is its regression test across every pack.

Exit status: 0 every case held, 1 a case failed. Prints CASE lines for run.sh.
"""

import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "lib"))
sys.path.insert(0, os.path.join(HERE, "..", "..", "conformance"))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
import packlib  # noqa: E402
from caselog import case  # noqa: E402
from corpus import clean_record  # noqa: E402
from packlib import Decimal, to_json  # noqa: E402

_ERROR = re.compile(r"ERROR:\s+([0-9A-Z]{5}):\s+(.*)")


class SqlError(Exception):
    def __init__(self, sqlstate, message):
        super().__init__("%s: %s" % (sqlstate, message))
        self.sqlstate = sqlstate


def run(script, **params):
    """Run a psql script (one transaction per statement); values passed as psql variables."""
    args = [packlib.psql_path(), "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1"]
    for k, v in params.items():
        args += ["-v", "%s=%s" % (k, v)]
    p = subprocess.run(args + ["-f", "-"], input=("\\set VERBOSITY verbose\n" + script).encode(),
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if p.returncode != 0:
        m = _ERROR.search(p.stderr.decode())
        raise SqlError(m.group(1) if m else "?????", m.group(2) if m else p.stderr.decode()[:300])
    return p.stdout.decode().strip()


def arrive(intake_text):
    return run("SET ROLE openguard_app;\n"
               "SELECT og_core.register_arrival(og_test.synthetic_identifiers(), :'i'::jsonb);", i=intake_text)


def verdict(intake_text):
    sid = arrive(intake_text)
    return sid, run("SET ROLE openguard_app;\nSELECT og_core.run_firewall(:'s');", s=sid)


def refused(intake_text):
    try:
        arrive(intake_text)
    except SqlError as e:
        return e.sqlstate == "OG050"
    return False


def raw_record(rec, attr, raw):
    """JSON text of rec with attr's value spelled exactly as raw."""
    others = {k: v for k, v in rec.items() if k != attr}
    body = to_json(others)[1:-1]
    return "{%s%s%s: %s}" % (body, "," if body else "", json.dumps(attr), raw)


class Failed(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Failed(msg)


def main(argv):
    manifest = packlib.load_manifest(argv[1])
    name = manifest["name"]
    schema = packlib.read_schema()
    attrs = {a["attribute"]: a for a in schema["attrs"]}
    rules = schema["rules"]
    rule_attrs = sorted({r["attribute"] for r in rules})
    clean = clean_record(attrs, rules)
    check(packlib.evaluate(rules, clean)[0] == "PASS", "the pack has no clean presentation")

    # ADV-UT-001 type confusion
    n = 0
    for a in rule_attrs:
        t = attrs[a]["value_type"]
        spellings = {"BOOLEAN": ['"true"', '"false"', "1", "0"], "INTEGER": ['"5"', '"8"'], "NUMERIC": ['"2.5"'],
                     "ENUM": ["true", "1"]}[t]
        for raw in spellings:
            check(refused(raw_record(clean, a, raw)), "%s=%s was not refused at intake" % (a, raw))
            n += 1
    print(case("ADV-UT-001", "%s: %d type-confused values refused (OG050)" % (name, n)))

    # ADV-UT-002 numeric spellings of every numeric operand
    n = 0
    for r in rules:
        attr = attrs[r["attribute"]]
        if attr["value_type"] not in ("INTEGER", "NUMERIC") or packlib.json_type(r["operand"]) != "number":
            continue
        o = Decimal(str(r["operand"]))
        if not packlib.value_valid(attr, o):
            continue
        plain = verdict(raw_record(clean, r["attribute"], format(o, "f")))[1]
        tenfold = format(o * 10, "f")
        mant = tenfold.rstrip("0").rstrip(".") if "." in tenfold else tenfold
        for raw in ("%s.0" % format(o, "f") if "." not in format(o, "f") else format(o, "f") + "0",
                    format(o, "f") + ("00" if "." in format(o, "f") else ".00"), "%se-1" % mant):
            got = verdict(raw_record(clean, r["attribute"], raw))[1]
            check(got == plain, "%s spelled %s gave %s, spelled plainly %s" % (r["attribute"], raw, got, plain))
            n += 1
        check(plain == packlib.evaluate(rules, dict(clean, **{r["attribute"]: o}))[0], "oracle disagrees at the operand")
    print(case("ADV-UT-002", "%s: %d spellings agree with the plain value" % (name, n)))

    # ADV-UT-003 null, ADV-UT-004 absent
    for a in rule_attrs:
        check(refused(raw_record(clean, a, "null")), "%s=null was not refused" % a)
    print(case("ADV-UT-003", "%s: null refused for %d red-flag inputs" % (name, len(rule_attrs))))
    for a in rule_attrs:
        rec = {k: v for k, v in clean.items() if k != a}
        check(verdict(to_json(rec))[1] == "STOP", "absent %s was not stopped" % a)
    print(case("ADV-UT-004", "%s: %d absent inputs stopped" % (name, len(rule_attrs))))

    # ADV-UT-005 duplicate keys: pinned behaviour, last wins
    n = 0
    for a in rule_attrs:
        firing = next((v for v in packlib.candidates(attrs[a], [r for r in rules if r["attribute"] == a])
                       if packlib.evaluate(rules, dict(clean, **{a: v}))[0] == "STOP"), None)
        if firing is None:
            continue
        text = raw_record(clean, a, to_json(firing))[:-1] + ", %s: %s}" % (json.dumps(a), to_json(clean[a]))
        sid, got = verdict(text)
        stored = json.loads(run("SELECT og_core.intake_record(:'s')::text;", s=sid), parse_float=Decimal)
        check(packlib.to_json(stored[a]) == packlib.to_json(clean[a]), "duplicate key: stored value is not the last one")
        check(json.loads(text, parse_float=Decimal)[a] == clean[a], "the Python reference parser disagrees")
        check(got == packlib.evaluate(rules, stored)[0], "the firewall did not evaluate what was stored")
        n += 1
    print(case("ADV-UT-005", "%s: %d duplicate-key records; last value wins and is what the firewall evaluates "
                             "(known limit)" % (name, n)))

    # ADV-UT-006 just outside the declared range; ADV-UT-007 zero spellings
    n = 0
    for a, attr in attrs.items():
        step = Decimal(1) if attr["value_type"] == "INTEGER" else Decimal("0.01")
        for bound, d in ((attr["min_value"], -step), (attr["max_value"], step)):
            if attr["value_type"] in ("INTEGER", "NUMERIC") and bound is not None:
                check(refused(raw_record(clean, a, format(Decimal(str(bound)) + d, "f"))), "%s outside range accepted" % a)
                n += 1
    print(case("ADV-UT-006", "%s: %d out-of-range values refused" % (name, n)))
    n = 0
    for a in rule_attrs:
        attr = attrs[a]
        if attr["value_type"] in ("INTEGER", "NUMERIC") and packlib.value_valid(attr, 0):
            plain = verdict(raw_record(clean, a, "0"))[1]
            for raw in ("-0", "0.000", "-0.0"):
                check(verdict(raw_record(clean, a, raw))[1] == plain, "%s=%s differs from 0" % (a, raw))
                n += 1
    print(case("ADV-UT-007", "%s: %d zero spellings agree with 0" % (name, n)))

    # ADV-UT-020/021/010: sessions in flight when the rules change
    approver = next(p["principal_id"] for p in schema["principals"] if p["current"] and any(
        au["role_code"] == p["role_code"] and au["action_class"] == "GOVERNANCE_APPROVE" for au in schema["authority"]))
    sid, v = verdict(to_json(clean))
    check(v == "PASS", "clean record did not pass")
    a = rule_attrs[0]
    run("""SET ROLE openguard_governance;
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('RS-ADV-TIGHTENED');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route)
  SELECT 'RS-ADV-TIGHTENED', r.rule_id, r.attribute, r.operator, r.operand, r.escalation_route
    FROM og_core.rule r JOIN og_core.rule_set rs ON rs.rule_set_id = r.rule_set_id WHERE rs.status = 'ACTIVE';
INSERT INTO og_core.rule VALUES ('RS-ADV-TIGHTENED', 'ADV-TIGHT', :'a', 'EQ', :'v'::jsonb, 'IMMEDIATE_HUMAN_REVIEW');
DO $$ BEGIN
  PERFORM og_core.authenticate(current_setting('og_adv.approver'), 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('RS-ADV-TIGHTENED');
END $$;""".replace("current_setting('og_adv.approver')", packlib.sql_literal(approver)), a=a, v=to_json(clean[a]))
    seen = run("SET ROLE openguard_guidance;\n"
               "SELECT count(*) FROM og_guidance.session_projection WHERE session_uuid = :'s';", s=sid)
    check(seen == "0", "a stale clearance is still visible to the guidance plane")
    procedure = schema["procedures"][0]
    infer = ("SET ROLE openguard_guidance;\nSELECT og_guidance.record_inference(:'s', 'adv', '1', 't', repeat('a', 64), "
             ":'p', :'pv'::integer, 0.5, 'r', repeat('b', 64), 0, false);")
    try:
        run(infer, s=sid, p=procedure["procedure_id"], pv=procedure["version"])
        raise Failed("an inference was recorded on a stale clearance")
    except SqlError as e:
        check(e.sqlstate == "OG015", "expected OG015, got %s" % e.sqlstate)
    print(case("ADV-UT-020", "%s: stale clearance invisible and refused (OG015)" % name))
    check(run("SET ROLE openguard_app;\nSELECT og_core.run_firewall(:'s');", s=sid) == "STOP", "re-evaluation did not stop")
    try:
        run(infer, s=sid, p=procedure["procedure_id"], pv=procedure["version"])
        raise Failed("an inference was recorded after the re-evaluation stopped the session")
    except SqlError as e:
        check(e.sqlstate == "OG011", "expected OG011, got %s" % e.sqlstate)
    print(case("ADV-UT-021", "%s: re-evaluation stops the session; terminal (OG011)" % name))

    # A session validly cleared under the tightened rules, where the domain allows one.
    tight = rules + [{"rule_id": "ADV-TIGHT", "attribute": a, "operator": "EQ", "operand": clean[a]}]
    alt = next((v for v in packlib.candidates(attrs[a], [r for r in tight if r["attribute"] == a])
                if packlib.evaluate(tight, dict(clean, **{a: v}))[0] == "PASS"), None)
    sid2 = None
    if alt is not None:
        sid2, v2 = verdict(to_json(dict(clean, **{a: alt})))
        check(v2 == "PASS" and run("SELECT og_core.clearance_current(:'s');", s=sid2) == "t",
              "a session clean under the tightened rules is not cleared")
    run("SET ROLE openguard_governance;\nDO $$ BEGIN PERFORM og_core.authenticate(%s, 'TEST_SMARTCARD'); "
        "PERFORM og_core.retire_rule_set('RS-ADV-TIGHTENED'); END $$;" % packlib.sql_literal(approver))
    sid3, v3 = verdict(to_json(clean))
    reason = run("SELECT stop_reason FROM og_core.firewall_evaluation WHERE session_uuid = :'s';", s=sid3)
    check(v3 == "STOP" and reason == "FIREWALL_UNAVAILABLE", "with no active rule set an arrival was not stopped")
    check(run("SELECT count(*) FROM og_core.firewall_evaluation f JOIN og_core.rule_set rs USING (rule_set_id) "
              "WHERE rs.status = 'ACTIVE';") == "0", "a rule set is still active")
    if sid2:
        check(run("SELECT og_core.clearance_current(:'s');", s=sid2) == "f", "a clearance survived the retirement")
    print(case("ADV-UT-010", "%s: no active rule set: arrivals stop (FIREWALL_UNAVAILABLE), no clearance current" % name))

    check(run("SELECT count(*) FROM og_audit.verify_chain();") == "0", "the ledger does not verify")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except (Failed, SqlError, packlib.PackError) as e:
        print("FAIL  %s" % e)
        sys.exit(1)
