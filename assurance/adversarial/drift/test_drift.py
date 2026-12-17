"""Drift cases (doc 02 §4.3): each builds a real ledger, exports it, and runs drift.py on it.

Run by assurance/adversarial/run.sh, which provides two databases with Domain
Pack #1 loaded: ADV_DRIFT_DB (the current Core) and ADV_LEGACY_DB (the Core
without migration 014, standing in for a ledger written before it).
"""

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))
sys.path.insert(0, os.path.join(REPO, "assurance", "lib"))
import packlib  # noqa: E402
from caselog import case  # noqa: E402

WORK = os.environ.get("ADV_WORK", "/tmp")
DRIFT = os.path.join(HERE, "drift.py")
CLEAN = '{"age_band":"AGE_18_64","presenting_category":"CAT_A","severity_index":3,"red_flag_a":false,"red_flag_b":false}'

SETUP = """
CREATE SCHEMA IF NOT EXISTS drift_test;
CREATE OR REPLACE FUNCTION drift_test.session(p_model text, p_ver text, p_tmpl text, p_proc text, p_intake jsonb)
RETURNS uuid LANGUAGE plpgsql AS $$
DECLARE s uuid;
BEGIN
  s := og_core.register_arrival('{}', p_intake);
  IF og_core.run_firewall(s) = 'PASS' THEN
    PERFORM og_guidance.record_inference(s, p_model, p_ver, p_tmpl, repeat('a', 64), p_proc, 1, 0.9, 'r',
                                         repeat('b', 64), 5, false);
  END IF;
  RETURN s;
END $$;
"""

TIGHTEN = """
SET ROLE openguard_governance;
INSERT INTO og_core.rule_set (rule_set_id) VALUES ('%(rs)s');
INSERT INTO og_core.rule (rule_set_id, rule_id, attribute, operator, operand, escalation_route) VALUES
  ('%(rs)s', 'RF01', 'red_flag_a', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('%(rs)s', 'RF02', 'red_flag_b', 'EQ', 'true', 'IMMEDIATE_HUMAN_REVIEW'),
  ('%(rs)s', 'RF03', 'severity_index', 'GTE', '%(threshold)s', 'IMMEDIATE_HUMAN_REVIEW');
DO $$ BEGIN
  PERFORM og_core.authenticate('ft_gov_lead', 'TEST_SMARTCARD');
  PERFORM og_core.activate_rule_set('%(rs)s');
END $$;
RESET ROLE;
"""


def psql(db, script):
    p = subprocess.run([packlib.psql_path(), "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "-d", db, "-f", "-"],
                       input=script.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    if p.returncode:
        raise AssertionError(p.stderr.decode())
    return p.stdout.decode().strip()


def sessions(db, n, model="anthropic:claude-sonnet-5-5", ver="api-2026-10-21", tmpl="ft-sop-match-v1",
             proc="PROC_FT_A", intake=CLEAN):
    psql(db, "SELECT drift_test.session('%s', '%s', '%s', '%s', '%s') FROM generate_series(1, %d);"
         % (model, ver, tmpl, proc, intake, n))


def export(db, name):
    path = os.path.join(WORK, name)
    env = dict(os.environ, PGDATABASE=db)
    with open(path, "wb") as f:
        subprocess.run(["bash", os.path.join(REPO, "core", "audit", "export_ledger.sh")], env=env, stdout=f, check=True)
    return path


def drift(*args):
    p = subprocess.run([sys.executable, DRIFT] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    findings = [json.loads(line) for line in p.stdout.decode().splitlines() if line.strip()]
    return p.returncode, findings


def kinds(findings, severity=None):
    return [f["finding"] for f in findings if severity is None or f["severity"] == severity]


class Drift(unittest.TestCase):
    """Scenario on the current Core: an assessed baseline, then every kind of change."""

    @classmethod
    def setUpClass(cls):
        cls.db = os.environ["ADV_DRIFT_DB"]
        psql(cls.db, SETUP)
        sessions(cls.db, 12)
        cls.baseline = export(cls.db, "baseline.csv")
        code, _ = drift("check", cls.baseline)
        assert code == 0
        cls.attestation = os.path.join(WORK, "attestation.json")
        with open(cls.attestation, "w") as f:
            subprocess.run([sys.executable, DRIFT, "attest", cls.baseline], stdout=f, check=True)

        # Changes, each of which §4.3 says must trigger re-assessment.
        sessions(cls.db, 3, ver="api-2027-01-01")                              # model version
        sessions(cls.db, 2, model="anthropic:claude-sonnet-5")                  # server-side fallback answered
        sessions(cls.db, 2, tmpl="ft-sop-match-v2")                             # prompt template
        psql(cls.db, """SET ROLE openguard_governance;
DO $$ BEGIN
  PERFORM og_core.authenticate('ft_gov_lead', 'TEST_SMARTCARD');
  INSERT INTO og_core.approved_procedure (procedure_id, version, action_class, required_resource_class, governed_attributes)
  VALUES ('PROC_FT_C', 1, 'SEATED_TREATMENT', 'CHAIR', '{"duration_minutes":20}');
END $$;""")
        sessions(cls.db, 2, proc="PROC_FT_C")                                   # library
        psql(cls.db, TIGHTEN % {"rs": "RS-FT-DRIFT-2", "threshold": 7})
        sessions(cls.db, 2)                                                     # rule set
        cls.changed = export(cls.db, "changed.csv")

    def test_dr005_positive_control(self):
        code, findings = drift("check", self.baseline, "--attestation", self.attestation)
        self.assertEqual((code, kinds(findings, "error")), (0, []))
        case("ADV-DR-005", "baseline against its own attestation: no error")

    def test_dr001_rule_set(self):
        code, findings = drift("check", self.changed, "--attestation", self.attestation)
        self.assertEqual(code, 1)
        self.assertIn("RULE_SET_CHANGE", kinds(findings, "info"))
        uns = [f for f in findings if f["finding"] == "RULE_SET_UNATTESTED"]
        self.assertEqual([f["rule_set_id"] for f in uns], ["RS-FT-DRIFT-2"])
        self.assertNotIn("STALE_CLEARANCE", kinds(findings), "migration 014 prevents stale clearances")
        case("ADV-DR-001", "RULE_SET_CHANGE; RULE_SET_UNATTESTED for RS-FT-DRIFT-2 only")

    def test_dr002_library(self):
        _, findings = drift("check", self.changed, "--attestation", self.attestation)
        self.assertIn("LIBRARY_CHANGE", kinds(findings, "info"))
        procs = [f["detail"] for f in findings if f["finding"] == "PROCEDURE_UNATTESTED"]
        self.assertEqual(len(procs), 1)
        self.assertIn("PROC_FT_C", procs[0])
        case("ADV-DR-002", "LIBRARY_CHANGE; PROCEDURE_UNATTESTED for PROC_FT_C only")

    def test_dr003_model(self):
        _, findings = drift("check", self.changed, "--attestation", self.attestation)
        models = sorted(f["detail"] for f in findings if f["finding"] == "MODEL_UNATTESTED")
        self.assertEqual(len(models), 3, models)
        self.assertTrue(any("api-2027-01-01" in m for m in models))
        self.assertTrue(any("anthropic:claude-sonnet-5 " in m for m in models), "the fallback model is drift too")
        self.assertTrue(any("ft-sop-match-v2" in m for m in models))
        self.assertGreaterEqual(kinds(findings).count("MODEL_CHANGE"), 4)
        case("ADV-DR-003", "version, fallback model and template change each unattested")

    def test_dr006_tampered(self):
        with open(self.baseline, encoding="utf-8") as f:
            text = f.read()
        tampered = os.path.join(WORK, "tampered.csv")
        with open(tampered, "w", encoding="utf-8") as f:
            f.write(text.replace("PROC_FT_A", "PROC_FT_B", 1))
        code, findings = drift("check", tampered, "--attestation", self.attestation)
        self.assertEqual(code, 1)
        self.assertEqual(set(kinds(findings)), {"LEDGER_UNVERIFIED"})
        case("ADV-DR-006", "LEDGER_UNVERIFIED; nothing else analysed")

    def test_dr007_shift(self):
        sessions(self.db, 10, proc="PROC_FT_B")
        path = export(self.db, "shift.csv")
        _, findings = drift("check", path, "--window", "10")
        self.assertIn("CANDIDATE_DISTRIBUTION_SHIFT", kinds(findings, "warning"))
        _, quiet = drift("check", self.baseline, "--window", "6")
        self.assertNotIn("CANDIDATE_DISTRIBUTION_SHIFT", kinds(quiet))
        case("ADV-DR-007", "shift warned; a steady mix is not")


class LegacyLedger(unittest.TestCase):
    def test_dr004_stale_clearance(self):
        db = os.environ["ADV_LEGACY_DB"]
        psql(db, SETUP)
        sid = psql(db, "SELECT og_core.register_arrival('{}', '%s'); " % CLEAN).splitlines()[-1]
        psql(db, "SELECT og_core.run_firewall('%s');" % sid)
        psql(db, TIGHTEN % {"rs": "RS-FT-LEGACY-2", "threshold": 3})
        psql(db, "SELECT og_guidance.record_inference('%s', 'm', '1', 't', repeat('a', 64), 'PROC_FT_A', 1, 0.9, 'r', "
                 "repeat('b', 64), 5, false);" % sid)
        code, findings = drift("check", export(db, "legacy.csv"))
        self.assertEqual(code, 1)
        self.assertEqual(kinds(findings, "error"), ["STALE_CLEARANCE"])
        case("ADV-DR-004", "STALE_CLEARANCE found in a pre-014 ledger")


if __name__ == "__main__":
    unittest.main(verbosity=2)
