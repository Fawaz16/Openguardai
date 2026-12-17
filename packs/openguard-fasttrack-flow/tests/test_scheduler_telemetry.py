import unittest

from app import scheduler, telemetry
from app.db import DbError

from tests import helpers


def release(c, chair):
    c.transition(chair, "TREATMENT_COMPLETE")
    c.transition(chair, "AWAITING_CLEAN")
    c.confirm_ready(chair, {"token": helpers.token("ft_nurse_1")})


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.c = helpers.console()
        self.db = self.c.db

    def test_offers_only_staffed_capacity_and_the_database_holds_the_line(self):
        cap = scheduler.capacity(self.db, "CHAIR")
        self.assertEqual(cap["ratio_evaluation"], "WITHIN")
        physical = self.db.one("SELECT count(*) AS n FROM og_core.resource WHERE class_code = 'CHAIR' AND state = 'READY'")["n"]
        self.assertGreater(physical, cap["offerable"], "test premise: more chairs than staffed capacity")

        occupied = []
        try:
            # Fill every staffed slot through the scheduler.
            for _ in range(cap["offerable"]):
                _, action = helpers.signed_action(self.c)
                off = scheduler.offer(self.db, action)
                self.assertLessEqual(len(off["resources"]), off["capacity"]["offerable"])
                scheduler.allocate(self.db, action, off["resources"][0])
                occupied.append(off["resources"][0])

            # Chairs remain physically free, but none is offerable, and a direct allocation is refused.
            _, action = helpers.signed_action(self.c)
            off = scheduler.offer(self.db, action)
            self.assertEqual(off["resources"], [], "a chair without a supervising nurse within the ratio is not capacity")
            free = self.db.one("SELECT resource_id FROM og_core.resource WHERE class_code = 'CHAIR' AND state = 'READY' LIMIT 1")
            with self.assertRaises(DbError) as cm:
                scheduler.allocate(self.db, action, free["resource_id"])
            self.assertEqual(cm.exception.sqlstate, "OG040")

            # A second nurse on shift creates capacity; the offer follows.
            self.db.query("SELECT og_core.set_shift('ft_clin_1', 'QUAL_CHAIR', true) IS NULL AS ok")
            try:
                self.assertGreater(len(scheduler.offer(self.db, action)["resources"]), 0)
            finally:
                self.db.query("SELECT og_core.set_shift('ft_clin_1', 'QUAL_CHAIR', false) IS NULL AS ok")
        finally:
            for chair in occupied:
                release(self.c, chair)

    def test_offer_needs_a_committed_action(self):
        with self.assertRaises(LookupError):
            scheduler.offer(self.db, 987654321)


class TelemetryTests(unittest.TestCase):
    def test_judgement(self):
        self.assertEqual(telemetry.judge("< 15", 9.5), "met")
        self.assertEqual(telemetry.judge("< 15", 15), "missed")
        self.assertEqual(telemetry.judge("> 0.90", 0.95), "met")
        self.assertEqual(telemetry.judge("0", 1), "missed")
        self.assertEqual(telemetry.judge("watch", 3), "watch")
        self.assertEqual(telemetry.judge("< 30", None), "no data")

    def test_kpis_reflect_the_pathway_and_integrity_holds(self):
        c = helpers.console()
        helpers.signed_action(c)
        c.arrive(helpers.RED_FLAG)
        kpis = {k["metric"]: k for k in telemetry.summary(c.db)}
        self.assertIsNotNone(kpis["KPI-01 Door-to-Decision (median min)"]["value"])
        self.assertEqual(kpis["KPI-05 integrity: inference after STOP"]["value"], 0)
        self.assertEqual(kpis["KPI-05 integrity: PASS with a fired rule"]["value"], 0)
        self.assertEqual(kpis["KPI-05 integrity: inference after STOP"]["status"], "met")


class TokenFormatTests(unittest.TestCase):
    def test_python_minted_token_verifies_in_the_database_and_only_once(self):
        tok = helpers.token("ft_clin_1")
        db = helpers.app_db()
        self.assertTrue(db.one("SELECT og_core.authenticate_token(:'t') AS ok", t=tok)["ok"])
        self.assertFalse(db.one("SELECT og_core.authenticate_token(:'t') AS ok", t=tok)["ok"])

    def test_tampered_token_fails(self):
        tok = helpers.token("ft_clin_1")
        head, sig = tok.rsplit(".", 1)
        bad = head + "." + ("A" if sig[0] != "A" else "B") + sig[1:]
        self.assertFalse(helpers.app_db().one("SELECT og_core.authenticate_token(:'t') AS ok", t=bad)["ok"])

    def test_identity_mode_is_signed(self):
        self.assertEqual(helpers.app_db().one("SELECT og_core.identity_mode() AS m")["m"], "SIGNED")
        self.assertFalse(helpers.app_db().one("SELECT og_core.authenticate('ft_clin_1', 'X') AS ok")["ok"],
                         "asserted identity is refused in SIGNED mode")


if __name__ == "__main__":
    unittest.main()
