import json
import re
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

from app import console as console_mod
from app import tokens

from tests import helpers


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


class ConsoleHttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = helpers.console()
        cls.server = console_mod.serve(cls.c, "127.0.0.1", 0)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def get(self, path):
        with OPENER.open(self.base + path) as r:
            return r.status, dict(r.headers), r.read().decode()

    def post(self, path, form, csrf=True, origin=None):
        data = dict(form)
        if csrf:
            data["csrf"] = self.c.csrf
        req = urllib.request.Request(self.base + path, data=urllib.parse.urlencode(data).encode(), method="POST")
        if origin:
            req.add_header("Origin", origin)
        try:
            with OPENER.open(req) as r:
                return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read().decode()

    def arrive(self, form=helpers.CLEAN_A):
        status, headers, _ = self.post("/arrive", form)
        self.assertEqual(status, 303)
        return headers["Location"].rsplit("/", 1)[1]

    def decision(self, sid):
        return helpers.app_db().one("SELECT * FROM og_core.hitl_decision WHERE session_uuid = :'s'", s=sid)

    # ------------------------------------------------------------------ pages
    def test_pages_render_with_security_headers(self):
        for path in ("/", "/arrive", "/chairs", "/telemetry"):
            status, headers, body = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
            self.assertIn("placeholder clinical content", body)

    def test_arrival_form_has_no_free_text_field(self):
        _, _, body = self.get("/arrive")
        self.assertIsNone(re.search(r"<textarea|type=text", body))

    def test_telemetry_api_uses_pack_vocabulary(self):
        _, headers, body = self.get("/api/kpi")
        metrics = [k["metric"] for k in json.loads(body)]
        self.assertIn("KPI-02 Door-to-Chair (median min)", metrics)
        self.assertIn("KPI-03 counter: sign-off corrections", metrics)

    # ---------------------------------------------------------------- forms
    def test_post_without_csrf_token_is_refused(self):
        status, _, _ = self.post("/arrive", helpers.CLEAN_A, csrf=False)
        self.assertEqual(status, 403)

    def test_cross_origin_post_is_refused(self):
        status, _, _ = self.post("/arrive", helpers.CLEAN_A, origin="https://evil.example")
        self.assertEqual(status, 403)

    def test_red_flag_arrival_is_stopped_and_has_no_candidate(self):
        sid = self.arrive(helpers.RED_FLAG)
        _, _, body = self.get("/session/" + sid)
        self.assertIn("Stopped: immediate human review", body)
        self.assertNotIn("/decide", body)

    def test_unconfirmed_red_flag_fails_closed(self):
        sid = self.arrive(dict(helpers.CLEAN_A, red_flag_b="UNKNOWN"))
        _, _, body = self.get("/session/" + sid)
        self.assertIn("Stopped", body)

    # -------------------------------------------------------------- sign-off
    def test_signoff_requires_a_verified_token(self):
        sid = self.arrive()
        status, _, body = self.post("/session/%s/decide" % sid, {"verdict": "ACCEPT"})
        self.assertEqual(status, 403)
        forged = tokens.mint(helpers.KEY_ID, b"\x01" * 32, "ft_clin_1")
        status, _, body = self.post("/session/%s/decide" % sid, {"verdict": "ACCEPT", "token": forged})
        self.assertEqual(status, 403)
        self.assertIn("refused", body)
        self.assertIsNone(self.decision(sid), "a refused token must not produce a decision")

        tok = helpers.token("ft_clin_1")
        status, _, _ = self.post("/session/%s/decide" % sid, {"verdict": "ACCEPT", "token": tok})
        self.assertEqual(status, 303)
        d = self.decision(sid)
        self.assertEqual((d["principal_id"], d["verdict"], d["procedure_id"]), ("ft_clin_1", "ACCEPT", "PROC_FT_A"))
        self.assertGreaterEqual(d["dwell_ms"], 0)

        # The same token cannot sign anything else.
        sid2 = self.arrive()
        status, _, _ = self.post("/session/%s/decide" % sid2, {"verdict": "ACCEPT", "token": tok})
        self.assertEqual(status, 403)
        self.assertIsNone(self.decision(sid2))

    def test_signer_without_authority_is_refused_by_the_database(self):
        sid = self.arrive()
        status, _, body = self.post("/session/%s/decide" % sid, {"verdict": "ACCEPT", "token": helpers.token("ft_nurse_1")})
        self.assertEqual(status, 409)
        self.assertIn("OG030", body)

    def test_override_needs_a_reason(self):
        sid = self.arrive()
        status, _, _ = self.post("/session/%s/decide" % sid,
                                 {"verdict": "OVERRIDE", "procedure": "PROC_FT_B@1", "token": helpers.token("ft_clin_1")})
        self.assertEqual(status, 409)
        status, _, _ = self.post("/session/%s/decide" % sid,
                                 {"verdict": "OVERRIDE", "procedure": "PROC_FT_B@1", "reason_code": "CLINICAL_JUDGEMENT",
                                  "token": helpers.token("ft_clin_1")})
        self.assertEqual(status, 303)
        self.assertEqual(self.decision(sid)["procedure_id"], "PROC_FT_B")

    def test_full_pathway_through_to_a_chair_and_back(self):
        sid = self.arrive()
        self.post("/session/%s/decide" % sid, {"verdict": "ACCEPT", "token": helpers.token("ft_clin_1")})
        self.assertEqual(self.post("/session/%s/commit" % sid, {})[0], 303)
        _, _, body = self.get("/session/" + sid)
        chair = re.search(r"<option>(FT-CHAIR-\d+)</option>", body).group(1)
        self.assertEqual(self.post("/session/%s/allocate" % sid, {"resource_id": chair})[0], 303)
        self.assertEqual(self.post("/chairs/%s/transition" % chair, {"state": "TREATMENT_COMPLETE"})[0], 303)
        self.assertEqual(self.post("/chairs/%s/transition" % chair, {"state": "AWAITING_CLEAN"})[0], 303)
        # Physical READY confirmation needs a signed nurse identity.
        self.assertEqual(self.post("/chairs/%s/ready" % chair, {})[0], 403)
        self.assertEqual(self.post("/chairs/%s/ready" % chair, {"token": helpers.token("ft_clin_1")})[0], 409)
        self.assertEqual(self.post("/chairs/%s/ready" % chair, {"token": helpers.token("ft_nurse_1")})[0], 303)
        state = helpers.app_db().one("SELECT state FROM og_core.resource WHERE resource_id = :'r'", r=chair)["state"]
        self.assertEqual(state, "READY")

    def test_correction_changes_the_decision_in_force(self):
        sid = self.arrive()
        self.post("/session/%s/decide" % sid, {"verdict": "ACCEPT", "token": helpers.token("ft_clin_1")})
        status, _, _ = self.post("/session/%s/correct" % sid,
                                 {"verdict": "REJECT", "reason_code": "NEEDS_FULL_ASSESSMENT", "token": helpers.token("ft_clin_1")})
        self.assertEqual(status, 303)
        _, _, body = self.get("/session/" + sid)
        self.assertIn("Rejected: human-led (corrected)", body)
        self.assertEqual(self.post("/session/%s/commit" % sid, {})[0], 409, "a corrected REJECT cannot be actioned")


class EscapingTests(unittest.TestCase):
    def test_everything_rendered_is_escaped(self):
        self.assertEqual(console_mod.e('<script>"x"</script>'), "&lt;script&gt;&quot;x&quot;&lt;/script&gt;")


if __name__ == "__main__":
    unittest.main()
