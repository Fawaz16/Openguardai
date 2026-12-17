"""HITL sign-off console, chair board and live telemetry for Domain Pack #1.

A small server-rendered web app (standard library only). It reaches the
database only as openguard_app, only through Core functions and the
operational views that role may read. It holds no authority of its own:

  * every sign-off, correction and READY confirmation carries a signed
    identity token from the person's identity provider; the database verifies
    it (Core 012) and the console only relays it
  * the console never holds the identity key and cannot read identifiers
  * verification and action run in one statement, so a refused token commits
    its ledgered denial and nothing else

Binds to 127.0.0.1 by default. Put a TLS-terminating reverse proxy and the
organisation's network controls in front of it before any real use.

    python3 -m app.console --port 8765
Environment: libpq (PGHOST...), FT_MATCHER_PGUSER, FT_MATCHER (stub|claude), FT_IDP_URL.
"""

import argparse
import hmac
import html
import json
import os
import re
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import matcher as matcher_mod
from . import scheduler, telemetry
from .db import Database, DbError

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_RESOURCE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PROC = re.compile(r"^([A-Z][A-Z0-9_-]{0,63})@([0-9]{1,6})$")
_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,39}$")
_TOKEN = re.compile(r"^[A-Za-z0-9_.-]{1,1500}$")
VERDICTS = ("ACCEPT", "OVERRIDE", "REJECT", "ESCALATE")

# What each guard means for the person at the console. The Core's own message follows.
GUARD_TEXT = {
    "OG011": "This session was stopped by the red-flag firewall. The automated pathway is closed.",
    "OG020": "That procedure is not an active approved procedure.",
    "OG030": "Sign-off refused: the signer may not make this decision.",
    "OG031": "There is no actionable sign-off for this.",
    "OG032": "That correction is not valid.",
    "OG040": "No staffed capacity: allocating this chair would breach the nurse-to-chair ratio.",
    "OG041": "The chair ratio is not set, so nothing can be allocated.",
    "OG042": "That resource is the wrong class for this procedure.",
    "OG043": "That chair cannot move to that state.",
    "OG050": "The intake record does not match the declared intake schema.",
    "OG070": "Identity was not verified for this transaction.",
    "23502": "A required field is missing (an override or rejection needs a reason code).",
    "23503": "That value is not in the governed list.",
    "23505": "This has already been done.",
    "23514": "A required field is missing (an override or rejection needs a reason code).",
}


def e(value):
    return html.escape("" if value is None else str(value), quote=True)


class Console:
    def __init__(self, app_db, matcher=None, idp_url=None):
        if app_db.role != "openguard_app":
            raise ValueError("the console runs as openguard_app")
        self.db = app_db
        self.matcher = matcher
        self.idp_url = idp_url
        self.csrf = secrets.token_urlsafe(32)
        self.no_candidate = {}  # session -> reason the matcher recorded nothing (this process only)

    # ---------------------------------------------------------------- queries
    def sessions(self):
        return self.db.query("""
          SELECT s.session_uuid, s.registered_at,
                 fe.verdict AS firewall, fe.escalation_route,
                 i.inference_id, i.procedure_id AS candidate, i.injection_detected,
                 d.decision_id, ed.verdict AS effective_verdict, ed.correction_id,
                 a.action_id, al.resource_id
            FROM og_core.session s
            LEFT JOIN LATERAL (SELECT f.verdict, f.escalation_route FROM og_core.firewall_evaluation f
                                WHERE f.session_uuid = s.session_uuid ORDER BY f.evaluation_id DESC LIMIT 1) fe ON true
            LEFT JOIN LATERAL (SELECT x.inference_id, x.procedure_id, x.injection_detected FROM og_core.ai_inference x
                                WHERE x.session_uuid = s.session_uuid ORDER BY x.inference_id DESC LIMIT 1) i ON true
            LEFT JOIN og_core.hitl_decision d ON d.session_uuid = s.session_uuid
            LEFT JOIN LATERAL og_core.effective_decision(d.decision_id) ed ON d.decision_id IS NOT NULL
            LEFT JOIN og_core.action a ON a.decision_id = d.decision_id
            LEFT JOIN og_core.allocation al ON al.action_id = a.action_id
           ORDER BY s.registered_at DESC LIMIT 200""")

    def status(self, s):
        if s["firewall"] == "STOP":
            return "stop", "Stopped: %s" % (s["escalation_route"] or "human review").replace("_", " ").lower()
        if s["firewall"] is None:
            return "wait", "Awaiting firewall"
        if s["resource_id"]:
            return "done", "In %s" % s["resource_id"]
        if s["action_id"]:
            return "go", "Actioned: needs a chair"
        if s["decision_id"]:
            v = s["effective_verdict"]
            label = {"ACCEPT": "Accepted", "OVERRIDE": "Overridden", "REJECT": "Rejected: human-led",
                     "ESCALATE": "Escalated: human-led"}[v]
            return ("go" if v in ("ACCEPT", "OVERRIDE") else "human"), label + (" (corrected)" if s["correction_id"] else "")
        if s["inference_id"]:
            return "sign", "Awaiting sign-off"
        return "human", "No candidate: human-led assessment"

    def session_detail(self, sid):
        base = [r for r in self.sessions() if r["session_uuid"] == sid]
        if not base:
            return None
        row = base[0]
        row["intake"] = self.db.query("SELECT v.attribute, v.value, a.projected FROM og_core.intake_value v "
                                      "JOIN og_core.intake_attribute a USING (attribute) "
                                      "WHERE v.session_uuid = :'s' ORDER BY v.attribute", s=sid)
        row["evaluation"] = self.db.one("SELECT verdict, stop_reason, rule_verdicts, rule_set_id, evaluated_at "
                                        "FROM og_core.firewall_evaluation WHERE session_uuid = :'s' "
                                        "ORDER BY evaluation_id DESC LIMIT 1", s=sid)
        row["inference"] = self.db.one(
            "SELECT i.inference_id, i.model_id, i.procedure_id, i.procedure_version, i.confidence, "
            "i.rationale_non_authoritative AS rationale, i.injection_detected, i.inferred_at, "
            "p.action_class, p.required_resource_class, p.governed_attributes "
            "FROM og_core.ai_inference i JOIN og_core.approved_procedure p "
            "ON p.procedure_id = i.procedure_id AND p.version = i.procedure_version "
            "WHERE i.session_uuid = :'s' ORDER BY i.inference_id DESC LIMIT 1", s=sid)
        row["decision"] = self.db.one("SELECT decision_id, principal_id, role_code, verdict, procedure_id, procedure_version, "
                                      "reason_code, decided_at, dwell_ms FROM og_core.hitl_decision WHERE session_uuid = :'s'",
                                      s=sid)
        row["corrections"] = self.db.query("SELECT correction_id, principal_id, verdict, procedure_id, reason_code, "
                                           "after_action, corrected_at FROM og_core.decision_correction "
                                           "WHERE session_uuid = :'s' ORDER BY correction_id", s=sid)
        return row

    def procedures(self):
        return self.db.query("SELECT procedure_id, version, action_class, governed_attributes FROM og_core.approved_procedure "
                             "WHERE status = 'ACTIVE' ORDER BY procedure_id, version")

    def reason_codes(self):
        return self.db.query("SELECT code, description FROM og_core.reason_code ORDER BY code")

    def signers(self):
        # Shown only to drive the development identity provider. In production the smartcard decides who is signing.
        return self.db.query("SELECT principal_id, role_code FROM og_core.principal WHERE kind = 'HUMAN' ORDER BY role_code, principal_id")

    # ---------------------------------------------------------------- actions
    def arrive(self, form):
        attrs = self.db.query("SELECT attribute, value_type, enum_values, min_value, max_value FROM og_core.intake_attribute "
                              "ORDER BY attribute")
        intake = {}
        for a in attrs:
            raw = form.get(a["attribute"], "")
            if raw in ("", "UNKNOWN"):
                continue  # absent: the firewall treats an unconfirmed red flag as present
            if a["value_type"] == "BOOLEAN":
                intake[a["attribute"]] = raw == "true"
            elif a["value_type"] == "INTEGER":
                intake[a["attribute"]] = int(raw) if re.match(r"^-?[0-9]{1,9}$", raw) else raw
            else:
                intake[a["attribute"]] = raw
        # Identifiers come from the patient administration system, not from this console.
        row = self.db.one("WITH s AS MATERIALIZED (SELECT og_core.register_arrival('{}'::jsonb, :'intake'::jsonb) AS sid) "
                          "SELECT sid, og_core.run_firewall(sid) AS verdict FROM s", intake=json.dumps(intake))
        if row["verdict"] == "PASS":
            self.propose(row["sid"])
        return row["sid"]

    def propose(self, sid):
        if self.matcher is None:
            self.no_candidate[sid] = "NO_MATCHER_CONFIGURED"
            return None
        try:
            return self.matcher.propose(sid)
        except matcher_mod.NoCandidate as nc:
            self.no_candidate[sid] = nc.reason
            return None

    def decide(self, sid, form):
        verdict = form.get("verdict", "")
        if verdict not in VERDICTS:
            raise ValueError("choose a verdict")
        inference = self.db.one("SELECT inference_id FROM og_core.ai_inference WHERE session_uuid = :'s' "
                                "ORDER BY inference_id DESC LIMIT 1", s=sid)
        if inference is None:
            raise ValueError("there is no candidate to sign off")
        pid, pver = self._procedure(form, verdict)
        row = self.db.one("""
          WITH a AS MATERIALIZED (SELECT og_core.authenticate_token(:'tok', 'ft-console', 'sign-off') AS ok)
          SELECT a.ok AS authenticated,
                 CASE WHEN a.ok THEN og_core.record_decision(:'s', :'inf'::bigint, :'v', nullif(:'pid', ''),
                                                             nullif(:'pver', '')::integer, nullif(:'rc', '')) END AS id
            FROM a""", tok=self._token(form), s=sid, inf=inference["inference_id"], v=verdict, pid=pid, pver=pver,
                          rc=self._reason(form))
        return self._signed(row)

    def correct(self, sid, form):
        verdict = form.get("verdict", "")
        if verdict not in VERDICTS:
            raise ValueError("choose a verdict")
        decision = self.db.one("SELECT decision_id FROM og_core.hitl_decision WHERE session_uuid = :'s'", s=sid)
        if decision is None:
            raise ValueError("there is no decision to correct")
        pid, pver = self._procedure(form, verdict)
        row = self.db.one("""
          WITH a AS MATERIALIZED (SELECT og_core.authenticate_token(:'tok', 'ft-console', 'correction') AS ok)
          SELECT a.ok AS authenticated,
                 CASE WHEN a.ok THEN og_core.correct_decision(:'d'::bigint, :'v', nullif(:'pid', ''),
                                                              nullif(:'pver', '')::integer, nullif(:'rc', '')) END AS id
            FROM a""", tok=self._token(form), d=decision["decision_id"], v=verdict, pid=pid, pver=pver,
                          rc=self._reason(form))
        return self._signed(row)

    def commit(self, sid):
        decision = self.db.one("SELECT decision_id FROM og_core.hitl_decision WHERE session_uuid = :'s'", s=sid)
        if decision is None:
            raise ValueError("there is no decision to action")
        return self.db.one("SELECT og_core.commit_action(:'d'::bigint) AS action_id", d=decision["decision_id"])["action_id"]

    def allocate(self, sid, resource_id):
        if not _RESOURCE.match(resource_id or ""):
            raise ValueError("choose a chair")
        action = self.db.one("SELECT a.action_id FROM og_core.action a WHERE a.session_uuid = :'s'", s=sid)
        if action is None:
            raise ValueError("commit the action first")
        scheduler.allocate(self.db, action["action_id"], resource_id)

    def transition(self, resource_id, state):
        if not _RESOURCE.match(resource_id or "") or state not in ("TREATMENT_COMPLETE", "AWAITING_CLEAN"):
            raise ValueError("unknown transition")
        self.db.query("SELECT og_core.transition_resource(:'r', :'st') IS NULL AS done", r=resource_id, st=state)

    def confirm_ready(self, resource_id, form):
        if not _RESOURCE.match(resource_id or ""):
            raise ValueError("unknown chair")
        row = self.db.one("""
          WITH a AS MATERIALIZED (SELECT og_core.authenticate_token(:'tok', 'ft-console', 'resource-confirm') AS ok)
          SELECT a.ok AS authenticated, CASE WHEN a.ok THEN og_core.transition_resource(:'r', 'READY') IS NULL END AS id
            FROM a""", tok=self._token(form), r=resource_id)
        return self._signed(row)

    @staticmethod
    def _signed(row):
        if not row["authenticated"]:
            raise PermissionError("The identity token was refused (expired, already used, or not genuine). "
                                  "Tap your card again. The refusal has been recorded.")
        return row["id"]

    @staticmethod
    def _token(form):
        token = form.get("token", "").strip()
        if not _TOKEN.match(token):
            raise PermissionError("A signed identity token is required. Tap your card.")
        return token

    @staticmethod
    def _reason(form):
        rc = form.get("reason_code", "")
        if rc and not _CODE.match(rc):
            raise ValueError("unknown reason code")
        return rc

    @staticmethod
    def _procedure(form, verdict):
        if verdict != "OVERRIDE":
            return "", ""
        m = _PROC.match(form.get("procedure", ""))
        if not m:
            raise ValueError("an override names the approved procedure to action instead")
        return m.group(1), m.group(2)


# ---------------------------------------------------------------------- views
def page(title, body, console, active=""):
    nav = "".join('<a href="%s"%s>%s</a>' % (href, ' aria-current="page"' if key == active else "", label)
                  for key, href, label in (("queue", "/", "Queue"), ("arrive", "/arrive", "New arrival"),
                                           ("chairs", "/chairs", "Chairs"), ("telemetry", "/telemetry", "Telemetry")))
    idp = ' data-idp="%s"' % e(console.idp_url) if console.idp_url else ""
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>%s · FastTrack console</title><link rel=stylesheet href=/static/console.css>"
            "<script src=/static/console.js defer></script></head><body%s>"
            "<header><strong>Open Guard · FastTrack</strong><nav>%s</nav></header>"
            "<p class=banner>Reference implementation with <b>placeholder clinical content</b>. "
            "Not for use with real patients.</p><main>%s</main></body></html>") % (e(title), idp, nav, body)


def hidden_csrf(console):
    return '<input type=hidden name=csrf value="%s">' % e(console.csrf)


def identity_field(console, purpose):
    signers = ""
    if console.idp_url:
        opts = "".join('<option value="%s">%s (%s)</option>' % (e(p["principal_id"]), e(p["principal_id"]), e(p["role_code"]))
                       for p in console.signers())
        signers = ('<div class=devidp><label>Dev identity provider: sign as <select class=idp-sub>%s</select></label>'
                   '<button type=button class=idp-tap>Tap card</button></div>' % opts)
    return ('<fieldset class=identity><legend>Identity (%s)</legend>%s'
            '<label>Signed identity token<textarea name=token rows=2 required spellcheck=false '
            'autocomplete=off placeholder="Issued by your identity provider when you tap your card"></textarea></label>'
            '</fieldset>') % (e(purpose), signers)


def view_queue(console):
    rows = []
    for s in console.sessions():
        kind, label = console.status(s)
        rows.append('<tr><td><a href="/session/%s"><code>%s</code></a></td><td>%s</td><td>%s</td>'
                    '<td><span class="pill %s">%s</span></td></tr>'
                    % (e(s["session_uuid"]), e(s["session_uuid"][:8]), e(str(s["registered_at"])[11:19]),
                       e(s["candidate"] or "—"), e(kind), e(label)))
    table = ("<table><thead><tr><th>Session</th><th>Arrived</th><th>Candidate</th><th>Status</th></tr></thead><tbody>%s"
             "</tbody></table>" % "".join(rows)) if rows else '<p class=empty>No arrivals yet. <a href="/arrive">Register one</a>.</p>'
    return page("Queue", "<h1>Queue</h1>" + table, console, "queue")


def view_arrive(console):
    fields = []
    for a in console.db.query("SELECT attribute, value_type, enum_values, min_value, max_value, projected "
                              "FROM og_core.intake_attribute ORDER BY projected DESC, attribute"):
        name = e(a["attribute"])
        note = "" if a["projected"] else ' <span class=note>red-flag input · never shown to the model</span>'
        if a["value_type"] == "ENUM":
            ctl = "<select name=%s><option value=''>(not recorded)</option>%s</select>" % (
                name, "".join("<option>%s</option>" % e(v) for v in a["enum_values"]))
        elif a["value_type"] == "BOOLEAN":
            ctl = ("<select name=%s><option value=UNKNOWN>Not confirmed</option><option value=false>No</option>"
                   "<option value=true>Yes</option></select>" % name)
        else:
            ctl = "<input name=%s type=number step=1 min='%s' max='%s'>" % (name, e(a["min_value"]), e(a["max_value"]))
        fields.append("<label>%s%s%s</label>" % (name.replace("_", " "), note, ctl))
    body = ("<h1>New arrival</h1><p class=hint>Structured intake only: there is no free-text field. "
            "Anything left unconfirmed is treated by the firewall as a red flag.</p>"
            "<form method=post action=/arrive class=card>%s%s<button>Register and run firewall</button></form>"
            % (hidden_csrf(console), "".join(fields)))
    return page("New arrival", body, console, "arrive")


def view_session(console, sid):
    s = console.session_detail(sid)
    if s is None:
        return None
    kind, label = console.status(s)
    parts = ['<h1>Session <code>%s</code> <span class="pill %s">%s</span></h1>' % (e(sid[:8]), e(kind), e(label))]

    intake = "".join("<tr><th>%s</th><td><code>%s</code></td><td>%s</td></tr>"
                     % (e(r["attribute"]), e(json.dumps(r["value"])), "projected" if r["projected"] else "red-flag input")
                     for r in s["intake"])
    ev = s["evaluation"]
    fw = ("<p>Firewall <b>%s</b>%s · rule set <code>%s</code> · rules <code>%s</code></p>"
          % (e(ev["verdict"]), (" (%s)" % e(ev["stop_reason"])) if ev["stop_reason"] else "",
             e(ev["rule_set_id"]), e(json.dumps(ev["rule_verdicts"])))) if ev else "<p>Firewall not run.</p>"
    parts.append('<section class=card><h2>Structured record</h2><table class=kv>%s</table>%s</section>' % (intake, fw))

    inf = s["inference"]
    if inf:
        flag = ('<p class=alert>Prompt-injection screening flagged this candidate. It cannot be accepted; '
                'override, reject or escalate.</p>') if inf["injection_detected"] else ""
        parts.append(
            '<section class=card><h2>Candidate procedure</h2>%s'
            '<p class=candidate><code>%s v%s</code> · %s · needs a <b>%s</b></p>'
            '<table class=kv><tr><th>Governed attributes</th><td><code>%s</code></td></tr>'
            '<tr><th>Confidence</th><td>%s</td></tr><tr><th>Model</th><td><code>%s</code></td></tr></table>'
            '<p class=rationale><span>Model rationale · non-authoritative, for context only</span>%s</p></section>'
            % (flag, e(inf["procedure_id"]), e(inf["procedure_version"]), e(inf["action_class"]),
               e(inf["required_resource_class"]), e(json.dumps(inf["governed_attributes"])), e(inf["confidence"]),
               e(inf["model_id"]), e(inf["rationale"] or "(none)")))
    elif ev and ev["verdict"] == "PASS":
        reason = console.no_candidate.get(sid)
        parts.append('<section class=card><h2>No candidate</h2><p>The matcher recorded nothing%s. '
                     'This person goes to standard human-led assessment.</p></section>'
                     % ((" (%s)" % e(reason)) if reason else ""))

    procs = console.procedures()
    reasons = console.reason_codes()

    def decision_form(action, title, purpose):
        proc_opts = "".join('<option value="%s@%s">%s v%s</option>' % (e(p["procedure_id"]), e(p["version"]),
                                                                       e(p["procedure_id"]), e(p["version"])) for p in procs)
        reason_opts = "".join('<option value="%s">%s</option>' % (e(r["code"]), e(r["description"])) for r in reasons)
        verdicts = "".join('<label class=radio><input type=radio name=verdict value=%s required> %s</label>' % (v, v.title())
                           for v in VERDICTS)
        return ('<form method=post action="%s" class="card signoff"><h2>%s</h2>%s<div class=verdicts>%s</div>'
                '<label>Override with <select name=procedure><option value="">(override only)</option>%s</select></label>'
                '<label>Reason code <select name=reason_code><option value="">(required for override, reject%s)</option>%s'
                '</select></label>%s<button>Sign</button></form>'
                % (e(action), e(title), hidden_csrf(console), verdicts, proc_opts,
                   ", and every correction" if purpose == "correction" else "", reason_opts,
                   identity_field(console, purpose)))

    d = s["decision"]
    if inf and not d:
        parts.append(decision_form("/session/%s/decide" % sid, "Sign-off", "sign-off"))
    if d:
        hist = "".join("<li>Correction by <b>%s</b>: %s%s · %s%s</li>"
                       % (e(c["principal_id"]), e(c["verdict"]), (" " + e(c["procedure_id"])) if c["procedure_id"] else "",
                          e(c["reason_code"]), " · after the action" if c["after_action"] else "") for c in s["corrections"])
        parts.append('<section class=card><h2>Decision</h2><p><b>%s</b> by <b>%s</b> (%s)%s%s · dwell %s s</p>%s</section>'
                     % (e(d["verdict"]), e(d["principal_id"]), e(d["role_code"]),
                        (" · " + e(d["procedure_id"])) if d["procedure_id"] else "",
                        (" · " + e(d["reason_code"])) if d["reason_code"] else "",
                        e(round(d["dwell_ms"] / 1000.0, 1)), ("<ol class=history>%s</ol>" % hist) if hist else ""))
        if s["effective_verdict"] in ("ACCEPT", "OVERRIDE") and not s["action_id"]:
            parts.append('<form method=post action="/session/%s/commit" class=card>%s<h2>Action</h2>'
                         '<p>Commit the signed decision as an action. Everything about it derives from the signature.</p>'
                         '<button>Commit action</button></form>' % (e(sid), hidden_csrf(console)))
        if s["action_id"] and not s["resource_id"]:
            off = scheduler.offer(console.db, s["action_id"])
            cap = off["capacity"]
            if off["resources"]:
                opts = "".join("<option>%s</option>" % e(r) for r in off["resources"])
                alloc = ('<form method=post action="/session/%s/allocate">%s<label>Chair <select name=resource_id>%s'
                         '</select></label><button>Allocate</button></form>' % (e(sid), hidden_csrf(console), opts))
            else:
                alloc = '<p class=alert>No staffed %s is offerable right now.</p>' % e(off["class_code"])
            parts.append('<section class=card><h2>Chair</h2><p>%s: %s active, %s qualified staff on shift, ratio %s, '
                         '<b>%s offerable</b> (%s)</p>%s</section>'
                         % (e(off["class_code"]), e(cap["active_occupied"]), e(cap["on_shift_qualified"]), e(cap["ratio"]),
                            e(cap["offerable"]), e(cap["ratio_evaluation"]), alloc))
        parts.append(decision_form("/session/%s/correct" % sid, "Correct this decision", "correction"))
    return page("Session", "".join(parts), console, "queue")


def view_chairs(console):
    resources, classes = scheduler.board(console.db)
    caps = "".join("<tr><th>%s</th><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><span class='pill %s'>%s</span></td></tr>"
                   % (e(c["class_code"]), e(c["active_occupied"]), e(c["on_shift_qualified"]), e(c["ratio"]),
                      e(c["offerable"]), "stop" if c["ratio_evaluation"] != "WITHIN" else "go", e(c["ratio_evaluation"]))
                   for c in classes)
    cards = []
    for r in resources:
        actions = ""
        nxt = {"OCCUPIED": "TREATMENT_COMPLETE", "TREATMENT_COMPLETE": "AWAITING_CLEAN"}.get(r["state"])
        if nxt:
            actions = ('<form method=post action="/chairs/%s/transition">%s<input type=hidden name=state value=%s>'
                       '<button>%s</button></form>' % (e(r["resource_id"]), hidden_csrf(console), nxt,
                                                       "Treatment complete" if nxt == "TREATMENT_COMPLETE" else "Patient left"))
        elif r["state"] == "AWAITING_CLEAN":
            actions = ('<form method=post action="/chairs/%s/ready">%s%s<button>Confirm clean and READY</button></form>'
                       % (e(r["resource_id"]), hidden_csrf(console), identity_field(console, "resource confirmation")))
        elif r["state"] == "READY":
            actions = ('<form method=post action="/chairs/%s/transition">%s<input type=hidden name=state value=AWAITING_CLEAN>'
                       '<button class=quiet>Re-open for cleaning</button></form>' % (e(r["resource_id"]), hidden_csrf(console)))
        cards.append('<div class="chair %s"><h3>%s</h3><p>%s</p>%s%s</div>'
                     % (e(r["state"].lower()), e(r["resource_id"]), e(r["state"].replace("_", " ").lower()),
                        ('<p><a href="/session/%s">session %s</a></p>' % (e(r["session_uuid"]), e(r["session_uuid"][:8])))
                        if r["session_uuid"] else "", actions))
    body = ("<h1>Chairs</h1><table><thead><tr><th>Class</th><th>Active</th><th>Staff on shift</th><th>Ratio</th>"
            "<th>Offerable</th><th>Ratio lock</th></tr></thead><tbody>%s</tbody></table><div class=chairs>%s</div>"
            % (caps, "".join(cards)))
    return page("Chairs", body, console, "chairs")


def view_telemetry(console):
    rows = "".join("<tr><th>%s</th><td>%s</td><td>%s</td><td><span class='pill %s'>%s</span></td></tr>"
                   % (e(k["metric"]), e(k["target"]), e("—" if k["value"] is None else k["value"]),
                      {"met": "go", "missed": "stop", "watch": "wait"}.get(k["status"], "human"), e(k["status"]))
                   for k in telemetry.summary(console.db))
    body = ("<h1>Telemetry</h1><p class=hint>Computed from the hash-chained ledger alone (no current-state table, "
            "no identifier). KPI-05 shows ledger integrity; the true block rate is proven by the conformance corpus. "
            "JSON: <a href=/api/kpi>/api/kpi</a></p><table><thead><tr><th>Metric</th><th>Target</th><th>Value</th>"
            "<th>Status</th></tr></thead><tbody>%s</tbody></table>" % rows)
    return page("Telemetry", body, console, "telemetry")


def view_error(console, message, detail=""):
    return page("Refused", '<h1>Refused</h1><p class=alert>%s</p>%s<p><a href="javascript:history.back()">Back</a></p>'
                % (e(message), ("<p class=hint>Core: <code>%s</code></p>" % e(detail)) if detail else ""), console)


# ---------------------------------------------------------------------- HTTP
def make_handler(console):
    connect = "'self'" + ((" " + urllib.parse.urlsplit(console.idp_url)._replace(path="", query="", fragment="").geturl())
                          if console.idp_url else "")
    csp = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src %s; "
           "form-action 'self'; frame-ancestors 'none'; base-uri 'none'" % connect)

    class Handler(BaseHTTPRequestHandler):
        server_version = "openguard-console"

        def log_message(self, fmt, *args):
            pass

        def _send(self, status, body, ctype="text/html; charset=utf-8", extra=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _redirect(self, location):
            self._send(303, "", extra={"Location": location})

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            try:
                if path == "/":
                    return self._send(200, view_queue(console))
                if path == "/arrive":
                    return self._send(200, view_arrive(console))
                if path == "/chairs":
                    return self._send(200, view_chairs(console))
                if path == "/telemetry":
                    return self._send(200, view_telemetry(console))
                if path == "/api/kpi":
                    return self._send(200, json.dumps(telemetry.summary(console.db), indent=2), "application/json")
                if path in ("/static/console.css", "/static/console.js"):
                    with open(os.path.join(STATIC, os.path.basename(path)), "rb") as f:
                        return self._send(200, f.read(), "text/css" if path.endswith(".css") else "text/javascript")
                m = re.match(r"^/session/([0-9a-f-]{36})$", path)
                if m and _UUID.match(m.group(1)):
                    body = view_session(console, m.group(1))
                    if body is not None:
                        return self._send(200, body)
                self._send(404, page("Not found", "<h1>Not found</h1>", console))
            except DbError as err:
                self._send(500, view_error(console, "The database refused the request.", str(err)))

        def do_POST(self):
            path = urllib.parse.urlsplit(self.path).path
            origin = self.headers.get("Origin")
            if origin and origin != "http://%s" % self.headers.get("Host", ""):
                return self._send(403, view_error(console, "Cross-origin request refused."))
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 <= length <= 16384:
                return self._send(413, view_error(console, "Request too large."))
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"),
                                                               keep_blank_values=True).items()}
            if not hmac.compare_digest(form.get("csrf", ""), console.csrf):
                return self._send(403, view_error(console, "This form has expired. Reload the page and try again."))
            try:
                if path == "/arrive":
                    return self._redirect("/session/%s" % console.arrive(form))
                m = re.match(r"^/session/([0-9a-f-]{36})/(decide|correct|commit|allocate)$", path)
                if m and _UUID.match(m.group(1)):
                    sid, act = m.groups()
                    if act == "decide":
                        console.decide(sid, form)
                    elif act == "correct":
                        console.correct(sid, form)
                    elif act == "commit":
                        console.commit(sid)
                    else:
                        console.allocate(sid, form.get("resource_id", ""))
                    return self._redirect("/session/%s" % sid)
                m = re.match(r"^/chairs/([A-Za-z0-9_.-]{1,64})/(transition|ready)$", path)
                if m:
                    if m.group(2) == "ready":
                        console.confirm_ready(m.group(1), form)
                    else:
                        console.transition(m.group(1), form.get("state", ""))
                    return self._redirect("/chairs")
                self._send(404, page("Not found", "<h1>Not found</h1>", console))
            except PermissionError as err:
                self._send(403, view_error(console, str(err)))
            except ValueError as err:
                self._send(400, view_error(console, str(err)))
            except DbError as err:
                self._send(409, view_error(console, GUARD_TEXT.get(err.sqlstate, "The database refused this."),
                                           "%s %s" % (err.sqlstate, err.message)))

    return Handler


def serve(console, host="127.0.0.1", port=8765):
    return ThreadingHTTPServer((host, port), make_handler(console))


def main():
    parser = argparse.ArgumentParser(description="Open Guard FastTrack sign-off console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    app_db = Database("openguard_app")
    guidance_db = Database("openguard_guidance", pguser=os.environ.get("FT_MATCHER_PGUSER"))
    console = Console(app_db, matcher_mod.Matcher(guidance_db, matcher_mod.backend_from_env()),
                      idp_url=os.environ.get("FT_IDP_URL"))
    server = serve(console, args.host, args.port)
    print("FastTrack console on http://%s:%d (matcher: %s)" % (args.host, args.port, type(console.matcher.backend).__name__))
    server.serve_forever()


if __name__ == "__main__":
    main()
