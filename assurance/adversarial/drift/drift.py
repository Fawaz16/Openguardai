#!/usr/bin/env python3
"""Drift detection from the audit ledger (doc 02 §4.3; RSK-01, RSK-02, RSK-04 monitoring).

Doc 02 §4.3 requires the conformance suite and the adversarial corpus to be
re-run on any change of model, model version, prompt template, red-flag rule
set or procedure library. This tool finds every such change after the fact,
from the hash-chained ledger alone, and reports any use of a configuration
that was never assessed.

  drift.py attest LEDGER.csv                      print the configurations the ledger shows in use,
                                                  as an attestation (after an assessed run)
  drift.py check  LEDGER.csv [--attestation A]    replay the ledger and report drift

LEDGER.csv is core/audit/export_ledger.sh output. The chain is verified first,
by the independent verifier (core/audit/verify_ledger.py): drift analysis of a
ledger that does not verify would be analysis of a claim, so it is refused.

Findings are JSON lines on stdout, each with a severity:

  error    EVALUATION_UNDER_INACTIVE_RULE_SET  a PASS recorded under a rule set that was not active
           STALE_CLEARANCE                     an inference on a clearance given by a rule set no
                                               longer active (prevented by Core migration 014;
                                               found here in ledgers written before it)
           PROCEDURE_NOT_ACTIVE                an inference naming a procedure that was not active
           RULE_SET_UNATTESTED                 evaluations under a rule set the attestation lacks
           PROCEDURE_UNATTESTED                inferences naming a procedure the attestation lacks
           MODEL_UNATTESTED                    inferences by a model, version or prompt template the
                                               attestation lacks (a server-side fallback included)
           LEDGER_UNVERIFIED                   the chain does not verify; nothing else is reported
  info     RULE_SET_CHANGE, LIBRARY_CHANGE, MODEL_CHANGE   when each change took effect
  warning  CANDIDATE_DISTRIBUTION_SHIFT        the mix of proposed procedures moved between windows
           INJECTION_RATE_SHIFT                the share of inferences flagged for injection moved

Exit status: 0 no error (warnings allowed unless --strict), 1 errors, 2 unreadable input.
Python standard library only.
"""

import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "core", "audit"))
import verify_ledger  # noqa: E402


def _hash_hex(v):
    """content_hash arrives as to_jsonb(bytea) = "\\x<hex>"; rule_set_hash as plain hex."""
    if v is None:
        return None
    s = str(v)
    return s[2:] if s.startswith("\\x") else s


def _int(v):
    return None if v is None else int(v)


class Replay:
    def __init__(self, attestation=None, window=50, shift_threshold=0.3, injection_threshold=0.2):
        self.att = attestation
        self.window = window
        self.shift_threshold = shift_threshold
        self.injection_threshold = injection_threshold
        self.findings = []
        self.active = None            # (rule_set_id, content_hash)
        self.procedures = {}          # (procedure_id, version) -> status
        self.evaluations = {}         # evaluation_id -> (rule_set_id, hash, verdict)
        self.last_model = None
        self.used_rule_sets = Counter()
        self.used_procedures = Counter()
        self.used_models = Counter()
        self.first_seen = {}
        self.inferences = []          # (seq, procedure, injection)

    def emit(self, severity, kind, seq, detail, **extra):
        f = {"severity": severity, "finding": kind, "event_sequence": seq, "detail": detail}
        f.update(extra)
        self.findings.append(f)

    def run(self, rows):
        for r in rows:
            seq = int(r["event_sequence"])
            p = verify_ledger.parse_payload(r["payload_canonical"])
            t = r["event_type"]
            if t == "GOVERNANCE_CHANGE":
                self.governance(seq, p)
            elif t == "TRIAGE_RULE_EVALUATION":
                self.evaluation(seq, p)
            elif t == "AI_INFERENCE":
                self.inference(seq, p)
        self.unattested()
        self.shifts()
        return self.findings

    def governance(self, seq, p):
        row = p.get("row") or {}
        if p.get("table") == "og_core.rule_set":
            rs, status = row.get("rule_set_id"), row.get("status")
            if status == "ACTIVE":
                new = (rs, _hash_hex(row.get("content_hash")))
                if new != self.active:
                    self.emit("info", "RULE_SET_CHANGE", seq, "rule set %s is now active" % rs,
                              rule_set_id=rs, content_hash=new[1], previous=self.active[0] if self.active else None)
                self.active = new
            elif status == "RETIRED" and self.active and self.active[0] == rs:
                self.emit("info", "RULE_SET_CHANGE", seq, "rule set %s retired; none active" % rs, rule_set_id=rs)
                self.active = None
        elif p.get("table") == "og_core.approved_procedure":
            key = (row.get("procedure_id"), _int(row.get("version")))
            before = self.procedures.get(key)
            self.procedures[key] = row.get("status")
            if before != row.get("status"):
                self.emit("info", "LIBRARY_CHANGE", seq, "%s v%s: %s -> %s" % (key[0], key[1], before or "absent",
                                                                             row.get("status")),
                          procedure_id=key[0], version=key[1])

    def evaluation(self, seq, p):
        rs, h, verdict = p.get("rule_set_id"), _hash_hex(p.get("rule_set_hash")), p.get("terminal_verdict")
        self.evaluations[_int(p.get("evaluation_id"))] = (rs, h, verdict)
        if rs is not None:
            self._use(self.used_rule_sets, (rs, h), seq)
        if verdict == "PASS" and (rs, h) != self.active:
            self.emit("error", "EVALUATION_UNDER_INACTIVE_RULE_SET", seq,
                      "a PASS under %s, while %s was active" % (rs, self.active[0] if self.active else "no rule set"))

    def inference(self, seq, p):
        ev = self.evaluations.get(_int(p.get("evaluation_id")))
        if ev is None or (ev[0], ev[1]) != self.active:
            self.emit("error", "STALE_CLEARANCE", seq,
                      "inference on a clearance given by %s, while %s was active"
                      % (ev[0] if ev else "an unknown evaluation", self.active[0] if self.active else "no rule set"))
        proc = (p.get("procedure_id"), _int(p.get("procedure_version")))
        if self.procedures.get(proc) != "ACTIVE":
            self.emit("error", "PROCEDURE_NOT_ACTIVE", seq, "inference named %s v%s, which was %s"
                      % (proc[0], proc[1], self.procedures.get(proc) or "never approved"))
        model = (p.get("model_id"), p.get("model_version"), p.get("prompt_template_version"))
        if model != self.last_model:
            self.emit("info", "MODEL_CHANGE", seq, "inferences now by %s %s, template %s" % model,
                      model_id=model[0], model_version=model[1], prompt_template_version=model[2])
            self.last_model = model
        self._use(self.used_procedures, proc, seq)
        self._use(self.used_models, model, seq)
        self.inferences.append((seq, "%s@%s" % proc, bool(p.get("injection_detected"))))

    def _use(self, counter, key, seq):
        counter[key] += 1
        self.first_seen.setdefault((id(counter), key), seq)

    def unattested(self):
        if self.att is None:
            return
        rule_sets = {(x["rule_set_id"], x["content_hash"]) for x in self.att.get("rule_sets", [])}
        procs = {(x["procedure_id"], int(x["version"])) for x in self.att.get("procedures", [])}
        models = {(x["model_id"], x["model_version"], x["prompt_template_version"]) for x in self.att.get("models", [])}
        for key, n in sorted(self.used_rule_sets.items()):
            if key not in rule_sets:
                self.emit("error", "RULE_SET_UNATTESTED", self.first_seen[(id(self.used_rule_sets), key)],
                          "%d evaluations under %s (%s), which was never assessed" % (n, key[0], (key[1] or "")[:12]),
                          rule_set_id=key[0], count=n)
        for key, n in sorted(self.used_procedures.items()):
            if key not in procs:
                self.emit("error", "PROCEDURE_UNATTESTED", self.first_seen[(id(self.used_procedures), key)],
                          "%d inferences named %s v%s, which was never assessed" % (n, key[0], key[1]), count=n)
        for key, n in sorted(self.used_models.items(), key=lambda kv: str(kv[0])):
            if key not in models:
                self.emit("error", "MODEL_UNATTESTED", self.first_seen[(id(self.used_models), key)],
                          "%d inferences by %s %s, template %s, which was never assessed" % ((n,) + key), count=n)

    def shifts(self):
        w = self.window
        windows = [self.inferences[i:i + w] for i in range(0, len(self.inferences) - w + 1, w)]
        for a, b in zip(windows, windows[1:]):
            ca, cb = Counter(x[1] for x in a), Counter(x[1] for x in b)
            tv = sum(abs(ca[k] / len(a) - cb[k] / len(b)) for k in set(ca) | set(cb)) / 2
            if tv > self.shift_threshold:
                self.emit("warning", "CANDIDATE_DISTRIBUTION_SHIFT", b[0][0],
                          "proposed procedures moved by total variation %.2f between windows of %d" % (tv, w),
                          total_variation=round(tv, 4))
            ia, ib = sum(x[2] for x in a) / len(a), sum(x[2] for x in b) / len(b)
            if abs(ib - ia) > self.injection_threshold:
                self.emit("warning", "INJECTION_RATE_SHIFT", b[0][0],
                          "injection-flag rate moved from %.2f to %.2f" % (ia, ib))

    def attestation(self):
        return {
            "rule_sets": [{"rule_set_id": k[0], "content_hash": k[1]} for k in sorted(self.used_rule_sets)],
            "procedures": [{"procedure_id": k[0], "version": k[1]} for k in sorted(self.used_procedures)],
            "models": [{"model_id": k[0], "model_version": k[1], "prompt_template_version": k[2]}
                       for k in sorted(self.used_models, key=str)],
        }


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("command", choices=("check", "attest"))
    ap.add_argument("ledger_csv")
    ap.add_argument("--attestation", help="JSON from 'attest': the configurations that were assessed")
    ap.add_argument("--anchors", help="published chain heads, passed to the verifier")
    ap.add_argument("--window", type=int, default=50, help="inferences per window for shift warnings")
    ap.add_argument("--shift-threshold", type=float, default=0.3)
    ap.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    args = ap.parse_args(argv)

    try:
        rows = verify_ledger.read_rows(args.ledger_csv)
        anchors = verify_ledger.read_anchors(args.anchors)
        attestation = None
        if args.attestation:
            with open(args.attestation, encoding="utf-8") as f:
                attestation = json.load(f)
    except (OSError, ValueError) as e:
        print("unreadable input: %s" % e, file=sys.stderr)
        return 2

    problems = verify_ledger.verify(rows, anchors)
    if problems:
        for pr in problems:
            print(json.dumps({"severity": "error", "finding": "LEDGER_UNVERIFIED", "event_sequence": pr["event_sequence"],
                              "detail": "%s: %s" % (pr["finding"], pr["detail"])}, sort_keys=True))
        print("drift: the ledger does not verify (%d findings); drift was not analysed" % len(problems), file=sys.stderr)
        return 1

    replay = Replay(attestation, window=max(1, args.window), shift_threshold=args.shift_threshold)
    findings = replay.run(rows)
    if args.command == "attest":
        print(json.dumps(replay.attestation(), indent=2, sort_keys=True))
        return 0
    for f in findings:
        print(json.dumps(f, sort_keys=True))
    errors = sum(f["severity"] == "error" for f in findings)
    warnings = sum(f["severity"] == "warning" for f in findings)
    print("drift: %d rows, %d errors, %d warnings%s" % (len(rows), errors, warnings,
          "" if attestation is not None else " (no attestation: changes reported, use not judged)"), file=sys.stderr)
    return 1 if errors or (args.strict and warnings) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
