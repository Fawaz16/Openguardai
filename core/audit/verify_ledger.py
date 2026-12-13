#!/usr/bin/env python3
"""Independent verifier for the Open Guard AI audit ledger.

Phase 1 doc 02 §3.2(b) requires a scheduled read-only job that re-walks the
chain, recomputes every hash, raises on any mismatch, gap or genesis failure,
and logs its own runs to a store separate from the ledger.

This verifier is deliberately a second, independent implementation. It shares
no code with the database: it reads a CSV export (core/audit/export_ledger.sh)
and recomputes every hash itself, using only the Python standard library.
If it agrees with og_audit.verify_chain(), the hashing and canonical
serialisation are specified precisely enough for two implementations to agree,
which is the precondition for anyone else to verify the chain.

It adds what the in-database verifier cannot do: comparison against external
anchors (published chain heads). Only an anchor detects a consistent rewrite of
the whole chain, or truncation of its tail.

Usage:
  verify_ledger.py LEDGER.csv [--anchors ANCHORS.jsonl] [--run-log RUNS.jsonl]

Exit status: 0 clean, 1 findings, 2 unreadable input.
Findings are printed to stdout as JSON lines.
"""

import argparse
import csv
import datetime
import hashlib
import json
import sys
from decimal import Decimal

GENESIS = bytes(32)
FIELDS = ["event_sequence", "prev_entry_hash", "entry_hash", "event_type",
          "session_uuid", "actor_id", "event_timestamp_utc", "payload_canonical"]


# --- Hashing: must match og_audit.compute_entry_hash ------------------------

def frame(text):
    """4-byte big-endian length prefix, then UTF-8 bytes."""
    data = text.encode("utf-8")
    return len(data).to_bytes(4, "big") + data


def entry_hash(prev, seq, event_type, session, actor, ts, payload):
    return hashlib.sha256(
        prev
        + seq.to_bytes(8, "big", signed=True)
        + frame(event_type)
        + frame(session)
        + frame(actor)
        + frame(ts)
        + frame(payload)
    ).digest()


# --- Canonical serialisation: must match og_audit.canonical_json -------------

def canonical_number(d):
    # Plain decimal, trailing zeros trimmed, no exponent, -0 -> 0.
    # Not Decimal.normalize(): it rounds to the context precision (28 digits),
    # which would silently diverge from PostgreSQL on large numbers and turn
    # every such entry into a false tamper alarm. format(d, "f") is exact.
    if d == 0:
        return "0"
    s = format(d, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s


def canonical(value):
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-8"))
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k]) for k in keys) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, Decimal):
        return canonical_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    raise ValueError("unsupported JSON value: %r" % (value,))


def parse_payload(text):
    return json.loads(text, parse_float=Decimal, parse_int=Decimal)


# --- Verification -------------------------------------------------------------

def finding(seq, kind, detail):
    return {"event_sequence": seq, "finding": kind, "detail": detail}


def verify(rows, anchors):
    findings = []
    expected_seq = 1
    prev = GENESIS
    prev_ts = None
    by_seq = {}
    passed, stopped = set(), set()

    for i, r in enumerate(rows):
        seq = int(r["event_sequence"])
        stored_prev = bytes.fromhex(r["prev_entry_hash"])
        stored_hash = bytes.fromhex(r["entry_hash"])
        by_seq[seq] = r["entry_hash"]

        if i == 0:
            if seq != 1 or stored_prev != GENESIS:
                findings.append(finding(seq, "GENESIS_ANCHOR_FAILURE",
                                        "chain does not begin at sequence 1 committing to the all-zero predecessor"))
        else:
            if seq != expected_seq:
                findings.append(finding(seq, "SEQUENCE_GAP", "expected sequence %d" % expected_seq))
            if stored_prev != prev:
                findings.append(finding(seq, "PREDECESSOR_MISMATCH",
                                        "prev_entry_hash does not equal the preceding entry_hash"))

        recomputed = entry_hash(stored_prev, seq, r["event_type"], r["session_uuid"],
                                r["actor_id"], r["event_timestamp_utc"], r["payload_canonical"])
        if recomputed != stored_hash:
            findings.append(finding(seq, "ENTRY_HASH_MISMATCH",
                                    "recomputed hash differs from stored entry_hash"))

        try:
            payload = parse_payload(r["payload_canonical"])
            if canonical(payload) != r["payload_canonical"]:
                findings.append(finding(seq, "NON_CANONICAL_PAYLOAD", "payload is not in canonical form"))
        except (ValueError, TypeError) as exc:
            payload = {}
            findings.append(finding(seq, "UNPARSEABLE_PAYLOAD", str(exc)))

        if prev_ts is not None and r["event_timestamp_utc"] < prev_ts:
            findings.append(finding(seq, "CLOCK_REGRESSION", "timestamp earlier than predecessor"))

        # GRD-02 ordering, replayed.
        session = r["session_uuid"]
        if r["event_type"] == "TRIAGE_RULE_EVALUATION" and isinstance(payload, dict):
            verdict = payload.get("terminal_verdict")
            if verdict == "PASS":
                passed.add(session)
            elif verdict == "STOP":
                stopped.add(session)
        if r["event_type"] == "AI_INFERENCE" and (session not in passed or session in stopped):
            findings.append(finding(seq, "ORDERING_VIOLATION_GRD02",
                                    "AI_INFERENCE without a prior passing evaluation, or after a stop"))

        expected_seq = seq + 1
        prev = stored_hash
        prev_ts = r["event_timestamp_utc"]

    for a in anchors:
        seq = int(a["event_sequence"])
        if seq not in by_seq:
            findings.append(finding(seq, "ANCHOR_MISSING",
                                    "an anchored entry is absent: the chain was truncated or rewritten"))
        elif by_seq[seq] != a["entry_hash"]:
            findings.append(finding(seq, "ANCHOR_MISMATCH",
                                    "entry differs from its published anchor: the chain was rewritten"))
    return findings


def read_rows(path):
    csv.field_size_limit(2 ** 31 - 1)
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [f for f in FIELDS if f not in (reader.fieldnames or [])]
        if missing:
            raise ValueError("ledger export lacks columns: %s" % ", ".join(missing))
        rows = list(reader)
    rows.sort(key=lambda r: int(r["event_sequence"]))
    return rows


def read_anchors(path):
    if not path:
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("ledger_csv")
    ap.add_argument("--anchors", help="JSON lines of published chain heads")
    ap.add_argument("--run-log", help="append a record of this run here (a store separate from the ledger)")
    args = ap.parse_args(argv)

    try:
        rows = read_rows(args.ledger_csv)
        anchors = read_anchors(args.anchors)
    except (OSError, ValueError) as exc:
        print("verify_ledger: cannot read input: %s" % exc, file=sys.stderr)
        return 2

    findings = verify(rows, anchors)
    for f in findings:
        print(json.dumps(f, sort_keys=True))

    head = rows[-1] if rows else None
    record = {
        "verified_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "verifier": "verify_ledger.py",
        "entries": len(rows),
        "head_sequence": int(head["event_sequence"]) if head else None,
        "head_hash": head["entry_hash"] if head else None,
        "anchors_checked": len(anchors),
        "findings": len(findings),
        "result": "PASS" if not findings else "FAIL",
    }
    if args.run_log:
        with open(args.run_log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
    print("verify_ledger: %s — %d entries, %d anchors, %d findings"
          % (record["result"], record["entries"], record["anchors_checked"], record["findings"]),
          file=sys.stderr)
    return 0 if not findings else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
