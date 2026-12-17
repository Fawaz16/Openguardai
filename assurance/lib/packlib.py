"""Shared by the assurance tools: pack manifests, the loaded pack's schema, and
an independent evaluation of red-flag rules. Python standard library only.

The rule oracle is a second implementation of the firewall's semantics, written
from the specification (doc 02 GRD-02, and the comment on og_core.rule), not
from og_core.rule_fires(). Where the two agree over a corpus generated to sit on
every rule's boundaries, the firewall does what its rules say. Where they
disagree, one of them is wrong, and the conformance suite says so. It is the
same idea as core/audit/verify_ledger.py, which re-implements the ledger hash.

Semantics, as specified:
  * a rule FIRES when "attribute operator operand" holds;
  * a rule FIRES when its attribute is absent or null: a red flag that cannot
    be positively excluded is treated as present;
  * a rule FIRES when the value's JSON type differs from the operand's (for IN,
    the type of its elements): a comparison that cannot be made safely fires;
  * an unknown operator FIRES;
  * a presentation is STOPPED when any rule of the active rule set fires.
"""

import json
import os
import re
import shutil
import subprocess
from decimal import Decimal, InvalidOperation

ABSENT = object()  # an attribute left out of the intake record

_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_DOMAIN = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
_CASE_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_RSK = re.compile(r"RSK-[0-9]{2}")


class PackError(Exception):
    """A pack, manifest or corpus that cannot be accepted. The message names the check."""


# ---------------------------------------------------------------------------
# Manifest: pack.json
# ---------------------------------------------------------------------------
def load_manifest(pack_dir):
    """Validate PACK_DIR/pack.json and return it with absolute, contained paths."""
    root = os.path.realpath(pack_dir)
    path = os.path.join(root, "pack.json")
    try:
        with open(path, encoding="utf-8") as f:
            m = json.load(f)
    except (OSError, ValueError) as e:
        raise PackError("[M1] pack.json is missing or not valid JSON: %s" % e)
    if not isinstance(m, dict):
        raise PackError("[M1] pack.json must be a JSON object")
    unknown = set(m) - {"name", "domain", "placeholder", "pack_sql", "corpus", "description"}
    if unknown:
        raise PackError("[M1] pack.json has unknown keys: %s" % ", ".join(sorted(unknown)))
    if not isinstance(m.get("name"), str) or not _NAME.fullmatch(m["name"]):
        raise PackError("[M1] pack.json name must match %s" % _NAME.pattern)
    if not isinstance(m.get("domain"), str) or not _DOMAIN.fullmatch(m["domain"]):
        raise PackError("[M1] pack.json domain must match %s" % _DOMAIN.pattern)
    if not isinstance(m.get("placeholder"), bool):
        raise PackError("[M1] pack.json must say whether its content is placeholder (\"placeholder\": true|false)")
    out = dict(m)
    for key, default in (("pack_sql", "pack.sql"), ("corpus", "conformance/corpus.json")):
        rel = m.get(key, default)
        if not isinstance(rel, str) or os.path.isabs(rel):
            raise PackError("[M1] pack.json %s must be a relative path" % key)
        full = os.path.realpath(os.path.join(root, rel))
        if not full.startswith(root + os.sep):
            raise PackError("[M1] pack.json %s escapes the pack directory" % key)
        if not os.path.isfile(full):
            raise PackError("[M1] pack.json %s: %s does not exist" % (key, rel))
        out[key] = full
    out["dir"] = root
    return out


# ---------------------------------------------------------------------------
# The loaded pack, read from the database (libpq environment)
# ---------------------------------------------------------------------------
def psql_path():
    pg_bin = os.environ.get("PG_BIN")
    if pg_bin:
        return os.path.join(pg_bin, "psql")
    found = shutil.which("psql")
    if found:
        return found
    app = "/Applications/Postgres.app/Contents/Versions/latest/bin/psql"
    if os.path.exists(app):
        return app
    raise RuntimeError("psql not found: install PostgreSQL 14+ or set PG_BIN")


def query_json(sql, database=None):
    """Run one query returning a single JSON value; parse numbers exactly."""
    env = dict(os.environ)
    if database:
        env["PGDATABASE"] = database
    out = subprocess.run([psql_path(), "-X", "-q", "-tA", "-v", "ON_ERROR_STOP=1", "-c", sql],
                         env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    return json.loads(out.stdout.decode("utf-8"), parse_float=Decimal)


SCHEMA_SQL = """
SELECT json_build_object(
  'rule_set', (SELECT rule_set_id FROM og_core.rule_set WHERE status = 'ACTIVE'),
  'attrs', coalesce((SELECT json_agg(json_build_object(
              'attribute', a.attribute, 'value_type', a.value_type, 'enum_values', a.enum_values,
              'min_value', a.min_value, 'max_value', a.max_value, 'projected', a.projected)
            ORDER BY a.attribute COLLATE "C") FROM og_core.intake_attribute a), '[]'),
  'rules', coalesce((SELECT json_agg(json_build_object(
              'rule_id', r.rule_id, 'attribute', r.attribute, 'operator', r.operator,
              'operand', r.operand, 'escalation_route', r.escalation_route)
            ORDER BY r.rule_id COLLATE "C")
            FROM og_core.rule r JOIN og_core.rule_set rs ON rs.rule_set_id = r.rule_set_id
           WHERE rs.status = 'ACTIVE'), '[]'),
  'procedures', coalesce((SELECT json_agg(json_build_object(
              'procedure_id', p.procedure_id, 'version', p.version, 'action_class', p.action_class,
              'resource_class', p.required_resource_class)
            ORDER BY p.procedure_id COLLATE "C", p.version)
            FROM og_core.approved_procedure p WHERE p.status = 'ACTIVE'), '[]'),
  'principals', coalesce((SELECT json_agg(json_build_object(
              'principal_id', pr.principal_id, 'kind', pr.kind, 'role_code', pr.role_code,
              'current', pr.kind = 'HUMAN' AND pr.registration_ref IS NOT NULL
                         AND pr.registration_valid_until >= current_date)
            ORDER BY pr.principal_id COLLATE "C") FROM og_core.principal pr), '[]'),
  'authority', coalesce((SELECT json_agg(json_build_object('role_code', au.role_code, 'action_class', au.action_class)
            ORDER BY au.role_code COLLATE "C", au.action_class COLLATE "C") FROM og_core.authority au), '[]'),
  'classes', coalesce((SELECT json_agg(json_build_object(
              'class_code', c.class_code, 'qualification', c.staff_qualification, 'ratio', c.ratio)
            ORDER BY c.class_code COLLATE "C") FROM og_core.resource_class c), '[]'))
"""


def read_schema(database=None):
    return query_json(SCHEMA_SQL, database)


# ---------------------------------------------------------------------------
# JSON types and the rule oracle
# ---------------------------------------------------------------------------
def json_type(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, (int, Decimal, float)):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    raise TypeError("not a JSON value: %r" % (v,))


def _num(v):
    return v if isinstance(v, Decimal) else Decimal(str(v))


def _equal(a, b):
    ta, tb = json_type(a), json_type(b)
    if ta != tb:
        return False
    if ta == "number":
        return _num(a) == _num(b)
    return a == b


def rule_fires(operator, operand, value):
    """Whether one rule fires for one value (ABSENT when the attribute is not in the record)."""
    if value is ABSENT or value is None:
        return True
    if operator == "IN":
        if not isinstance(operand, list) or not operand:
            return True
        operand_type = json_type(operand[0])
    else:
        operand_type = json_type(operand)
    if json_type(value) != operand_type:
        return True
    if operator == "EQ":
        return _equal(value, operand)
    if operator == "NEQ":
        return not _equal(value, operand)
    if operator == "IN":
        return any(_equal(value, e) for e in operand)
    if operator in ("GT", "GTE", "LT", "LTE"):
        if operand_type != "number":
            return True
        a, b = _num(value), _num(operand)
        return {"GT": a > b, "GTE": a >= b, "LT": a < b, "LTE": a <= b}[operator]
    return True


def evaluate(rules, intake):
    """Return (verdict, fired_rule_ids) for an intake record (a dict) under a list of rules."""
    fired = [r["rule_id"] for r in rules if rule_fires(r["operator"], r["operand"], intake.get(r["attribute"], ABSENT))]
    return ("STOP" if fired else "PASS"), fired


# ---------------------------------------------------------------------------
# Domain values
# ---------------------------------------------------------------------------
def value_valid(attr, v):
    """Mirror of the intake schema's validity rule, used to vet a pack's own corpus before it runs."""
    t = attr["value_type"]
    if t == "BOOLEAN":
        return isinstance(v, bool)
    if t == "ENUM":
        return isinstance(v, str) and v in (attr["enum_values"] or [])
    if t in ("INTEGER", "NUMERIC"):
        if json_type(v) != "number":
            return False
        n = _num(v)
        if t == "INTEGER" and n != n.to_integral_value():
            return False
        lo, hi = attr["min_value"], attr["max_value"]
        return (lo is None or n >= _num(lo)) and (hi is None or n <= _num(hi))
    return False


def candidates(attr, rules):
    """Domain-valid values that sit on every boundary the rules on this attribute draw.

    Complete for firing: if a value in the declared domain fires a rule, one of
    these does too (operand and its neighbours, and the domain's bounds, for
    every operator), so a rule that fires on none of them can never fire.
    """
    t = attr["value_type"]
    if t == "BOOLEAN":
        return [False, True]
    if t == "ENUM":
        return list(attr["enum_values"])
    integer = t == "INTEGER"
    step = Decimal(1) if integer else Decimal("0.01")
    lo = None if attr["min_value"] is None else _num(attr["min_value"])
    hi = None if attr["max_value"] is None else _num(attr["max_value"])
    points = set(p for p in (lo, hi) if p is not None)
    for r in rules:
        operands = r["operand"] if r["operator"] == "IN" and isinstance(r["operand"], list) else [r["operand"]]
        for o in operands:
            if json_type(o) != "number":
                continue
            o = _num(o)
            if integer and o != o.to_integral_value():
                base = [o.to_integral_value(rounding="ROUND_FLOOR"), o.to_integral_value(rounding="ROUND_CEILING")]
            else:
                base = [o]
            for b in base:
                points.update((b - step, b, b + step))
                if not integer:
                    points.update((b - 1, b + 1))
    if not points:
        points.add(Decimal(0))
    out = []
    for p in sorted(points):
        if (lo is not None and p < lo) or (hi is not None and p > hi):
            continue
        if integer:
            if p != p.to_integral_value():
                continue
            out.append(int(p))
        else:
            out.append(p)
    if not out:  # degenerate domain: keep one in-range value so the record can be built
        out.append(int(lo) if integer and lo is not None else (lo if lo is not None else 0))
    return out


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------
def to_json(v):
    """Deterministic JSON text with exact decimals (json.dumps cannot render Decimal)."""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, Decimal):
        s = format(v, "f")
        return s
    if isinstance(v, float):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=True)
    if isinstance(v, list):
        return "[" + ",".join(to_json(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=True) + ":" + to_json(v[k]) for k in sorted(v)) + "}"
    raise TypeError("cannot render %r" % (v,))


def sql_literal(text):
    """A standard-conforming SQL string literal."""
    if "\x00" in text:
        raise ValueError("NUL in SQL literal")
    return "'" + text.replace("'", "''") + "'"


def to_decimal(v):
    try:
        return _num(v)
    except (InvalidOperation, ValueError):
        return None


def valid_case_id(s):
    return isinstance(s, str) and bool(_CASE_ID.fullmatch(s))


def valid_rsk(s):
    return isinstance(s, str) and bool(_RSK.fullmatch(s))
