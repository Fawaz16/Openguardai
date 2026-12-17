"""Live telemetry: KPI-01 to KPI-05 and their counter-metrics (Phase 1 doc 01 §4).

Every number comes from og_kpi, whose views read the hash-chained ledger and
nothing else: no current-state table, no identifier. This module only labels
and judges them. The Core is domain-neutral, so KPI-02 "Door-to-Resource" is
shown here by this Pack's name for it, "Door-to-Chair".
"""

import re

PACK_LABELS = {"KPI-02 Door-to-Resource (median min)": "KPI-02 Door-to-Chair (median min)"}
_TARGET = re.compile(r"^\s*([<>])\s*([0-9.]+)\s*$")


def judge(target, value):
    """'met', 'missed', 'watch' or 'no data'."""
    if value is None:
        return "no data"
    value = float(value)
    m = _TARGET.match(target)
    if m:
        bound = float(m.group(2))
        return "met" if (value < bound if m.group(1) == "<" else value > bound) else "missed"
    if target.strip() == "0":
        return "met" if value == 0 else "missed"
    return "watch"


def summary(db):
    rows = db.query("SELECT metric, target, value FROM og_kpi.kpi_summary")
    out = []
    for r in rows:
        value = None if r["value"] is None else float(r["value"])
        out.append({"metric": PACK_LABELS.get(r["metric"], r["metric"]), "core_metric": r["metric"],
                    "target": r["target"], "value": value, "status": judge(r["target"], value)})
    return out
