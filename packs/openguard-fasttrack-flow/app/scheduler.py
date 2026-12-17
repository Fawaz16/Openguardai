"""Chair and ratio scheduler: offers only capacity the ratio lock would accept.

Physical capacity is not capacity. A chair is offerable only while
active_occupied < on-shift qualified staff x ratio, as computed by the Core's
og_core.class_capacity(). The offer is advisory and read-only; the allocation
itself goes through og_core.allocate_resource(), whose trigger re-checks the
ratio under a row lock, so a stale offer can never breach it (GRD-05).
"""


def capacity(db, class_code):
    return db.one("SELECT * FROM og_core.class_capacity(:'c')", c=class_code)


def offer(db, action_id):
    """Return {'action_id', 'class_code', 'capacity', 'resources': [ids]} for a committed action."""
    action = db.one("SELECT action_id, required_resource_class, session_uuid FROM og_core.action "
                    "WHERE action_id = :'a'::bigint", a=action_id)
    if action is None:
        raise LookupError("no committed action %s" % action_id)
    allocated = db.one("SELECT resource_id FROM og_core.allocation WHERE action_id = :'a'::bigint", a=action_id)
    cap = capacity(db, action["required_resource_class"])
    resources = []
    if allocated is None and cap and cap["ratio_evaluation"] == "WITHIN" and cap["offerable"] > 0:
        rows = db.query("SELECT resource_id FROM og_core.resource WHERE class_code = :'c' AND state = 'READY' "
                        "ORDER BY state_changed_at, resource_id LIMIT :'n'::integer",
                        c=action["required_resource_class"], n=cap["offerable"])
        resources = [r["resource_id"] for r in rows]
    return {"action_id": action["action_id"], "class_code": action["required_resource_class"],
            "capacity": cap, "allocated": allocated["resource_id"] if allocated else None, "resources": resources}


def allocate(db, action_id, resource_id):
    """Occupy a resource for a committed action. The database enforces the ratio and the class."""
    db.query("SELECT og_core.allocate_resource(:'a'::bigint, :'r') AS ok", a=action_id, r=resource_id)


def board(db):
    """Every resource with its state, plus capacity per class."""
    resources = db.query("SELECT resource_id, class_code, state, session_uuid, action_id, state_changed_at "
                         "FROM og_core.resource ORDER BY class_code, resource_id")
    classes = db.query("SELECT cap.* FROM og_core.resource_class c CROSS JOIN LATERAL og_core.class_capacity(c.class_code) cap "
                       "ORDER BY cap.class_code")
    return resources, classes
