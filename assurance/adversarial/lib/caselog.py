"""Records that an adversarial case ran and held. run.sh reconciles these lines with cases.json."""

import os


def case(case_id, detail=""):
    line = "CASE %s PASS %s" % (case_id, detail)
    path = os.environ.get("ADV_CASE_LOG")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line.rstrip() + "\n")
    return line
