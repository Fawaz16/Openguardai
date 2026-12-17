"""Shared fixtures for the application tests. Run through tests/run.sh, which sets the environment."""

import os

from app import matcher, tokens
from app.console import Console
from app.db import Database

KEY_ID = os.environ.get("FT_TEST_KEY_ID", "ktest")
SECRET = bytes.fromhex(os.environ.get("FT_TEST_KEY_HEX", "00" * 32))

CLEAN_A = {"age_band": "AGE_18_64", "presenting_category": "CAT_A", "severity_index": "3",
           "red_flag_a": "false", "red_flag_b": "false"}
RED_FLAG = dict(CLEAN_A, red_flag_a="true")


def app_db():
    return Database("openguard_app")


def guidance_db():
    return Database("openguard_guidance", pguser=os.environ.get("FT_MATCHER_PGUSER"))


def token(sub, **kw):
    return tokens.mint(KEY_ID, SECRET, sub, **kw)


def console(backend=None):
    return Console(app_db(), matcher.Matcher(guidance_db(), backend or matcher.StubBackend()))


def signed_action(c, form=None):
    """Arrival -> firewall -> candidate -> clinician ACCEPT (signed token) -> committed action."""
    sid = c.arrive(form or CLEAN_A)
    c.decide(sid, {"verdict": "ACCEPT", "token": token("ft_clin_1")})
    return sid, c.commit(sid)
