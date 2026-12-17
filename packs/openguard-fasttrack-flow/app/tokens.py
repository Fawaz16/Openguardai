"""Signed identity tokens in the format Core migration 012 verifies.

    v1.<key_id>.<claims_b64url>.<HMAC-SHA256(key, "v1.<key_id>.<claims_b64url>")_b64url>

Only an identity provider holds the key. The console never does: it relays a
token the person's identity provider issued, and the database verifies it.
This module is used by the development identity provider and by tests.
"""

import base64
import hashlib
import hmac
import json
import secrets
import time

AUDIENCE = "openguard"
MAX_LIFETIME = 300  # seconds; the database refuses anything longer


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mint(key_id, secret, sub, mth="IDP_SMARTCARD", lifetime=120, now=None, jti=None, aud=AUDIENCE):
    if not 0 < lifetime <= MAX_LIFETIME:
        raise ValueError("lifetime must be between 1 and %d seconds" % MAX_LIFETIME)
    iat = int(now if now is not None else time.time())
    claims = {"sub": sub, "mth": mth, "aud": aud, "iat": iat, "exp": iat + lifetime,
              "jti": jti or secrets.token_urlsafe(24)}
    head = "v1.%s.%s" % (key_id, b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8")))
    sig = hmac.new(secret, head.encode("ascii"), hashlib.sha256).digest()
    return "%s.%s" % (head, b64url(sig))
