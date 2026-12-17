"""DEVELOPMENT identity provider. Never deploy this.

It issues a signed token (Core migration 012 format) to anyone who asks, for
any principal. It exists so the sign-off console can be demonstrated end to
end. A real deployment replaces it with the organisation's identity provider
(in the NHS, CIS2 smartcard authentication) bridged to the same token format;
the key then lives only with that provider and in the database.

It runs as its own process, on its own port, holding the key. The console
process never holds or reads the key: it relays tokens.

    FT_IDP_KEY_ID=dev1 FT_IDP_KEY_FILE=key.hex FT_CONSOLE_ORIGIN=http://127.0.0.1:8765 \
      python3 -m app.idp_dev --port 8766
"""

import argparse
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import tokens

_PRINCIPAL = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def make_handler(key_id, secret, allowed_origin):
    class Handler(BaseHTTPRequestHandler):
        server_version = "openguard-dev-idp"

        def log_message(self, fmt, *args):  # keep the demo terminal quiet
            pass

        def _cors(self):
            if self.headers.get("Origin") == allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Access-Control-Allow-Methods", "POST")
                self.send_header("Access-Control-Allow-Headers", "content-type")
                self.send_header("Vary", "Origin")

        def do_OPTIONS(self):
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_POST(self):
            if self.path != "/issue":
                self.send_error(404)
                return
            try:
                length = min(int(self.headers.get("Content-Length", "0")), 1024)
                body = json.loads(self.rfile.read(length) or b"{}")
                sub = body.get("sub", "")
                if not isinstance(sub, str) or not _PRINCIPAL.match(sub):
                    raise ValueError
            except ValueError:
                self.send_error(400, "sub must be a principal id")
                return
            token = tokens.mint(key_id, secret, sub, mth="DEV_IDP")
            payload = json.dumps({"token": token, "warning": "development identity provider"}).encode()
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(payload)

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()
    key_id = os.environ["FT_IDP_KEY_ID"]
    with open(os.environ["FT_IDP_KEY_FILE"], encoding="ascii") as f:
        secret = bytes.fromhex(f.read().strip())
    origin = os.environ.get("FT_CONSOLE_ORIGIN", "http://127.0.0.1:8765")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(key_id, secret, origin))
    print("DEV identity provider on http://%s:%d (issues tokens to anyone: never deploy)" % (args.host, args.port))
    server.serve_forever()


if __name__ == "__main__":
    main()
