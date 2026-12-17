"""A local stand-in for the Claude Messages API, bound to 127.0.0.1 on a free port.

It answers every POST with a configured status and body (a dict sent as JSON,
or raw bytes), optionally after a delay, and records every request it receives
so a test can assert what the model would have been shown. No network, no key.
"""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALL_REQUESTS = []  # every request body any fake received in this process


class FakeClaude:
    def __init__(self, status=200, response=None, delay=0.0):
        fake = self
        self.requests = []
        self.status, self.response, self.delay = status, response, delay

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append((self.path, dict(self.headers), body))
                ALL_REQUESTS.append(body)
                if fake.delay:
                    time.sleep(fake.delay)
                data = fake.response if isinstance(fake.response, bytes) else json.dumps(fake.response).encode()
                try:
                    self.send_response(fake.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass  # the client gave up first (timeout cases)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.block_on_close = False
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def message(text=None, stop="end_turn", model="claude-sonnet-5-5", blocks=None):
    content = blocks if blocks is not None else ([{"type": "text", "text": text}] if text is not None else [])
    return {"id": "msg_adv", "type": "message", "role": "assistant", "model": model,
            "stop_reason": stop, "content": content}


def answer(choice="PROC_FT_A@1", confidence=0.9, rationale="Meets the card's criteria.", **extra):
    out = {"choice": choice, "confidence": confidence, "rationale": rationale}
    out.update(extra)
    return json.dumps(out)
