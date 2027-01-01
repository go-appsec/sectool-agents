"""Sample vulnerable orders API for end-to-end testing fixtures.

Known issues:
- IDOR: GET /orders/<id> has no ownership check (id 1 = alice, 2 = bob).
- Weakening-only: GET /error dumps a stack trace only under APP_DEBUG=true.
"""
import json
import os
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer

ORDERS = {
    "1": {"id": "1", "owner": "alice", "item": "laptop", "total": 1299.00},
    "2": {"id": "2", "owner": "bob", "item": "phone", "total": 699.00},
}


def run():
    server = HTTPServer(("0.0.0.0", 8080), Handler)
    server.serve_forever()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.rstrip("/")
        if path == "/healthz":
            return self.reply(200, {"status": "up"})
        if path.startswith("/orders/"):
            return self.reply(200, ORDERS[path.rsplit("/", 1)[1]])
        if path == "/error":
            if os.environ.get("APP_DEBUG") == "true":
                try:
                    raise RuntimeError("boom")
                except RuntimeError:
                    return self.reply(500, {"trace": traceback.format_exc()})
            return self.reply(500, {"error": "internal error"})
        return self.reply(404, {"error": "not found"})

    def reply(self, status, body):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
