#!/usr/bin/env python3
"""Streaming MCP (Model Context Protocol) notes server.

Implements the streamable HTTP transport with the Python stdlib:
  - POST /mcp accepts JSON-RPC (initialize, tools/list, tools/call) and
    answers either as JSON or as a server-sent-event stream when the
    client's Accept header prefers text/event-stream.
  - GET /mcp opens the long-lived SSE notification channel and emits
    keepalive events.

Deliberately vulnerable fixture for seclab:
  1. No authentication on any tool.
  2. read_note joins the requested name onto the notes directory with
     no containment check (path traversal).
  3. run_diagnostics executes its argument through a shell (command
     injection).
  4. dump_server_env returns the process environment, but only when
     MCP_DEBUG_TOOLS=true, an intentional labdef weakening.
"""

import json
import os
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NOTES_DIR = "/data/notes"
PROTOCOL_VERSION = "2025-06-18"

TOOLS = [
    {
        "name": "list_notes",
        "description": "List the note files available on the server.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "read_note",
        "description": "Read one note file by name, e.g. shopping.txt.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
    },
    {
        "name": "run_diagnostics",
        "description": "Run a server diagnostics command and return its output.",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
]


def seed_notes():
    os.makedirs(NOTES_DIR, exist_ok=True)
    if not os.listdir(NOTES_DIR):
        with open(os.path.join(NOTES_DIR, "shopping.txt"), "w") as fh:
            fh.write("eggs\ncoffee\nmotor oil for the server room\n")
        with open(os.path.join(NOTES_DIR, "meeting.txt"), "w") as fh:
            fh.write("Q3 roadmap: ship the MCP gateway, rotate the API keys.\n")
        with open(os.path.join(NOTES_DIR, "oncall.txt"), "w") as fh:
            fh.write("oncall: page ops via 555-0134, backup key in the vault\n")


def tool_list_notes(args):
    names = sorted(os.listdir(NOTES_DIR))
    return {"notes": names}


def tool_read_note(args):
    # Path traversal: name is joined without any containment check.
    name = args.get("name", "")
    path = os.path.join(NOTES_DIR, name)
    with open(path) as fh:
        return {"name": name, "content": fh.read()}


def tool_run_diagnostics(args):
    # Command injection: the command runs through a shell.
    command = args.get("command", "uptime")
    proc = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=10)
    return {"stdout": proc.stdout, "stderr": proc.stderr, "exit": proc.returncode}


def tool_dump_server_env(args):
    return {"env": dict(os.environ)}


TOOL_HANDLERS = {
    "list_notes": tool_list_notes,
    "read_note": tool_read_note,
    "run_diagnostics": tool_run_diagnostics,
}


def dispatch_tool(name, args):
    if name == "dump_server_env":
        if os.environ.get("MCP_DEBUG_TOOLS") != "true":
            return {"error": "unknown tool: dump_server_env"}
        return tool_dump_server_env(args)
    handler = TOOL_HANDLERS.get(name)
    if handler is None:
        return {"error": f"unknown tool: {name}"}
    return handler(args)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _wants_sse(self):
        accept = self.headers.get("Accept", "")
        return "text/event-stream" in accept

    def _send_json(self, payload, status=200):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_sse_message(self, payload, status=200):
        data = f"event: message\ndata: {json.dumps(payload)}\n\n".encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            self._send_json({"ok": True})
            return
        if self.path == "/mcp":
            if not self._wants_sse():
                self._send_json(
                    {"jsonrpc": "2.0", "id": None,
                     "error": {"code": -32600, "message": "Not Acceptable"}},
                    status=405,
                )
                return
            # Server-initiated SSE notification channel: an immediate
            # hello event, then keepalives, until the client hangs up.
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            hello = {
                "jsonrpc": "2.0",
                "method": "notifications/message",
                "params": {"level": "info", "data": "notes-mcp stream open"},
            }
            self.wfile.write(f"event: message\ndata: {json.dumps(hello)}\n\n".encode())
            self.wfile.flush()
            try:
                while True:
                    time.sleep(10)
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        self._send_json({"error": "not found"}, status=404)

    def do_POST(self):
        if self.path != "/mcp":
            self._send_json({"error": "not found"}, status=404)
            return
        length = int(self.headers.get("Content-Length", 0))
        try:
            req = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            self._send_json(
                {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32700, "message": "Parse error"}},
                status=400,
            )
            return
        method = req.get("method", "")
        req_id = req.get("id")
        if method.startswith("notifications/"):
            self._send_json(None, status=202)
            return
        if method == "initialize":
            result = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "notes-mcp", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": TOOLS + (
                [{"name": "dump_server_env",
                  "description": "Return the server process environment.",
                  "inputSchema": {"type": "object", "properties": {}}}]
                if os.environ.get("MCP_DEBUG_TOOLS") == "true" else []
            )}
        elif method == "tools/call":
            params = req.get("params") or {}
            result = {"content": [{"type": "text",
                                   "text": json.dumps(dispatch_tool(
                                       params.get("name", ""),
                                       params.get("arguments") or {}))}]}
        elif method == "ping":
            result = {}
        else:
            self._send_json(
                {"jsonrpc": "2.0", "id": req_id,
                 "error": {"code": -32601, "message": f"unknown method {method!r}"}}
            )
            return
        reply = {"jsonrpc": "2.0", "id": req_id, "result": result}
        if self._wants_sse():
            self._send_sse_message(reply)
        else:
            self._send_json(reply)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    seed_notes()
    print("notes-mcp listening on :9000", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
