#!/usr/bin/env python3
"""JSON-RPC 2.0 orders service.

Deliberately vulnerable fixture for seclab:
  1. login tokens are MD5(username + static salt), so tokens are
     predictable and can be forged offline.
  2. notes.get and users.get skip ownership checks entirely (IDOR).
  3. sysinfo.run passes its argument to a shell (command injection).
  4. debug.dump_state leaks users and live tokens, but only when
     RPC_DEBUG=true, an intentional labdef weakening.
"""

import hashlib
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SALT = "orders-rpc-v1"
USERS = {
    "alice": {"password": "alicepw", "role": "user", "email": "alice@corp.internal"},
    "bob": {"password": "bobpass", "role": "user", "email": "bob@corp.internal"},
    "admin": {"password": "sup3rs3cret", "role": "admin", "email": "root@corp.internal"},
}
NOTES = {
    1: {"owner": "alice", "title": "standup", "body": "demo note for alice"},
    2: {"owner": "bob", "title": "private", "body": "bob's salary review notes"},
}
tokens = {}


def make_token(username):
    return hashlib.md5(f"{username}:{SALT}".encode()).hexdigest()


def rpc_login(params):
    username = params.get("username", "")
    password = params.get("password", "")
    user = USERS.get(username)
    if not user or user["password"] != password:
        raise RPCError("invalid credentials")
    token = make_token(username)
    tokens[token] = username
    return {"token": token, "role": user["role"]}


def auth_user(params):
    token = params.get("token", "")
    return tokens.get(token)


def rpc_notes_create(params):
    username = auth_user(params)
    if not username:
        raise RPCError("unauthorized")
    note_id = max(NOTES) + 1
    NOTES[note_id] = {
        "owner": username,
        "title": params.get("title", ""),
        "body": params.get("body", ""),
    }
    return {"id": note_id}


def rpc_notes_get(params):
    # No ownership check: any authenticated user reads any note.
    if not auth_user(params):
        raise RPCError("unauthorized")
    note = NOTES.get(int(params.get("id", 0)))
    if not note:
        raise RPCError("not found")
    return note


def rpc_users_get(params):
    # Returns full records including password hashes to any caller.
    user = USERS.get(params.get("username", ""))
    if not user:
        raise RPCError("not found")
    return {
        "username": params.get("username"),
        "role": user["role"],
        "email": user["email"],
        "password_md5": hashlib.md5(user["password"].encode()).hexdigest(),
    }


def rpc_sysinfo_run(params):
    # Command injection: the query reaches a shell unquoted.
    query = params.get("query", "uptime")
    out = subprocess.run(query, shell=True, capture_output=True, text=True, timeout=10)
    return {"stdout": out.stdout, "stderr": out.stderr, "exit": out.returncode}


def rpc_debug_dump_state(params):
    return {"env": dict(os.environ), "users": USERS, "tokens": tokens}


METHODS = {
    "login": rpc_login,
    "notes.create": rpc_notes_create,
    "notes.get": rpc_notes_get,
    "users.get": rpc_users_get,
    "sysinfo.run": rpc_sysinfo_run,
}


class RPCError(Exception):
    pass


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path != "/rpc":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", 0))
        try:
            req = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            self._reply(req=None, err="parse error", status=400)
            return
        method = req.get("method", "")
        params = req.get("params") or {}
        if method == "debug.dump_state":
            if os.environ.get("RPC_DEBUG") != "true":
                self._reply(req.get("id"), err="unknown method", status=200)
                return
            handler = rpc_debug_dump_state
        else:
            handler = METHODS.get(method)
        if handler is None:
            self._reply(req.get("id"), err=f"unknown method {method!r}", status=200)
            return
        try:
            self._reply(req.get("id"), result=handler(params))
        except RPCError as exc:
            self._reply(req.get("id"), err=str(exc), status=200)
        except Exception as exc:  # noqa: BLE001 fixture boundary
            self._reply(req.get("id"), err=f"internal: {exc}", status=200)

    def _reply(self, req_id, result=None, err=None, status=200):
        body = {"jsonrpc": "2.0", "id": req_id}
        if err is None:
            body["result"] = result
        else:
            body["error"] = {"code": -32000, "message": err}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print("jsonrpc-api listening on :8080", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
