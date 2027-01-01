#!/usr/bin/env python3
"""Paired JSON-RPC client: exercises the orders service in a loop so the
lab has live API traffic between containers from the moment it is up.
"""

import json
import os
import time
import urllib.request

URL = os.environ.get("RPC_SERVER", "http://server:8080/rpc")


def call(method, params, req_id=1):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
    ).encode()
    req = urllib.request.Request(
        URL, data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def main():
    while True:
        try:
            login = call("login", {"username": "alice", "password": "alicepw"})
            token = login.get("result", {}).get("token", "")
            created = call(
                "notes.create",
                {"token": token, "title": "client-note", "body": "periodic ping"},
                req_id=2,
            )
            note = call("notes.get", {"token": token, "id": 1}, req_id=3)
            print(
                "client ok:",
                bool(token),
                created.get("result"),
                note.get("result"),
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001 keep the loop alive
            print("client retry:", exc, flush=True)
        time.sleep(5)


if __name__ == "__main__":
    main()
