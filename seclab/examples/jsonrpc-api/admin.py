#!/usr/bin/env python3
"""Account provisioning helper for the labdef accounts step.

Calls the running server's login method and prints the issued token as
key=value so bring-up captures it as the account credential.
"""

import json
import sys
import urllib.request

URL = "http://localhost:8080/rpc"


def main():
    if len(sys.argv) != 4 or sys.argv[1] != "login":
        print("usage: admin.py login <user> <pass>", file=sys.stderr)
        return 2
    username, password = sys.argv[2], sys.argv[3]
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "login", "params": {
            "username": username, "password": password}}
    ).encode()
    req = urllib.request.Request(
        URL, data=body, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.loads(resp.read())
    token = result.get("result", {}).get("token")
    if not token:
        print("login failed", file=sys.stderr)
        return 1
    print(f"token={token}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
