#!/bin/sh
# MCP health gate: run inside the toolkit vantage. Exercises the
# streamable transport end to end: initialize handshake over POST /mcp,
# then a short listen on the GET /mcp SSE notification stream.
set -eu

BASE=http://mcp:9000

code=$(curl -s -o /tmp/mcp-init.json -w '%{http_code}' --max-time 10 \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"seclab-gate","version":"0"}}}' \
    "$BASE/mcp") || exit 1
[ "$code" = "200" ] || { echo "initialize status $code"; exit 1; }
grep -q 'notes-mcp' /tmp/mcp-init.json || { echo "no serverInfo"; exit 1; }

# tools/list must answer as well.
curl -s --max-time 10 \
    -H 'Content-Type: application/json' -H 'Accept: application/json' \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
    "$BASE/mcp" | grep -q 'read_note' || { echo "tools/list failed"; exit 1; }

# The SSE stream must open and send its first event promptly.
curl -s -N --max-time 5 -H 'Accept: text/event-stream' "$BASE/mcp" | head -c 256 | grep -q 'stream open' || {
    echo "sse stream silent"; exit 1
}

echo "mcp gate ok"
