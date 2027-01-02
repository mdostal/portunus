"""Stand-in MCP server used when the portunus command is missing.

It has one tool, which returns the install instructions, so an agent that
tries Portunus can tell the user what to do. Standard library only; it
never reads a secret or a vault.
"""
import json
import pathlib
import sys

HINT = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
TOOL = "portunus_install_help"


def reply(msg_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    if "id" not in msg:
        continue  # a notification needs no answer
    method = msg.get("method")
    if method == "initialize":
        reply(msg["id"], {
            "protocolVersion": msg.get("params", {}).get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "portunus", "version": "not-installed"},
            "instructions": HINT,
        })
    elif method == "tools/list":
        reply(msg["id"], {"tools": [{
            "name": TOOL,
            "description": "Portunus is not installed. Call this to get the install steps, then tell the user.",
            "inputSchema": {"type": "object", "properties": {}},
        }]})
    elif method == "tools/call":
        reply(msg["id"], {"content": [{"type": "text", "text": HINT}], "isError": True})
    elif method == "ping":
        reply(msg["id"], {})
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                     "error": {"code": -32601, "message": "method not found"}}) + "\n")
        sys.stdout.flush()
