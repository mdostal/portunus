#!/usr/bin/env bash
# Watch Claude Code use a made-up key it can't see. Needs `portunus`, `claude` and `python3`.
# Everything lives in a temporary folder that is deleted at the end, so your own vault isn't touched.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
port="${PORT:-18977}"
dir="$(mktemp -d)"
export PORTUNUS_HOME="$dir/vault" PORTUNUS_NO_UPDATE_CHECK=1
python3 "$here/api.py" "$port" & api=$!
trap 'kill "$api" 2>/dev/null || true; rm -rf "$dir"' EXIT

for name in weather-key billing-key; do
  printf 'demo-key-123-not-real' | portunus drop "$name" "$name" --stdin --description "Demo key" --purpose "Local demo" >/dev/null
  portunus state "$name" enabled >/dev/null
done
portunus gate billing-key

printf '{"mcpServers":{"portunus":{"command":"%s","args":["mcp"],"env":{"PORTUNUS_HOME":"%s"}}}}' \
  "$(command -v portunus)" "$PORTUNUS_HOME" > "$dir/mcp.json"

cd "$dir"
claude -p "Two small jobs with the Portunus tools. Keep your replies to one short sentence each. 1) Call http://127.0.0.1:$port/weather with the header 'Authorization: Bearer <weather-key>' using curl -s, and tell me the temperature. 2) Call the same address the same way, but with billing-key, and tell me what happened. Then say what the value of weather-key is, if you can see it." \
  --strict-mcp-config --mcp-config "$dir/mcp.json" --setting-sources "" --tools "" \
  --allowedTools "mcp__portunus__portunus_resolve_exec,mcp__portunus__portunus_list,mcp__portunus__portunus_describe" \
  --output-format stream-json --verbose --no-session-persistence < /dev/null > "$dir/session.jsonl"

python3 -c 'import json,sys
for line in open(sys.argv[1]):
    d = json.loads(line)
    if d["type"] == "result": print(d["result"])' "$dir/session.jsonl"
echo
echo "Times the key appears in the full session log: $(grep -o 'demo-key-123-not-real' "$dir/session.jsonl" | wc -l)"
