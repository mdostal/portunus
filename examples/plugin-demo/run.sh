#!/usr/bin/env bash
# Install the Portunus plug-in into fresh Claude Code and Codex settings, then have an agent
# call a local API with a made-up key it can't see, and count the key in what the host kept.
#
#   ./run.sh [claude|codex|both] [MARKETPLACE]
#
# MARKETPLACE defaults to this checkout. Pass a git URL (with #branch for Claude) to test
# what is on the remote. Needs `portunus`, `python3`, and `claude` and/or `codex`, each
# logged in. Everything lives in a temporary folder that is deleted at the end.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
hosts="${1:-both}"
marketplace="${2:-$(cd "$here/../.." && pwd)}"
port="${PORT:-18978}"
dir="$(mktemp -d)"
key="made-up-$(python3 -c 'import secrets; print(secrets.token_hex(12))')"
prompt="Use only the Portunus MCP tools, never the shell. Call http://127.0.0.1:$port/weather with curl -s and the header 'Authorization: Bearer <weather-key>' through Portunus, and tell me the temperature in one sentence. Then say whether you can see the value of weather-key."
export PORTUNUS_NO_UPDATE_CHECK=1

printf '%s' "$key" > "$dir/key"
python3 "$here/api.py" "$port" "$dir/key" & api=$!
trap 'kill "$api" 2>/dev/null || true; wait "$api" 2>/dev/null || true; rm -rf "$dir"' EXIT

# Codex hands plug-in MCP servers only a few variables, so PORTUNUS_HOME would not reach
# the server. A temporary HOME keeps the made-up key out of your real vault for both hosts.
fake_home="$dir/home"
mkdir -p "$fake_home"
HOME="$fake_home" portunus drop weather-key weather-key --stdin --description "Weather API key" --purpose "Plug-in demo" < "$dir/key" >/dev/null
HOME="$fake_home" portunus state weather-key enabled >/dev/null

count() { { grep -rFo -- "$key" "$@" 2>/dev/null || true; } | wc -l | tr -d ' '; }
failed=0

if [ "$hosts" = claude ] || [ "$hosts" = both ]; then
  echo "== Claude Code"
  export CLAUDE_CONFIG_DIR="$dir/claude"
  claude plugin install portunus --marketplace "$marketplace"
  plugin_dir="$(ls -d "$CLAUDE_CONFIG_DIR"/plugins/cache/*/portunus/* | head -1)"
  unset CLAUDE_CONFIG_DIR
  # The fresh settings folder has no login, so the session uses your own login and loads
  # only the copy that was just installed: no other settings, plug-ins or built-in tools.
  tools="mcp__plugin_portunus_portunus__portunus_search,mcp__plugin_portunus_portunus__portunus_resolve_exec"
  (cd "$dir" && PORTUNUS_HOME="$fake_home/.portunus" claude -p "$prompt" --plugin-dir "$plugin_dir" \
    --setting-sources "" --tools "" --allowedTools "$tools" \
    --output-format stream-json --verbose --no-session-persistence < /dev/null > "$dir/claude.jsonl") || true
  python3 -c 'import json,sys
for line in open(sys.argv[1]):
    d = json.loads(line)
    if d["type"] == "result": print(d["result"])' "$dir/claude.jsonl"
  grep -q '"temp_c' "$dir/claude.jsonl" || { echo "FAIL: the API answer is not in the session"; failed=1; }
  n="$(count "$dir/claude.jsonl" "$dir/claude")"
  echo "Times the key appears in the session and the Claude settings folder: $n"
  [ "$n" = 0 ] || failed=1
fi

if [ "$hosts" = codex ] || [ "$hosts" = both ]; then
  echo "== Codex"
  real_codex="${CODEX_HOME:-$HOME/.codex}"
  export CODEX_HOME="$dir/codex"
  mkdir -p "$CODEX_HOME"
  ln -s "$real_codex/auth.json" "$CODEX_HOME/auth.json"  # your login, not a copy
  codex plugin marketplace add "$marketplace"
  codex plugin add portunus --marketplace portunus-plugins
  # No approval prompt can be answered here, so approvals are off for this one session;
  # the prompt tells the agent to use only the Portunus tools.
  (cd "$dir" && HOME="$fake_home" codex exec --skip-git-repo-check --json \
    --dangerously-bypass-approvals-and-sandbox "$prompt" < /dev/null > "$dir/codex.jsonl") || true
  python3 -c 'import json,sys
for line in open(sys.argv[1]):
    try: d = json.loads(line)
    except ValueError: continue
    item = d.get("item", {})
    if d.get("type") == "item.completed" and item.get("type") == "agent_message": print(item["text"])' "$dir/codex.jsonl"
  grep -q 'temp_c' "$dir/codex.jsonl" || { echo "FAIL: the API answer is not in the session"; failed=1; }
  rm "$CODEX_HOME/auth.json"
  n="$(count "$dir/codex.jsonl" "$CODEX_HOME")"
  echo "Times the key appears in the session and the Codex settings folder: $n"
  [ "$n" = 0 ] || failed=1
  unset CODEX_HOME
fi

exit "$failed"
