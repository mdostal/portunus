# Sourced by portunus-mcp and portunus-check. Sets PORTUNUS_FOUND to the
# portunus command, or leaves it empty. Agent hosts started from a desktop
# often have a shorter PATH than a terminal, so the usual pipx and Homebrew
# places are checked too.
PORTUNUS_FOUND=""
for candidate in "${PORTUNUS_BIN:-}" "$(command -v portunus 2>/dev/null || true)" \
    "$HOME/.local/bin/portunus" /opt/homebrew/bin/portunus /usr/local/bin/portunus; do
  if [ -n "$candidate" ] && [ -x "$candidate" ] && [ ! -d "$candidate" ]; then
    PORTUNUS_FOUND="$candidate"
    break
  fi
done
