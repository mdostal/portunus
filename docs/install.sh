#!/usr/bin/env bash
# Portunus one-command installer.
#
#   curl -fsSL https://mdostal.github.io/portunus/install.sh | bash
#
# NOT the canonical copy -- that's scripts/install.sh. This is a duplicate,
# kept here on purpose: mkdocs's own build copies every non-.md file under
# docs_dir straight through to the deployed site root verbatim, so this file
# survives every `mkdocs gh-deploy` (which otherwise force-replaces the whole
# gh-pages branch -- see docs/index.md and GitHub issue #139 for why that
# branch is mkdocs-managed now). A prior version of this file lived directly
# on gh-pages, published by a one-off manual push; that copy was wiped by the
# first mkdocs deploy since nothing there knew it needed to survive.
#
# Edit scripts/install.sh first, then copy the change here too -- these two
# files must stay identical (enforced by tests/test_install_sh_in_sync.py).
#
# Installs the CLI + MCP server, then wires it into whatever AI coding agent
# CLIs are already on this machine (Claude Code, Codex CLI today) --
# `portunus agent init` owns that part and is idempotent, safe to re-run.
#
# Not yet on PyPI under this name -- "portunus" there is an unrelated,
# unmaintained package (github.com/IQTLabs/portunus). This installs straight
# from GitHub until a real PyPI release ships under `pantheon-portunus`
# (pyproject.toml's actual distribution name; the installed command is still
# just `portunus`).
set -euo pipefail

# Until the owner publishes the first PyPI release, keep the working source
# install. Set PORTUNUS_PACKAGE=pantheon-portunus after publication, or use a
# local wheel to validate a release without publishing it.
PACKAGE="${PORTUNUS_PACKAGE:-git+https://github.com/mdostal/portunus.git@dev}"

if command -v uv >/dev/null 2>&1; then
  echo "-- installing portunus with uv (Python >=3.10)"
  uv tool install --force --python '>=3.10' "$PACKAGE"
  BIN_DIR="$(uv tool dir --bin)"
elif command -v pipx >/dev/null 2>&1; then
  if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "error: pipx needs Python >=3.10. Install uv to supply a supported Python:" >&2
    echo "  curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
    echo "Then restart your shell and re-run this installer." >&2
    exit 1
  fi
  echo "-- installing portunus with pipx (Python >=3.10)"
  pipx install --force --python "$(command -v python3)" "$PACKAGE"
  BIN_DIR="$(pipx environment --value PIPX_BIN_DIR)"
else
  echo "error: install a tool manager with the command below, then re-run this installer:" >&2
  case "$(uname -s)" in
    Darwin)
      if command -v brew >/dev/null 2>&1; then
        echo "  brew install pipx" >&2
      else
        echo "Install uv (no Homebrew or Python required):" >&2
        echo "  curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
        echo "Then restart your shell before re-running this installer." >&2
      fi
      ;;
    Linux)
      if command -v apt-get >/dev/null 2>&1; then
        if [ "$(id -u)" = 0 ]; then
          echo "  apt-get update && apt-get install -y pipx" >&2
        else
          echo "  sudo apt-get update && sudo apt-get install -y pipx" >&2
        fi
      elif command -v dnf >/dev/null 2>&1; then
        echo "  sudo dnf install pipx" >&2
      else
        echo "  Install the pipx package using your system package manager." >&2
      fi
      ;;
    *) echo "  Install the pipx package using your system package manager." >&2 ;;
  esac
  exit 1
fi

export PATH="$BIN_DIR:$PATH"
if ! command -v portunus >/dev/null 2>&1; then
  echo "error: portunus installed but its command was not found in the tool bin directory." >&2
  exit 1
fi

# This process cannot update the calling shell's PATH.
echo "For future shells, add your tool bin directory to PATH (uv tool update-shell or pipx ensurepath)."

echo "-- wiring up any agent CLIs already on this machine"
portunus agent init

echo "-- checking that every secret resolves from where it is stored"
# Read-only; a degraded result is reported, never fatal to the install.
portunus vault status || true

echo
echo "Done. 'portunus' is installed and wired into every agent CLI detected above."
echo "Next: 'portunus agent status' any time to see what's registered, or"
echo "      https://github.com/mdostal/portunus#readme for the full picture."
