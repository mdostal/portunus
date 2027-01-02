# Portunus plug-in for Claude Code and Codex

Your agent writes `{{secret:weather-key}}`. Portunus checks that the key may be used, puts the real value into the command, and gives the agent only the command's output.

This plug-in adds:

- the Portunus MCP server (`portunus mcp`), started through `bin/portunus-mcp`
- five skills: `portunus-ask`, `portunus-drop`, `portunus-prompt`, `portunus-vault-audit`, `portunus-vault-setup`
- in Claude Code, a session-start check that says how to install the `portunus` command when it is missing

It does not include Portunus itself. Install the `portunus` command first; `install-hint.txt` has the steps, and the plug-in shows them when the command is missing. If `portunus` is somewhere unusual, set `PORTUNUS_BIN` to its full path.

Don't also run `portunus agent init`: it registers the same server and skills, so every tool would appear twice.

## What it does not stop

The value never enters the agent's context, logs or tool output through these tools. It does not stop a program you let Portunus run from printing or sending the key, and anything running as your user can read your vault files. See "What it protects, and what it doesn't" in the main README.
