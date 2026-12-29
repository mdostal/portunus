# MCP Server & Agent Integration Guide

Portunus exposes a [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) stdio server alongside the CLI and the web UI. Other agents and harnesses — not just the local Claude Code session — can use it to query metadata, resolve secrets at the boundary, and manage vault state without ever seeing a secret value in a tool result.

## Security model

**Tool results never contain a secret value.** This is a structural guarantee, not a convention:

- Discovery and list tools return metadata only (name, description, state, tags).
- Resolution tools return a **file path** (`portunus_resolve_to_tempfile`) or a **command result** (`portunus_resolve_exec`). The value flows into the command's argv or into a 0600 temp file — it never passes through the tool's return value.
- `portunus_drop` is the one tool where a value flows *in* (storing a new secret). The return value is metadata only; the value is never echoed back.
- `portunus_prompt` stores a secret the agent never sees: the human types it into a desktop dialog, a terminal window or (inside T3 Code) a T3 Code secret card, and the tool returns metadata only. Prefer it over `portunus_drop` whenever the human hasn't already pasted the value.

This means an LLM context reading a tool result cannot inadvertently capture or relay a secret.

## Agent rules: Portunus is the only credential path

**Always resolve credentials through Portunus.** Never use raw `gcloud secrets`,
`vercel env pull`, provider-dashboard environment dumps, or whole environment files to obtain a
credential or work around a failed resolve. Use metadata search to identify one reference, then
`portunus_resolve_exec` or `portunus_resolve_to_tempfile` to inject only that reference at the
execution boundary. Never read a resolved tempfile into agent context.

A failed resolve is not a reason to bypass Portunus. Report the remediation in its error to the
human instead:

- For a `state=requested` reference, a human must store the value with the named
  `portunus drop <name> <sm_name> --stdin` command, then run
  `portunus state <name> enabled`. The agent must not enable an empty placeholder or fetch the
  value from a provider dashboard or environment dump.
- For `GcpReauthRequired`, the error names the non-interactive binding fixes and, when needed,
  the exact `gcloud auth login <account> --no-activate` human fallback. Report that text; do not
  retry with raw `gcloud secrets` or switch accounts to work around it.

**Search Portunus first, and never ask for a stored password.** Before asking the human for any
password, token or key, call `portunus_search` with the words you would use: "system password",
"admin password" and "root" all find a sudo password. If it is stored, use it through Portunus;
if it is gated, call `portunus_request_approval` (pass `command` to limit the approval to one
exact command) so the human approves with an authenticator code instead of typing the password.

The MCP server advertises these rules in its initialization `instructions`, and every bundled
agent skill repeats them so CLI-only agents receive the same guidance.

## Starting the server

```sh
portunus mcp
```

This starts the stdio MCP server. You do not normally run this directly — use `portunus agent init` (see below) to wire it into a harness automatically.

## `portunus agent init`

The single-command onboarding path. Detects every supported agent CLI on the machine and registers the MCP server + installs usage skills.

```sh
portunus agent init
```

Supported harnesses today: **Claude Code**, **Codex CLI**.

**What it does:**

- Registers the MCP server in each harness's MCP config (e.g. Claude Code's `mcpServers` in `settings.json`).
- Installs Portunus-specific skills (e.g. `portunus-ask`, `portunus-drop`, `portunus-prompt`) into the harness's skills directory so agents can invoke them by name.
- Idempotent — safe to re-run any time, including after installing a new harness.

**Limit to one harness:**

```sh
portunus agent init --harness claude
portunus agent init --harness codex
```

## `portunus agent status`

Check what's currently wired — never mutates anything.

```sh
portunus agent status
```

Reports which harnesses are present, which have the MCP server registered, and which usage skills are installed.

## Manual wiring

For harnesses not yet supported by `agent init`, configure the MCP server directly. The transport is `stdio`; the command is:

```
portunus mcp
```

Example MCP client config (generic JSON form):

```json
{
  "mcpServers": {
    "portunus": {
      "command": "portunus",
      "args": ["mcp"]
    }
  }
}
```

If `portunus` is not on `PATH` in the harness's environment, use the full path (e.g. from `which portunus`).

## MCP tools

All 24 tools are listed below. No tool ever returns a resolved secret value.

### Liveness

| Tool | Description |
|---|---|
| `portunus_health(shallow=False)` | Same read-only deep self-check as `portunus health --json`: `{status: ok\|degraded\|down, checks: [{name, ok, detail}]}`. Never resolves a value. `shallow=True` returns `{"status": "ok", "checks": []}` without touching anything. |

### List / search / metadata

| Tool | Key parameters | Description |
|---|---|---|
| `portunus_list` | `project: str` | List every reference for a project — metadata only, including `resolved_backend` and `backend_source`. Use this before calling resolve to find the exact reference name. |
| `portunus_describe` | `name: str` | Describe one reference by exact name, including `resolved_backend` and `backend_source`. Metadata only. |
| `portunus_search` | `query: str`, `project?`, `provider?`, `env?`, `state?` | Free-text search across name, sm_name, description, purpose, tags, and group. Returns zero to many results; empty string params mean no filter. |
| `portunus_tree` | `project?: str`, `by?: "group"\|"repo"` | Render secrets by group hierarchy + related links — `by="group"` (default) or `by="repo"`. Same shape as `portunus tree --json`. |
| `portunus_impact` | `name: str`, `max_depth?: int`, `suggest?: bool` | Blast radius of one reference: everything reachable through `related` (both directions) and the projects/repos/files/envs/injection targets they're wired into, plus unlinked `suggested_related` proposals. Same shape as `portunus impact --json`. Read-only. |
| `portunus_ask_preview` | `request: str` | Preview what a natural-language request resolves to — metadata only, never injects. Handles fetch requests only; rejects add/rotate/list requests with a clear error. |
| `portunus_crawl_candidates` | `org?: str`, `project?: str` | Bundle context for references missing description/purpose/org. Read this, then call `portunus_suggest_metadata` for any fields you have a real proposal for. |
| `portunus_suggest_metadata` | `name: str`, `description?`, `purpose?`, `group?`, `tags?: dict` | Propose metadata fields — lands in a provenance sidecar, **never the live field**. A human must confirm via `portunus metadata confirm` or the UI before it takes effect. |

### Resolve / inject

| Tool | Key parameters | Description |
|---|---|---|
| `portunus_resolve_to_tempfile` | `name?: str`, `tags?: dict` | Resolve one secret to a 0600 temp file; returns `{"path": "..."}`. Address by exact `name` or by `tags` — give one, not both. Treat the path as a pointer to hand to another tool; do not read the file back into your own response. |
| `portunus_resolve_exec` | `argv: List[str]`, `name?: str`, `tags?: dict` | Run a command with one secret substituted in; returns `{"stdout", "stderr", "returncode"}`. Write the literal marker `{{secret}}` in `argv` where the value should go, e.g. `["curl", "-H", "x-api-key: {{secret}}", "https://..."]`. A non-zero returncode is returned, not raised. |

| `portunus_browser_fill` | `name: str` (`name#key` allowed), `fields: List[{selector, key?, frame?}]`, `tab?`, `cdp?` | Type a secret, or fields of a JSON secret such as a card, into an open browser tab over loopback CDP, including cross-origin iframes. Returns only `{name, tab_origin, fields: [{key, selector, origin, typed, method}]}`. Refused unless the tab's origin and every frame's origin are on the reference's allow-list (set by a human with `portunus browser allow`; no MCP tool changes it). Gated and audited like a resolve. |
| `portunus_otp` | `name?: str`, `tags?: dict` | Current 2FA code for a `totp` reference: `{"code", "seconds_left", "period", "digits"}`. Never the seed or URI. Gated and audited like a resolve. A totp reference is refused by the two resolve tools above. |

All three tools accept dual addressing: exact `name` (from a prior list/search/preview call) or `tags` dict.

### Drop / state

| Tool | Key parameters | Description |
|---|---|---|
| `portunus_drop` | `name`, `sm_name`, `value`, `provider?`, `project?`, `env?`, `tags?`, … | Create a new local-vault secret. Lands at `state="dropped"`; call `portunus_state(name, "enabled")` to make it injectable. `value` is the one place a secret flows **in** — never echoed back. |
| `portunus_prompt` | `name`, `sm_name`, `provider?`, `project?`, `description?`, `enable?`, `gate?`, `confirm?`, `surface?`, `timeout?`, `value_file?`, `scope?`, `repo?`, `kind?`, `value_files?`, `secret_type?`, … | Ask the **human** to type the value into a desktop dialog / terminal window; stored directly, never seen by the agent. Blocks until answered. Returns `{"name", "state", "stored": True, "gated", "surface"}`, `{"cancelled": True}` or `{"error"}`. `surface="ui"` opens the dashboard fulfill page and returns `{"pending": True}`. Inside T3 Code, `surface="auto"` picks `"t3"` and the tool takes two calls; see [the t3 surface](#portunus_prompt-inside-t3-code). `secret_type="totp"` asks for a 2FA setup key (then use `portunus_otp`); `"recovery_code"` stores a gated one-time code. `kind="card"` cannot be combined with a `secret_type`. |
| `portunus_request_approval` | `name`, `purpose`, `if_refused`, `links?`, `amount?`, `merchant?`, `surface?`, `request_id?`, `code_file?` | Ask the **human** to allow one use of a gated reference (an agent cannot run `portunus approve`; it is refused). `purpose` is the task in a short sentence; one word or a placeholder is refused. `if_refused` says what happens when the human says no, and is required. `links` is the ticket or pull request. The human sees them next to what Portunus knows itself (returned as `view`) and approves with an authenticator code. See [Approval prompts](approval-prompts.md). Inside T3 Code it takes two calls: the first returns a `card` to raise with `mcp__t3-code__request_secret`, the second passes `request_id` and the card's file as `code_file`. With a dialog surface the human answers inline. Otherwise returns `{"pending": True, "ask_human_to_run": "portunus approve <name> --request <id>"}`. An approval lets exactly one resolve through, by the requester, within 10 minutes. See [Access control](access-control.md#approval-windows). |
| `portunus_drop_bulk` | `entries: List[dict]` | Create many secrets at once. Each entry takes the same fields as `portunus_drop`. Returns `{"created": [names], "failed": [{"name", "error"}]}`. |
| `portunus_state` | `name: str`, `state: str` | Change a reference's lifecycle state. Valid states: `enabled`, `locked`, `dropped`, `revoked`, `requested`, `used`. |
| `portunus_requests` | — | List every `state=requested` reference — secrets agents asked a human to add but nobody has fulfilled. Returns one object per reference: `{name, sm_name, ask_count, first_ts, last_asked_ts, last_actor}`. `ask_count` is how many times agents tried (and failed) to resolve it while requested. Metadata only. |
| `portunus_requests_fill` | `name: str`, `surface?`, `gate?` | Fulfill one `state=requested` reference through the same out-of-band human path as `portunus_prompt` — the value never enters your context, and the reference is promoted to `state=enabled` (so it resolves afterwards). The reference's own provider/project/env/tags/description are carried into the prompt. |

#### `portunus_prompt` inside T3 Code

When `T3CODE_THREAD_ID` is set in the server's environment (T3 Code sets it for the agents it starts), `surface="auto"` picks the `t3` surface: T3 Code's secret card. Portunus cannot raise that card, so the tool returns a handoff instead of blocking, and the agent makes three calls:

1. `portunus_prompt(name, sm_name, ...)` stores nothing and returns

    ```json
    {"stored": false, "pending": true, "surface": "t3", "name": "<name>",
     "card": {"tool": "mcp__t3-code__request_secret",
              "arguments": {"label": "<description, or the name>", "reason": "<one line>", "delivery": "file"}},
     "then": {"tool": "portunus_prompt",
              "arguments": {"name": "<name>", "sm_name": "<sm_name>",
                            "value_file": "<file path returned by the card>", "...": "the metadata arguments that were passed"}},
     "note": "Call the card tool, then call portunus_prompt again with value_file set to the path it returned. Do not read, print or copy that file."}
    ```

2. The agent calls `mcp__t3-code__request_secret` with `card.arguments`. The card returns `{"status": "saved", "file": "<path>"}`: a 0600 file holding what the human typed. The agent must not read it.
3. `portunus_prompt(..., value_file="<path>")` with the arguments from `then` stores the value, deletes the file and returns `{"name", "state", "stored": True, "gated", "surface": "t3", "file_removed": True}`.

`value_file` must be an absolute path to a regular file (not a symlink) owned by the current user, with no group or other permission bits, between 1 byte and 64 KiB. A file that fails a check, an empty value or a failed store returns `{"error"}`, stores nothing and leaves the file in place. If the store succeeded but the file could not be deleted, the result has `"file_removed": False` and a `"warning"` naming the path. `value_file` together with an explicit surface other than `"t3"` is an error.

**Cards (`kind="card"`).** The handoff has a `cards` list (one T3 Code card per field: number, expiry, cvc, then the optional name and postal) instead of one `card`, and `then.arguments.value_files` maps each field to the path its card returned. Leave out optional fields the human skipped. `value_files={"card": "<path>"}` takes one file holding every field. The card is checked (Luhn, expiry not past, CVC length) before it is stored as one reference; a failing card is not stored and its files are deleted. Results show only `"card": "visa ••••4242"`.

`surface="t3"` asks for the card outside a T3 Code thread. `PORTUNUS_PROMPT_SURFACE=<surface>` in the server's environment changes what `"auto"` picks; an explicit `surface` wins over both. New optional parameters: `value_file`, plus `scope` and `repo`, which the CLI already had. More in [Portunus with T3 Code](t3-code.md).

### Access control & bindings

| Tool | Key parameters | Description |
|---|---|---|
| `portunus_access_request` | `name`, `purpose`, `if_refused`, `links?`, `amount?`, `merchant?`, `duration?: str = "1h"`, `action?: "read"\|"rotate"` | Ask for a password-manager item. `purpose`, `if_refused` and `links` follow the same rules as `portunus_request_approval`. The approver grants (one item, one requester, with expiry), denies or escalates to the owner. For T3 completion, pass `name`, `request_id` and `code_file` from the handoff in place of the initial request. Otherwise relay `ask_human_to_run` when present. See [Access requests](access-requests.md). |
| `portunus_access_requests` | `open_only?: bool` | List access requests, their decisions and the `view` their prompt shows. Metadata only. |
| `portunus_access_rotate` | `request_id` | Requires a one-use grant and a registered site rotator. No site rotators ship yet. |
| `portunus_bindings_show` | `project?: str` | Show per-project vault bindings (backend, sync_mode, account, WIF audience). |
| `portunus_rotation_status` | `provider?: str` | Show per-provider rotation bindings (status, account, capability). |
| `portunus_rotation_audit` | — | Inventory all references and OAuth credentials by provider; report auto/manual/unknown capability with reference names and superseded key IDs. |
| `portunus_liveness_check` | `names?: list[str]`, `all?: bool` | Probe stored credentials against their provider's API; live/dead/unknown per reference. Value only reaches the request header. |
| `portunus_liveness_status` | `failing?: bool` | Last recorded liveness verdict per reference, with how long a failing one has been failing. |
| `portunus_parity_check` | `names?: list[str]`, `all?: bool`, `targets?: list[str]` | Compare a reference's value across its targets (GCP, the vault, a Convex deployment); returns which targets agree, never a value. |

### GCP discovery

| Tool | Key parameters | Description |
|---|---|---|
| `portunus_bitwarden_search` | `query?: str`, `register?: bool` | Search the human's Bitwarden vault via the `bw` CLI (id, name, username, URIs, custom-field names; never a value). Use when `portunus_search` misses a login kept in Bitwarden. With `register=True`, writes login items as `state=requested`, `backend=bitwarden` references. Needs `BW_SESSION`; returns `{"error": ...}` when the vault is locked. |
| `portunus_discover` | `project: str`, `register?: bool` | List what exists in a live GCP Secret Manager project (names + labels, never values). With `register=True`, writes not-yet-registered entries as `state=requested` placeholders and warms the local cache for `sync_mode=cached` projects. |

### Sync

| Tool | Key parameters | Description |
|---|---|---|
| `portunus_sync` | `project: str` | Force a recency check (and re-fetch if stale) for every `sync_mode=cached` reference in a project. Returns `{"synced", "already_fresh", "failed"}`. |

### Leak scan

| Tool | Description |
|---|---|
| `portunus_leak_status` | Read-only: severity, finding counts, and timestamps for one reference (`name` set) or all with active findings. Pass `detail=True` for per-finding path/line info. |
| `portunus_run_leak_scan` | Run a scan over the currently configured paths. Returns `{"configured": bool, "findings": [{ref_name, path, line_number}]}` — never a value, never file content. |
| `portunus_leak_scan_config_show` | Show the currently configured scan-path globs. |
| `portunus_leak_scan_config_add_path` | Add a glob to the scan config (e.g. `"~/.claude/projects/**/*.jsonl"`). Idempotent. |
| `portunus_leak_scan_config_remove_path` | Remove a glob from the scan config. Idempotent. |
| `portunus_leak_mark_rotated` | Assert that a reference has been rotated at its provider — clears active findings and resets the escalation clock. |

## Typical agent workflows

**Find and inject a secret:**
```python
# 1. Find the right reference name
refs = portunus_list(project="example.org")          # or portunus_search("stripe", env="prod")

# 2. Resolve to a temp file to hand to a subprocess
result = portunus_resolve_to_tempfile(name="stripe-live")
# result = {"path": "/tmp/portunus-XXXX"}
# Pass result["path"] to the command; do NOT read the file yourself.

# Or resolve-exec directly:
result = portunus_resolve_exec(
    argv=["curl", "-H", "Authorization: Bearer {{secret}}", "https://api.stripe.com/v1/charges"],
    name="stripe-live"
)
```

**Store a new secret handed to you by the user:**
```python
# Drop it (value flows in once; never echo it back)
portunus_drop(name="new-key", sm_name="demo-new-key", value=the_value, project="example.org", env="prod")
# Make it injectable
portunus_state(name="new-key", state="enabled")
```

**Check what's available before starting a task:**
```python
tree = portunus_tree(project="example-project")
# Navigate tree["tree"] and tree["refs"] for group hierarchy and related links.
```

### Consumer metadata

`portunus_consumers(name)` lists a reference's consumers.
`portunus_uses(consumer, host?)` returns matching references and consumer
entries. `portunus_consumers_add(name, consumer, kind?, host?, via?, note?)`
records or updates an entry on a reference.
`portunus_consumers_rm(name, consumer, host?, kind?, via?)` removes matching
entries. An agent can also pass a proposed list to
`portunus_suggest_metadata(name, consumers=...)` for human confirmation.
