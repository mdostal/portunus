# CLI Reference

Full reference for the `portunus` CLI. Every command is metadata-only by design — no command ever prints a secret value to stdout; `resolve` either execs a command with the value in argv or writes a 0600 temp file and prints its *path*. There are two exceptions. [`t3 op`](#t3-op) is what the T3 Code server runs to read a value over a pipe; it is off until `portunus t3 enable`. [`git-credential`](#git-credentials) is what git, Gas City and Gas Town run to get a token for an https remote; it answers nothing until a remote is bound.

**Global flags** (any command):

| Flag | Description |
|---|---|
| `--home <path>` | Override `PORTUNUS_HOME` for this invocation only |
| `--version` | Print version and exit |

---

## Core resolve/inject

### `resolve`

Resolve a `{{secret:NAME}}` template at the boundary. The value is never printed; it goes into an argv exec or a 0600 temp file.

```
portunus resolve [text]
portunus resolve --stdin
portunus resolve --exec <cmd> [args...]
portunus resolve --redact [--timeout SECONDS] --exec <cmd> [args...]
```

| Flag | Description |
|---|---|
| `text` | Inline template text (e.g. `{{secret:my-token}}`) |
| `--stdin` | Read template from stdin |
| `--exec` | Resolve in argv and exec — `--exec curl -H "x-key: {{secret:my-token}}" https://api.example.com` |
| `--redact` | With `--exec`: run the command instead of replacing Portunus with it, capture its output, remove the value and its encoded forms (base64, URL, hex, JSON), and print one JSON object `{stdout, stderr, returncode, redacted}`. On error prints `{"error": ...}` and exits 1. For callers that hand the output to a model, such as the [Paperclip plug-in](paperclip.md). Put it before `--exec` |
| `--timeout` | With `--redact`: seconds the command may run (default 30, at most 600) |

`resolve [text]` and `resolve --stdin` print the **path** of the temp file, not the value, and
the file keeps the template text as given, including the trailing newline `echo` adds. Piping
that output into another command (`... | portunus resolve --stdin | vercel env add`) hands it
the path. When stdout is not a terminal, `resolve` says so on stderr. To give a value to a
command, use `--exec`.

`--redact` removes only the forms listed above. A part of the value, a hash of it, or base64 of
`user:value` still gets through, so don't rely on it with a program that transforms the key.

**Example:**
```sh
portunus resolve --exec psql postgres://user:{{secret:db-pass}}@host/db
```

---

### `drop`

Put a new secret into the local-encrypted vault. Lands at `state=dropped`; run `portunus state <name> enabled` to make it injectable.
The reference is pinned to `backend=local`. A drop whose org/provider/project/env/repo/tags exactly match an existing reference is refused (exit 4) so lookups stay unambiguous. `drop-bulk`, `prompt` and the MCP tools behave the same way.

```
portunus drop <name> <sm_name> [--stdin | --value-file <path>] [flags]
```

| Flag | Description |
|---|---|
| `name` | Reference name (e.g. `shared-anthropic`) |
| `sm_name` | Vault key (e.g. `demo-shared-anthropic`) |
| `--stdin` | Read value from stdin |
| `--value-file <path>` | Read value from a local file |
| `--provider`, `--project`, `--env` | Routing/tagging fields |
| `--org` | Org umbrella above project |
| `--scope`, `--kind` | Classification metadata |
| `--description`, `--purpose` | Human-readable description fields |
| `--tags` | Comma-separated `k=v` pairs |
| `--group` | Hierarchical path, e.g. `project-y/supabase/auth` |
| `--related` | Comma-separated related reference names |
| `--repo` | Git repo that consumes this secret |
| `--source-files` | Comma-separated file paths in that repo |
| `--backend` | Where the reference resolves from. Defaults to `local`, which is where `drop` writes the value, so a project binding to GCP never reroutes it (#246). Pass `gcp`/`aws`/… only when the value is pushed there too; until then it resolves from the local copy with a warning |
| `--keep-whitespace` | Keep leading/trailing whitespace (only the final newline is removed). Implied by `--kind password` |
| `--type secret\|totp\|recovery-code` | `totp`: the value is an `otpauth://totp` URI or a base32 setup key, read back only as the current code by `otp`. `recovery-code`: a one-time 2FA recovery code, gated, `state=used` after one resolve. See [TOTP seeds](concepts.md#totp-seeds-and-recovery-codes) |
| `--qr IMAGE` | Import a totp seed from an authenticator-setup QR image (needs `zbarimg`). Implies `--type totp`; the URI is never printed |

**Examples:**
```sh
echo "sk-ant-..." | portunus drop anthropic-key demo-anthropic --provider anthropic --project demo --stdin
portunus drop stripe-live demo-stripe-live --value-file /tmp/stripe.txt --project example.org --env prod
portunus drop gh-2fa demo-gh-2fa --qr ~/Downloads/github-2fa.png --provider github
```

---

### `prompt`

Have the **human** enter a secret through an out-of-band surface and store it directly. Built for agents: the caller can run it from a non-interactive tool channel but only ever gets metadata back, never the value, its length or a hash. Prints one JSON object.

```
portunus prompt <name> <sm_name> [--provider ..] [--project ..] [--kind password] [--enable] [--gate] [--confirm] [--surface auto|kdialog|zenity|osascript|pinentry|konsole|gnome-terminal|xterm|terminal-app|ui|t3] [--value-file <path>] [--timeout 300]
```

| Flag | Description |
|---|---|
| `--kind` | Default `password`, which keeps surrounding whitespace |
| `--description` | Shown to the human in the prompt |
| `--enable` | Set `state=enabled` after storing (default: lands `state=dropped`) |
| `--gate` | Require `portunus approve` before each use |
| `--confirm` | Ask twice in dialog surfaces (terminal windows always ask twice) |
| `--surface` | `auto` (default) picks `t3` inside a T3 Code thread (`T3CODE_THREAD_ID` is set), otherwise the first available: `osascript` on macOS; `kdialog`, `zenity`, GUI `pinentry`, then a terminal window on Linux (needs `DISPLAY`/`WAYLAND_DISPLAY`). `ui` creates a `requested` placeholder and opens the dashboard's fulfill page. `t3` returns a handoff for a T3 Code secret card |
| `--value-file` | Finish a `t3` prompt: the absolute path the T3 Code card returned. The value is stored and the file is deleted. Only valid with `--surface auto` or `t3` |
| `--timeout` | Seconds to wait for the human |
| `--type totp\|recovery-code` | Ask for a 2FA setup key (otpauth URI or base32) or a recovery code. An invalid seed stores nothing. `recovery-code` is always gated. Not available with `--surface ui` |

Plus the metadata flags from `drop` (`--org`, `--project`, `--env`, `--scope`, `--tags`, `--purpose`, `--group`, `--repo`).

Results: `{"name", "state", "stored": true, "gated", "surface"}` (exit 0), `{"cancelled": true}` (exit 2), `{"error": ...}` (exit 1), or for `--surface ui` `{"name", "state": "requested", "stored": false, "pending": true, "url"}` (exit 0). A terminal window passes the value back to `prompt` over a FIFO in a private 0700 directory, never argv, env or a regular file. MCP form elicitation is not a surface, because most clients route the answer through the model.

```sh
portunus prompt sudo-pw demo-sudo --provider linux --description "sudo on workstation" --enable --gate
```

**The `t3` surface.** Portunus cannot show a T3 Code secret card itself; only the agent can call T3 Code's `request_secret` tool. So this surface takes two runs:

1. `portunus prompt <name> <sm_name> --surface t3` stores nothing and prints a handoff (exit 0): `{"stored": false, "pending": true, "surface": "t3", "name", "card": {"tool": "mcp__t3-code__request_secret", "arguments": {"label", "reason", "delivery": "file"}}, "then": {"tool": "portunus_prompt", "arguments": {...}, "cli": [...]}, "note"}`. The agent calls the card tool with `card.arguments`; the card returns the path of a 0600 file holding what the human typed.
2. `portunus prompt <name> <sm_name> --value-file <path>` (with the same metadata flags) stores the value and deletes the file: `{"name", "state", "stored": true, "gated", "surface": "t3", "file_removed": true}`.

`--value-file` must be an absolute path to a regular file (not a symlink) owned by the current user, with no group or other permission bits, between 1 byte and 64 KiB. Otherwise the command prints `{"error"}`, stores nothing and leaves the file alone. One trailing newline is removed from the value. If storing fails the file is kept; if the file cannot be deleted after a successful store the result has `"file_removed": false` and a `warning`.

**`--kind card`.** A payment card is asked for as fields (number, expiry, CVC, and optionally the name on the card and the billing postal code) and stored as **one** reference whose value is a small JSON object (`{"number", "exp_month", "exp_year", "cvc", "name"?, "postal"?}`). Before anything is stored the number must pass the Luhn check and the expiry must be this month or later; the CVC must be 3 digits (4 on American Express). `zenity` shows one form; `kdialog`, `osascript` and `pinentry` ask one field at a time; a terminal window asks field by field. A field that fails a check is asked again (up to 3 tries). Only the brand and last four digits are kept outside the vault, and that is all `list`, `status`, the MCP tools and the UI ever show: `visa ••••4242`. The stored result adds `"kind": "card", "card": "visa ••••4242"`. `--surface ui` cannot take a card.

With `--surface t3` the handoff has a `cards` list instead of one `card`: one T3 Code card per field (`{"field", "required", "tool", "arguments"}`), because a T3 Code card holds one value. Finish with one `--value-file FIELD=PATH` per field the human filled in (`portunus prompt visa-work demo-visa-work --kind card --value-file number=/p1 --value-file expiry=/p2 --value-file cvc=/p3`), or a single `--value-file card=PATH` holding every field as JSON or `field: value` lines. A card that fails a check is not stored and its files are deleted.

`PORTUNUS_PROMPT_SURFACE=<surface>` changes what `auto` picks (for example `kdialog` to keep the desktop dialog inside T3 Code). An explicit `--surface` wins over it. See [Portunus with T3 Code](t3-code.md).

---

### `otp`

Print the current code of a `totp` reference and how long it stays valid. Never the seed or the URI. Gated like a resolve (state, roles, `approve`) and audited (`otp … issued`) for every code.

```
portunus otp <name> [--json]
```

Text output is `123456  (17s left)`. `--json` gives `{"code", "seconds_left", "period", "digits"}`. A non-totp reference is an error.

```sh
portunus prompt gh-2fa demo-gh-2fa --type totp --provider github --enable --gate
portunus approve gh-2fa --ttl 1      # one code; use --ttl 2h for a session
portunus otp gh-2fa
```

---

### `drop-bulk`

Put many secrets into the local vault at once from a JSON file.

```
portunus drop-bulk <entries_file> [--json]
```

`entries_file` is a JSON array; each entry takes the same fields as `drop` (`name`, `sm_name`, `value` required). A malformed entry is reported without aborting the rest of the batch.

**Example:**
```sh
portunus drop-bulk ./secrets.json --json
```

---

### `state`

Set a reference's lifecycle state.

```
portunus state <name> <state>
```

Valid states: `enabled` | `locked` | `dropped` | `revoked` | `used` (a recovery code that was handed out; set automatically)

**Example:**
```sh
portunus state anthropic-key enabled
```

---

### `requests`

List every `state=requested` reference — a secret an agent asked a human to add that nobody has fulfilled yet — with how many times agents tried to resolve it (the ask count) and its age. `fill` fulfills one by routing the human through `portunus prompt`, so the value never enters the agent's context and the reference is promoted to `enabled`.

```
portunus requests list [--access] [--open] [--json]
portunus requests show <id> [--json]
portunus requests refuse <id>
portunus requests fill <name> [--surface auto] [--gate] [--timeout N]
```

| Flag | Description |
|---|---|
| `--json` | (`list`) print one JSON object per requested reference: `name`, `sm_name`, `ask_count`, `first_ts`, `last_asked_ts`, `last_actor` |
| `--access`, `--open` | (`list`) access requests instead; `--open` keeps the waiting and granted ones |
| `--surface` | (`fill`) the prompt surface (`auto` picks; see [`prompt`](#prompt)) |
| `--gate` | (`fill`) require `portunus approve` before the filled reference resolves |
| `--timeout` | (`fill`) human-prompt timeout in seconds (default `300`) |

Without `--json`, `list` first shows every request that waits for your answer, in the same words as its [prompt](approval-prompts.md).

`show` prints one approval or access request by the id its prompt shows: the full request, earlier requests under the same name and its audit entries. `refuse` says no to a waiting request. It needs no code and is refused inside an agent.

`fill` only works on a reference still in `state=requested`. It carries the reference's own metadata (provider/project/env/tags/description) into the prompt, so the collision/`routing` guards from [`prompt`](#prompt) still apply. `portunus health` also reports stuck requested references: an advisory warning listing each one and its ask count, escalating to a degraded status once a reference has been asked for three or more times.

---

### `list`

List every registered reference for a project — metadata only, never a value.

```
portunus list --project <id> [--provider <p>] [--env <e>] [--json]
```

**Example:**
```sh
portunus list --project example.com --env prod
```

---

### `find`

Find a reference by exact tag match — metadata only.

```
portunus find --tags <k=v,...>
```

**Example:**
```sh
portunus find --tags provider=vercel,project=example.com
```

---

### `search`

Free-text search across all registered secrets — metadata only. Matches against name, sm_name, description, purpose, tags, group path and kind. Common words find an entry too: `sudo`, `root`, `admin`, `administrator`, `system` and `superuser` are treated as the same word, as are `password`, `passwd`, `pw` and `passphrase`, so "system password", "admin password" and "root" all find a sudo password. Generic words such as "password", "secret" or "the" are optional in a multi-word query.

```
portunus search <query> [--project <p>] [--provider <p>] [--env <e>] [--state <s>] [--json]
```

**Example:**
```sh
portunus search stripe --project example.org --env prod
```

---

### `tree`

Render secrets by group hierarchy and related links — metadata only.

```
portunus tree [--project <p>] [--by group|repo] [--json]
```

`--by group` (default) nests by the free-text group path; `--by repo` nests by the structured repo field.

**Example:**
```sh
portunus tree --project example-project --json
```

---

### `impact`

Show a reference's blast radius: what a rotation of it touches. Metadata only, never a value, never a write.

```
portunus impact <name> [--depth N] [--no-suggest] [--json]
```

Follows `related` transitively in both directions: references this one lists, and references that list it. For every reference it reaches it shows the `project`, `env`, `group`, `repo`, `source_files` and `injected_as` targets, then a flat summary of the projects, repos, files, envs and injection targets involved. A `related` name that is not in the registry is listed as unresolved. `--depth 1` stops at direct links.

The command also lists **suggested related** references: ones that share a source file (same repo or project), the same group, a group parent at least two segments deep, or the same repo, but that aren't linked either way. They are shown with their reason. They are never walked, counted or written. To link one, edit `related` (`portunus retag <name> --related a,b,...` replaces the whole list).

**Example:**
```sh
portunus impact supabase-service-key
portunus impact supabase-service-key --depth 1 --json
```

---

### `inject`

Resolve a reference by tags and inject its value at a boundary target.

```
portunus inject --tags <k=v,...> --target env|file [--var <name>] [--path <path>] [--format env|json|yaml] [--key <key>]
                [--mode 0600|0640|0660] [--group <name|gid>] [--replace] [--json]
```

A `file` target must not exist yet. Inject creates it with `O_CREAT|O_EXCL|O_NOFOLLOW`. If
anything is already at the path, the inject fails and writes nothing. That covers a file, a
directory, and a symlink, including a dangling symlink. `--replace` (CLI only, never sent by
`POST /api/inject`) refreshes a regular file you own. It writes a new temp file beside the
target and renames it into place. Even with `--replace`, a symlink is refused.

A `file` target is written `0600`, owned by the uid Portunus runs as. A caller running as a
different uid can't read that file, and can't delete it unless the directory is writable for
it. To share it, pass `--mode 0640` (or `0660`) and `--group` for a group the caller belongs
to. Portunus can only set a group it is a member of, or the group the file already has from
a setgid directory, so the usual setup is a shared directory with mode `2770` owned by that
group. Mode and group are applied before the value is written. If they can't be applied, the
inject fails and no file is left behind. World-readable and executable modes are rejected.

`--json` prints `{"message": ..., "file": {"path", "uid", "gid", "mode", "readable_by"}}`.
`POST /api/inject` takes `mode` and `group` in the body and returns the same `file` object
next to `ok`. `ok: true` means Portunus wrote the file; check `file` to see who can read it.

A structured key (`scope`, `kind`, `env`, ...) given in `--tags` matches the reference's
structured field. When that field is empty, it matches the same key in the reference's open
`tags` instead.

**Examples:**
```sh
portunus inject --tags provider=vercel,project=example.com --target env --var VERCEL_TOKEN
portunus inject --tags provider=flayr,account=mdostal --target file \
  --path /pantheon-secrets/flayr.env --format env --key FLAYR_API_KEY \
  --mode 0640 --group pantheon-secrets --json
```

---

### `ask`

Semantic front door: natural-language request → resolved injection. Fails closed on ambiguous or unrecognized requests.

```
portunus ask "<request>" [--target env|file] [--var <name>] [--path <path>] [--name <n>] [--tags <k=v,...>] [--json]
```

Omit `--target` to preview the resolved reference without injecting. For an **add** request, `--name` and `--tags` are required. For a **rotate** request, Portunus flags the reference for human action.

**Examples:**
```sh
portunus ask "the vercel token for example.com in prod" --target env --var VERCEL_TOKEN
portunus ask "stripe prod secret for example.org"   # preview only
portunus ask "add a new stripe key" --name stripe-live --tags provider=stripe,project=example.org,env=prod
```

---

## Registry management

### `reg`

Manage the reference registry directly.

```
portunus reg show
portunus reg add <name> <sm_name> [--scope <s>] [--kind <k>] [--org <o>] [--project <p>] [--account <a>] [--description <d>] [--purpose <p>] [--tags <k=v,...>] [--group <g>] [--related <r,...>] [--repo <repo>]
portunus reg rm <name> [--purge-value]
portunus reg json [--with-backend]
portunus reg missing [--json]
```

`reg missing` lists every entry an agent would not find by search: no
description or purpose, or a machine login (sudo, root, ssh, a login password)
without tags. Each line ends with the `portunus retag` command that fills in
what is missing, with suggested `host` and `user` tags. `--json` prints
`name`, `missing`, `tags`, `suggested_tags` and `fix` per entry. At a terminal,
`reg add` and `drop` ask for a missing description and purpose and offer the
`host`/`user` tags (Enter skips); otherwise they print the same fix on stderr.

`reg show` includes the effective backend and its source, for example
`backend: local (global-fallback)`. The source is `ref-override`,
`binding:<project>`, or `global-fallback`. `reg json --with-backend`,
`search --json`, `tree --json`, and fetch previews from `ask --json` expose
these as `resolved_backend` and `backend_source`. Routing uses registry and
binding metadata. The `sm_path` field is informational.

`reg rm` removes the registry entry only; the stored value is kept. `--purge-value` also deletes the stored value (local vault only), and is refused while any other reference shares the same backend + sm_name; those references are listed. `reg add` warns when a new reference shares an sm_name with an existing one in the same backend.

**Example:**
```sh
portunus reg add linear-api demo-linear --provider linear --project example.com --description "Linear API key" --purpose "CI issue sync"
```

---

### `retag`

Update a reference's routing/metadata in place — never touches a value.

```
portunus retag <name> [--org <o>] [--provider <p>] [--project <p>] [--env <e>] [--tags <k=v,...>] [--account <a>] [--description <d>] [--purpose <p>] [--group <g>] [--related <r,...>] [--repo <repo>] [--source-files <f,...>] [--backend <kind>|default]
```

`--account` records whose the secret is: an email, a username or a business name, never a secret. Approval prompts show it. An empty value clears it. `drop`, `prompt` and `reg add` take it too. It is stored as the `account` tag, so an older Portunus can still read the registry.

`--backend` pins where the reference resolves from; `default` clears the pin so it follows the project's binding again.

**Example:**
```sh
portunus retag linear-api --group example-project/notifications --source-files src/ci/notify.ts
```

---

### `retag-bulk`

Retag every reference whose `group` starts with a prefix — useful for backfilling `repo` and `source_files` across many references at once.

```
portunus retag-bulk --group-prefix <prefix> [--org <o>] [--repo <r>] [--source-files <f,...>] [--dry-run] [--json]
```

**Example:**
```sh
portunus retag-bulk --group-prefix example-project/ --repo firefly-events/flayr --dry-run
```

---

## Vault management

### `vault status`

Check whether this `PORTUNUS_HOME` has ever been initialized, and run the routing check from
`portunus health`. The installer runs it at the end.

```
portunus vault status [--json]
```

`--json` prints `{"initialized": bool, "routing": {"ok": bool, "mismatches": [names], "detail": str}}`.

---

### `vault export`

Export a passphrase-locked snapshot of the vault (registry, master key, encrypted values, bindings, audit log and audit keys). CLI-only — never triggerable via MCP.

```
portunus vault export [--out <path>]
```

The passphrase is read from `PORTUNUS_EXPORT_PASSPHRASE` or interactively (prompted twice).

Refused inside an agent when the vault has a gated item. Backup jobs that you run yourself (cron, systemd) are not affected.

**Example:**
```sh
portunus vault export --out ~/backups/portunus-$(date +%Y%m%d).pvault
```

---

### `vault import`

Restore a vault export. Refuses an existing vault unless `--force`.

```
portunus vault import <archive> [--force]
```

Refused inside an agent when the vault has a gated item.

---

### `vault access export`

Export a scoped, plain-JSON metadata bundle (registry + bindings, **no secret values**) for transferring access info to another Portunus instance.

```
portunus vault access export [--project <p>] [--org <o>] [--tags <k=v,...>] [--out <path>]
```

---

### `vault access import`

Import a scoped access bundle from another instance.

```
portunus vault access import <bundle> [--force]
```

The whole bundle is checked first: if it is damaged, nothing is imported. An `account` from an older vault is taken as it is. Inside an agent, gated references and the bindings of their projects are kept and listed.

---

### `vault access verify`

Run a real per-reference reachability check across the registry.

```
portunus vault access verify [--project <p>]
```

---

### `sync`

Force a recency check (and re-fetch if stale) for every `sync_mode=cached` reference in a project. Useful before a deploy to materialize a fresh set of secrets.

```
portunus sync <project> [--json]
```

**Example:**
```sh
portunus sync example-project
```

---

### `keepalive`

Keeps GCP-backed references live (PANT-1553). Every output is metadata only (names, states, accounts). No value is ever printed.

```
portunus keepalive run [--project P]... [--dry-run] [--no-refresh] [--every SECONDS] [--json]
portunus keepalive report [--peer FILE]... [--json]
```

`run` makes one pass over the registry:

- **Promote.** A `state=requested` reference routed to GCP whose copy exists and is readable is promoted to `enabled`. Cached-mode projects sync the value into the local cache first. Direct-mode projects only read-check it. `--dry-run` reports these as `requested-available-upstream` instead. A reference tagged `auto_promote=false` is never promoted.
- **Refresh.** Every `enabled` cached-mode reference is recency-checked and re-synced when stale (skip with `--no-refresh`).
- **Alert.** When GCP refuses because a sign-in expired (or the identity lost access), the account is named and **one** alert is raised per account per outage, with the one command that fixes it (e.g. `gcloud auth login me@example.com --no-activate`). The alert is sent to stderr, to `PORTUNUS_ALERT_CMD` (if set, it receives the message on stdin; use it to post to chat), and to a desktop notification (`osascript`/`notify-send`; turn this off with `PORTUNUS_NO_DESKTOP_NOTIFY=1`). It clears itself the next time that account reads successfully.

Per-entry statuses: `promoted`, `requested-available-upstream`, `upstream-unreadable`, `missing-upstream`, `unbound-project` (provider `gcp` but no binding for the project), `requested-no-upstream` (not routed to GCP; a human supplies it via `drop`), `stale`, `error`, `synced`, `fresh`, `live`. Exits `1` when anything is unreadable, stale or errored.

`--every SECONDS` (minimum 60) repeats forever. Run it from a launchd agent or systemd user timer, or just call `portunus keepalive run` from cron.

`report` lists every requested or stale entry on this host (from the last `run`) and any open alerts. Hosts are labelled by `PORTUNUS_HOST_NAME`, or by the short hostname when that is unset. To compare hosts, export one host's report and pass it to the other:

```sh
# on example-host
portunus keepalive report --json > example-host.json
# on the Mac
portunus keepalive report --peer example-host.json
```

The comparison lists, in both directions, the references one host has and the other lacks, and those enabled on one host but not the other.

---

### `inventory`

```
portunus inventory export [--out FILE] [--host LABEL] [--json]
portunus inventory merge [FILE]... [--dir DIR] [--self] [--strict] [--json]
```

Answers "which of my Portunus instances holds which credential, and what uses
it?" across instances on different hosts (PANT-1675). File-based, no network
broker, and metadata only: no value is read or written.

`export` writes this instance's manifest (default
`./portunus-inventory-<host>.json`): the `vault access export` bundle plus the
host label (`--host`, else `PORTUNUS_HOST_NAME`, else the short hostname), each
reference's effective backend and its source, its consumers and its last
keepalive status.

`merge` combines manifests into a credential x instance table. Two references
on different instances are the same credential when their `sm_name` and
`provider` match; nothing is derived from a value, so a renamed copy shows up
as a separate credential. With no FILE it reads every `*.json` in
`PORTUNUS_INVENTORY_DIR` (default `~/.portunus/inventory`); `--self` adds this
instance live. A consumer without a `host` runs on the instance that declares
it.

It warns (`local-only-consumed-elsewhere`) when every instance holding a
credential resolves it from a non-remote store and a consumer runs on a host
with no copy, which is the case that otherwise ends in a manual copy between
hosts. `--strict` exits 1 when a warning fires.

```
# on host-b
portunus inventory export --out host-b.json
# on the Mac, after copying host-b.json into ~/.portunus/inventory/
portunus inventory merge --self
```

The UI's Inventory tab shows the same merge (`GET /api/inventory`).

### `bindings`

Configure per-project vault bindings (which backend serves a project's secrets).

```
portunus bindings set <project> [--backend local|gcp|aws|...] [--sync-mode direct|cached] [--account <email>] [--wif-audience <audience>] [--impersonate-service-account <sa-email>] [--credential-file <path>|none]
portunus bindings show [<project>] [--json]
```

With no bindings configured, plain `bindings show` includes the number of
references that use the global fallback.

If the change would send references in that project to a remote store while their values are in
the local vault (they follow the binding and were written by `drop`/`prompt`), `bindings set`
lists them and refuses, exits 1 and saves nothing, unless you pass one of:
`--pin-local` (pin them to `backend=local`), `--push` (gcp only: copy each value into GCP, verify
it by reading it back, then bind) or `--force`.

`sync-mode=cached` enables a pull-only local cache; `direct` (default) fetches live on every access.
`--impersonate-service-account` makes every call act as that service account: through the IAM
Credentials API after a WIF mint, or as gcloud's `--impersonate-service-account` alongside
`--account`. `--credential-file` points gcloud at a service account key or `external_account`
config JSON through `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`. This is a non-interactive identity
that never hits a reauth prompt. Only the absolute path is stored, and `none` clears it. See
[Keyless GCP access](gcp-keyless.md).

**Example:**
```sh
portunus bindings set example-project --backend gcp --sync-mode cached --account me@example.com
portunus bindings show
```

---

## Access control

### `gate`

Require an explicit approval before a reference can be resolved.

```
portunus gate <name> [--off [--code 123456]]
```

`--off` is for humans: inside an agent it is refused. Once an authenticator is enrolled it needs the current code, like `approve`, because a key with no gate is a standing approval.

---

### `approve`

Grant a time-boxed approval for a gated reference. **Humans only:** run inside an agent (any of `DOSTAL_AGENT`, `PORTUNUS_AGENT`, `AI_AGENT`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_THREAD_ID`, `CODEX_CI`, `T3CODE_THREAD_ID`, `MULTICA_AGENT_ID` is set) it is refused with exit 1 and an audited `refused:agent` line.

```
portunus approve <name> [--ttl <N | duration>] [--once] [--code <code>]
portunus approve [<name>] --request <id> [--for once|session|<N>d] [--code <code>]
```

| Flag | Description |
|---|---|
| `--ttl` | A number of audit-clock ticks (roughly accesses; default 3) or a wall-clock duration such as `90s`, `30m`, `2h` or `1d`. `portunus approve sudo-pw --ttl 2h` gives a two-hour window |
| `--once` | The approval lets exactly one resolve through |
| `--request` | Approve an agent's pending request (see `request-approval`): by default one resolve, only by that requester, within 10 minutes. The id is enough; the name is optional. The whole request, with the exact command when it has one, is printed first. Refused when it was already answered or the item changed |
| `--for` | With `--request`, how long: `once` (default), `session` (12 hours) or a number of days such as `7d` (up to 90). A lasting approval of a name lets every resolve of it by that requester through; a request made with an exact command (`request-approval --exec`) stays limited to that command |
| `--code` | The authenticator code. When an approval factor is enrolled (`portunus approval enroll`) a valid code is required and is asked for when omitted; a wrong or reused code is refused and audited. Without a factor, `approve` works as before but warns |

The audit line records `approved:<approver>` plus `requester:`, `channel:`, `request:`, `factor:` and `uses:1` where they apply.

---

### `approval`

The human's approval factor and the queue of pending requests.

```
portunus approval enroll [--replace] [--passkey]
portunus approval status [--json]
portunus approval remove [--code <code>]
```

`enroll` is optional. It first says what an authenticator adds (a 6-digit code on every approval, so a program running as you cannot approve alone) and that a first passkey doesn't need one; type `skip` to stop. Otherwise it shows a QR code and the setup key in groups of four, on the terminal's other screen, so neither stays in the scrollback. Scan it with an authenticator app, or type the key into a desktop authenticator or password manager (1Password, Bitwarden, KeePassXC, Authy). Where the terminal can't draw the QR code (no UTF-8, too narrow, `TERM=dumb`, or `PORTUNUS_NO_QR` set), it says why. Then you can type `page` for a one-time page on `127.0.0.1` that shows the code once and is then gone. The key is never printed into a pipe or a file. It is saved only once you type a current code, so stopping halfway (Ctrl-C, `skip`, three wrong codes) switches nothing on. Once a passkey exists, `enroll` without a factor needs `--passkey` with a proof on stdin (see [Passkeys](passkeys.md)). The secret is kept in the local encrypted vault, the state file holds no secret. `--replace` and `remove` need a current code. `enroll` and `remove` are refused inside an agent. `status` lists pending requests with the command that approves each. If the factor is damaged it says so and exits 1.

**If the factor is damaged, or you lost your phone:** no command can reset it without a code, because an agent could then run that command too. At your own terminal, find out what changed the files, delete `approval-factor.json` and `approval-factor.enc.json` from `$PORTUNUS_HOME`, then run `portunus approval enroll`.

**If the message names `master.key`:** the factor is not the problem. Restore `master.key` from a backup and delete nothing. Without a backup the stored values are lost; the message says how to start again.

---

### `request-approval`

Ask the human to allow **one** use of a gated reference. This is what an agent runs instead of `approve`. Never returns a value. Prints one JSON object.

```
portunus request-approval <name> --purpose "<what for>" [--amount "$12.00"] [--merchant "<who is paid>"] [--if-refused "<what happens>"] [--link <url>]... [--action read|rotate] [--surface auto|t3|cli|osascript|kdialog|zenity|pinentry] [--exec cmd args... {{secret:NAME}}]
portunus request-approval <name> --request <id> --code-file <path>
```

The human chooses how long: once, this session (12 hours) or a number of days. The pending result's `options` lists each choice with its exact `portunus approve ... --for` command; in a T3 card or dialog the human types the code, optionally followed by `s` or a number of days (`123456 7d`). `--exec` (last option) asks for one exact command: it is shown to the human, and whatever they allow covers only that command, through an exact-command consent grant; run it with `portunus consent exec --exec ...`. Until an authenticator is enrolled, the result's `setup_authenticator` explains how to add it once.

| Flag | Description |
|---|---|
| `--purpose` | The task, in a short sentence. Inside an agent an empty, one-word or placeholder reason is refused |
| `--if-refused` | What happens when the human says no. When left out, the prompt says "Not explained" and the result has an `improve` hint |
| `--link` | The ticket or pull request. `https`, or `http` for a local address. Repeatable, up to 5 |
| `--amount`, `--merchant` | For a payment |
| `--action` | `read` (default), or `rotate` for one `rotation run`, `rotation roll`, `rotate zernio` or `reset`. One does not cover the other |
| `--exec` | Last option: one exact command, with `{{secret:NAME}}` where the value goes |

The human sees one question with what, why, who and where to check, as shown in [Approval prompts](approval-prompts.md). The same content is in the result as `view`. The human approves with a code from their authenticator app:

- **t3** (picked by `auto` inside a T3 Code thread): returns `{"pending": true, "request_id", "card": {...}, "then": {...}}`. The agent raises the card; the human types the code into it; the agent finishes with `--request <id> --code-file <path>`. The file is deleted. Three wrong codes deny the request.
- **a desktop dialog**: the human types the code and chooses Approve (up to 3 tries), or chooses Refuse, which denies the request. Channel `dialog:<surface>`.
- **cli**, or when no factor is enrolled: returns `{"pending": true, "request_id", "ask_human_to_run": "portunus approve <name> --request <id>"}`.

A request expires after 15 minutes; an approval from it must be used within 10. Exit 0 when approved or pending, 1 otherwise.

---

### `approvals`

Show approval-gate status: which references are gated, whether an approval is live and until when, and which have an access waiting for approval. Read-only: it never consumes or deletes an approval.

```
portunus approvals [--name <name>] [--pending] [--json]
```

With no flags it lists every gated reference. `--name` shows one reference, gated or not. `--pending` keeps only gated references with no live approval whose last access was refused. `--json` prints a list of objects with `name`, `sm_name`, `state`, `gated`, `approved`, `approved_by`, `expires_at` (epoch seconds, wall-clock approvals), `ticks_left` (tick approvals), `single_use` and `approved_for` (a one-use approval, and the only requester it works for), `pending`, `last_requested_seq`, `last_requested_ts`, `request` (an agent's open `request-approval`: `id`, `requester`, `summary`, `expires_in_seconds`, or null) and `factor_required` (whether `approve` needs an authenticator code). A reference with an open request counts as pending. The vault UI's gate controls and Requests tab read this.

A re-drop (rotation or request fulfil) over a gated reference keeps its gate; only `portunus gate <name> --off` removes it.

---

### `consent`

Exact-command secret consent (PANT-1792): a human approves **one exact invocation**, not a reference name in general. Every grant is bound to the caller, the resolved executable identity (canonical path + SHA-256 of its bytes), the exact ordered argv (with `{{secret:NAME}}` placeholders intact), the canonical working directory, the runtime identity (host, uid, interpreter) and the exact set of secret references. A change to any of them requires fresh consent. Values never enter the preview, the grant record or the audit log — they are substituted only into the exec'd child's argv.

```
portunus consent request --exec cmd args... {{secret:NAME}} [--scope once|task|persistent] [--task <id>] [--ttl <duration>] [--purpose "<what for>"] [--json]
portunus consent approve <grant-id> [--for once|session|<N>d] [--code <code>]
portunus consent deny <grant-id>
portunus consent exec --exec cmd args... {{secret:NAME}}
portunus consent list [--status <status>] [--json]
portunus consent show <grant-id> [--json]
portunus consent revoke <grant-id>
portunus consent end-task <task-id>
```

| Command | Description |
|---|---|
| `request` | The agent's ask. Builds the binding from the ACTUAL environment (caller, PATH-resolved executable, cwd, runtime), prints a value-free preview and records a pending grant. Wildcard arguments (`*`, `?`, `[`, `]`) and opaque shell evaluation (a shell with `-c`) are refused. Unknown references are refused. Pending requests expire after 15 minutes |
| `approve` | **Humans only** (agent markers refused, same as `approve`). Needs a valid authenticator code when a factor is enrolled. Activates the grant exactly as requested — the binding is never recomputed from the approver's environment. The use window starts at approval: `once` defaults to 10 minutes, `--ttl` overrides any scope. The value-free preview is printed before the code is asked for. `--for` lets the approver pick the length instead: `session` (12 hours; task scope when the grant has a task) or a number of days (`persistent`), still bound to the exact command |
| `deny` | **Humans only.** Refuses a pending grant |
| `exec` | The execution boundary. Rebuilds the binding from the actual environment, requires an exact-match live grant, rechecks vault policy (lifecycle, roles, gate) per reference, consumes the grant, then execs the canonical executable path with values substituted only into the child's argv. With no matching grant it prints the value-free preview and exit 1 |
| `list` / `show` | Grant inventory and one grant's binding + state. Metadata only, never values |
| `revoke` | Revokes a pending or active grant (narrowing access is always allowed) |
| `end-task` | The task ended: revokes every pending/active grant bound to that task id |

Scopes:

- **`once`** (default) — consumed atomically: of N concurrent attempts exactly one delivers. A failed delivery does not restore it.
- **`task`** — repeated exact matches while `DOSTAL_TASK` (or `--task`) names the grant's task, until `consent end-task`, revocation or expiry. Needs a task id.
- **`persistent`** — exact matches until revoked, or **invalidated permanently** when the executable's bytes or the runtime change under the same path (restoring the old binary does not resurrect it).

When several grants match, the narrowest scope wins (once before task before persistent). Audit actions: `consent_request`, `consent_approve`, `consent_deny`, `consent_exec` (`ok grant:<id> scope:<scope>` / `denied:<reason>`), `consent_revoke`, `consent_end_task`, `consent_invalidated` — actor, task, secret names and grant id only, never a value. A consent proof satisfies a gated reference's approval gate only through `consent exec`; the classic name-scoped `approve` token is neither consulted nor consumed there, and plain `resolve` still needs the classic approval.

---

### `access`

Access requests for password-manager items (PANT-2977): an agent asks for an item, a pluggable approver (Votum, or the owner when none is configured) grants, denies or escalates, and a grant covers one item for one requester until it expires. Never prints a value. See [Access requests](access-requests.md).

```
portunus access request <name> --purpose "<what for>" [--if-refused "<what happens>"] [--link <url>]... [--merchant <m>] [--amount <a>] [--duration 1h] [--action read|rotate]
portunus access request <name> --request <id> --code-file <private-t3-file>
portunus access decide <id> grant|deny [--ttl 30m] [--code <code>]
portunus access rotate <id>
portunus access list [--open] [--json]
```

| Command | Description |
|---|---|
| `request` | Returns JSON with `status`, `request_id` and, when the owner must answer, the `view` they see. The reason, `--if-refused` and `--link` follow the same rules as [`request-approval`](#request-approval). Escalations use a desktop dialog, a T3 card or `ask_human_to_run`. For T3, follow `then.cli` with the card file path without reading it. |
| `decide` | **Humans only** (agent markers refused). Answers an escalated request; needs a valid authenticator code when a factor is enrolled |
| `rotate` | Requires a registered site rotator and a password field. No site rotators ship yet, so the command refuses before writing. |
| `list` | Every access request (`--open`: pending and escalated only). `portunus requests list --access` is the same |

Audit actions: `access_request`, `access_decision`, `access_escalate`, `access_rotate`.

---

### `passkey`

Prove that a person approved an exact payload. Output is always one JSON object, also after wrong arguments (`--json` is accepted and changes nothing). Only `--help` prints plain text. Needs `pip install 'pantheon-portunus[passkey]'` and `$PORTUNUS_HOME/passkey-config.json`. See [Passkeys](passkeys.md) for the JSON shapes and the refusal reasons.

```
portunus passkey enroll-code --person <p> [--code <authenticator code> | --passkey]
portunus passkey register-begin                # JSON on stdin
portunus passkey register-finish               # JSON on stdin
portunus passkey challenge --payload-hash <64 hex> --person <p>
portunus passkey verify --json                 # votum.verify/1 on stdin
portunus passkey list [--person <p>]
portunus passkey remove --person <p> --credential-id=<id> [--code <authenticator code> | --passkey]
portunus passkey setup-hash --step enroll-code|remove|approval-enroll [--person <p>] [--credential-id=<id>]
```

| Command | Description |
|---|---|
| `enroll-code` | **Humans only.** Prints a one-time code that registers one passkey within 10 minutes. The first passkey needs only a terminal; after that, the authenticator code or `--passkey` with a proof on stdin |
| `setup-hash` | The `payloadHash` an existing passkey signs to allow one `enroll-code`, `remove` or `approval enroll` |
| `register-begin` / `register-finish` | Browser registration. Both need the code |
| `challenge` | A single-use, five-minute challenge for one payload and one person |
| `verify` | Checks the browser's answer. Exit 0 only with `"verified": true` |
| `list` | Registered passkeys. Public data only. Marks names that are not plain ASCII. Works without the extra |
| `remove` | **Humans only.** Forgets one passkey and cancels that person's enrolment codes. Needs the authenticator code or `--passkey`, signed for that passkey |

Audit actions: `passkey_enroll_code`, `passkey_register_begin`, `passkey_register_finish`, `passkey_challenge`, `passkey_verify`, `passkey_list`, `passkey_remove`.

---

### `review`

Approve requests in Human Review with a passkey. Off by default. Output is always one JSON object (`--json` is accepted and changes nothing). See [Human Review approvals](human-review-approvals.md) for the document and decision formats and the refusal reasons.

```
portunus review config [--enable|--disable] [--url <origin>] [--approver <p>] [--remove-approver <p>]
                       [--answer-minutes <5-1440>] [--terminal-only NAME] [--not-terminal-only NAME]
                       [--allow-powerful NAME] [--disallow-powerful NAME] [--hash] [--passkey] [--code <code>]
portunus review show
portunus review list
portunus review get <requestHash>
portunus review decide                 # portunus.human-decision/1 on stdin
```

| Command | Description |
|---|---|
| `config` | **Humans only.** At the person's own terminal (with the authenticator code if one is enrolled), or with `--passkey` and a `votum.verify/1` proof on stdin from an existing approver. `--hash` prints the `payloadHash` to sign for that change and saves nothing |
| `show` | The current settings |
| `list` | Requests waiting in Human Review |
| `get` | The exact `portunus.human-request/1` document for one request. Never a secret |
| `decide` | Checks the passkey answer against that exact request, then approves or refuses it. Exit 0 only with `"accepted": true` |

Audit actions: `review_config`, `review_offer`, `review_decide`.

---

### `proof`

Prove who answered in a chat, a text or a call: one proof, several methods (`totp`, `hardware-code`, `key-pair`, and `master-pass` for calls once it is reviewed). Output is always one JSON object, and `--json` is accepted but changes nothing. See [Approval proofs](approval-proofs.md) for the JSON shapes, strengths and refusal reasons.

```
portunus proof issue                          # portunus.proof-issue/1 on stdin (codes only ever on stdin)
portunus proof verify --json                  # human-review.proof-verify/1 on stdin
portunus proof methods [--person <p>] [--method <name>]
portunus proof enroll --person <p> --method totp|hardware-code|key-pair|master-pass [--kind time|counter]
                      [--new-seed] [--public-key <pem>] [--ask 2|3] [--passkey] [--code <authenticator code>]
portunus proof remove --person <p> --method <m> [--passkey] [--code <authenticator code>]
portunus proof config [--enable <m>] [--disable <m>] [--together <n>] [--owner <p>] [--drop-owner <p>]
                      [--pass-with-code | --pass-alone] [--notify-command "<cmd>"] [--before-review]
portunus proof ask --person <p>               # which master-pass parts to ask for on this call
portunus proof off --method <m> [--reason <why>]   # after a suspected leak: off and forgotten everywhere
portunus proof setup-hash --action enroll|remove --person <p> --method <m> [--public-key <pem>]
```

| Command | Description |
|---|---|
| `issue` | A channel hands over the challenge payload and what the person entered, and gets a single-use proof for that payload |
| `verify` | Human Review checks a proof. Exit 0 only with `"verified": true` |
| `methods` | Every method, its strength and whether it is on. With `--method`, the strength of one name such as `key-pair-and-totp` |
| `enroll` / `remove` | **Owner only**: at their own terminal, or with `--passkey` and an owner's passkey proof on stdin (key pairs and removal only) |
| `config` | **Owner, own terminal only.** Turns methods on, sets how many go together, names owners, asks for a rolling code with the master pass, sets the alert command |
| `ask` | Which master-pass parts the channel should ask for now (all three, or a pair with `--ask 2`) |
| `off` | Turns a method off and forgets it for every person, with open proofs. Anyone may run it; audited, and the owner is alerted |
| `setup-hash` | The payloadHash an owner's passkey signs to allow one `enroll` or `remove` |

Audit actions: `proof_issue`, `proof_verify`, `proof_enroll`, `proof_remove`, `proof_config`, `proof_ask`, `proof_off`, `proof_notify`.

---

### `grant`

Record an access widening to a named member in the audit log only. No IAM change is made; apply the real permission at the provider yourself.

```
portunus grant <name> <member>
```

---

### `roles`

Configure RBAC policy records. **Audit-only for now** — policies are evaluated on every resolve and logged, but not enforced (raised on) unless `roles enforce on` is set.

```
portunus roles set --scope-type project|org|env|provider --scope-value <v> --role <r> [--actions <a,...>] [--principal <p>]
portunus roles delete --scope-type <t> --scope-value <v> --role <r> [--principal <p>]
portunus roles show [--scope-type <t>] [--scope-value <v>] [--json]
portunus roles enforce on|off|status
```

**Example:**
```sh
portunus roles set --scope-type project --scope-value example.org --role owner --actions read,prod-release
portunus roles enforce on
```

---

## Account profiles

Several logins for the same service, one active at a time. `profiles.json` in the Portunus
home holds names, account emails and reference names, never a value.

### `profile`

```bash
portunus profile add gcloud personal --account me@example.com
portunus profile add gcloud work --account me@work.example --note "work org"
portunus profile use gcloud work          # also runs: gcloud config set account me@work.example
portunus profile add posthog personal --ref posthog-personal-key
portunus profile add posthog work --ref posthog-work-key
portunus profile use posthog work         # then reconnect the PostHog MCP server (/mcp)
portunus profile list [gcloud|posthog] [--json]
portunus profile remove <provider> <name>
```

The first profile added for a provider becomes active. `use gcloud` refuses an account that
isn't logged in to gcloud (`portunus auth login <email>` first). Per-project bindings still
pass their own `--account`; a gcloud profile sets the account plain `gcloud` commands use.

### `mcp-headers`

A Claude Code MCP `headersHelper`. It prints the active profile's headers as JSON to stdout,
for example `{"Authorization": "Bearer <key>"}` for PostHog:

```json
"posthog": {
  "type": "http",
  "url": "https://mcp.posthog.com/mcp",
  "headersHelper": "portunus mcp-headers posthog"
}
```

This is a boundary sink. It refuses to write when stdout is a terminal or when
`CLAUDE_CODE_MCP_SERVER_NAME` isn't set, so running it by hand never shows a key. Each use is
audited as `mcp-headers posthog:<profile>`. Use a PostHog personal API key made with the
"MCP Server" scope preset, not an all-access key.

## Anthropic Workload Identity Federation

Keyless Claude access: a Google-signed identity token in a 0600 file, kept fresh, plus the env
vars that point Claude Code or an Anthropic SDK at it. See [Keyless Claude access](anthropic-wif.md).
Tokens are never printed.

### `identity-token mint`

```bash
portunus identity-token mint --audience https://api.anthropic.com --out FILE \
  [--source gcloud|metadata|wif] [--service-account SA] [--account LOGIN] \
  [--wif-audience AUD] [--watch] [--refresh-margin SECONDS]
```

Writes the JWT atomically at 0600 and prints its non-secret claims (aud, email, sub, exp).
`--watch` keeps refreshing at half-life, or `--refresh-margin` seconds before `exp` if that
comes first, until interrupted.

### `anthropic-federation`

```bash
portunus anthropic-federation set NAME --organization-id UUID --rule-id fdrl_… \
  [--service-account-id svac_…] [--workspace-id wrkspc_…] [--impersonate-service-account SA] \
  [--gcloud-account LOGIN] [--source gcloud|metadata|wif] [--wif-audience AUD] \
  [--token-file PATH] [--audience AUD] [--refresh-margin S] [--note TEXT]
portunus anthropic-federation list|show NAME [--json]
portunus anthropic-federation remove NAME
portunus anthropic-federation env NAME [--json]      # unset conflicting creds, export ANTHROPIC_*
portunus anthropic-federation refresh NAME [--watch]
portunus anthropic-federation status [NAME] [--json] [--strict]
portunus anthropic-federation verify NAME            # one live exchange; expiry/scope only
portunus anthropic-federation exec NAME -- CMD ARGS…
```

`exec` mints the token and refreshes it for the life of the child. It strips `ANTHROPIC_API_KEY`,
`ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_PROFILE`, `ANTHROPIC_IDENTITY_TOKEN`
and `CLAUDE_CODE_USE_*`, which would otherwise outrank federation. It returns the child's exit
code. `status` names (never shows) conflicting env vars and reports any `apiKeyHelper` in
Claude settings.

## MCP / agent

### `mcp`

Start the Portunus MCP stdio server for other agents and harnesses.

```
portunus mcp
```

---

### `agent init`

Wire the MCP server and install usage skills into every detected agent CLI on this machine (Claude Code, Codex CLI). Idempotent — safe to re-run.

```
portunus agent init [--harness claude|codex] [--json]
```

**Example:**
```sh
portunus agent init
portunus agent init --harness claude
```

---

### `agent status`

Show what's currently wired — never mutates anything.

```
portunus agent status [--json]
```

---

## T3 Code

Let T3 Code's secret-provider slot read from the vault. Setup, guard rails and troubleshooting: [Portunus with T3 Code](t3-code.md). For the other direction (a T3 Code card as the input surface) see [`prompt`](#prompt).

### `t3 status`

Show whether the reader is enabled, which `op` is first on `PATH` and whether it is the Portunus launcher, whether this shell is inside a T3 Code thread (`T3CODE_THREAD_ID`), the reference format, and what to type into T3 Code (Settings → Secrets → Add provider: name `Portunus`, account `portunus`). Never mutates anything.

```
portunus t3 status [--json]
```

`--json` prints `{"enabled", "launcher": {"installed", "path", "ours"}, "ready", "in_t3_thread", "prompt_surface", "reference_format", "provider": {"kind", "name", "account"}, "allowed_parents"}`.

---

### `t3 enable` / `t3 disable`

Turn the reader on or off. The flag is a 0600 file, `t3.json`, in the Portunus home. Until `enable` has run, the launcher refuses every read. Both are audited as `t3_config_changed`.

```
portunus t3 enable
portunus t3 disable
```

---

### `t3 install-shim`

Write the `op` launcher that T3 Code's 1Password provider runs. The launcher is a short shell script that execs `portunus t3 op "$@"` by absolute path and carries the marker line `# portunus-t3-op-shim`.

```
portunus t3 install-shim [--dir <dir>] [--force]
```

| Flag | Description |
|---|---|
| `--dir` | Where to write `op`. Default: the directory of the `portunus` executable, else `~/.local/bin`. It must be on the `PATH` of the T3 Code server |
| `--force` | Install even when `<dir>/op` exists and is not the Portunus launcher, or another `op` (the 1Password CLI) is on `PATH` |

Without `--force` it exits 1 and changes nothing in both of those cases: T3 Code runs whichever `op` comes first on `PATH`, so a real 1Password CLI and the launcher cannot share one.

---

### `t3 uninstall-shim`

Remove the launcher. Only a file that carries the Portunus marker is removed; any other `op` is left alone (exit 1 if `--dir` points at one).

```
portunus t3 uninstall-shim [--dir <dir>]
```

---

### `t3 ref`

Print the reference to type into a T3 Code card or settings field for one Portunus reference. Exits 1 if the reference does not exist, or if its name has characters T3 Code does not accept in a reference.

```
portunus t3 ref <name>
```

**Example:**
```sh
$ portunus t3 ref sudo-pw
op://portunus/sudo-pw/value
```

---

### `t3 op`

Internal: what the `op` launcher runs. It accepts the two calls T3 Code makes and nothing else.

```
portunus t3 op [--cache=false] read --account=portunus --no-newline op://portunus/<name>/value
portunus t3 op [--cache=false] inject --account=portunus -i <template-file>
```

`read` writes the value to stdout with no trailing newline. `inject` writes the template with every `{{ op://portunus/<name>/value }}` replaced, and writes nothing if any one reference cannot be read. A template may be at most 256 KiB and hold at most 64 references.

This is the only command that writes a value to stdout. It refuses unless all of these hold: the reader is enabled; stdout is not a terminal; the parent process is the T3 Code server (`t3code`, `t3`, `node`, `electron`, or a name in `PORTUNUS_T3_PARENTS`) and not a shell or an agent CLI; `--account` is `portunus`; the reference has the form above and exists; and the reference passes the same state, approval and role checks as `resolve`.

| Exit | Meaning |
|---|---|
| `0` | Value (or filled template) on stdout |
| `1` | Refused. One line on stderr, nothing on stdout, and a `t3_provider_read` audit entry with `denied:<reason>` |
| `2` | Not one of the two calls above |

---

## Git credentials

A git credential helper over the vault, for plain git, Gas Town and Gas City. Setup, guard rails and what it does not stop: [Git credentials](gascity.md).

### `git-credential get | store | erase`

```
printf 'protocol=https\nhost=github.com\npath=acme/widgets.git\n\n' | portunus git-credential get
```

Git runs this; you configure it with `credential.helper`, and Gas City with `GC_GIT_CREDENTIAL_COMMAND='portunus git-credential get'`. It reads a git-credential request on stdin. For a bound https remote it prints `username=<name>` and `password=<token>`. A remote that isn't bound, or a request for another username, gets an empty answer and exit 0, so git tries its next helper. A refusal (plain http, a terminal on stdout, a caller that is not git/`gc`/`gt`, a gated, disabled or missing reference, a value with a line break) prints nothing on stdout and exits 1 with one line on stderr. `store`, `erase` and any operation Portunus does not know read the request and do nothing.

### `git-credential token`

```
portunus git-credential token <host[/path-prefix]>
```

Prints the bare token and a newline, for a Gas City `credentials.toml` `helper` rule (`gc import credential add github.com/acme --helper 'portunus git-credential token github.com/acme'`). It has the same guard rails as `get`. A pattern with no binding is a refusal here (exit 1), because gc has no next helper to try. Wrong arguments exit 2.

### `git-credential bind`

```
portunus git-credential bind <host[/path-prefix]> <reference> [--username x-access-token]
```

Answers git for the https remotes under the pattern with the reference's value. The longest prefix wins, on `/` boundaries. The pattern is lowercased, and a port, trailing `/`, `/*` and `.git` are dropped. Plain http, other schemes and a pattern with `user@` in it are rejected. The reference must exist. This is for the owner only: it refuses to run when an agent marker is set (`CLAUDECODE`, `CODEX_THREAD_ID`, `MULTICA_AGENT_ID` and the others). It then prints the three setup lines (plain git / Gas Town, Gas City for every host, Gas City for this remote). Bindings are kept in `git-credentials.json` (0600) in the Portunus home.

### `git-credential unbind | list | status`

```
portunus git-credential unbind <host[/path-prefix]>
portunus git-credential list [--json]
portunus git-credential status [--json]
```

`list --json` prints `[{"match", "reference", "username"}]`. `status --json` prints `{"bindings", "bindings_file", "allowed_parents", "git_config", "gascity_command_layer", "gascity_rule"}`. None of them prints a value.

---

## Rotation

### `rotation run`

Run a real rotation for a single reference: create → verify → store cycle. Only works for providers with an `auto` capability adapter.

```
portunus rotation run <ref_name> [--retire-old] [--yes]
```

Before anything runs, it prints the blast radius to stderr ("rotating X touches N other references in M projects", see [`impact`](#impact)). When a real (`auto`) rotation reaches other references through `related`, it prints the full tree and asks `continue? [y/N]`. If stdin is not a terminal it exits 1 without rotating. Pass `--yes` to skip the prompt. A reference with no `related` links in either direction never prompts.

`--retire-old` retires the superseded credential after storing the new one. GCP keys are disabled, never deleted in the same call. Resend keys are deleted, because Resend has no disable (see [rotation.md](rotation.md#resend-api-keys)). Google Cloud API keys are deleted too, but Google can undelete them for 30 days (see [rotation.md](rotation.md#google-cloud-api-keys)).

**Example:**
```sh
portunus rotation run example-project-sa-key --retire-old
```

---

### `rotation roll`

Rotate a reference and push the new value to every consumer in its `rotation_targets` tag (Convex env, Vercel env + deploy hook, GCP Secret Manager). Then verify every copy, delete the old key, and roll everything back if a push or check fails. Resend only, for now. See [rotation.md](rotation.md#roll-everywhere-portunus-rotation-roll).

```
portunus rotation roll <ref_name> [--dry-run] [--keep-old] [--skip-target SPEC]... [--yes]
```

| Flag | Description |
|---|---|
| `--dry-run` | Print the plan (targets, deploy hooks, checks); change nothing |
| `--keep-old` | Don't delete the old key after a verified roll |
| `--skip-target SPEC` | Leave one `rotation_targets` entry out (repeatable) |
| `--yes` | Skip the confirm prompt; required when stdin is not a terminal |

Prints spec names and key ids only, never a value. It exits 1 if the roll was rolled back, or if
the new key is live everywhere but the old key couldn't be deleted.

---

### `rotate zernio`

Rotate a Zernio webhook signing secret or API key, and push the new value to every env-var target it is injected into (Vercel, Convex) in order: receivers first, Zernio last for a webhook secret; the old key retired last for an API key. See [zernio-rotation.md](zernio-rotation.md).

```
portunus rotate zernio [--webhook <id> | --webhook-secret | --api-key] [--ref <name>] [--env <e>]
                       [--target <spec> ...] [--push-only | --rollback] [--dry-run] [--retire-old]
                       [--no-redeploy] [--yes] [--json]
```

It always runs a read-only preflight first and prints the plan. Without `--yes` it asks before changing anything, and if stdin is not a terminal it exits 1. `--dry-run` stops after the plan. `--push-only` writes the local vault's current value to the targets and mints nothing. `--rollback` (webhook secret only) puts the stashed previous secret back everywhere. Targets come from the `zernio_targets` tag or `--target`: `convex:<deploy-key-ref>:<VAR>` or `vercel:<token-ref>:<project>[@<team>]:<VAR>[:<target>+...]`. A Vercel production target is redeployed and waited on. Any other Vercel target, or any Vercel target with `--no-redeploy`, needs you to confirm a manual redeploy.

**Example:**
```sh
portunus rotate zernio --webhook 6a73653a0ce2dee3dc80b152 --dry-run
```

---

### `reset`

Reset a web account's password through the account's own inbox (GitHub, via an AgentMail inbox). Portunus requests the reset email, reads the link with the inbox's API key, stores a new password, then submits it headless. See [inbox-reset.md](inbox-reset.md).

```
portunus reset <name> [--dry-run] [--yes] [--force] [--json]
```

The reference needs the `reset_email` and `reset_inbox_ref` tags. `reset_provider` defaults to the reference's provider. A read-only preflight always runs first and prints the plan. Without `--yes` it asks before changing anything, and if stdin is not a terminal it exits 1. `--force` starts even though an earlier reset of this reference did not finish. It exits 2 when the provider shows a captcha or another human check. Output carries metadata only, never the password or the reset link.

**Example:**
```sh
portunus reset inbox-io-github-password --dry-run
```

---

### `rotation audit`

Inventory what is stored vs. what can actually be rotated: group by provider, report `auto`/`manual`/`unknown` capability with reference names and any un-retired superseded key IDs.

```
portunus rotation audit [--json]
```

---

### `liveness check`

Probe stored credentials against their provider's own API with one cheap, read-only call. See [Liveness & Parity](liveness.md#registered-providers) for the registered providers. Exits `0` when all are live, `2` if any is dead, `1` if any check could not reach a verdict. Never prints a value or a response body.

```
portunus liveness check <name> [<name> ...] [--json]
portunus liveness check --all [--json]
```

---

### `liveness status`

Show the last recorded verdict per reference. `--failing` lists only non-live references, oldest failure first.

```
portunus liveness status [--failing] [--json]
```

---

### `parity check`

Compare a reference's value across the places it is supposed to live: its own resolved value,
its copy in GCP Secret Manager or the local vault, an env var on a Convex deployment. Values are
compared as per-call HMACs and never printed; the output says which targets agree. Targets come
from the reference's `parity_targets` tag, or from `--target` (repeatable, replaces the tag).
Exits `0` when every reference is in sync, `2` if any has drifted, `1` if a target could not be
read. See [Liveness & Parity](liveness.md#parity).

```
portunus parity check <name> [<name> ...] [--target SPEC ...] [--json]
portunus parity check --all [--json]
```

`SPEC` is `ref`, `gcp[:<project>]`, `local` or `convex:<deploy-key-ref>[:<VAR>]`.

---

### `rotation-bindings`

Configure per-provider rotation provenance.

```
portunus rotation-bindings set <provider> [--status real|stub|manual] [--account <hint>]
portunus rotation-bindings show [<provider>] [--json]
```

**Example:**
```sh
portunus rotation-bindings set vercel --status real --account my-team-slug
portunus rotation-bindings show
```

---

## OAuth

### `oauth store`

Store an OAuth credential bundle. The credential JSON comes from stdin or a file, never an inline flag.

```
portunus oauth store <provider> <account> --stdin | --value-file <path>
```

**Example:**
```sh
cat ~/.config/oauth-google.json | portunus oauth store google me@example.com --stdin
```

---

### `oauth list`

List every stored OAuth credential's metadata — never a credential field.

```
portunus oauth list [--json]
```

---

### `oauth remove`

Remove a stored OAuth credential.

```
portunus oauth remove <provider> <account>
```

---

## Session

Browser/login session storage. Session JSON contains live cookies/tokens and receives the same 0600-tempfile treatment as secret values.

### `session store`

```
portunus session store <site> <account> --ttl-seconds <N> --stdin | --value-file <path> [--rotation-interval-seconds <N>] [--org <o>] [--project <p>] [--env <e>] [--repo <r>]
```

### `session load`

Writes a 0600 temp file and prints only the path.

```
portunus session load <site> <account> [--allow-expired]
```

### `session inspect`

Show session metadata only — never the payload.

```
portunus session inspect <site> <account> [--json]
```

### `session list`

List every stored session's metadata.

```
portunus session list [--json]
```

### `session remove`

```
portunus session remove <site> <account>
```

---

## Browser field fill

Type a secret into a field of an open browser tab over the Chrome DevTools Protocol, without the
value passing through the caller. Output is only how many characters were typed into which origin.
Works with any Chrome/Chromium started with `--remote-debugging-port`, and with any embedded
browser that exposes a CDP endpoint. The endpoint must be on loopback.

### `browser allow` / `browser disallow` / `browser origins`

Set the exact origins (scheme, host, port; no wildcards) a reference may be typed into. With an
empty list nothing is typed. These are human controls: there is no MCP tool for them.

```
portunus browser allow <name> <origin>...
portunus browser disallow <name> [<origin>...] [--all]
portunus browser origins <name> [--json]
```

### `browser fill`

```
portunus browser fill <name>[#key] --field KEY=SELECTOR[@ORIGIN] [--field ...] [--tab <id|url/title substring>] [--cdp <url>] [--json]
```

- `KEY` picks a field of a JSON-object secret (a card: `number`, `exp_month`, `exp_year`, `cvc`,
  `name`, `postal`; aliases `postal_code`/`zip`, `cvv`; derived `expiry` (MM/YY), `exp_mm`,
  `exp_yy`, `exp_yyyy`). An empty `KEY` (`=#password`) types the key from `<name>#key`, or the
  whole value.
- `SELECTOR` is a CSS selector that must match exactly one element across the tab and all its
  frames, including cross-origin iframes such as Stripe's. `@ORIGIN` restricts it to one frame.
- The tab's top-level origin and the origin of every target frame must be on the allow-list. Both
  are checked before the value is fetched, and each frame's origin is checked again right before
  and after typing.
- A gated reference needs `portunus approve` first. Each field is recorded in the audit log as
  `browser_fill` with the frame and top-level origins.
- `--cdp` defaults to `$PORTUNUS_BROWSER_CDP`, then `http://127.0.0.1:9222`.

```
portunus browser allow free-reign-card-1 https://shop.example https://js.stripe.com
portunus browser fill free-reign-card-1 --tab shop.example \
  --field number='input[name=cardnumber]' --field expiry='input[name=exp-date]' --field cvc='input[name=cvc]'
```

---

## GCP

### `auth gcp`

Mint a GCP Workload Identity Federation access token and report identity/scope/expiry — never the token.
If the project's binding (or `--service-account`) names a service account, the federated token is
then exchanged for that service account's token. No gcloud login and no key file are involved.

```
portunus auth gcp [--project <p>] [--audience <audience>] [--service-account <sa-email>]
```

---

### `auth login`

Wrap `gcloud auth login <email>` — the one command to remember when setting up a new machine.

```
portunus auth login <email>
```

---

### `auth status`

Report for each configured GCP binding whether Portunus can get a credential for it right now.
Modes:

- `wif`: reports `ready`, or `no-oidc-token` / `oidc-expired` / `oidc-unreadable` for the
  harness OIDC token. Checked locally, with no network call.
- `account`: `ok`, `missing` (not in `gcloud auth list`), or `EXPIRED`. `EXPIRED` means the
  account is listed but a real token mint fails, e.g. a reauth policy. The status output prints
  the `gcloud auth login <account> --no-activate` fix.
- `ambient`: no account configured, so nothing is checked.

`--strict` exits 1 if any binding is unusable, so you can use it as a gate before a write. No
token is ever printed.

```
portunus auth status [--json] [--strict]
```

---

### `gcp add-version`

Add a new version of an existing Secret Manager secret through the project's binding (WIF →
service account, or `--account` with optional impersonation). The binding's credential is
checked first. The value is read from stdin or a file and passed to gcloud on stdin. It never
appears in argv, output, or the audit log.

```
portunus gcp add-version <project> <secret> (--stdin | --value-file <path>) [--keep-whitespace] [--skip-preflight]
```

---

### `discover`

Read-only: list what already exists in a live GCP Secret Manager project (names + labels, never values). With `--register`, writes not-yet-registered entries as `state=requested` placeholders.

```
portunus discover --provider gcp --project <gcp-project-id> [--register] [--json]
```

**Example:**
```sh
portunus discover --provider gcp --project my-gcp-project
portunus discover --provider gcp --project my-gcp-project --register
```

---

## UI / desktop

### `ui open`

Open the vault web dashboard in a browser. Fire-and-forget — safe for an agent's own tool call. Set `PORTUNUS_UI_URL` to override the default `http://127.0.0.1:7781`, or `PORTUNUS_UI_PORT` to change only the port (the UI's npm scripts read the same variable).

```
portunus ui open [--fulfill <ref_name>]
```

`--fulfill <ref_name>` deep-links straight into the pre-filled Fulfill form for a `state=requested` reference.

**Example:**
```sh
portunus ui open --fulfill stripe-live
```

---

## Maintenance

### `audit`

View the tamper-evident access log. Entries are hash-chained; use `verify` to confirm integrity.

```
portunus audit [N] [--secret <sm_name>] [--since <when>] [--until <when>]
               [--project <project>] [--changes] [--json]
```

`N` is the number of most-recent entries to show (default: 25, or every match inside a
`--since`/`--until` window). `<when>` is a date (`2026-10-15`; a bare date for `--until`
covers that whole day), a datetime (`2026-10-15T09:30`, UTC unless an offset is given), epoch
seconds, or an age (`36h`, `14d`, `2w`). `--project` keeps entries for references whose
project, repo or group root matches. `--changes` keeps only events that change a credential
(`rotate*`, `drop`, `retag`, OAuth/session store and remove, vault imports).

**Example:**
```sh
portunus audit 50 --secret demo-stripe-live
portunus audit --since 2026-10-10 --until 2026-10-16 --project shop.example.com --changes
```

#### `audit keygen`

```
portunus audit keygen [--rotate] [--json]
```

Creates any missing audit key in `<state home>/keys/` and prints the key ids: the HMAC key that signs entries and the Ed25519 key that signs exports. Never prints key material. Running it again without `--rotate` changes nothing. `--rotate` makes a new HMAC key active and keeps the old one so old entries still verify, and replaces the Ed25519 key, keeping its public key as `audit-sign-<id>.pub`. Audited as `audit_keygen`. See [audit.md](audit.md#audit-keys).

#### `audit export`

```
portunus audit export [--out <dir>] [--json]
```

Writes a signed bundle (log copy, manifest, Ed25519 signature, public key, `verify-offline.py`) to `<dir>`, default `<state home>/exports/audit-<UTC time>/`. `<dir>` must be new or empty. Refuses, with exit 1, a log that fails `verify`. Check the bundle anywhere with `python3 <dir>/verify-offline.py <dir> --key-id <id>`. See [audit.md](audit.md#exporting-a-signed-bundle).

---

### `diagnose`

Run the audit log backwards from a symptom: "this stopped working around time X, what
changed near then?" Lists every credential change in the window, grouped by reference and
ranked by proximity to `--project`: its own references first, then references linked to them
through `related` or sharing their group root, then everything else. No secret name needed.

```
portunus diagnose --since <when> [--until <when>] [--project <project>] [--check]
                  [--all-actions] [--json]
```

`--check` re-runs `liveness check` on the project and related candidates (all candidates
when no `--project` is given). The run is recorded in the audit log and the liveness status
file. For a candidate that comes back dead, it prints the `injected_as` targets where the
fixed value has to be re-injected. Exit `2` if any re-checked candidate is dead, otherwise `0`.
`--all-actions` includes reads and gates as well as changes.

**Example:**
```sh
portunus diagnose --since 2026-10-10 --project shop.example.com --check
```

---

### `verify`

Verify the audit hash chain and, when the audit key is present, each entry's HMAC signature.
Exits `2` if broken, naming the first bad line of `audit.log` (a corrupt line is reported,
never a crash). A second line reports the signatures: `OK (N signed)`, or `not checked` and why.

```
portunus verify [--chain-only]
```

`--chain-only` skips the signatures and checks the hash chain alone.

---

### `health`

Read-only deep self-check. Never resolves a secret value, never writes to `PORTUNUS_HOME`
or the audit log.

```
portunus health [--json]
```

`--json` prints `{"status": "ok"|"degraded"|"down", "checks": [{"name", "ok", "detail"}]}`.
Exit code: `0` ok, `1` degraded, `2` down.

| Check | Fails as | What it proves |
|---|---|---|
| `home` | down | `PORTUNUS_HOME` exists and is a directory |
| `permissions` | degraded | home is `0700` and state files are `0600` |
| `registry` | down | `registry.json` parses and every entry is a valid reference |
| `audit_chain` | degraded | the audit hash chain verifies (same as `portunus verify`) |
| `audit_clock` | degraded | `.clock` equals the last audit `seq`, which catches a truncated log tail the chain alone can't see |
| `bindings` | degraded | `vault-bindings.json` parses (only when present) |
| `routing` | degraded | no reference follows its binding to a remote store (gcp/aws/…) while its value is in the local vault. It reads key names only. Fix with `portunus doctor --fix-routing` |
| `sm-path-shape` | advisory | lists reference names with GCP-shaped `sm_path` metadata that route outside GCP. Skipped in mock mode. Warnings carry `"warning": true` in JSON and leave status and exit code unchanged. |
| `backend:<kind>` | degraded | each backend in use: local vault parses and its master key is present and valid; gcloud is on `PATH` and a `versions describe latest` metadata probe on one reference succeeds (WIF-bound references are skipped, since minting writes an audit entry); stub backends fail |

The Docker image runs it as its `HEALTHCHECK`; the UI serves it at `GET /api/health`; the MCP
server exposes it as `portunus_health`.

---

### `doctor`

Run the same read-only checks as `health` with `portunus doctor [--json]`.
`--fix-routing` finds references that route to a remote backend while their
value is in the local vault (#246) and pins or migrates them. It is a dry run unless you pass `--apply`.

```
portunus doctor --fix-routing [--apply] [--prefer local|remote] [--push] [--no-probe] [--json]
```

For each mismatch it probes the remote with a metadata-only `versions describe` (gcp):

| Remote | Action |
|---|---|
| not there | pin `backend=local` |
| has a value too | skip; choose with `--prefer local` (pin local) or `--prefer remote` (pin to the remote, local copy stays as fallback) |
| can't tell (auth/network, non-gcp, `--no-probe`) | skip unless `--prefer` is given |

`--push` (gcp only) copies each local value into GCP instead, creating the secret if needed. It
verifies the copy by reading it back, then removes the plain local copy. Each change writes a
`routing-fix` audit entry. With `--apply` it exits 1 if anything was skipped or failed.

```sh
portunus doctor --fix-routing            # see what would change
portunus doctor --fix-routing --apply    # pin the stranded ones local
```

---

### `status`

Show a reference's current state and approval gate.

```
portunus status <name>
```

---

### `crawl`

Bundle known context for references missing description/purpose/org — for an LLM or human to review and then call `metadata confirm` or `portunus_suggest_metadata` against.

```
portunus crawl [--org <o>] [--project <p>] [--json]
```

---

### `report`

Render current vault state as Markdown — a deploy-docs starting point.

```
portunus report [--org <o>] [--project <p>] [--out <path>]
```

---

### `metadata`

Confirm or reject agent-suggested metadata fields (the human-review counterpart to the `portunus_suggest_metadata` MCP tool).

```
portunus metadata confirm <name> <field>
portunus metadata reject <name> <field>
portunus metadata pending [--json]
```

Valid fields: `description`, `purpose`, `group`, `tags`.

---

### `views`

Named, human-curated reference collections for ad-hoc task clustering.

```
portunus views create <name> [--description <d>]
portunus views add <name> <ref_name>
portunus views remove <name> <ref_name>
portunus views delete <name>
portunus views show [<name>] [--json]
```

---

### `leak-scan`

Scan configured local paths for occurrences of managed secret values. Advisory only — never blocks resolve or injection.

```
portunus leak-scan [--json]
portunus leak-scan config add-path <glob>
portunus leak-scan config remove-path <glob>
portunus leak-scan config show [--json]
portunus leak-scan config add-repo <repo_path>
portunus leak-scan config remove-repo <repo_path>
portunus leak-scan config show-repos [--json]
```

Exits non-zero when new findings are found (useful in CI/cron).

**Example:**
```sh
portunus leak-scan config add-path "~/.claude/projects/**/*.jsonl"
portunus leak-scan
```

---

### `leak`

Query and manage per-reference leak-scan findings.

```
portunus leak status [<name>] [--detail] [--json]
portunus leak mark-rotated <name>
```

`mark-rotated` is a human assertion that the secret has been rotated at its provider and clears active findings.

---

### `update`

Self-update the CLI. Checks GitHub releases; never a silent unattended install.

```
portunus update check [--json]
portunus update run [--yes]
```

`--yes` skips the interactive confirmation (for scripts/cron).

## Reference consumers

Run `portunus consumers <ref>` to see the consumers of one reference and
`portunus uses <consumer> [--host <host>]` to find its references. The reverse
lookup matches a case-insensitive name or hyphen-delimited family, so
`uses heimdall` includes `heimdall-probe`. The host filter is exact.

Use `portunus consumers add <ref> <consumer> --kind <kind>` with optional
`--host`, `--via`, and `--note`. Add updates the entry for the same name and
host. Use `portunus consumers rm <ref> <consumer>` to remove all entries with
that name, or pass `--host`, `--kind`, or `--via` to narrow removal. All
consumer commands support `--json`. Consumer metadata contains names and
wiring locations. For `--via`, use an environment variable name
(`env:VAR`), file path (`file:path`), or `exec`.

On the Portunus instance that already holds the Pantheon `claude-code-oauth`
reference, record the two known consumers:

```bash
portunus consumers add claude-code-oauth multica-daemon --kind daemon
portunus consumers add claude-code-oauth heimdall-probe --kind service
portunus consumers claude-code-oauth
portunus uses heimdall
```

`portunus crawl --json` may return `suggested.consumers` from existing repo
and injection metadata. Pass a reviewed proposal to MCP
`portunus_suggest_metadata` as `consumers` to save it for review. Promote it
with `portunus metadata confirm <ref> consumers` or the reference detail's
suggestion control. Confirmation adds new entries and keeps existing entries.

### Copy selected local references between vault homes

Run these commands from the owner's terminal. They are CLI-only and refuse
agent runtimes. Both homes must be locally accessible; the owner chooses how
to make a source available on another machine. No transport is configured,
no plaintext bundle is written, and no master keys or approval factors are copied.

```sh
PORTUNUS_HOME=/srv/cardea/install-a portunus vault copy \
  --source dragon --source-home /mnt/owner-vault cardea-api cardea-voice
PORTUNUS_HOME=/srv/cardea/install-a portunus vault sync \
  --source dragon --source-home /mnt/owner-vault
```

`copy` requires exact reference names and copies only those values and their
reference metadata. Each copy gets `source=vault:dragon` and an independent,
locally encrypted storage slot. Source references must be enabled and route
to local storage; remote backend references and cached remote values are not
supported. Source approval requirements are preserved; configure the destination's
own approval factor separately when needed.

`sync` selects only destination references with the matching source tag and
pulls changed values by the same reference name. Supply the correct source home
for that label each time. Unchanged values are not rewritten. Local metadata,
gates and tags are retained. If the source newly requires approval, gate the
destination before syncing. Missing, inactive or unsupported selected references
fail validation before any values are written; sync never deletes references.

References tagged `source=here` are never overwritten, even by an explicit copy.
Use `portunus retag NAME --tags source=here` to keep a local override (include
any other tags you want to retain, since `retag --tags` replaces the tag map).
Copy refuses other existing names; use sync for previously copied references.
Sync also leaves references belonging to other source labels untouched.

Output is a JSON summary of names copied, updated, unchanged or skipped, with
no values. Updates use new storage slots so a local alias cannot be overwritten;
old encrypted slots are retained. Values are persisted before registry pointers,
so an interrupted write can leave an unused slot; rerunning is safe. This is
separate from `vault export`/`import`, which remain full-vault backup/restore.
