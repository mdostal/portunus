## Audit log and chain verification

Every access decision Portunus makes is recorded in a tamper-evident hash chain. The log is append-only; any deletion or modification breaks the chain in a way `portunus verify` detects.

---

## What is logged

Every event recorded to the audit log follows this shape:

| Field | Contents |
|-------|----------|
| `seq` | Monotonic sequence number (from a `.clock` file, never a wall clock). The ordering authority. |
| `ts` | Wall-clock time of the event, epoch seconds (UTC). Covered by the hash. Absent on entries written before timestamps were added; those still verify. |
| `actor` | The identity making the request (`DOSTAL_AGENT` env var for agents, `USER` for humans) |
| `task` | The task identifier (`DOSTAL_TASK` env var, if set) |
| `action` | What happened: `resolve`, `drop`, `approve`, `gate`, `grant`, `retag`, `session_store`, `session_load`, `passkey_verify`, etc. |
| `secret` | The **reference name or SM name** being acted on — never the secret value |
| `result` | Outcome string, e.g. `ok:env:MY_VAR`, `denied-dropped`, `would-allow:no-policy-configured` |
| `prev` | The hash of the immediately preceding entry (or `"genesis"` for the first entry) |
| `h` | SHA-256 of `prev` + the current entry's JSON body |

**The secret value, raw credentials, and caller environment variables are never written.** The `secret` field contains the reference or SM name only — the metadata that describes what was accessed, not what the value is.

---

## How the hash chain works

Each entry's hash `h` is computed over the previous entry's hash (`prev`) plus the current entry's JSON body:

```
h = SHA-256(prev_hash + json_body)
```

The `prev` field of each entry carries the previous `h`, forming a chain. The chain root uses the literal string `"genesis"` as the initial `prev`. Any edit to any entry — even changing a single character — produces a different `h` that no longer matches the next entry's `prev`, making the tampering detectable.

---

## Browsing the log

```bash
# Show the last 20 entries (default)
portunus audit

# Show only entries for a specific secret reference
portunus audit --secret my-sm-name

# Show more entries
portunus audit --n 100

# Output as JSON
portunus audit --json

# Everything in a time window, no secret name needed
portunus audit --since 2026-10-10 --until 2026-10-16

# Only credential changes for one project's references in the last two weeks
portunus audit --since 14d --project shop.example.com --changes
```

Each line shows: sequence number, time (UTC), actor, action, secret name, and result. Entries
written before timestamps existed have no `ts`. A windowed query can't place them in time, so
it skips them and prints a note with how many were skipped.

---

## Diagnosing "it stopped working around then"

When something breaks and you don't know which credential is behind it, start from the time
and the project, not the secret name:

```bash
portunus diagnose --since 2026-10-10 --project shop.example.com
```

`diagnose` lists every credential change (rotations, re-stores, removals, imports) in the
window, grouped by reference and ranked by proximity to the project. The project's own
references come first (matched on project, repo or group root). Next come references linked
to them through `related` or sharing their group root, then the rest of the vault. Within a
tier, more changes rank higher, then the most recent. Add `--check` to re-run liveness on the
nearest candidates. A candidate that comes back dead lists the `injected_as` targets the fixed
value must be re-injected into. See [`diagnose`](cli-reference.md#diagnose).

---

## Verifying the chain

```bash
portunus verify
```

Output is one of:

- `audit chain: INTACT (N entries)` — the hash chain is unbroken; exit code 0.
- `audit chain: BROKEN at line L: <reason> (N entries verified before it)` — line `L` of `audit.log` is unparseable, is missing chain fields, or its hash/`prev` does not match; exit code 2. A corrupt line is reported this way rather than crashing the command.

Every append is fsynced before it returns. A write that fails partway (a full disk) is cut back, so it leaves no half line. A half line left by a crash is kept, and the next entry starts on a new line, so `verify` reports the half line and the entries after it stay readable.

Run this after a vault restore or whenever you suspect tampering. The reported line is the first point at which the chain stops verifying — everything from there forward cannot be trusted.

### The sequence counter

`seq` comes from a counter file (`.clock`) in the state home. If `.clock` is missing, unparseable, or behind the log, the next `seq` is recovered from the highest `seq` already in `audit.log` and `.clock` is rewritten, so the sequence never restarts while the log has entries. Approval TTLs (measured in audit-clock ticks) use the same recovery, so deleting `.clock` does not change whether an approval is still valid.

---

## Resealing a broken chain

If an older installation's `audit.log` was broken (for example, by a pre-v0.16.2 concurrent append race or a restored backup with a non-monotonic `seq`), `portunus verify` and `portunus health` will continue reporting the break until the log is resealed.

```bash
portunus audit reseal --reason "archive pre-v0.16.2 broken chain"
```

What `portunus audit reseal` does:

1. **Archives the original log untouched** — moves `audit.log` to `audit.log.archived.<YYYYMMDDTHHMMSSZ>` (mode `0600`) in the state home. It never rewrites or truncates the original log in place, and never overwrites an existing archive.
2. **Starts a new chain anchored to the old tail** — creates a fresh `audit.log` whose first entry has `action: "reseal"` and `prev` set to the hash (`h`) of the last hashed entry in the archived log (or `"genesis"` if none existed). Its `result` records the archive filename, old tail hash, old entry count, and optional `--reason`.
3. **Keeps `seq` monotonic** — continues `seq` from `max(.clock, old_log_max_seq) + 1` and updates `.clock`, so existing approval TTLs remain valid and `portunus health` reports both `audit_chain` intact and `audit_clock` ok.

Pass `--json` for machine-readable output (`entry`, `archive`, `old_tail`, `old_entries`).

---

## What is NOT logged

The following are deliberately excluded from every audit entry:

- **Secret values** — the plaintext of any managed credential.
- **Raw credentials** — refresh tokens, access tokens, OAuth client secrets.
- **Caller environment variables** — shell env at the time of the resolve.
- **The WIF audience or access token** — only the identity and scope metadata of a minted token appear in auth events, never the token itself.

The audit log is safe to share with an administrator for compliance review without risk of exposing any managed secret.
