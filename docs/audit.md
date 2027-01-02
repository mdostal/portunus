## Audit log and chain verification

Every access decision Portunus makes is recorded in a tamper-evident hash chain. The log is append-only; `portunus verify` detects a changed entry, or one removed from the middle. It can't tell if the newest entries were cut off or the whole log was emptied.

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
| `kid` | Id of the HMAC key that signed the entry. Not part of the hashed body. Absent on entries written before signing existed |
| `sig` | HMAC-SHA256 of the same bytes `h` covers (`prev` + body), keyed with the key `kid` names. Absent on older entries |

**The secret value, raw credentials, and caller environment variables are never written.** The `secret` field contains the reference or SM name only — the metadata that describes what was accessed, not what the value is.

---

## How the hash chain works

Each entry's hash `h` is computed over the previous entry's hash (`prev`) plus the current entry's JSON body:

```
h = SHA-256(prev_hash + json_body)
```

The `prev` field of each entry carries the previous `h`, forming a chain. The chain root uses the literal string `"genesis"` as the initial `prev`. Any edit to any entry — even changing a single character — produces a different `h` that no longer matches the next entry's `prev`, making the tampering detectable.

### Signed entries

The hash chain alone only proves the log agrees with itself. Anyone who can write `audit.log` can change an entry and recompute every later `h`, and the chain still verifies.

So every new entry is also signed with a secret key (HMAC-SHA256). The key lives in the state home, in `keys/`, not in the log. Someone who rewrites the log without the key can fix the hashes but not the signatures, and `portunus verify` names the first entry they touched.

The key is created the first time Portunus writes an entry. `kid` and `sig` are kept outside the hashed body, so entries written before signing existed still verify: they are reported as unsigned from before signing began. Once the first signed entry is written, its `seq` is recorded, and an unsigned entry after it is reported as broken. Stripping the signatures off a signed log does not get past `verify`.

If signing fails (the key file can't be read, the disk is full), the entry is still written, unsigned, and `verify` reports it. The audit log never drops an event because of the key.

---

## Audit keys

Everything is in `<state home>/keys/` (mode `0700`):

| File | What it is |
|------|------------|
| `hmac-<kid>.key` | An HMAC key, 32 random bytes as hex, mode `0600`. Secret: whoever holds it can sign entries |
| `hmac.json` | Which HMAC key is active, and the `seq` of the first signed entry |
| `audit-sign.key` | Ed25519 private key that signs export bundles, mode `0600` |
| `audit-sign.pub` | Its public key |
| `audit-sign-<id>.pub` | Public keys retired by `--rotate`, kept so older bundles can still be checked |

A key id is the first 16 hex characters of the SHA-256 of the key (of the raw public key, for Ed25519). It tells keys apart without revealing them. Key material is never printed or written to the log; `portunus audit keygen` and the audit log show ids only.

```bash
portunus audit keygen            # create any missing key; prints the key ids
portunus audit keygen --rotate   # new HMAC key and new Ed25519 key
```

`--rotate` makes a new HMAC key active. The old one stays in `keys/` under its `kid`, so the entries it signed keep verifying. The Ed25519 private key is replaced and deleted; its public key is kept as `audit-sign-<id>.pub`. Both runs are written to the log (`audit_keygen`, with key ids only).

If a key leaks, rotate first. Deleting a retired HMAC key is allowed, but every entry it signed then fails `verify` with "unknown key id". Export a signed bundle (below) before you delete it, or reseal the log, so the history stays checkable.

`portunus vault export` includes `keys/` in its passphrase-locked archive, so a restored vault keeps verifying its signatures.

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

- `audit chain: INTACT (N entries)` — the hash chain is unbroken; exit code 0. A second line says what happened to the signatures:
  - `signatures: OK (N signed)`, with `, K unsigned from before signing began` when the log has older entries.
  - `signatures: not checked (no audit key in <dir>; N signed entries)` when `keys/` has no key. The chain was still checked.
  - `signatures: not checked (--chain-only)`.
- `audit chain: BROKEN at line L: <reason> (N entries verified before it)` — exit code 2. Line `L` of `audit.log` is unparseable, is missing chain fields, or its hash/`prev` does not match. With the key present it is also reported when the signature does not match (`HMAC signature mismatch (entry rewritten without the key)`), when the entry names a key that is not in `keys/` (`signed with unknown key id`), or when an entry after signing began has no signature. A corrupt line is reported this way rather than crashing the command.

`portunus verify --chain-only` checks only the hash chain. Use it to see whether a break is in the chain or only in the signatures.

`portunus health` checks the chain only.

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

## Exporting a signed bundle

To hand the log to someone who doesn't run Portunus (an auditor, another team), export it:

```bash
portunus audit export --out ./audit-bundle
```

Without `--out` the bundle goes to `<state home>/exports/audit-<UTC time>/`. The directory must not exist yet or be empty. The bundle holds:

| File | Contents |
|------|----------|
| `audit.ndjson` | A copy of `audit.log`, taken while holding the audit lock |
| `audit-manifest.json` | `entry_count`, `first_seq`, `last_seq`, `chain_hash` (the last entry's `h`), `content_hash` (SHA-256 of `audit.ndjson`), the HMAC key ids used, and the Ed25519 key id |
| `audit.sig` | Ed25519 signature over the manifest, base64 |
| `audit.pub` | The Ed25519 public key (PEM) |
| `verify-offline.py` | A verifier that needs only Python 3 |

The signature covers the manifest and the manifest carries the log's hash, so one signature covers the whole bundle. Export refuses a log that fails `verify` (the chain, or the signatures when the key is present) and leaves nothing behind. The export is then recorded in the log as `audit_export`. No secret key goes into the bundle.

### Checking a bundle offline

```bash
python3 audit-bundle/verify-offline.py audit-bundle --key-id <Ed25519 key id>
```

It checks that the public key is the one the manifest names (and the one you pinned), that the signature matches the manifest, that the log's SHA-256 matches, and that the hash chain is intact with the manifest's entry count and last hash. It prints `PASS` and exits 0, or prints `FAIL: <reason>` and exits 1.

Get the key id from the log's owner another way (`portunus audit keygen` prints it). Without `--key-id`, a bundle someone rewrote and re-signed with their own key still passes, because it is consistent with itself. The HMAC signatures are not checked offline: that key is secret and stays with the owner.

---

## What is NOT logged

The following are deliberately excluded from every audit entry:

- **Secret values** — the plaintext of any managed credential.
- **Raw credentials** — refresh tokens, access tokens, OAuth client secrets.
- **Caller environment variables** — shell env at the time of the resolve.
- **The WIF audience or access token** — only the identity and scope metadata of a minted token appear in auth events, never the token itself.

The audit log is safe to share with an administrator for compliance review without risk of exposing any managed secret.
