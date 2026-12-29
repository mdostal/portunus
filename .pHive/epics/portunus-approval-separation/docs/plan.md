# Plan: run the approval part of Portunus where agents can't change it

Ticket: PANT-4194, GitHub #364. Status: plan, waiting for the owner's OK and for review. No code yet.

## 1. The problem in one paragraph

Today every Portunus file lives in `~/.portunus`, owned by the person's own system user. Agents usually run as that same user. Such a program can edit `passkeys.json`, write an approval file, turn a gate off in `registry.json`, read `master.key` and decrypt the vault, or rewrite `audit.log` from the first line. No code, passkey or authenticator inside that directory changes this, because the agent does not need to ask Portunus: it edits the files. It can also edit Portunus's own code (a `pipx` or Homebrew install is owned by the same user), so even a check that Portunus runs can be swapped out. The only fix is to keep the parts that decide "yes" somewhere this user cannot write: another system user, or another machine.

## 2. Who we defend against, and who we don't

**The attacker** is any program running as the owner's user: an agent, a tool an agent started, or a prompt-injected script. Assume it can do everything that user can do: read and write every file the user owns, run any command, start a browser, edit the user's Python installs and shell profile, open ports, and watch the screen if the user granted that.

**Out of scope**, said plainly in the docs:

- Anyone with admin (root) rights. That includes the owner's user if it can `sudo` without a password, and on Linux any user in the `docker` group. `portunus separate` checks for both and refuses to say "protected" while they hold (see §8).
- Someone with the unlocked computer in front of them.
- The owner approving something they did not read. We make the screen that shows the request one the agent can't change (§6), but we can't make anyone read it.
- A value after it has been approved and handed out. Once an agent has it, it has it. That is what the approval was for.

## 3. The shape

```
 agents' user (owner's user)                 service user (_portunus / portunus)
 ------------------------------              -----------------------------------
 portunus CLI, MCP server, UI  --socket-->   portunusd
   ungated secrets (as today)                  passkeys, passkey settings
   ~/.portunus/separated.json                  Human Review / approver / roles settings
   (says where the socket is)                  approvals, requests, consent grants
                                               gated items: registry entries and values
 browser  --http://127.0.0.1:<port>-->         its own audit log
   (shows the approval page, asks for          the approval page
    Touch ID / Windows Hello / key)            its own copy of Portunus and Python
```

- **`portunusd`** is Portunus running as a separate system user: `_portunus` on macOS (hidden, UID below 500, no login shell), `portunus` on Linux (`useradd --system`). It owns `/Library/Application Support/Portunus` (macOS) or `/var/lib/portunus` (Linux), mode 0700. The agents' user can't list, read or write it.
- **Its own code.** The service never runs code the agents' user can change. `portunus separate` installs a root-owned copy of Portunus and of a Python runtime under `/usr/local/libexec/portunus` (macOS) or `/opt/portunus` (Linux). Not a venv pointing at Homebrew's Python: Homebrew's files belong to the user, so that would hand them the service. The service starts with `python -I` (no user site, no `PYTHONPATH`), a fixed `PATH`, and an empty environment apart from what the unit file sets.
- **Started by the system,** not by the user: a launchd daemon in `/Library/LaunchDaemons` on macOS, a systemd system unit on Linux (with `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, its state directory as the only writable path). The agents' user can't stop, signal, debug or replace it: those all need the same user or root.
- **Talks over one Unix socket** in a directory owned by the service (`/var/run/portunus/` on macOS, `/run/portunus/` on Linux through `RuntimeDirectory=`). The agents' user can connect but can't create, move or replace anything in that directory, so it can't put a fake socket there. The service reads the caller's user id from the kernel (`getpeereid` on macOS, `SO_PEERCRED` on Linux). **Connecting gives no authority.** The user id is recorded in the log, used for rate limits, and tells root (the admin through `sudo`) apart from everyone else. It never stands in for the owner: the owner and the agents are the same user, so nothing that comes from that user can count as the owner saying yes.

## 4. What moves, and what stays

Moves to the service:

| What | Files today |
|---|---|
| Passkeys and their settings | `passkeys.json`, `passkey-config.json` |
| Proof and authenticator state | `proofs.json`, `proof-config.json`, `proof-methods.enc.json`, `approval-factor.json`, `approval-factor.enc.json` |
| Approval settings | `human-review.json`, `human-review-offers.json`, `approver.json`, `roles.json`, `roles-enforce.json` |
| Open requests and answers | `approvals/`, the request and access-request directories, `command-grants/` |
| Gated items | their registry entries, their values, and a master key of its own for the service's vault |
| The log of everything above | the service's own `audit.log` |

Stays with the user, unchanged: ungated items and their values, bindings, rotation settings for ungated items, liveness, leak scan, views, profiles, dashboard settings.

**Gating an item moves it.** In the user's registry a gated item becomes a stub (`backend: portunusd`, the name and the metadata the agents may see). Its value exists only in the service. Turning a gate off, or rewriting the stub, gets an agent nothing: the value isn't on the user's side. This is the property the attack test checks, and it does not depend on a flag the agent can edit.

**Gated items stored elsewhere.** A gated item whose value lives in GCP, Bitwarden, Infisical or the OS keychain stays readable by anyone holding that backend's login, and the agents' user usually holds it. The service can't change that. `portunus separate` lists every such item and offers two choices per item: copy the value into the service's vault (and then rotate it, or remove the outside copy, so the old copy stops being a way in), or leave it and mark it `not protected` in `portunus reg` and the approval page. It never calls such an item protected. (Decision D1.)

## 5. The narrow interface

One request per connection: a length-prefixed JSON object, at most 64 KiB, with `"v": "portunusd/1"` and an `op`. Unknown fields are refused. The service reuses the validators that already check the same inputs on the command line. These are the only operations:

**Ask** (anyone who can connect):

- `request.create`: `request-approval`, `access request` and `consent request`, with the same fields and checks as today. Returns the request id and the approval page link.
- `passkey.challenge`: a challenge for an exact `payloadHash` and person, for Human Review and Votum.

**See** (anyone who can connect; metadata only, never a value):

- `request.list`, `request.get`, `review.list`, `review.get`: the request documents exactly as the page shows them.
- `passkey.list`: person, label, credential id, created, and `nonAsciiName`. Never a public key: nobody needs it.
- `settings.get`: the current settings, read-only.
- `audit.read`: entries from the service's log, and `audit.verify`.
- `status`: version, whether passkeys are enrolled, the log head hash.

**Use** (needs a live approval for this requester and this item):

- `use.resolve`: returns the value of one gated item once, to the requester the approval names, and uses up a single-use approval. `resolve`, `inject`, `exec` and `consent exec` on the user's side call this for gated stubs, so the agent's commands don't change.
- `use.consent_exec`: as `consent exec` today. The service checks the whole binding (executable hash, argv, directory, runtime, caller, references) before it returns the values.

**Answer** (each needs a passkey proof over the exact payload, with a fresh touch; nothing else counts):

- `answer`: approve or refuse a request. Same document hash as `review decide`.
- `settings.change`: Human Review, approver, roles, gates and terminal-only lists. The payload is the exact new settings.
- `passkey.add` and `passkey.remove`: only with a proof from an existing passkey of that person (or, for a new person, from an approver).
- `factor.enable` and `factor.disable`: the authenticator (§7).
- `gate.set`: gating an existing ungated item moves its value in. Anyone may ask; the move happens on the owner's approval. Turning a gate off needs a proof and moves the value back.
- `passkey.verify`: Votum's `votum.verify/1` check. It answers yes or no; it changes no state except using up the challenge.

**Admin** (only a caller whose kernel-reported user id is 0, so `sudo portunus admin ...`):

- `admin.first_code`: an enrolment code for the first passkey, only while none exists.
- `admin.reset_passkeys`: recovery when every passkey is lost. Removes them all, logs it, and allows one new first code.
- `admin.export` and `admin.undo`: used by `portunus separate --undo` (§9).

There is no operation that reads a raw file, writes a setting without a proof, writes to the log, or hands out a value without an approval. Every operation, refused ones included, goes in the service's log with the caller's user id.

**Fresh touch for every approval.** Each answer needs its own challenge, which lasts five minutes and works once. The service asks for `userVerification: "required"` and refuses an assertion without the UV flag, so the device must check the person each time. There is no "remember me" and no session.

## 6. Where the owner says yes

The owner's terminal is not a safe place to show a request in this setup: the `portunus` command they run is a file the agents' user can replace, so its output can lie. The places an agent can't change are the service, the browser's own passkey prompt, and the device.

So **the service serves the approval page itself**, on `http://127.0.0.1:<port>`, from its own copy of the code. `127.0.0.1` and `localhost` are secure contexts in every current browser, so WebAuthn works there and Touch ID, Windows Hello, a phone (hybrid) or a security key can answer. The page shows the request document, and the passkey signs that document's hash. The passkey's origin is fixed in the service's settings, so a page an agent starts on any other port or host gets `wrong_origin`.

- **The port is held by the system,** not by the daemon: launchd `Sockets` on macOS and a systemd `.socket` unit on Linux bind it at boot and keep it bound while the daemon restarts. An agent can't squat on it.
- **The browser is still the owner's,** and an agent could change its profile (an extension, for instance) to show one thing while the page asks for a touch on another. The docs say so. For the strongest setup, open the request on a second device: Human Review on another machine, or the phone. Remote Human Review keeps working as it does today and gets the same checks through `review.*` and `answer`.
- **`portunus approve <name> --request <id>`** at the terminal no longer grants anything by itself in this setup. It opens the page for that request (or prints the link) and waits for the answer. That is one command and one touch, against one command and one authenticator code today. (Decision D3.)

Human Review and Votum keep their contracts. The commands they call (`passkey challenge`, `passkey verify`, `review list|get|decide`) talk to the socket when the user side is separated, with the same input and output.

## 7. Passkeys and the authenticator

- **First passkey:** `sudo portunus separate` ends by printing an enrolment code and the page link. That code is the admin's yes, given while the admin password was typed. Before separation, nothing changes: the simple install keeps today's rules.
- **After that:** only an existing passkey adds or removes one. There is no terminal path and no authenticator path for this in the separated setup. An enrolment code minted by `admin.first_code` stops working the moment any passkey exists.
- **Recovery:** `sudo portunus admin reset-passkeys`. It needs the admin password, so a program running as the owner can't use it (unless the user can `sudo` without a password, which §8 checks).
- **The authenticator** (TOTP) is off by default. Setup does not offer it unless asked. Enabling it in the separated setup needs a passkey proof. Its codes can only approve requests, never add a passkey or change settings. The setup text says what it doesn't stop: if the authenticator app is unlocked on the same computer as the agents (a desktop app, or a password manager that fills codes), an agent may read the code. (Decision D4.)

## 8. Install: one command, the admin password once

`portunus separate` runs as the owner, shows a dry run, and then asks for the admin password once (`sudo`, or on macOS the system's password dialog). It:

1. **Checks** that separation would mean something: the user can't `sudo` without a password (`sudo -n true` fails), and on Linux isn't in the `docker` group. If either holds, it explains why that makes the agents' user equal to admin and stops unless `--anyway`, in which case the status says `separated, not protected`.
2. **Lists** what moves, what stays, and every gated item stored outside the local vault (§4).
3. **Creates** the system user, the directories, the root-owned code and runtime, and the unit files. Each step is recorded in a journal so a run that stops part way can be resumed or undone.
4. **Copies** the files in §4 to the service, starts it, and checks through the socket that every item arrived: same names, and the same value hash computed inside the service.
5. **Only then removes** the moved values and files from `~/.portunus`, and writes `~/.portunus/separated.json` with the socket path and the service's user id. The CLI checks that the socket belongs to that user id before it talks to it.
6. **Links the logs:** the last entry of the user's log records the separation and the service log's first hash; the service log's first entry records the user log's last hash. `portunus audit verify` follows both.
7. **Runs `sudo -k`** so the admin password isn't remembered for the agents' next `sudo`.
8. **Prints** the first enrolment code if no passkey exists yet.

The simple install stays as it is. `portunus init`, `portunus health` and the docs say in one line what it does and doesn't stop: "Agents running as you can change these files. Approvals here stop mistakes and prompt injection, not a program that wants in. Run `portunus separate` to close that."

## 9. Undo, and losing nothing

- Before removing anything in step 5, the service keeps a full copy of the old `~/.portunus` in its own directory (`backups/pre-separation-<time>.tar`). It holds the gated values, so it stays where agents can't read it.
- `sudo portunus separate --undo` asks the service for an export of its current state (`admin.export`), writes it back into `~/.portunus` in today's format, merges what changed since separation (new passkeys, new gated items, settings, and the service log appended to the user's log as a linked segment), checks every value hash, and only then stops the service and removes the user, the units and the code. The backup is kept until the owner deletes it.
- The migration test (§10) does separate → change things → undo and checks that every item, value, passkey, setting and log entry is there afterwards.

## 10. Tests

**The attack test** (`tests/test_separation_attack.py`). It starts a real `portunusd` as a separate test service user with a passkey (a software authenticator from `fido2`), a gated secret, settings and a log. Then, as the runner's own user, which plays the agents' user, it tries:

- *Add a passkey:* write or replace `passkeys.json` in the service directory, call `passkey.add` with no proof, a proof for another payload, a replayed proof, or a proof from the wrong person, and use an old admin code.
- *Change the settings:* write the settings files, call `settings.change` and `gate.set` (off) without a valid proof, and change the passkey origins.
- *Read a gated secret:* read the service's files, its backup and its master key; call `use.resolve` without an approval, with someone else's approval, and twice on a single-use one; `resolve`, `vault export`, and reading the old `~/.portunus` copies after separation.
- *Edit the log:* write, truncate or replace the service's `audit.log`, and check `audit.verify` still passes with every attempt recorded.
- *Fake an approval:* write approval files, call `answer` with a forged signature, a missing UV flag, the wrong origin, a valid assertion for a different request, a reused challenge, and a TOTP code while the authenticator is off.

Each attempt must fail, and the service's state must be byte-for-byte unchanged apart from new log entries (checked through the admin export). A **positive control** in the same test makes a real passkey approval and shows the value is then handed out once, so the negative results mean something.

It needs `sudo` to create the test user and start the service. It runs in CI on `ubuntu-latest` and `macos-latest`, where `sudo` works without a password, as a required job. On a machine without that it is skipped with a message that names the reason. It is never run on hive or dragon as part of this ticket.

**Also:** a migration round-trip test (with `sudo`, in the same job); protocol and peer-id tests that run anywhere without `sudo` (the service in-process on a temporary socket); and today's suite unchanged for the simple install.

## 11. Platforms

- **macOS:** `dscl` for the hidden user, launchd daemon with a `Sockets` entry, `getpeereid` through `ctypes`. Touch ID and passkeys in Safari, Chrome and Firefox on `127.0.0.1`.
- **Linux:** `useradd --system`, systemd service and socket units, `SO_PEERCRED`. Without systemd, `separate` stops and prints the manual steps.
- **Windows (described, not built in this ticket):** the same split is possible with a Windows service running as a virtual account (`NT SERVICE\Portunus`), its data under `%ProgramData%\Portunus` with an ACL for that account only, a named pipe that reads the caller with `GetNamedPipeClientProcessId` and a token check, and Windows Hello through the browser. Installing needs UAC once. One caveat goes in the docs: Microsoft does not treat UAC as a security boundary, so if the owner's account is an administrator and UAC is not set to always ask, an agent may elevate without a prompt. A standard user account for daily work is required for this to mean anything.

## 12. Steps, each its own pull request against `dev`

1. **This plan**, with the security review recorded on its pull request.
2. **Service core:** `portunusd`, the protocol, peer ids, rate limits, the service log, the in-process tests. Nothing installed and nothing changes for users.
3. **Passkeys, settings and answers in the service:** the passkey and answer operations, the approval page, CLI routing through `separated.json`, Human Review and Votum through the socket.
4. **Gated items in the service:** stubs, `use.*`, `gate.set` moving values, consent exec.
5. **`portunus separate`** for macOS and Linux: install, migrate, undo, the checks in §8, the attack and migration tests in CI.
6. **Docs:** the honest line in the simple install, the separated setup guide, the Windows section, the authenticator default.

Steps 2 to 4 can be tested without `sudo`; step 5 adds the test the ticket asks for. Installing it on dragon is not part of this ticket: it needs the owner's admin password.

## 13. Decisions for the owner

- **D1. Gated items stored outside the local vault.** Recommended: offer to copy them into the service and say plainly that the outside copy is still readable until rotated or removed. Alternative: refuse to gate them in the separated setup.
- **D2. Where the approval page lives.** Recommended: served by the service on `127.0.0.1`, with remote Human Review still possible. Alternative: only remote Human Review (stronger, needs another machine or a hosted page).
- **D3. Terminal approvals.** Recommended: in the separated setup the terminal only opens the page; the yes is always a touch. Alternative: also allow the authenticator code at the terminal (weaker, see D4).
- **D4. The authenticator in the separated setup.** Recommended: off by default, may approve requests only after a passkey enables it, never manages passkeys or settings. Alternative: not available there at all.
- **D5. Ungated secrets.** Recommended: they stay with the user as today; gating is what moves a value. Alternative: move everything behind the service (every read goes through the socket; more change, nothing more protected in practice, since ungated items are readable by agents by design).
