# Plan: run the approval part of Portunus where agents can't change it

Ticket: PANT-4194, GitHub #364. Status: plan, revised after the security review (§15) and its re-review (§16, verdict "approve with changes"; §16 overrides earlier sections where they disagree). Waiting for the owner's OK on the decisions in §14. No code yet.

## 1. The problem in one paragraph

Today every Portunus file lives in `~/.portunus`, owned by the person's own system user. Agents usually run as that same user. Such a program can edit `passkeys.json`, write an approval file, turn a gate off in `registry.json`, read `master.key` and decrypt the vault, or rewrite `audit.log` from the first line. No code, passkey or authenticator inside that directory changes this, because the agent doesn't need to ask Portunus: it edits the files. It can also edit Portunus's own code (a `pipx` or Homebrew install belongs to the same user), the owner's shell profile, and the browser profile. So the parts that decide "yes" have to live where this user can't write: another system user, or another machine. And the owner's "yes" has to come from something this user can't drive.

## 2. Who we defend against, and who we don't

**The attacker** is any program running as the owner's user: an agent, a tool an agent started, or a prompt-injected script. Assume it can do everything that user can: read and write every file the user owns, run any command, edit `~/.zshrc` (so it can wrap `sudo`, `curl` or `portunus` in the owner's own terminal), edit the user's Python installs, start or attach to the browser (`--remote-debugging-port`, extensions), read terminal scrollback, open ports, and use any password manager session the user has unlocked.

**Out of scope**, said plainly in the docs:

- Anyone with admin (root) rights. That includes the owner's user if it can become root without the password: a `NOPASSWD` sudo rule, or a group that is root in practice (`docker`, `lxd`, `libvirt`, `disk`, and on macOS nothing by default). The installer checks this from the root side (§9).
- Someone with the unlocked computer in front of them.
- The owner approving something they did not read.
- A value after it has been approved and handed out. Once an agent has it, it has it.

## 3. How strong each setup is

The docs and `portunus health` name exactly one of these:

| Setup | What it stops |
|---|---|
| **Simple install** (today) | Mistakes and prompt-injected requests. Not a program that wants in: it can edit the files. |
| **Separated, approve on this computer** | A program can no longer add a passkey, change settings, read a gated value, edit the log or write an approval. It can still take over this computer's browser and show one request while your touch signs another. |
| **Separated, approve on another device** | All of the above, and the yes comes from a screen an agent here can't drive. This is the only setup Portunus calls **protected**. |

The local browser can't be made safe against a program that runs as you: it can start the browser with a debugging port or add an extension and inject script into the real page, and the Touch ID prompt only says "localhost", never what is being signed. The review found this (SR-1), and no in-browser trick fixes it. So the plan names it rather than hide it.

## 4. The shape

```
 agents' user (owner's user)                service user (_portunus / portunus)
 ------------------------------             -----------------------------------
 portunus CLI, MCP server, UI  --socket-->  portunusd
   ungated secrets (as today)                 passkeys and passkey settings
   ~/.portunus/separated.json                 Human Review / roles / gate settings
                                              approvals, requests, consent grants
                                              gated items: registry entries and values
 browser (this computer) --localhost:P-->     its own audit log
 phone / second computer --https, LAN-->      the approval page
                                              root-owned copy of Portunus and Python
 root-only tool: /usr/local/libexec/portunus/bin/portunus-admin
```

- **`portunusd`** is Portunus running as a separate system user: `_portunus` on macOS (hidden, UID below 500, no login shell), `portunus` on Linux (`useradd --system`). It owns `/Library/Application Support/Portunus` (macOS) or `/var/lib/portunus` (Linux), mode 0700.
- **Its own code.** The service, and the root-only admin tool, run only code in a root-owned directory: `/usr/local/libexec/portunus` (macOS) or `/opt/portunus` (Linux), holding a copy of Portunus and a standalone Python runtime (not a venv pointing at Homebrew's Python, whose files belong to the user). Every directory on the way to it is root-owned and not writable by others; the service checks that at start and refuses to run otherwise. It starts with `python -I`, a fixed `PATH` of root-owned system directories only, and an empty environment apart from what the unit file sets.
- **Started by the system:** a launchd daemon in `/Library/LaunchDaemons` on macOS; a systemd system unit on Linux with `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict` and its state directory as the only writable path. The agents' user can't stop, signal, debug or replace it.
- **One Unix socket,** created by the system, not by the daemon: launchd `Sockets` with `SockPathName=/var/run/portunusd.sock` on macOS, a systemd `.socket` unit at `/run/portunus/portunusd.sock` on Linux. `/var/run` and `/run` belong to root and aren't writable by others, so nobody else can put a socket there. The service reads the caller's user id from the kernel (`getpeereid` on macOS, `SO_PEERCRED` on Linux). **Connecting gives no authority.** The user id goes in the log and tells root apart from everyone else. It never stands in for the owner, because the owner and the agents are the same user.

## 5. What moves, and what stays

Moves to the service:

| What | Files today |
|---|---|
| Passkeys and their settings | `passkeys.json` (not imported, see §8), `passkey-config.json` |
| Proof and authenticator state | `proofs.json`, `proof-config.json`, `proof-methods.enc.json`, `approval-factor.json`, `approval-factor.enc.json` |
| Approval settings | `human-review.json`, `human-review-offers.json`, `approver.json`, `roles.json`, `roles-enforce.json` |
| Open requests and answers | `approvals/`, the request directories, `command-grants/` |
| Gated items | their registry entries, their values, and a master key of the service's own |
| The log of all this | the service's own `audit.log` |

Stays with the user, unchanged: ungated items and their values, bindings, rotation settings for ungated items, liveness, leak scan, views, profiles, dashboard settings.

**Everything that comes from `~/.portunus` is untrusted.** An agent may already have edited it. The root-side migration reads it as hostile input (no following links, size limits, the existing validators), and imports:

- *gated values*, marked **exposed** until rotated, because an agent could have read them before (§9);
- *settings*, shown to the owner on the approval page to confirm before they take effect; until then the service uses safe defaults (Human Review off, no command approver, enforcement on);
- *the old log*, kept as unverified history. The service's guarantee starts at its own first entry.

It never imports passkeys or an authenticator secret: the owner enrols fresh (§8).

**Gating an item moves it.** In the user's registry a gated item becomes a stub (`backend: portunusd` and the name). Its value exists only in the service. Turning a gate off or rewriting the stub on the user's side gets an agent nothing. The page and the approval prompts show the item's details from the service's copy, never from the stub.

**Gated items stored elsewhere** (GCP, Bitwarden, Infisical, the OS keychain) stay readable by anyone holding that backend's login, which the agents' user usually does. `portunus separate` lists every such item and offers per item: copy the value into the service and then rotate it or delete the outside copy, or leave it marked **not protected** everywhere it appears (Decision D1).

## 6. The narrow interface

One request per connection: a length-prefixed JSON object, at most 64 KiB, with `"v": "portunusd/1"` and an `op`. Unknown fields are refused. The service reuses the validators that check the same inputs on the command line today. These are the only operations:

**Ask** (anyone who can connect):

- `request.create`: `request-approval`, `access request`, `consent request`, with today's fields and checks. Returns the request id, the page link, and a random **claim token** that only this connection ever sees.
- `passkey.challenge`: a challenge for an exact `payloadHash` and person, for Human Review and Votum.

**See** (anyone; metadata only, never a value):

- `request.list`, `request.get`, `review.list`, `review.get`: the request documents exactly as the page shows them.
- `passkey.list`: person, label, credential id, authenticator type, created, `nonAsciiName`.
- `settings.get`, `audit.read`, `audit.verify`, `status`.

**Use** (needs a live approval):

- `use.resolve`: returns one gated value once and uses up the approval. It needs the claim token from `request.create`. The requester name (`DOSTAL_AGENT` and friends) is a label anyone running as this user can set, so it is shown, not trusted. Single use is the default; `--ttl` windows and `task`/`persistent` consent grants stay possible but the page says "any program running as you can use this until it ends".
- `use.consent_exec`: as `consent exec` today, plus the claim token. The binding (executable hash, argv, directory) is computed by the caller, so the docs say what it means in this setup: "release these values to this OS user, for a command that claims to be this one", nothing more.

**Answer** (each needs a passkey proof over the exact payload, with a fresh touch; nothing else counts):

- `answer`: approve or refuse a request. Same document hash as `review decide`.
- `settings.change`: the exact new settings.
- `passkey.add`, `passkey.remove`: only with a proof from an existing passkey of that person (or, for a new person, from an approver).
- `factor.enable`, `factor.disable`: the authenticator (§8).
- `gate.set`: anyone may ask to gate an ungated item; the value moves on the owner's approval and starts **exposed**. Turning a gate off needs a proof.
- `value.set`: storing a new value for a gated item needs a proof, so an agent can't swap a webhook secret or a deploy key. Rotations that Portunus runs itself are this plus the rotation approval that exists today.
- `passkey.verify`: Votum's `votum.verify/1` check. Yes or no; changes nothing except using up the challenge.

**Admin:** none over the socket from anyone but root, and the only root caller is `portunus-admin` at its root-owned path (§9).

No operation reads a raw file, writes a setting without a proof, writes to the log, or hands out a value without an approval and its claim token. Every operation, refused ones included, goes in the service's log with the caller's user id.

**Command approvers** (`approver.json` naming `votum decide` or another command) are a confused deputy if the service runs them: a program found on a path the user can write would run as `_portunus`, and a user-owned Votum answering "grant" would decide for the owner. In the separated setup a command approver must be an absolute path where every directory is root-owned, or it is turned off. Its "grant" can refuse or escalate, but can never release a gated value on its own: that always needs a passkey answer (SR-5).

**Floods.** The owner and the agents share a user id, so per-user rate limits would lock the owner out. Instead: at most a few pending requests per item (duplicates are merged into one), a cap on all pending requests, `answer` and the page are never rate-limited, the page shows how many requests wait, and one button refuses them all (SR-12).

**Fresh touch for every approval.** Each answer needs its own challenge, which lasts five minutes and works once. The service requires the UV flag. There is no session and no "remember me".

## 7. Where the owner says yes

The owner's terminal can't be trusted to show a request in this setup: the `portunus` command and the shell are files the agents' user can change. The places an agent can't change are the service, the device's passkey prompt, and (for the protected setup) a second device.

**On another device (protected).** The service can serve the page over HTTPS on the local network or a tailnet, with a name and certificate the owner sets up once (`portunus-admin page --host mac.tailnet.ts.net`), and Human Review on another machine keeps working through `review.*` and `answer`. The owner opens the link on the phone and approves with the phone's passkey. Nothing on this computer renders what they read. (Decision D2.)

**On this computer (separated, browser-trusted).** The service serves the page at `http://localhost:<port>`. `localhost` is a secure context and a valid passkey domain (an IP address is not). The port is bound by the system for both `127.0.0.1` and `[::1]` (browsers try `::1` first for `localhost`), each as an exact address, so an agent can squat on neither (SR-2). The page checks the `Host` header against an allow-list, refuses to be framed (`frame-ancestors 'none'`), sends no CORS headers and changes nothing on a GET (SR-11).

**What the page shows comes from the service:** the item, the scope and the action from its own registry. Text the agent wrote (reason, links) is shown in a box marked "written by the agent", cleaned of bidi controls and look-alike characters. The page also shows a short code for the request so the owner can match it with what the agent's chat says.

**The terminal.** `portunus approve <name> --request <id>` no longer grants anything by itself in this setup. It prints the link and waits for the answer. The docs tell the owner to open the page from a bookmark rather than a link printed by an agent (SR-16). Approving is one command or one click, plus one touch, against one command and an authenticator code today (Decision D3).

**Human Review and Votum talk to the socket directly,** with their own code (a small client in each, or a shared one they install root-owned), not through the user-owned `portunus` command. An agent could replace that command and make `passkey verify` answer yes. Human Review computes the request hash from the document it shows, never from a hash it is handed (SR-6).

## 8. Passkeys and the authenticator

- **First passkey.** After installing, the owner opens the page and enrols. The enrolment stays **pending** until root confirms it: `sudo /usr/local/libexec/portunus/bin/portunus-admin confirm` shows the pending passkey's label, authenticator type, AAGUID and the time it was made, and asks yes or no. Only one enrolment can be pending; if a second one starts, both are thrown away and the page says so. Unconfirmed enrolments expire after ten minutes. A printed code that an agent could read from the scrollback would be a race the agent can win; a confirmation by root is not (SR-4).
- **After that,** only an existing passkey adds or removes one. There is no terminal path and no authenticator path for it.
- **Recovery:** `portunus-admin reset-passkeys` (root). Removes every passkey, logs it, and the next enrolment needs root's confirmation again.
- **What kind of passkey.** Enrolment asks the browser for attestation so it can tell a platform authenticator (Touch ID, Windows Hello) or a security key from a passkey in a password manager. A passkey in a manager that is unlocked while agents run can be used by them, user verification flag and all, and synced passkeys report a counter of 0, so copying can't be seen. Those are labelled **usable by programs running as you** at enrolment, on the list and on the page, and don't count towards **protected** (SR-8, Decision D6).
- **The authenticator (TOTP)** is off by default, and setup doesn't offer it unless asked. Enabling it in the separated setup needs a passkey proof. Its codes can approve requests only, never add a passkey or change settings. The setup text says what it doesn't stop: an authenticator app unlocked on the same computer can be read by an agent (Decision D4).

## 9. Install: one command, the admin password once

The installer has to run as root, so it must not be code the agents' user can change, and the admin password must not be typed into a shell the agent controls (it can wrap `sudo` in `~/.zshrc` and keep the password). The review found that the first draft got this wrong (SR-3).

- **macOS:** a signed, notarised `.pkg` from the release page, opened with the system Installer. The password goes into the system's own dialog. The package installs the root-owned code and the units, then runs `portunus-admin separate`.
- **Linux:** a package (`.deb`/`.rpm`) or a release tarball with a published signature, installed with the system's package manager. The docs say to type the password where the agent can't wrap the command: a graphical software installer, a separate text console (`Ctrl-Alt-F3`), or `ssh` from another machine.
- **`portunus separate`** on the user side only explains this and prints the release link. It never runs `sudo` itself.

`portunus-admin separate`, running as root from the root-owned copy:

1. **Checks** from the root side whether the user can become root without the password (`sudo -l -U <user>`, groups such as `docker`, `lxd`, `libvirt`, `disk`, polkit rules that allow active sessions). If so it explains why that makes the agents' user equal to admin and records the setup as `separated, not protected` (SR-13).
2. **Lists** what moves, what stays, and every gated item stored outside the local vault (§5). Asks for yes.
3. **Creates** the system user, directories and units. Every step goes in a journal, so a run that stops part way can be resumed or undone.
4. **Copies** what §5 lists, starts the service, and checks through the socket that every item arrived, comparing value hashes computed inside the service.
5. **Then removes** the moved values and files from `~/.portunus`, and re-encrypts the ungated items there under a new user-side `master.key`. Old copies of `vault.enc.json` (backups, snapshots, export files, temp files) then can't be opened with the key the user still has. They are still opened by the old key if a copy of that exists somewhere, so gated items stay **exposed** until rotated (SR-9).
6. **Lists what could still hold old copies:** local Time Machine snapshots (`tmutil listlocalsnapshots /`), Portunus export files it knows about, and outside backends.
7. **Writes** `~/.portunus/separated.json` with the socket path and the service's user id.
8. **Links the logs:** a last entry in the user's log and a first entry in the service's log, each naming the other's hash. The docs say the guarantee starts at the service's first entry (SR-15).

The simple install stays as it is. `portunus init`, `portunus health` and the docs say in one line what it stops: "Agents running as you can change these files. Approvals here stop mistakes and prompt injection, not a program that wants in. See `portunus separate`."

## 10. Undo, and losing nothing

- Before step 5, the service keeps a full copy of the old `~/.portunus` in its own directory (`backups/pre-separation-<time>.tar`). It holds gated values, so it stays where agents can't read it.
- `portunus-admin separate --undo` (root) writes the service's current state back into `~/.portunus` in today's format, merges what changed since separation (new gated items, new values, settings, the service log as a linked segment), checks every value hash, and only then stops the service and removes the user, units and code. Passkeys enrolled in the service are written back too. The backup is kept until the owner deletes it.
- The migration test (§11) does separate, change things, undo, and checks that every item, value, passkey, setting and log entry is there afterwards.

## 11. Tests

**The attack test** (`tests/test_separation_attack.py`). The test job creates two users: the service user, and an **unprivileged agent user with no sudo and no extra groups** (on CI the runner itself has passwordless sudo, so it can't play the agent: SR-14). The service gets a passkey from a software authenticator, a gated secret, settings and a log. Then the attack program runs as the agent user and tries:

- *Add a passkey:* write or replace files in the service directory; `passkey.add` with no proof, a proof for another payload, a replayed proof, a proof from the wrong person; start a second enrolment while one is pending; enrol after `reset-passkeys` without root's confirmation.
- *Change the settings:* write the settings files; `settings.change`, `gate.set` (off) and `value.set` without a valid proof; change the passkey origins; point a command approver at a file it owns.
- *Read a gated secret:* read the service's files, backup and master key; `use.resolve` without an approval, without the claim token, with another request's token, twice on a single-use approval; `resolve` and `vault export` on the user side; open old `vault.enc.json` copies with the user's new key.
- *Edit the log:* write, truncate or replace the service's `audit.log`; check `audit.verify` still passes and every attempt is in it.
- *Fake an approval:* write approval files; `answer` with a forged signature, no UV flag, the wrong origin, an assertion for another request, a reused challenge, a TOTP code while the authenticator is off.
- *Go around the service:* signal or `ptrace` the daemon; put a socket at the socket path; bind `127.0.0.1:P` and `[::1]:P`; send the page a request with another `Host`; put a fake `portunus` and `votum` first on `PATH` and check neither the service nor `portunus-admin` runs them.

Each attempt must fail, and the service's state must be byte-for-byte unchanged apart from new log entries, checked by hashing the service directory as root. A **positive control** in the same test makes a real passkey approval and shows the value is then handed out once, to the claim token's holder, so the failures mean something.

It runs in CI on `ubuntu-latest` and `macos-latest` as a required job. Without passwordless `sudo` it is skipped with a message naming the reason. It is not run on hive or dragon for this ticket.

**Also:** a migration round-trip test in the same job; protocol, claim token and peer-id tests that run anywhere without `sudo` (the service in-process on a temporary socket); and today's suite unchanged for the simple install.

The browser-takeover attack (SR-1) can't be tested away, because it isn't stopped on this computer. The test asserts instead that `status` reports `browser-trusted`, not `protected`, until a second-device page or remote Human Review is set up.

## 12. Platforms

- **macOS:** `dscl` for the hidden user; a launchd daemon whose `Sockets` hold the Unix socket and the two `localhost` ports, handed over with `launch_activate_socket` (through `ctypes`); `getpeereid` through `ctypes`. macOS has let anyone bind ports below 1024 since Mojave, so what keeps the ports is launchd holding them, not their number. Not verified yet: that Safari allows passkeys on `http://localhost`; Chrome and Firefox do. To check before step 3 ships.
- **Linux:** `useradd --system`; systemd service and socket units (`ListenStream=127.0.0.1:P`, `ListenStream=[::1]:P` with `BindIPv6Only=ipv6-only`, and the Unix socket); `SO_PEERCRED`. Without systemd, the installer stops and prints the manual steps.
- **Windows (described, not built in this ticket):** a Windows service running as a virtual account (`NT SERVICE\Portunus`), its data under `%ProgramData%\Portunus` with an ACL for that account only, and a named pipe created with `FILE_FLAG_FIRST_PIPE_INSTANCE` and a restrictive DACL (so nobody can squat on the name), which identifies the caller with `ImpersonateNamedPipeClient` and a token check (a client process id alone is racy). Windows Hello through the browser; the same browser caveat as §3. Installing needs UAC once, through a signed MSI. Microsoft does not treat UAC as a security boundary, so if the owner's account is an administrator and UAC is not set to always ask, an agent may elevate without a prompt. Daily work under a standard account is required for this to mean anything.

## 13. Steps, each its own pull request against `dev`

1. **This plan**, with the security review recorded on its pull request.
2. **Service core:** `portunusd`, the protocol, peer ids, claim tokens, flood limits, the service log, in-process tests. Nothing installed and nothing changes for users.
3. **Passkeys, settings and answers in the service:** the answer operations, the `localhost` page, pending enrolment with root confirmation, attestation labels, CLI routing through `separated.json`, the socket clients for Human Review and Votum.
4. **Gated items in the service:** stubs, `use.*`, `gate.set`, `value.set`, consent exec, command approver rules, the exposed marker.
5. **Install and undo for macOS and Linux:** the root-owned copy, `portunus-admin`, the `.pkg` and Linux package, migration, undo, the root-side checks, and the attack and migration tests in CI.
6. **The second-device page:** HTTPS page on the LAN or tailnet, `protected` status.
7. **Docs:** the honest line in the simple install, the separated setup guide, the three setups in §3, the Windows section, the authenticator default.

Steps 2 to 4 can be tested without `sudo`. Step 5 adds the test the ticket asks for. Installing on dragon is not part of this ticket: it needs the owner's admin password.

## 14. Decisions for the owner

- **D1. Gated items stored outside the local vault.** Recommended: offer to copy them into the service, and say plainly that the outside copy stays readable until rotated or deleted. Alternative: refuse to gate them in the separated setup.
- **D2. Where the yes happens.** Recommended: both. The `localhost` page for everyday use, labelled **browser-trusted**, and the second-device page (or remote Human Review) for **protected**. Alternative: second device only. That is stronger and means one more device for every approval.
- **D3. Terminal approvals.** Recommended: in the separated setup the terminal only prints the link; the yes is always a touch. Alternative: also accept the authenticator code there (weaker, see D4).
- **D4. The authenticator in the separated setup.** Recommended: off by default; once a passkey enables it, it can approve requests but never manage passkeys or settings. Alternative: not available there at all.
- **D5. Ungated secrets.** Recommended: they stay with the user as today; gating is what moves a value. Alternative: move everything behind the service. That is more change and protects nothing more, since ungated items are open to agents by design.
- **D6. Password-manager passkeys.** Recommended: allowed, but labelled **usable by programs running as you** and not counted towards **protected**. Alternative: refuse them in the separated setup (only platform authenticators and security keys).
- **D7. Distribution.** The installer needs a signed macOS package and a signed Linux package or tarball, which this repo doesn't publish yet. Recommended: add both to the release workflow in step 5. This needs an Apple Developer ID for signing and notarising: does the owner have one to use?

## 15. Security review

An independent review of the first draft (a separate reviewer with no part in writing it, working from the plan and the code) asked for a rework. It found 16 issues, five of them critical. This revision answers each:

| ID | Severity | Finding | Where this plan answers it |
|---|---|---|---|
| SR-1 | critical | An agent can drive the local browser and inject script into the real page, so the touch signs another request | §3, §7: named as a limit; only second-device approval counts as protected (D2) |
| SR-2 | critical | `localhost` resolves to `::1` first; an agent binding `[::1]:P` gets the real origin | §7, §12: the system binds both addresses exactly; tested in §11 |
| SR-3 | critical | The installer and `sudo portunus ...` run user-owned code as root; the shell can capture the password | §9: signed package, system password dialog, root-owned `portunus-admin`, user CLI never runs sudo |
| SR-4 | critical | A printed first-passkey code can be read and used first by an agent; same after a reset | §8: pending enrolment confirmed by root, one at a time |
| SR-5 | critical | A command approver moved into the service runs as the service user (confused deputy) | §6: absolute root-owned path or off; can never release a value alone |
| SR-6 | high | Votum and Human Review would reach the service through the user-owned CLI | §7: they use the socket directly; Human Review hashes what it shows |
| SR-7 | high | The requester name is a label any same-user program can set | §6: claim token for the asking connection; docs say what consent means here |
| SR-8 | high | Password-manager passkeys can set the UV flag without a person; synced ones hide copying | §8: attestation at enrolment, labels, D6 |
| SR-9 | high | Old vault copies stay readable with the user's `master.key` | §9 step 5-6: new user-side key, exposed marker, list of old copies |
| SR-10 | medium | No guarded way to change a gated value; a freshly gated value is known to the agent | §6 `value.set` with a proof; exposed marker |
| SR-11 | medium | Page integrity: agent-written text, DNS rebinding | §7: details from the service, agent text marked and cleaned, Host allow-list, no framing |
| SR-12 | medium | Per-user rate limits hit the owner too; floods wear the owner down | §6 Floods |
| SR-13 | medium | The "is this protected" check was incomplete and ran in user code | §9 step 1: root-side, more groups and rules |
| SR-14 | medium | On CI the runner has sudo, so it can't play the agent; several attacks were missing | §11: unprivileged agent user, added cases, root-side hashing |
| SR-15 | low | Log linking overclaimed | §5, §9 step 8: the guarantee starts at the service's first entry |
| SR-16 | low | A link printed by the user-side CLI can point elsewhere | §7: bookmark, short request code |

Found while revising, in the same spirit: everything in `~/.portunus` before separation may already have been changed by an agent, so passkeys and the authenticator are never imported, settings need confirming, and the old log is kept as unverified history (§5). The platform corrections from the review (no IP addresses as passkey domains, `/var/run` and the socket on macOS, Windows pipe identity, Safari not verified) are folded into §7 and §12.

A second review, of the code, is planned for each pull request in §13, and step 5 needs a human review before it merges.

## 16. Re-review of revision 2, and the changes it makes binding

Two independent re-reviews of revision 2 both said **approve with changes**: no finding is still fully open, and none blocks step 2 (the service core). Both re-reviews are posted on the PR. The rules below take priority over anything earlier in this plan that disagrees with them. Each step's PR has to show it follows the rules that apply to that step.

**Before step 3 (enrolment) and step 5 (install):**

- **R1. Root steps never run in the owner's own shell.** That shell is controlled by the agent: a `sudo` function in `~/.zshrc` captures the admin password and fakes "confirmed". Confirming the first passkey, `reset-passkeys`, `--undo` and the `separate` confirmation all happen on a trusted channel instead. The trusted channels are:
  - the device page (the second-device setup);
  - a separate admin login or console session;
  - ssh from another machine.

  §8 and §10 are read with that substitution. The installer's postinstall has no terminal, so its "yes" moves to the same channel. The root-side check also flags a cached sudo timestamp (`timestamp_timeout` > 0) as a weakening.
- **R2. The protected setup's first passkey is enrolled on the second device.** A passkey enrolled through the local browser can be swapped by injected JS or a virtual authenticator over the debugging protocol, so it is only ever browser-trusted. A local passkey can never add the device-page passkey. That requires a root confirmation on a trusted channel (R1). That confirmation, and the device page itself, show the credential's public-key fingerprint, and the owner checks that the two match. Label, AAGUID and time count as hints only. A passkey with "none" attestation (iCloud Keychain, Google Password Manager) is shown as **unverified**. Only a security key whose attestation checks against the FIDO metadata service shows as verified.
- **R3. Enrolment windows.** A pending enrolment can only start inside a short window that root opens through R1 (`portunus-admin enrol-window`). The window is tied to a one-time value that only the device page shows. This stops an agent from cancelling every enrolment by starting its own.
- **R4. Root never acts inside the user's directory as root.** Re-keying, `separated.json`, the backup and undo writes and deletes in `~/.portunus` are done by a child process running as the owner's uid, using `O_NOFOLLOW`/`openat`. Root reads the directory without following links. This blocks symlink and hardlink attacks. Re-keying takes `vault.enc.lock` and `registry.lock`, the same locks the user-side CLI takes. The backup is kept in a root-only directory under `/var/db/portunus` or `/var/lib/portunus`, never in the home directory.
- **R5. The device page (HTTPS).**
  - The service holds the TLS key, readable only by the service user, and renews it. A cert from a `tailscale cert` run as the owner's user doesn't count.
  - The page listens only on the tailnet or chosen interface, with its exact origin (including the port) on an allow-list.
  - It needs a publicly trusted cert or a private CA the owner's devices trust; self-signed breaks WebAuthn.
  - Reading requests or reviews on it needs a passkey assertion, because the names and reasons in them are private.
  - The config keeps one rp_id per page (local and device), each with its own passkey set.
- **R6. Release links.** The release URL and the signing Team ID are published out-of-band (README on GitHub, release notes). The owner checks the Team ID in the macOS installer. User-side `portunus separate` output is treated as a hint only.

**Folded into the step where each one lands:**

- **R7. Undo exposes everything again.** Undo puts gated values, passkeys and settings back where agents can read them. It says so before it runs, and it marks every gated value **exposed**.
- **R8. What "exposed" means.**
  - Every release of an exposed item carries a warning in the approval page and the log.
  - The setup's status can't show **protected** while any exposed item remains.
  - Only a `value.set` backed by a passkey proof clears the marker. Rotating on the user side doesn't, because the agent saw the new value.
  - Provider rotation for gated items runs inside the service, with credentials stored only there. It never reads gcloud ADC, a `bw` session or the user's environment.
- **R9. Claim tokens.** One token per request, even when requests are merged in the owner's view. An approval releases the value only to the tokens of the requests it names. Docs say what the token is: it stops one request's approval being used for another, and nothing more. A token saved between `request-approval` and `resolve` can be read by any program running as the user. Long-lived MCP clients keep it in memory.
- **R10. Before settings are confirmed** (bootstrap, before any trusted passkey exists), the service uses the stricter of the imported settings and the defaults. The list of gated items is shown for confirmation on the trusted channel.
- **R11. Approver clients.** A local Votum or Human Review client only counts if it is the shared root-owned client, or runs on another machine. A pipx install under the owner's user is treated like the user-side `portunus` CLI.
- **R12. Attack test.**
  - The attacker is the same user whose `~/.portunus` was separated.
  - When `CI` is set, the job fails instead of skipping.
  - The ptrace and Yama checks are listed as platform guarantees, not proof from Portunus.
  - macOS runner support has not been tested on a real runner yet. `sysadminctl`/`dscl`, `launchctl bootstrap system` and `sudo -u` should work there, and step 2's PR proves it on a real runner.
- **R13. Everyday steps.** Browser-trusted keeps today's step count. Protected adds the phone or security key for each approval. That is the price of protected, and D2 says so.

**Before the protocol is frozen in step 2, decide** whether claim tokens have to survive between processes (R9 assumes yes, with the stated limit) and how tokens map to merged requests (R9 decides: one per request).
