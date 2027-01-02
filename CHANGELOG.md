# Changelog

All notable changes to Portunus are documented in this file.

## [Unreleased]

## [0.36.0] - 2027-01-02

### Security

- **Codex can no longer approve its own access.** `approve`, `gate --off` and the other
  human-only commands now recognise the variables Codex sets for the commands it starts
  (`CODEX_THREAD_ID`, `CODEX_CI`), as they already did for Claude Code.
- **Turning a gate off needs the authenticator code** once one is enrolled, on the command line
  (`portunus gate NAME --off`, `--code`) and in the vault console. Before, the code protected
  `approve` but not the gate itself.

### Changed

- **The package is now `mdostal-portunus` on PyPI.** The command is still `portunus`. If you installed
  it from GitHub before, remove the old one first: `pipx uninstall pantheon-portunus`
  (or `uv tool uninstall pantheon-portunus`). Your vault in `~/.portunus` is not touched.
- **The installer no longer needs pip.** It uses `uv` or `pipx`, whichever you have, and otherwise
  prints the one command to install what's missing. Portunus needs Python 3.10 or later.

### Added

- **Git credential helper for Gas City, Gas Town and plain git (PANT-5002).**
  `portunus git-credential` answers git's credential requests from the vault, for the https
  remotes the owner has bound (`portunus git-credential bind github.com/acme <reference>`). Gas
  City uses it through a `credentials.toml` rule (`--helper 'portunus git-credential token ...'`)
  or `GC_GIT_CREDENTIAL_COMMAND='portunus git-credential get'`. Gas Town and plain git use it
  through git config. It answers only git, `gc` or `gt` (never an agent's own shell), never over
  http or to a terminal, and gated references still need approval. Tested on a new Gas City
  1.6.2 install: it fetched a private repository, and the token was in no file or log. See
  `docs/gascity.md`, including what it does not stop.
- **Paperclip plug-in (PANT-5001).** `integrations/paperclip/` gives Paperclip agents two tools:
  `search_keys` finds a key by what it is for and returns only its details, and `run_with_key`
  runs an allowed program with the key filled in and returns its output with the key removed. No
  tool returns a key. Tested on a new self-hosted Paperclip: an agent called an API with a Portunus
  key, and no copy of the key was found in the database, its backup, the run logs or transcripts.
  Not published yet. See `docs/paperclip.md`, including what it does not stop.
- **`resolve --redact --exec`** runs the command, removes the value and its base64, URL, hex and
  JSON forms from the output, and prints one JSON object. `--timeout` bounds the run.
- **A short README, a full guide and a demo you can repeat.** The README now covers the install,
  the first key, which vaults work, and what Portunus does not protect. Everything else moved to
  `docs/guide.md`. `examples/agent-demo/run.sh` shows Claude Code using a made-up key it can't see.
  Corrected on the README, docs and site: a running command's arguments can be seen with `ps`,
  Infisical works (read-only), `verify` cannot see a cut-off end, and security holes are reported privately, not as a public issue.
- **Signed audit entries and signed exports (PANT-4943).** Ported from dostal-swarm
  `dos-86-tamper-evident-audit-log`. Every new audit entry carries `kid` and `sig`, an
  HMAC-SHA256 keyed with a secret in `<state home>/keys/`, so a log rewritten without the key
  fails `portunus verify` even when its hashes were recomputed. Older unsigned entries still
  verify. `verify --chain-only` skips the signatures. `portunus audit keygen [--rotate]`
  creates or rotates the keys and keeps retired ones by id. `portunus audit export` writes an
  Ed25519-signed bundle with a verifier that needs only Python 3, and refuses a broken log.
  `vault export` now includes the audit keys. See `docs/audit.md`.
- **Vesta can show and change the page's port (PANT-4024).** `vesta-settings.yaml` describes
  `PORTUNUS_PORT` in Pantheon's `.env`. `PORTUNUS_UI_HOST` and `PORTUNUS_URL` are only shown,
  because they decide who can reach the vault. It names no secret and no file of Portunus's.
- **Authenticator setup that works on a computer (PANT-4157, GH #362).** `portunus approval
  enroll` says it is optional and what it adds, and lets you `skip`. It draws a QR code (black on
  white, so it scans in light and dark terminals) and the setup key in groups of four on the
  terminal's other screen, so neither stays in the scrollback. It never prints the key into a pipe
  or a file. Where a QR code can't be drawn it says why and offers a one-time page on
  `127.0.0.1`. `proof enroll --new-seed` shows a QR code the same way. Stopping halfway switches
  nothing on.
- **Approve Portunus requests in Human Review, with a passkey (PANT-4150, GH #360).** Off by
  default; only a person at their own terminal, or with a passkey, can turn it on or change it
  (`portunus review config`). A request that waits for the owner (`request-approval`, or an
  `access request` the approver escalated) is also offered to Human Review, and the agent is
  told it is waiting for the owner, with a link. Human Review pulls through `portunus review
  list|get|decide`; Portunus listens on no port. Portunus checks the passkey signature itself
  over the exact request (id, item, requester, scope, deadline): forged answers, answers to
  another request, replays, late answers and unknown passkeys are refused. Requests get time to
  answer from a phone (default 60 minutes); the 10-minute window starts at approval. Rotations
  and the most powerful items (system, sudo, master passwords, keychain, recovery codes) stay
  terminal-only by default. See `docs/human-review-approvals.md`.
- **Master pass in three parts for approvals by phone (PANT-3806, GH #351).** A new proof method
  `master-pass`: an image in words, a number and a phrase. It is set up only at the owner's
  terminal (hidden prompts, typed twice, weak or common parts refused, no example shown) and
  stored only as joint scrypt hashes in the encrypted vault, never per part. Spoken and written
  forms agree ("seven nine" is 79; case, punctuation and filler words don't matter), but a
  different word does. A wrong answer never says which part was wrong. `proof ask` with
  `--ask 2` asks for two parts per call and never the same pair twice in a row; `entry` must be
  `voice` or `private-field`. `config --pass-with-code` requires a rolling code as well. Three
  wrong answers end a challenge for every method, and `config --notify-command` alerts the owner
  on another channel. `proof off --method <m>` switches a method off and forgets it everywhere
  after a leak. It stays off until an independent security review (`--before-review` for
  testing). See `docs/approval-proofs.md`.
- **Approval proofs for chats and calls: one proof, several methods (PANT-3805, GH #350).**
  `portunus proof` checks a person's answer from a channel against one exact Human Review
  payload, by authenticator code (`totp`), hardware token code (`hardware-code`, counter or
  time) or a key-pair signature (Ed25519, ECDSA, RSA), alone or several together. `verify` is
  Human Review's `human-review.proof-verify/1` verifier. Its answer names the person, method,
  channel, request hash, choice, time and expiry. Proofs work once and expire. Codes come only on
  stdin and never reach output, errors, the audit log or state. Wrong answers count per person
  across methods and channels, with a growing wait that never touches the passkey. `methods`
  reports each method's strength. Methods are off until the owner turns them on, and setup
  needs the owner's terminal or passkey. See `docs/approval-proofs.md`.
- **Agents stop asking for passwords Portunus already holds (PANT-3856, GH #352).** Search
  matches common words: "system password", "admin password" and "root" find a sudo password.
  `drop` and `reg add` ask for a description and purpose at a terminal and suggest `host`/`user`
  tags for a machine login; `portunus reg missing` lists every entry without them, with the
  `retag` fix, and `portunus prompt` results carry the same hint. An approval request offers
  once, this session (12 hours) or a number of days (`approve --request ID --for session|7d`,
  or a length typed after the code in the T3 card or dialog) and shows the exact command.
  `request-approval --exec` (MCP `command`) limits any lasting approval to that exact command
  through a consent grant; `consent approve --for` picks the length too. Until an authenticator
  is enrolled, the first request explains how to add it once. The MCP instructions and every
  agent skill now say: search Portunus first, never ask for a stored password.
- **Approval prompts that explain themselves (GH #345).** Every prompt now asks a plain question about
  the real thing ("Use your Visa ending 4242?") and says what it is, whose, for what, why, what happens
  if you refuse, who asks and where to check. The desktop window, T3 Code card, terminal, request lists,
  MCP results (`view`) and dashboard show the same content. The caller's words are cleaned, quoted and
  kept apart from Portunus's own records. The program and folder that asked are shown as a hint, the
  T3 thread as something the requester says.
  Buttons say Approve and Refuse (kdialog cannot rename them), the authenticator entry is named, and a
  vault other than the default `~/.portunus` says TEST VAULT and names its folder. See `docs/approval-prompts.md`.
- `--if-refused` and `--link` on `request-approval` and `access request`; `--merchant` and `--amount` on
  `access request`. The MCP tools take the same fields.
- `portunus requests show <id>` and `portunus requests refuse <id>`, and a dashboard page at
  `?request=<id>` where the owner can check a request and answer it.
- **An `account` for each reference**: whose it is, such as an email or a business name. Set it with
  `--account` on `retag`, `reg add`, `drop` and `prompt`, or in the dashboard.

- **Passkeys: prove a person approved an exact payload (vdg-5).** `portunus passkey` enrols
  WebAuthn passkeys and checks their answers. `verify` is a verifier command for Votum:
  `votum.verify/1` JSON on stdin, a verdict on stdout, exit 0 only when verified. A challenge is
  tied to one payload hash and one person, lasts five minutes and is used up by any attempt.
  Enrolment needs a one-time code that only a person can mint (refused inside an agent; needs the
  authenticator code once one is enrolled). Only public keys are stored and every step is audited.
  A passkey is not enrolled if it cannot be audited, and `remove` also cancels that person's
  enrolment codes. Names must be NFC with no invisible characters or doubled spaces. Needs the new `passkey`
  extra (`fido2`). See `docs/passkeys.md`.
- **PyPI publishing workflow (PANT-3582).** `.github/workflows/publish-pypi.yml` builds the
  release tag's sdist and wheel as `mdostal-portunus`, checks the tag against pyproject's version,
  runs `twine check --strict`, installs the wheel and runs the CLI, then publishes through PyPI
  Trusted Publishing (OIDC, no stored token). Release tags publish only once the repo variable
  `PYPI_PUBLISH_ENABLED=true`; `workflow_dispatch` publishes an existing release version.
  `project.license` is now the SPDX string `MIT` with `license-files`, as setuptools 77+ expects.
- **Access requests for password-manager items (PANT-2977, GH #291).** `portunus access request`
  (and the MCP tool `portunus_access_request`) records requester, item, purpose and duration,
  never a value. A pluggable approver decides: Votum through a command contract (request JSON on
  stdin, verdict on stdout), or the owner when nothing is configured in `approver.json`. Grants
  cover one item for one requester and expire; denied, expired and unanswered requests fail
  closed, and so does an unreachable approver (escalated, nothing granted). Rotations, financial
  items and a requester's first request always go to the owner through a dialog,
  T3 card or `portunus access decide`. Rotation supports Bitwarden password history
  for rollback and refuses custom fields. No provider rotators ship yet, so
  `portunus access rotate` refuses before making changes. Listed by `portunus requests list --access` and `portunus_access_requests`; every step
  is audited.
- **`--also-update-chrome` on `rotation run` / `rotation roll` (PANT-2973).** This is the rotation
  sink deferred by operator decision Q4. After the rotation stores its new value, Portunus pushes it
  into a saved login in a Portunus-owned Chrome test profile (`--user-data-dir` is required) through
  the same path as `portunus browser update`: consent (`--yes` or an interactive confirm), a SHA-256
  read-back check and one `chrome.writeback` audit entry. Bad sink arguments stop the run before
  anything rotates. A Chrome failure afterwards is reported on stderr with the retry command, and it
  never fails or undoes the rotation.
- **Exact-command secret consent (PANT-1792).** `portunus consent` binds a human-approved grant
  to one exact invocation: caller, resolved executable identity (canonical path + SHA-256 of its
  bytes), exact ordered argv with `{{secret:NAME}}` placeholders intact, canonical working
  directory, runtime identity (host, uid, interpreter) and the exact secret references.
  `consent request` prints a value-free preview; `consent approve`/`deny` are human-only (agent
  markers refused, enrolled TOTP factor required); `consent exec` rebuilds the binding from the
  actual environment, requires an exact match, rechecks lifecycle/roles policy per reference,
  consumes the grant and substitutes values only into the exec'd child's argv. Scopes: `once`
  (atomic single-use — of concurrent attempts exactly one delivers), `task` (repeats until
  `consent end-task`), `persistent` (until revoked or permanently invalidated by an executable
  or runtime identity change). Wildcard arguments and opaque shell evaluation (`sh -c`) are
  refused. `list`/`show`/`revoke` round out the surface. A consent proof satisfies a gated
  reference's approval gate only through `consent exec`; the classic name-scoped approval token
  is neither consulted nor consumed there, and every pre-existing path is byte-identical without
  a proof. Previews, grant records and the audit chain never hold a resolved value (AST-level
  structural test included). CLI-only: no MCP tool or UI surface yet.

### Security

- **Once a passkey exists, adding or removing one needs it (PANT-4157, GH #362).** A bare
  terminal can mint a passkey enrolment code only while no passkey exists. After that,
  `passkey enroll-code`, `passkey remove` and `approval enroll` need the authenticator code or
  `--passkey` with a proof signed for exactly that step (`portunus passkey setup-hash`). Terminal
  codes still open when the first passkey registers stop working.

- **One answer per request (GH #345).** A code typed in an open window could approve a request that was
  refused or had expired meanwhile, and refusing after an approval said "denied" while the approval
  stayed live. Every answer now reads the request again under one lock. A late answer changes nothing
  and says so.
- **You approve what you saw.** An approval is refused when the item changed after it was shown, also
  in the dashboard.
- **Agents cannot rewrite gated references.** They could change the account, card facts, provider and
  other details that the owner is shown. `reg add`, `retag`, `reg rm`, `gate --off` and the MCP tools now
  refuse that inside an agent. Suggestions and new values still work.
- **The gate now belongs to the value, not only to the name.** An agent could read a gated value through
  a second name: a cached copy (`p1:visa-sm`), a local fallback, or another spelling of the same Bitwarden
  or GCP item. Portunus now works out where each value is read from, every time an agent reads it, and
  asks for the approval of every gated reference with the same value. If it cannot tell, it refuses.
  Names of cached copies count in every spelling, also when their project is no longer bound. The check
  and the read use the same Infisical mapping and Bitwarden item, so a change in between has no effect.
  Names like `<project>:<name>`, `session:` and `oauth:` are refused when an agent registers them.
- **Agents cannot export or replace a vault with gated items.** `vault export` and `vault import` gave an
  agent the gated values, or let it rewrite the gates. Backups that you run yourself are not affected.
  `vault access import`, `bindings set`, `infisical map`, `doctor --fix-routing`, `reg rm --purge-value`
  and `oauth remove` can no longer move or delete a gated value inside an agent, and `rotate zernio`
  needs its approval.
- **Agents cannot steer a rotation of a gated item.** An agent could change a tag such as `hub_url` or
  `zernio_targets` and rotate, and the value went to an address of its choice. Agents can no longer change
  the tags of a gated item, except `rotation_requested`, or the references that those tags name. Every
  rotation of a gated item by an agent now needs an approval of its own:
  `request-approval <name> --action rotate` (MCP: `action="rotate"`). The prompt shows where the value is
  sent, and the approval ends when that changes.
- **The store is part of what you approve.** An agent could switch a gated reference to another store after
  you saw the prompt. It now cannot, and an approval is refused when the store changed. Requests that
  were waiting during the upgrade must be made again.
- Prompts to change a password or key say that the current one will be replaced and stops working. More
  characters that look like quotes can no longer end a quoted text.
- **The link in a prompt goes only to this vault's dashboard.** It came from the caller's environment.
  Now the dashboard writes its address to a private `dashboard.json` and proves itself first.
- **At most 20 wrong codes a day from files that agents hand over.** Guessing there for a year now has
  about a 2.2% chance, down from about 10%. Your own codes have no daily limit.
- Names from agents can no longer send control characters to a terminal or add fields to an approval.
  Suggested commands are quoted. `GET /api/request`, `/api/approvals` and `/api/audit` refuse a
  non-loopback `Host`.

### Fixed

- `vault access import` stopped halfway at an old, long `account` and dropped the rest. Old accounts are now
  kept as they are, and a damaged bundle is refused before anything is written.
- A reference that is moved to another secret no longer keeps the old account. An old account that is
  not plain text no longer blocks other changes, and `"tags": null` loads as empty.
- **The approval factor fails closed, and guessing codes is slow (vdg-5).** A damaged or unreadable
  `approval-factor.json`, or a missing one while the encrypted secret is still there, used to read
  as "no factor enrolled", so approvals went ahead without a code. Every command that needs a code
  now refuses and says how the owner recovers. After three wrong authenticator codes the next try
  waits 30 seconds, then longer each time, up to 15 minutes. Codes in a file
  an agent hands over are counted apart from the codes the owner types, so wrong ones cannot make
  the owner wait. A good code clears its own count. Two processes can no longer both use one code. `portunus passkey` prints its JSON
  object on these errors too, and after wrong arguments.
- **Refused access codes are audited (vdg-5).** A refused code from an access card or dialog is
  logged as `refused:<reason>`, and the card's code file is always deleted once read.
- **A damaged `master.key` is named (vdg-5).** Commands used to crash with a `ValueError`, or blame
  the authenticator. They now say which file is damaged and how to recover.
- **A full disk or a crash no longer damages the audit log (PANT-3756).** A failed append is cut
  back to the log's previous size, so it leaves no half line. A half line already in the log (a
  crash mid-write) no longer swallows the next entry: that entry starts on its own line and stays
  readable, and `portunus verify` still reports the half line. Appends are fsynced before they
  return, so a command that reports success (such as a passkey verify) has its entry on disk.

## [0.35.0] - 2026-12-08

Closes the Chrome credential write-back epic (#182). Only the CDP test-profile driver exists;
the extension driver and the CSV import driver were not built (operator decisions, 2026-12-08).

### Added

- **Chrome write-back live proof harness (PANT-1427, #182 story 06).**
  `scripts/chrome_writeback_live_proof.py` seeds a dummy login into a throwaway profile, runs
  `browser update` end to end against a dummy origin, and writes an artifact that holds only
  SHA-256 digests and metadata; it refuses to write if a value appears anywhere in it.
  The macOS (Chrome 158) and Linux (Chrome for Testing 147) artifacts are under
  `.pHive/epics/portunus-chrome-credential-writeback/proof/`.

- **Chrome write-back: `portunus browser update` delivers, verifies and audits (PANT-1426, #182 story 05).**
  Without `--dry-run`, `portunus browser update <chrome-ref> --from <ref> --user-data-dir <test-profile>`
  asks for consent (an interactive confirm, or `--yes`; Chrome itself applies an update without
  asking), resolves `--from` once at the boundary, delivers it through the CDP test-profile
  driver, then re-reads the row through `ChromeBackend` and compares SHA-256 digests in-process.
  Only a match/no-match leaves; neither value is printed. Verify also requires exactly one
  matching row in `Login Data`. Every outcome appends exactly one `chrome.writeback` audit entry
  (`stored`, `dismissed`, `verify_failed` or `error`, plus the source ref name and the consent
  given), never a value. A `verify_failed` names the store checked and the retry command.
  `--also-update-chrome` on rotation runs is not built (operator decision Q4: standalone first).

- **Chrome write-back plan: `portunus browser update --dry-run` (PANT-1423, #182 story 02).**
  Prints the metadata-only plan for setting a Chrome saved login's password from a Portunus
  reference: profile, origin, username, which store holds the row (profile and/or Google
  account), whether Chrome is running, and the driver. It never resolves `--from` and never
  imports `chrome_crypto`. `ChromeBackend` and the planner now share one
  `chrome:<profile>:<origin>:<username>` parser, which keeps ported origins whole. Without
  `--dry-run` the command refuses; delivery lands in a later story.

- **Cross-instance inventory (PANT-1675).** `portunus inventory export` writes a
  metadata-only manifest per instance (host label, effective backend and source,
  consumers); `portunus inventory merge` combines manifests into a credential x
  instance table keyed by `sm_name` + provider, and warns when a credential held
  only locally is consumed on another host. The UI has a matching Inventory tab.

- **Reference backend provenance (PANT-1673).** CLI queries, MCP metadata tools,
  and the UI reference drawer show the effective backend and its source.
  `health` and `doctor` warn when GCP-shaped path metadata routes elsewhere,
  while keeping the health status unchanged.

- **Vault UI: gate and approval controls, a Requests tab, a working filter, project scoping (PANT-1401, GH #257).**
  Each row shows whether a reference is gated, approved or waiting for approval. The detail drawer
  turns the gate on or off and approves for a chosen time box (15m to 1d, or the next 1 or 3
  accesses), showing when the current approval ends. A new Requests tab lists requested secrets
  (with Fill), accesses waiting for approval (with Approve) and stored-but-not-enabled references
  (with Enable). The Console filter narrows the list as you type and lives in `?q=`; a deep link
  whose `q` is an exact reference name opens that reference. `?project=<name>` shows only that
  project's references. The fill form no longer closes on a stray click outside it, stays in the
  URL as `?fulfill=`, can enable the reference on save, and works at narrow widths. New CLI
  command `portunus approvals [--name] [--pending] [--json]`; new routes `/api/approvals`,
  `/api/approve`, `/api/gate`, `/api/state`.
  The controls follow the approval rules from GH #251: when an authenticator is enrolled the
  Approve button asks for its 6-digit code, an agent's pending `request-approval` shows with its
  summary and an "Approve this request" button (one use, by that requester), and a one-use or
  requester-bound approval is labelled as such.
- **`portunus keepalive`: keep GCP-backed references live (PANT-1553).** `keepalive run`
  promotes a `state=requested` reference to `enabled` when its GCP copy exists and is readable.
  Cached-mode projects sync the value down first; direct-mode projects read-check it. The same pass
  re-syncs stale cached copies. When a gcloud sign-in has expired, it raises one alert per account
  per outage (stderr, `PORTUNUS_ALERT_CMD`, desktop notification) naming the account and the fix,
  e.g. `gcloud auth login <account> --no-activate`, and clears it once reads succeed again.
  `--every N` repeats forever for a timer. `keepalive report` lists every requested or stale entry
  on this host, with open alerts. `--peer <other-host-report.json>` shows what each host has that
  the other lacks. Tag a reference `auto_promote=false` to keep it manual. Metadata only: no value
  is ever printed or written outside the local encrypted cache.

- **Autumn secret key liveness probe (PANT-1150, GH #143).** `portunus liveness check` now
  probes Autumn secret keys (`am_sk_live_` / `am_sk_test_`) with `POST /v1/plans.list`, which
  returns only the pricing catalog. Autumn uses 401 for every auth failure, so a key reads `dead`
  only on 401 `invalid_secret_key`, the response the incident key got. The error body is reduced
  to that code (its message echoes part of the key). Publishable keys and webhook secrets are not
  sent. Tag keys stored under `gcp` with `liveness_provider=autumn`. Autumn has no API to rotate
  an organization's secret key, so a dead key still has to be regenerated in the dashboard.

- **`portunus browser fill`: type a secret into a browser tab field (PANT-1400, GH #258).** Over
  the Chrome DevTools Protocol (stdlib client, loopback endpoints only) Portunus types a value into
  a field of an open tab and returns only "typed N characters" plus the origin. Fields of a JSON
  secret are addressed by key (`card-1#number`, `cvc`, `expiry`, ...), including inside
  cross-origin iframes such as Stripe's. Each reference has an exact-origin allow-list
  (`portunus browser allow/disallow/origins`, CLI only); the tab's origin and every frame's origin
  must be on it, checked before the value is fetched. The approval gate applies, and the audit log
  records the origin typed into. Also exposed as the `portunus_browser_fill` MCP tool.

- **Infisical backend: `backend=infisical` is now a real adapter (PANT-1403, GH #254).** It used
  to be a stub that always failed. It is read-only and logs in with a machine identity through
  universal auth. Credentials come from `INFISICAL_TOKEN`, from
  `INFISICAL_UNIVERSAL_AUTH_CLIENT_ID`/`_SECRET`, or from the local vault. Address a secret with
  `infisical:<project-id>:<env>:<path/NAME>`, or map a Portunus project with
  `portunus infisical map <project> --project-id ... --env ...` and use plain names through
  `bindings set <project> --backend infisical`. Missing credentials, a rejected login, a denied
  read or an unreachable server all fail closed. `portunus infisical status [--check]` and
  `portunus health` report mappings and where credentials come from.
- **`portunus reset <name>`: reset a web account's password through its inbox (PANT-1402, GH #256).**
  For accounts whose email is an inbox Portunus can read (AgentMail first), Portunus requests the
  provider's reset email, reads the link with the inbox's API key, and stores a new random
  password before submitting the reset form headless. GitHub is the first recipe. A captcha or
  other human check stops the flow before anything changes (exit 2). A refused password puts the
  previous value back. Each reset is recorded in the audit log, the `github-password` rotation
  binding, and the `password_reset_at`/`password_reset_by` tags. Also reachable from
  `rotation run`. See docs/inbox-reset.md.
- **OS keystore backend: `backend=keychain` (PANT-1403, GH #254).** Resolves a reference straight
  from the operating system's own store instead of a copy in the local vault: macOS Keychain
  (`security find-generic-password`), Linux Secret Service, which covers GNOME Keyring and KWallet
  (`secret-tool lookup`), and Windows Credential Manager (`CredReadW`). Every platform uses the same
  address, `keychain:<service>[:<account>]`. It is read-only. A locked or unreachable keystore fails
  closed with a clear error and never falls back to another backend. `portunus health` reports
  whether the platform's access tool is available.

### Fixed

- **Chrome profiles created by headless Chrome are discovered (PANT-1427).** Headless Chrome 158
  on macOS writes no `profile.info_cache` to `Local State`, so `discover_profiles` found nothing
  and `browser update` refused a fresh test profile. Discovery now falls back to `Default` /
  `Profile N` directories holding `Preferences` or `Login Data` when the cache is empty.
- **`ChromeBackend` reports a key-fetch failure as a `BackendError` (PANT-1427).** With the login
  Keychain locked, `ChromeCryptoError` escaped `access()`, so write-back verify crashed instead
  of reporting `verify_failed`.
- **`ChromeBackend` decrypts a Linux `v10` row with the public key even when a keyring is running
  (PANT-1427).** Linux Chromium writes `v10` only with the `peanuts` key (a keyring key gives
  `v11`), but `ChromeBackend` asked the desktop keyring first and failed on a `--password-store=basic`
  or keyring-less profile with "invalid PKCS7 padding", so write-back verify reported
  `verify_failed` on a Linux desktop session.
- **Chrome write-back no longer refuses its own next run on macOS (PANT-2976, #300).** Headless
  Chrome 158 on macOS leaves `SingletonLock` behind on every exit, so the next `portunus browser
  update` on the profile failed with `ProfileInUse`. Driver B now removes the lock after its Chrome
  exits, and only when the lock names this host and the exact PID it launched and reaped. Any
  other lock is left alone, and `ProfileInUse` now says whether it is held by a running Chrome,
  stale (a dead PID on this host) or from another host. `Login Data` is never touched.
- **Chrome write-back no longer connects to a dead DevTools port (PANT-1427, #300).** A Chrome that
  had just exited left `DevToolsActivePort` behind, and the next launch accepted it within its 1 s
  mtime tolerance, failing with `error:cdp`. The driver now accepts only a port file rewritten
  after its own launch (and still deletes nothing).
- **Re-dropping a gated reference kept no gate (PANT-1401, GH #257).** A rotation or request fulfil
  over a gated reference silently removed its approval gate. The gate now survives a re-drop; only
  `portunus gate <name> --off` removes it.
- **Gate errors name the reference (PANT-1401, GH #257).** "Not injectable" and "needs approval"
  errors printed only the vault key; they now read `<name> (<vault key>)`, and a dropped reference's
  hint is the exact `portunus state <name> enabled` command.
- **`retag` no longer reports a collision for a description-only change (GH #251).** It only
  checks collisions when the tag set changes, and names only the other references.
- **Re-running `portunus prompt` on a gated reference keeps its gate (GH #251).**
- **The T3 Code card and desktop dialogs show the reference's purpose and group (GH #251).**
  The card's reason leads with `Purpose: ...` and `Group: ...` when they are set.
- **`prompt --type totp` / `recovery-code` work through a T3 Code card, and `--kind card` refuses
  `--type` (GH #251 with PANT-1404).** The T3 handoff carries the secret type into its completing
  call, which checks and stores the key the same way a desktop dialog does. An invalid key stores
  nothing and leaves the card's file in place. A card and a secret type reject each other before
  anything is asked.
- **The UI defaults to port 7781, not 3000 (GH #251).** `ui open`, `prompt --surface ui` and the
  UI's npm scripts all read `PORTUNUS_UI_PORT` (default 7781).
- **The local vault no longer loses its master key when several processes start on a fresh home
  (PANT-1612).** Each process created its own `master.key` outside the vault lock, so values
  encrypted under an overwritten key failed with "cannot decrypt". The key is now created under
  the vault lock with a re-check and an atomic write.
- **`portunus inject` no longer slows down as the audit log grows (PANT-1612, GH #287).** Every
  audit append parsed the whole `audit.log` to find the last seq and hash. An inject appends three
  entries, so inject time grew with the log: 13-15 s per inject on the Pantheon test bed, where
  callers with a 5 s budget timed out. Appends now read the log backwards from its end and stop at the last
  hashed entry: 7.3 s -> 0.14 s per inject on a 500k-entry log. The chain format and `verify` are
  unchanged.
- **`reg rm` no longer purges a stored value other references still share (PANT-1407, GH #247).**
  `portunus reg rm <ref>` used to delete the stored value along with the registry entry. When
  another reference shared the same backend + sm_name, that reference silently lost its value.
  `reg rm` now removes the registry entry only. `--purge-value` also deletes the stored value, but
  is refused (nothing removed, non-zero exit) while any other reference resolves to the same
  backend + sm_name, and lists those references. `reg add` now warns on stderr when a new
  reference shares an sm_name with an existing one in the same backend.

- **A ref written by `prompt`/`drop` resolves from where it was written (PANT-1218, GH #242).**
  `prompt`, `drop` and `drop-bulk` (CLI and MCP) store into the local vault but used to leave the
  ref's `backend` empty, so resolve followed the project's VaultBinding. For a GCP-bound project
  (e.g. `ffe-cicd`) that meant a secret a human had just typed in failed to resolve in gcloud. These
  paths now record `backend: local` on the ref; an explicit `--backend` / `backend=` still wins.
  The recorded backend is in the `prompt`/`drop` responses, in `list`/`search --json`, and in the
  text `list` output, so you can see where a ref lives without resolving it. Refs created before
  this fix keep an empty backend; pin them with the new `portunus retag <name> --backend local`
  (`--backend default` clears a pin).
- **No bare NOT_FOUND for a value that is in the local vault (PANT-1408, GH #246).** Follow-up to
  #242 for refs that are still unpinned: an unpinned reference whose remote says NOT_FOUND falls back to its
  local value, with a warning and an audit entry; other errors name where the value really is.
  A write whose tags exactly match an existing reference is refused.

### Added

- **Payment cards: `portunus prompt --kind card` (GH #251).** Asks for number, expiry, CVC, name and
  billing postal code, in one `zenity` form or one field at a time (other dialogs, terminal
  windows, one T3 Code card per field). Checks Luhn and a non-past expiry before saving, stores one
  `card` reference, and shows only brand and last four (`visa ••••4242`) in `list`, `status`, the
  MCP tools and the UI. T3 completion takes `--value-file FIELD=PATH` / MCP `value_files`.
- **Approval windows (GH #251).** `portunus request-approval` / MCP `portunus_request_approval`
  lets an agent ask for one use of a gated reference, showing purpose, amount and merchant. The
  human approves with a TOTP code (`portunus approval enroll`) in a T3 Code card, a desktop dialog
  or `portunus approve <name> --request <id>`. The approval lets exactly one resolve through,
  bound to the requester, and the audit records requester, approver and channel. `portunus approve
  --once` gives a single-use approval without a request.
- **T3 Code: secret cards as a prompt surface, and a vault reader for T3 Code's secret
  provider.** `portunus prompt` / `portunus_prompt` have a new `t3` surface, which `auto` picks
  inside a T3 Code thread (`T3CODE_THREAD_ID` set; `PORTUNUS_PROMPT_SURFACE` overrides the
  pick). The first call stores nothing and returns a handoff naming T3 Code's `request_secret`
  card. The second call (`--value-file` / `value_file`) reads the 0600 file the card wrote,
  stores the value and deletes the file. The file must be an absolute path to a regular file
  owned by the user with no group/other bits and at most 64 KiB; on any failure nothing is
  stored and the file is left in place. New `portunus t3` commands let T3 Code read from the
  vault: `t3 enable`/`disable`, `t3 install-shim`/`uninstall-shim` (an `op` launcher for T3
  Code's 1Password provider slot, account `portunus`), `t3 status` and `t3 ref`. References are
  `op://portunus/<name>/value`. The launcher is the only path that writes a value to stdout, so
  it is off by default, refuses a terminal, refuses any parent that is not the T3 Code server,
  and goes through the same state, approval and role checks as `resolve`. Each read or refusal
  is audited as `t3_provider_read`. The parent check is not a security boundary; gate a
  reference (`portunus gate`) to require approval. The `portunus-prompt` skill covers the card
  flow. See `docs/t3-code.md`. The reader needs a T3 Code build
  with its Secrets preview feature on (`T3CODE_FEATURE_SECRETS=1`); release builds up to 0.1.9
  are built without it, and card-to-vault works on every build.

- **TOTP seeds held by Portunus (PANT-1404, GH #253).** A new `totp` secret type stores an
  `otpauth://totp` URI. `portunus otp <ref>` and the MCP tool `portunus_otp` return only the current
  code and its seconds left, never the seed or the URI. Every resolve sink refuses a totp reference.
  Seeds come in through `portunus prompt --type totp` (MCP `portunus_prompt(secret_type="totp")`)
  or `portunus drop --qr IMAGE` (via `zbarimg`), so they never pass through chat. `otp` is gated
  like any resolve (per use: `approve --ttl 1`, per session: `approve --ttl 2h`), and each code
  writes an `otp … issued` audit line. `recovery_code` references are gated by default and move to
  the new `used` state after the one resolve that hands them out. `leak-scan` searches for a totp
  reference's base32 seed. RFC 6238 SHA1/SHA256/SHA512 vectors are tested. `secret_type` is only
  written to `registry.json` when set; a registry that holds a totp or recovery-code reference
  can't be read by older Portunus versions.

- **Keyless Claude access through Anthropic Workload Identity Federation (PANT-1406, GH #248).**
  `portunus identity-token mint --audience A --out FILE [--watch]` mints a Google identity token
  into a 0600 file and keeps it fresh. The token can come from gcloud impersonation, the
  metadata server, or WIF plus `generateIdToken`. `portunus anthropic-federation` adds a profile
  for each Anthropic org (org, rule, service account, workspace, token file), with these
  subcommands:
  - `set`/`list`/`show`/`remove` manage profiles.
  - `env` prints the `ANTHROPIC_*` vars.
  - `refresh [--watch]` keeps the token file fresh.
  - `status` reports outranking credentials and an `apiKeyHelper` in Claude settings.
  - `verify` does one live exchange.
  - `exec NAME -- cmd` runs a lane federated, with a background refresher.

  `exec` and `env` remove `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` and the other
  credentials that outrank federation, so a federated run can't bill the wrong account. No
  token is ever printed. See docs/anthropic-wif.md for the Console setup.
- **`portunus doctor --fix-routing`**: finds stranded references and pins them local, pins them
  remote (`--prefer remote`) or pushes them into GCP (`--push`, verified). It is a dry run unless
  `--apply`. `portunus health` reports them as a degraded `routing` check, and `vault status` (run
  by the installer) shows it. `bindings set` refuses to reroute local-only references unless
  `--pin-local`, `--push` or `--force`.
- **Anthropic liveness check (`anthropic`, PANT-1132, GH #197).** An LLM API key (`sk-ant-api…`)
  is probed with `GET https://api.anthropic.com/v1/models?limit=1`, which bills no tokens; 401 is
  `dead`. A Claude Code OAuth setup-token (`claude-code-oauth*`, or an `sk-ant-oat` value) is never
  sent anywhere: the check reads its `expires_at` tag and reads `unknown` within 30 days of it and
  `dead` after it. Admin API keys and values without an `sk-ant-` prefix are not sent. Neither
  credential gets a rotation adapter; both stay `manual`. See docs/liveness.md (Anthropic).
- **Linear liveness probe (`linear`, PANT-1133, GH #196).** `portunus liveness check` now probes
  a stored Linear key with `POST https://api.linear.app/graphql` and `{ viewer { id } }`. A
  personal API key (`lin_api_`) is sent raw, an OAuth access token (`lin_oauth_`) as Bearer, and a
  value with neither prefix is not sent. 401 is `dead`; everything else is `unknown`. Rotation for
  personal API keys stays `manual` (Linear has no API to issue or revoke them); docs/rotation.md,
  the rotation matrix and docs/liveness.md (Linear) now say so and link each other.
- **PostHog liveness probe (`posthog`, PANT-1130, GH #199).** `portunus liveness check` now tells
  PostHog's two credentials apart by the stored value's prefix. A personal API key (`phx_`) is
  probed with `GET /api/users/@me/`. A project token (`phc_`) is probed with `POST /flags/?v=2`,
  because the private API rejects it with 401 and would report it as a false `dead`. An unprefixed
  value falls back to the reference name or a `liveness_kind` tag, and is otherwise not sent.
  `phs_` secret keys and `*-posthog-host` / `*-posthog-tracking` config are not probed. The host
  is the `posthog_host` tag, else US then EU Cloud. A key is `dead` only when every host answers
  401. The rotation matrix now has a PostHog section. The project token can be reset over the API
  (`PATCH /api/projects/{id}/reset_token/`, hard cutover). A personal API key can't manage keys,
  itself included, so it is rolled by hand. The personal-key route the old matrix row cited
  (`/api/users/@me/personal_api_keys/`) does not exist. See docs/liveness.md (PostHog).

- **Multica PAT liveness probe (`multica`, PANT-1128, GH #201).** `portunus liveness check`
  now probes a stored Multica personal access token with `GET <api>/api/me`, which returns only
  the owner's profile. 401 is `dead` and every other failure is `unknown`. The API base comes from
  the `multica_url` tag (self-hosted), else `https://api.multica.ai`. A value without the `mul_`
  prefix is not sent. The rotation docs now record that Multica publishes PAT management routes
  (`/api/tokens` create/list/revoke, `/api/tokens/current/renew`), so Multica moves from
  `unknown` to a `stub` capability with a manual re-issue runbook. The rotation adapter is a
  follow-up. See docs/liveness.md and docs/rotation.md, "Multica personal access tokens".

- **Bitwarden vault backend + discovery (PANT-1147, #164).** Portunus can now see into a Bitwarden
  personal/organization vault through the official `bw` CLI. `portunus bitwarden list [--search Q]`
  and the new `portunus_bitwarden_search` MCP tool enumerate items as metadata only (id, name,
  username, URIs, custom-field names); passwords, TOTP seeds and notes are stripped as soon as the
  JSON is parsed. `--register` / `register=True` writes login items as `state=requested`,
  `backend=bitwarden` references, so `portunus search` finds them, and they stay non-injectable
  until a human enables them. A new `bitwarden` backend resolves `bitwarden:<item-id>[:<field>]`
  (default `password`; also `username`, `totp`, `notes` or a custom field name). Portunus never
  holds the master password: the human unlocks the vault and exports `BW_SESSION`, which `bw`
  reads from the environment (never from argv). A locked vault fails closed with a remediation
  message. `portunus bitwarden status` and `portunus health` report the lock state. Bitwarden
  Secrets Manager (`bws`) is not covered yet. See docs/backends.md (Bitwarden vault).

- **Stripe liveness probe and key-type check (`stripe`, PANT-1134, #195).** `portunus liveness
  check` now probes a stored Stripe `sk_`/`rk_` key with `GET /v1/balance` and names the key's
  type from its prefix (for example `live restricted key`) without exposing anything after it.
  401 is `dead`. A restricted key without Balance read gets 403 and reads `live`, because Stripe
  accepted it. `pk_`, `whsec_` and `sk_org_` values are never sent. The provider matrix is
  corrected: the `POST /v1/restricted_keys` API that early research expected for restricted keys
  doesn't exist, so restricted keys rotate the same way as standard secret keys (the v2 IAM call
  or the Dashboard) and no separate restricted-key adapter was built.

- **Stripe API key rotation (`StripeRotationAdapter`, PANT-1409).** `portunus rotation run <ref>`
  now rolls a Stripe secret, restricted or publishable key without the Dashboard. It uses Stripe's
  v2 IAM API (`POST /v2/iam/api_keys/{id}/rotate`), which is a **public preview**. The adapter
  always rotates with a grace window (default 7 days) and generates a throwaway RSA keypair for
  each run, so Stripe returns the new secret encrypted to it. It decrypts the secret inside the
  resolver boundary and verifies it (metadata `active`, and a secret key must authenticate
  `GET /v1/balance`). Only then does it store the value through the boundary-only backend write.
  On success the reference's `stripe_key_id` is updated, `rotation_requested` is cleared, and a
  `locked` reference returns to `enabled`. `--retire-old` expires the old key right after the
  store. Any failure before the store leaves the stored value, the registry and the old Stripe
  key untouched, and the error carries only Stripe's error type, code and message. Needs the
  `stripe_key_id` tag; `stripe_admin_ref` authorizes publishable-key rotation. Whether Stripe
  lets a merchant's own key call the preview API is unconfirmed; a 401/403/404 says so. See
  docs/rotation.md, "Stripe API keys". Stripe was the last stub adapter.

- **MongoDB Atlas database-user rotation (PANT-1131).** A new `mongodb-atlas` rotation adapter rotates
  the user inside a stored Atlas connection URI through the Atlas Admin API v2, authenticating with a
  service account (Bearer) or a legacy API key (Digest). The default `new-user` mode is non-destructive.
  It creates a sibling user with the same roles and scopes, verifies it with a real connection, then
  stores the new URI and any companion username/password refs. `--retire-old` deletes the old user.
  If verification fails, the new user is removed and nothing is stored. `password` mode changes the
  password in place and requires `--retire-old`. Verification uses the new optional `mongodb` extra
  (`pymongo`). See docs/rotation.md (MongoDB Atlas connection URIs).

- **Upstash Redis REST token rotation (PANT-1129, #200).** Research settled the open question: the
  Developer API's `POST /v2/redis/reset-password/{id}` regenerates the database password **and**
  both REST tokens (standard and read-only), so they are one credential. New
  `UpstashRotationAdapter` (provider `upstash`) first checks that the stored token is the database's
  current `rest_token`, refusing before any reset if it isn't, or if credential protection or a
  read-only API key hides it. It then resets, stores the new token (and, via
  `upstash_read_only_token_ref`, the read-only one) and verifies it with a REST `PING`. A reset
  revokes the old tokens at once and restarts the database, so `--retire-old` is required. Upstash
  REST tokens move from `unknown` to `auto` in the provider matrix. The Developer API key itself
  stays `unknown`.

- **Non-interactive GCP auth and reauth recovery (PANT-1410).** A new `credential_file` field on
  vault bindings (`portunus bindings set <project> --credential-file <path>`) points gcloud at a
  service account key or `external_account` config JSON through
  `CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE`, scoped to that project. A reauth policy can't expire
  it. Backend calls, `discover`, `auth status` (new `credential-file` mode) and `health` all use
  it. When gcloud fails with a reauth-required error, Portunus raises `GcpReauthRequired`, and
  its message (shown in `portunus health` under `backend:gcp`) lists self-service,
  non-interactive fixes. A healthy `backend:gcp` probe that runs on a human user credential adds
  a note that the credential can expire.

- **Account profiles, with one-command swaps (`portunus profile`).** Keep several logins for the
  same service and switch which is active. A `gcloud` profile is a logged-in account email;
  `portunus profile use gcloud <name>` runs `gcloud config set account` after checking the
  account is logged in. A `posthog` profile names a vault reference holding a PostHog personal
  API key. `portunus mcp-headers posthog` is a Claude Code MCP `headersHelper`: it prints
  `{"Authorization": "Bearer ..."}` for the active profile, so the PostHog MCP server signs in
  as whichever account is active after a reconnect. It is a new boundary sink: it writes only
  when stdout is not a terminal and `CLAUDE_CODE_MCP_SERVER_NAME` is set. It is audited by
  profile name, and its errors never contain the value. `profiles.json` (0600) holds names,
  emails and reference names only.

- **Write credential on every state-changing UI route (first-cut-trust t1c).** Every non-GET
  `/api/*` request now needs `X-Portunus-Write-Token`. The server checks it against the file
  named by `PORTUNUS_WRITE_TOKEN_FILE`, re-read on every write, with a constant-time compare.
  A missing or wrong token gets 401 and never reaches the CLI. Before this, any process that
  could reach the port could retag, drop or inject: for example, a container reaching the
  host's loopback port through podman. With no token file, every write is refused (503).
  `PORTUNUS_ALLOW_UNAUTHENTICATED_WRITES=1` keeps the old open behaviour for a single-user
  machine, with a startup banner. The deep `/api/health` reports a `ui-write-auth` check. The
  browser UI sends the token for you: it reads it from a `#write-token=` fragment, or asks once
  per tab. The desktop app mints a fresh token on each launch. The CLI and MCP server are
  unchanged, since they never write through HTTP. docs/http-routes.md classifies every route;
  none returns a secret value.

- **Container image on GHCR + official MCP Registry listing.** A new `publish-mcp.yml` workflow
  runs on every `vX.Y.Z` release tag (or by hand for an existing tag). It builds the repo's
  `Dockerfile` for linux/amd64 and linux/arm64, pushes `ghcr.io/mdostal/portunus:<version>` and
  `:latest`, smoke-tests an MCP `initialize` over stdio, then publishes `server.json` to the MCP
  Registry as `io.github.mdostal/portunus` through GitHub OIDC (no stored token). The
  `Dockerfile` carries the `io.modelcontextprotocol.server.name` ownership label.

- **Clerk secret-key liveness (PANT-1148, #145).** New `clerk` liveness adapter. It sends the
  instance secret key to `GET https://api.clerk.com/v1/jwks`, which returns only public signing
  keys. A 401 (`clerk_key_invalid`) reads `dead` and anything else that isn't 2xx reads `unknown`.
  Publishable keys and webhook secrets aren't probed, and a `pk_`/`whsec_` value filed under a
  secret-key name is never sent. docs/liveness.md#clerk covers parity, and why auto-rotation
  isn't built: instance-key rotation is only in Clerk's private-beta Platform API.

- **Roll a credential everywhere: `portunus rotation roll` (#230).** Rotates a Resend key, then
  pushes the new value to every target in the reference's `rotation_targets` tag:
  `convex:<deploy-key-ref>[:<VAR>]` (Deployment Platform API),
  `vercel:<token-ref>:<project>[:<VAR>]` (env upsert, plus the `vercel_deploy_hook_ref`
  redeploy), and `gcp:<project>[:<secret>]` (a new Secret Manager version). It reads back every
  readable target and runs any `rotation_verify` check (`convex-fn:<deploy-key-ref>:<fn>`). Only
  then does it delete the old key. A failed push or check rolls everything back: the targets,
  the vault, the key-id tag and the new key. Has `--dry-run`, `--keep-old` and `--skip-target`.
  See `docs/rotation.md`.

- **Zernio rotation + roll-everywhere (PANT-1146, #174).** `portunus rotate zernio` rotates a Zernio
  webhook signing secret or API key and pushes the new value to every env-var target in one
  ordered flow, with `--dry-run`, `--push-only`, `--rollback` and `--retire-old`. Webhook secret:
  Portunus generates it, stashes the old one as `<sm_name>.previous`, writes the receivers first
  (redeploying Vercel production and waiting for READY), then switches Zernio
  (`PUT /v1/webhooks/settings`). A test delivery must then be accepted, and any delivery the
  receivers rejected mid-switch is redelivered. A rejection counts even on a 2xx: flayr answers
  a bad signature with 200 `invalid_signature`. API key: create (copying the old key's
  scope/profiles/permission), verify, store, push, then opt-in delete of the old key. New
  `envtargets.py` writes Vercel project env vars (update in place or upsert, plus production
  redeploy) and Convex deployment env vars (Deployment API `update_environment_variables`).
  Targets come from the `zernio_targets` tag or `--target`. The `zernio` provider is registered
  for `portunus rotation run`, and the `zernio` liveness probe (`GET /v1/profiles`, 401 = dead)
  joins the scheduled sweep for API keys. Runbook: docs/zernio-rotation.md. The provider matrix
  had Zernio as "no rotation API found": the OpenAPI spec has `/v1/api-keys`, so it is now `auto`.
- **Convex deploy-key liveness and a cross-system parity check (PANT-1151, #142).** A new
  `convex` liveness probe sends a stored deploy key to `GET <deployment>/api/check_admin_key`,
  which reads nothing from the deployment. A bad or deleted key gets 403 (`BadDeployKey`) and a
  malformed one gets 401, both `dead`. The deployment comes from the key itself
  (`prod:<name>|...`), or from the `convex_url` tag for preview/project keys. New
  `portunus parity check` (and the `portunus_parity_check` MCP tool) compares one reference
  across targets listed in its `parity_targets` tag or `--target`: `ref`, `gcp[:<project>]`,
  `local`, and `convex:<deploy-key-ref>[:<VAR>]`, which reads the env var through the Deployment
  Platform API with no `npx convex`. Values are digested inside the resolver boundary; the output
  is target names grouped by agreement. Exits `2` on drift, so it can replace the per-repo
  `check-env-parity.sh` in a scheduler. See `docs/liveness.md`.
- **APNs auth-key liveness and mobile credential runbook (PANT-1127, #202).** A new `apns`
  liveness probe signs an ES256 provider JWT with the stored `.p8` and sends it to APNs over
  HTTP/2. The push targets a device token that can't exist, as a silent `background` push with
  `apns-expiration: 0`, so nothing is delivered. `403 InvalidProviderToken` reads `dead`, and a
  device-token refusal (`400 BadDeviceToken`) reads `live`. Environment or topic mismatches,
  429 and 5xx read `unknown`. It needs the `apns_team_id` tag and a key ID (the `apns_key_id`
  tag, or the name suffix as in `apns-authkey-B9FVCQ4GB4`). It also needs the new optional
  `pantheon-portunus[apns]` extra (`h2`). The new `docs/mobile-credentials-runbook.md` covers
  the manual re-issue of APNs keys, App Store Connect API keys, Apple code-signing certificates
  and profiles, and Android keystores. It's linked from the rotation matrix and `rotation.md`.
  No rotation adapters: none of these has a provider API.
- **Keyless GCP access for Secret Manager writes (PANT-1171, #231).** WIF bindings can now
  impersonate a least-privilege service account. After the STS exchange, `GCPWorkloadIdentityAuth`
  calls the IAM Credentials API `generateAccessToken` (`service_account=`), so writes need no
  interactive `gcloud` login and no key file. `bindings set` gains
  `--impersonate-service-account`, and `auth gcp` gains `--service-account` and reports which
  service account it minted for. `auth status` now probes each `account` binding with a real token
  mint, so a listed account stuck behind a reauth wall shows `EXPIRED` along with the
  `gcloud auth login <account> --no-activate` fix. WIF bindings report the readiness of the OIDC
  token, and `--strict` exits 1 when anything is unusable. The new
  `portunus gcp add-version <project> <secret> --stdin|--value-file` writes a version through the
  binding after that preflight, passing the value to gcloud on stdin only. The new
  `docs/gcp-keyless.md` runbook covers setting this up.
- **Vercel token liveness (PANT-1149, #144).** `portunus liveness check` now probes `vercel`
  references with `GET https://api.vercel.com/v5/user/tokens/current`. This is the token's own
  metadata, read-only and with no project or deployment data. Vercel answers every auth failure
  with 403, including a request with no token, so only 401 or a 403 carrying
  `error.invalidToken: true` reads `dead`. Any other 403 reads `unknown`. The Vercel transport
  reads the response body only to pull out that flag and the token's `expiresAt`, and nothing
  else from the body leaves it. A live token shows its expiry date. Within 14 days of expiry
  the detail warns and names `portunus rotation run <name>`, because a Vercel token can only
  be rotated while it still works. A deploy token stored under `gcp` needs the
  `liveness_provider=vercel` tag.
- **Reverse rotation diagnosis (PANT-1121, #208).** Audit entries now carry a wall-clock `ts`
  (epoch seconds, covered by the hash). Entries written before this have none and still verify.
  `portunus audit` gains `--since`/`--until` (dates, datetimes, epoch seconds or ages like
  `14d`), `--project` and `--changes`, so you can query the log by time window without knowing
  which secret to filter on. The new `portunus diagnose --since <when> [--project P] [--check]`
  groups the window's credential changes by reference and ranks them: the project's own
  references, then `related`/same-group ones, then everything else. `--check` re-runs liveness
  on the nearest candidates and, for dead ones, lists their `injected_as` re-injection targets.
  The full re-inject-everywhere walk waits on the dependency graph (#207).
- **Reference blast radius: `portunus impact` (PANT-1122, #207).** `portunus impact <name>` and the
  `portunus_impact` MCP tool follow `related` transitively in both directions. They render every
  reference reached, with its project, env, repo, group, `source_files` and `injected_as` targets,
  plus a summary of the projects, repos, files and injection targets involved. Unresolved `related`
  names are listed rather than failing. A separate *suggested related* list proposes unlinked
  references that share a source file, group, group parent or repo, with the reason for each.
  Suggestions are computed on read, never written to `related`, and never walked or counted.
  `rotation run` now prints the blast radius to stderr before it runs. When a real rotation reaches
  other references it asks `continue? [y/N]`. Without a terminal it refuses unless `--yes` is
  passed. The UI detail drawer gains a blast-radius panel (tree plus summary) above the Rotate
  buttons, served by `/api/impact`.

- **Event-source API liveness, provider backfill and runbooks (PANT-1126, #203).** Liveness
  probes for `eventbrite` (private token), `ticketmaster` (consumer key) and `seatgeek`
  (client id), plus a `meetup` adapter that explains why nothing Meetup stores can be probed.
  The new `CredentialKindLivenessAdapter` probes only the credential kinds that can be sent on
  their own (`liveness_kind` tag, or the reference name's suffix). Client secrets and similar
  read `unknown` with no request, and `liveness check --all` skips them. `HTTPProbe` gains
  `query_param` for providers that take the key in the URL; the value never reaches a result.
  `scripts/backfill_event_api_providers.py` sets the real `provider` on
  `event-api-*-{meetup,eventbrite,ticketmaster,seatgeek}-*` (dry run by default). Ticketmaster
  and SeatGeek move from `unknown` to `manual` in `provider-rotation-matrix.md`, and
  `rotation.md` gains manual re-issue runbooks for all four.
- **GCP service-account key storage formats (PANT-1124, #205).** `GCPServiceAccountKeyRotationAdapter`
  now reads `tags["gcp_key_format"]`: `json` (default, unchanged), `base64` (stores base64 of the
  key file and decodes it to find the old key id), or `private_key` (stores only the PEM, for split
  `*-private-key` / `*-client-email` refs; the old key id comes from `tags["gcp_key_id"]`, which is
  rewritten after each store). Before this, rotating a `*-base64` ref overwrote it with raw JSON, and
  `--retire-old` silently disabled nothing. An unknown format, or `private_key` with `--retire-old`
  but no `gcp_key_id`, is refused before any gcloud call.
- **Agent-triggered secure prompt (PANT-1119, #210).** `portunus prompt <name> <sm_name>`, the
  `portunus_prompt` MCP tool and a `portunus-prompt` agent skill let an agent ask the human to
  type a secret (a sudo password, a master credential) into a desktop password dialog
  (`osascript`, `kdialog`, `zenity`, GUI `pinentry`) or a new terminal window, and store it
  directly. The agent only gets metadata back (`{"name", "state", "stored": true}` or
  `{"cancelled": true}`), never the value, its length or a hash. `--enable`/`--gate` set the
  reference up for use in the same step; `--surface ui` opens the dashboard's fulfill page instead.
- **Wall-clock approvals.** `portunus approve <name> --ttl 2h` (also `90s`, `30m`, `1d`) grants a
  time window instead of audit-clock ticks. A bare number keeps its old meaning.
- **`drop --keep-whitespace`**, implied by `--kind password`: only the final newline is removed,
  so a password with leading or trailing spaces is stored exactly.

- **Liveness probes for long-tail single-key SaaS providers (PANT-1125, #204).** New built-in
  probes for `browserbase`, `firecrawl`, `healthchecks`, `pexels`, `pixabay`, `serpapi`, `shippo`,
  `tremendous` and `vercel-ai`, so `portunus liveness check --all` now finds dead keys for these
  providers too. Each probe is one cheap authenticated read, and only an explicit credential
  rejection reads `dead`. `HTTPProbe(query_param=...)` covers providers that only accept the key
  in the query string (Pixabay, SerpAPI) and keeps it out of results. Tremendous picks the sandbox
  or production host from the `TEST_`/`PROD_` key prefix or the `tremendous_env` tag. The default
  liveness transport now sends a `portunus-liveness` User-Agent, because Pexels and Pixabay reject
  urllib's default with 403. `docs/liveness.md` explains why Fly.io, stack-scoped Grafana Cloud,
  Qdrant Cloud and Slack still have no probe.

- **Neon Postgres liveness + role-password rotation (PANT-1120, #209).** New `neon` liveness probe
  connects with each stored connection string and runs `SELECT 1`. SQLSTATE class 28 (`28P01`
  password authentication failed) reads `dead`, and network, TLS and endpoint errors read
  `unknown`. It would have caught the 2026-10-16 incident, where Neon's dev-branch password changed
  server-side and `shop-mdostal-database-url-dev` sat broken. It uses a new driverless Postgres
  client, `portunus.pgwire` (TLS with certificate verification, SCRAM-SHA-256 with channel binding,
  MD5, cleartext), so there's no new dependency. New `NeonRotationAdapter` (provider `neon`) resets
  the role password through the Neon API, stores the connection string with only its password
  replaced, waits for Neon's operations to finish and verifies it with a real connect. A reset
  retires the old password by design, so `--retire-old` is required. Neon is now in
  `docs/rotation.md` and `docs/provider-rotation-matrix.md`.

- **Google Cloud API key rotation (PANT-1136, #193).** New `GoogleCloudAPIKeyRotationAdapter`,
  registered as `google-api-key` (separate from `gcp`, which rotates service-account JSON keys).
  It runs via `portunus rotation run <ref> [--retire-old]`. It finds the old key (from
  `tags["google_api_key_name"]` or `keys:lookupKey`), creates a new one with the same
  restrictions, checks it with `keys:lookupKey` and, if `tags["google_api_key_verify_url"]` is
  set, a live read-only call. Then it stores it and writes the new key name to
  `tags["google_api_key_name"]`. `--retire-old` deletes the old key, which Google can undelete for
  30 days. It refuses a stored value that is a service-account JSON key, so an ambiguous reference
  such as `flayr-vertex-ai-*-key` can't be rotated as the wrong kind. Needs
  `apikeys.googleapis.com` enabled and `roles/serviceusage.apiKeysAdmin` (or the same
  permissions) on the calling identity.

- **Vercel access token rotation (PANT-1135, #194).** `VercelRotationAdapter` (provider `vercel`)
  is no longer a stub: it creates a replacement token (`POST /v3/user/tokens`), verifies it with
  a read-only `GET /v5/user/tokens/current` that must return the new id, stores it, and with
  `--retire-old` deletes the old token (`DELETE /v3/user/tokens/{id}`). The old token's id comes
  from `tags["vercel_token_id"]` or is looked up with the stored token. Optional tags set a team,
  a project scope and an `expiresAt` TTL. This is proactive rotation only: a token that is already
  dead can't authenticate the create call, which is the liveness problem (#144). Vercel AI API
  keys are a different product and stay out of scope. See `docs/rotation.md`.
- **Grafana Cloud access policy token rotation (PANT-1137, #192).** `GrafanaCloudRotationAdapter`
  (provider `grafana-cloud`) creates a new token under the same access policy, verifies it with a
  read-only GET, stores it, and with `--retire-old` deletes the old token. It needs the
  `grafana_access_policy_id` and `grafana_region` tags; see `docs/rotation.md`. Only org-level
  access policy tokens are covered: self-hosted admin passwords and stack data-source credentials
  are not. `docs/provider-rotation-matrix.md` had the wrong endpoints
  (`/orgs/{slug}/access-policies/{id}/tokens`); it now lists the documented ones
  (`/api/v1/tokens?region=`).
- **Credential liveness checks and a parity primitive (PANT-1152, GH #141).** `portunus liveness
  check <name>|--all` probes a stored credential against its provider's own API and reports
  `live` / `dead` / `unknown`; `portunus liveness status --failing` lists dead keys oldest first.
  The value only reaches the outbound request header and the response body is never read.
  Results are audited and kept in `liveness-status.json` until a live check clears them. MCP:
  `portunus_liveness_check`, `portunus_liveness_status`. `parity_check()` compares one value
  across targets (GCP, Convex, ...) without exposing a value. Provider probes come with the
  Vercel, Autumn, Clerk and Convex sub-issues. See `docs/liveness.md`.
- **GitHub rotation is now decided per token type (PANT-1141, #188).** `GitHubRotationAdapter`
  is no longer a stub. It resets OAuth App tokens (`gho_`) issued by an OAuth App you own, using
  `PATCH /applications/{client_id}/token`. Because GitHub kills the old token immediately, this
  requires `--retire-old`. Classic and fine-grained PATs, `gh auth login` tokens and App private
  keys are `manual`, since GitHub has no reissue API for them. App user and installation tokens
  are `not applicable`. Every refusal explains why and makes no API call.
- **GitHub liveness check (PANT-1141).** `github` is registered with the shared liveness
  framework (PANT-1152), so `portunus liveness check` now covers GitHub references using
  `GET /rate_limit` (it doesn't count against the rate limit): 200 means live, 401 means dead,
  anything else is unknown. GitHub App private keys aren't bearer tokens, so they report unknown
  without any API call.
- **Resend API key rotation (PANT-1140).** New `ResendRotationAdapter`, registered as `resend`,
  runs via `portunus rotation run <ref> [--retire-old]`. It creates a new key with an admin key,
  checks it with a read-only `GET /api-keys` (no test email; a `sending_access` key passes on 401
  `restricted_api_key`), stores it, and writes the new key id to `tags["resend_api_key_id"]`.
  `--retire-old` deletes the old key, because Resend has no disable. Without it, the old id is
  listed under the `resend` binding's `superseded_key_ids`. `portunus rotation run` now also
  prints `key_id=` when the adapter reports one.
- **YouTrack token rotation (PANT-1138, #191).** `YouTrackRotationAdapter` (`provider=youtrack`)
  rotates a JetBrains Hub permanent token through the Hub REST API. It creates a new token with the
  current token's scope, checks that the new token authenticates as the same user, stores it, and
  deletes the old token only with `--retire-old`. The Hub URL comes from a `hub_url`, `youtrack_url`
  or `youtrack_url_ref` tag. Nothing is hardcoded. The current token's id lives in `hub_token_id`.
  The adapter updates it after each rotation, and lists the old id under `superseded_key_ids` until
  it is retired, the same as Resend. `docs/provider-rotation-matrix.md` had
  the wrong endpoint (`users/me/tokens`). It now shows the documented `users/{id}/permanenttokens`.

### Fixed

- **`portunus resolve --stdin` piped into another command (#230).** `resolve` prints the temp
  file's path, not the value, so `... | portunus resolve --stdin | vercel env add` stored the
  path. When stdout is not a terminal, `resolve` now says so on stderr and points at `--exec`.

- `portunus bindings set` no longer wipes a binding's `impersonate_service_account` when it
  updates another field, and `bindings show` now displays it.

- **OAuth refresh now sends `Accept: application/json`.** GitHub's token endpoint returns
  form-urlencoded unless asked for JSON, so refreshing a GitHub App user token failed to parse.
- **Sentry tokens are `manual`, not `auto` (PANT-1139, #190).** `provider-rotation-matrix.md`
  listed Sentry user auth tokens as auto-rotatable via `POST /api/0/api-tokens/` with an
  `org:admin` bearer token. That call is always rejected: Sentry's user, org and
  internal-integration token endpoints use `SessionNoAuthTokenAuthentication`, which refuses any
  `Authorization` header, and they have done so since 2023. A new `SentryRotationAdapter`
  (`_ADAPTERS["sentry"]`) reports `manual`, and `portunus rotation run` on a Sentry reference
  now prints the human re-issue steps rather than "no adapter registered". The matrix and
  `docs/rotation.md` are corrected.

- **A file-target inject can now be read by a caller running as another uid (PANT-1142).**
  `inject`/`ask` take `--mode 0600|0640|0660` and `--group <name|gid>`, and `POST /api/inject`
  takes `mode`/`group`. Both are applied before the value is written; if Portunus can't apply
  them, the inject fails and leaves no file. Before, every file was `0600` as Portunus's own uid
  and a non-root caller got `ok: true` for a file it could neither read nor delete.
  `POST /api/inject` now also returns `file: {path, uid, gid, mode, readable_by}`, so `ok` can be
  checked against the file actually written. Default stays `0600`.
- **`inject --tags scope=...` matches an open `scope` tag when the structured `scope` is empty
  (PANT-1142).** The same fallback applies to every structured key. `flayr-mdostal-account`
  carries `scope=account-wide` only in its open tags, so `ask` showed the tag but `inject` with it
  found no reference.
- **`GET /api/health` no longer reports healthy while every write is rejected (PANT-1143,
  #186).** `ui/proxy.ts` 403s mutating requests whose `Host` isn't a loopback name unless
  `PORTUNUS_UI_HOST` is set, but GET/HEAD skip that guard, so a UI reached container-to-container
  by service name stayed green with every write failing. The deep health check now runs the same
  Host check on its own request and adds a `ui-write-host` check; when it fails the result is
  `down` (HTTP 503) and the detail says to set `PORTUNUS_UI_HOST`. `?shallow=1` is unchanged.

### Changed

- **`portunus approve` refuses to run inside an agent (GH #251)** and, once a factor is enrolled,
  needs a valid authenticator code. Without a factor it keeps working and warns.

- **`inject --target file` never overwrites and never follows a link.** It creates the file
  with `O_CREAT|O_EXCL|O_NOFOLLOW`, so an existing file, directory or symlink at the path,
  dangling or not, fails the inject and nothing is written. Before this, an existing file was
  truncated and a symlink was followed. Use the new CLI-only `--replace` to refresh a regular
  file you own. It writes a temp file and renames it into place, and still refuses a symlink.
  `POST /api/inject` never forwards it.

## [0.34.0] - 2026-10-14

### Fixed

- **File-target inject no longer leaves files behind when the caller gives up (PANT-1003).**
  `POST /api/inject` now kills the `portunus` CLI when the client disconnects and removes a
  file that request created. Before, a caller that timed out deleted its file before the CLI
  wrote it, and the file then stayed on disk. `FileAdapter` also creates the file `0600` from
  the start instead of writing it and then chmod-ing it.

### Changed

- **`requires-python` is now `>=3.10` (PANT-848).** The claimed `>=3.9` was never installable:
  the `mcp` dependency itself requires Python 3.10+. CI now runs pytest on 3.10 and 3.12.
- CI builds and tests `ui/` on every PR into dev/main: `npm ci`, `tsc --noEmit`, `next build`
  and the Playwright E2E suite (Chromium, all API calls mocked). A failed Python install now
  fails CI instead of being swallowed.

### Added

- **Chrome saved-login backend (`portunus-chrome-credential-broker`), macOS + Linux, read-only.**
  New `ChromeBackend` reads Chrome's own saved logins through Portunus's existing resolver
  boundary — useful for test scenarios that need real, already-authenticated browser
  credentials without a separate secret-management step. `sm_name` scheme:
  `chrome:<profile>:<origin>:<username>`. macOS derives the AES key from the login Keychain's
  `Chrome Safe Storage` item (PBKDF2-HMAC-SHA1); Linux tries Secret Service then KWallet,
  surfacing an audit warning (never a silent decrypt) when neither is available and Chrome
  stored the password unprotected. New CLI: `portunus browser profiles` and `portunus browser
  list --profile <name>` — both metadata-only, structurally incapable of returning a password.
  Windows is explicitly deferred (#181); write-back/rotate is explicit backlog (#182). See
  `docs/backends.md`.
- **`portunus health [--json]` deep self-check (PANT-854).** Read-only: checks that
  `PORTUNUS_HOME` exists with 0700/0600 permissions, the registry parses, the audit chain
  verifies, the audit clock matches the log's last `seq` (catching a truncated tail the chain
  can't see), and each backend in use is reachable without touching a value (local vault +
  master key present; gcloud on `PATH` plus a `versions describe latest` probe on one non-WIF
  reference). Prints `{status: ok|degraded|down, checks: [{name, ok, detail}]}` and exits
  0/1/2. Never resolves a value, never writes to the home or the audit log.
- The UI's `GET /api/health` now returns that result (503 when down); `?shallow=1` keeps the
  old CLI-free liveness answer, which the desktop sidecar's readiness poll now uses.
- The MCP `portunus_health` tool runs the same check (`shallow=True` for liveness only).
- The Docker image gains `HEALTHCHECK CMD portunus health --json`, and creates its
  `PORTUNUS_HOME` volume 0700 so a fresh container reports healthy.
- `python -m portunus` now runs the CLI (new `portunus/__main__.py`).

### Fixed

- **UI API rejects cross-origin and non-JSON writes, and binds to loopback (PANT-847).** The new
  `ui/proxy.ts` (Next.js 16's name for middleware) covers `/api/*`. A non-GET request gets 403
  if its `Origin` isn't the UI's own or its `Host` isn't a loopback name (DNS rebinding), and
  415 if it isn't `application/json`, before any route reaches the `portunus` CLI. Before this,
  a `text/plain` POST from any open web page, which needs no CORS preflight, could reach
  mutating routes such as `/api/inject`. `npm run dev`, `npm start` and the README's standalone
  command now listen on `127.0.0.1` by default, and only `PORTUNUS_UI_HOST` changes that.
  Previously only the desktop sidecar pinned it. New `npm run test:bind` checks each command's
  real listening address, and `e2e/api-guard.spec.ts` covers the guard against a stub CLI.
- **Hermetic test suite (PANT-849).** `pytest` now passes with no `gcloud`, `gh` or `portunus`
  on `PATH` and an empty `HOME`. Tests that stub gcloud request one shared `gcloud_on_path`
  fixture for the `which("gcloud")` guard, subprocess tests run `sys.executable -m portunus`,
  an autouse fixture isolates `PORTUNUS_HOME` for every test so none can touch `~/.portunus`,
  and the leak-scan visibility test no longer calls the real `gh`.

### Fixed

- **One release version everywhere (PANT-850).** `__version__` (what `portunus --version` and
  the self-update check report), `manifest.json` and the Tauri desktop shell (`Cargo.toml`,
  `Cargo.lock`, `tauri.conf.json`) said 0.32.0 while `pyproject.toml` and this file said
  0.33.0, so 0.33.0 installs reported 0.32.0 and compared the wrong version against the latest
  release. All now say 0.33.0, and `tests/test_version_consistency.py` fails if any of them, or
  `portunus --version`, drifts from `pyproject.toml`.
- `manifest.json`'s `engine.install` was `pipx install portunus`, which would install an
  unrelated PyPI project. It's now the README's `install.sh` one-liner, and the same test
  checks that it still appears in the README.
- **Audit log reliability (PANT-851).** A missing or corrupt `.clock` no longer restarts
  `seq` at 0 (duplicating sequence numbers): the next `seq` is recovered from the highest
  `seq` in `audit.log` and `.clock` is rewritten. The broker's approval clock uses the same
  recovery, so deleting `.clock` no longer changes whether an approval is still valid.
  `AuditChain.verify()` / `verify_entries()` return `False` on a corrupt or malformed line
  instead of raising, `AuditChain.check()` reports the first bad line and why, and
  `portunus verify` prints `BROKEN at line L: <reason>` and exits 2. `entries()` skips
  unparseable lines instead of raising.

### Fixed

- **Concurrent writers can no longer lose rotation bindings or corrupt state files on crash
  (PANT-852).** `rotation-bindings set` and `vault access import` now do their
  read-modify-write under a new `rotation-bindings.lock` (`update_rotation_bindings()`), so
  CLI, MCP and UI writers running at once no longer drop each other's providers.
- Every JSON state file (registry, local vault, vault/rotation bindings, views, roles,
  leak-scan state, sync state, update cache) is now written through one `atomic_write()`
  helper: a unique temp file, fsynced before `os.replace()`, then a directory fsync after it.
  A crash can no longer leave an empty registry or vault.
- `Registry`, `AuditChain` and `LocalEncryptedBackend` now lock through the shared
  `filelock.flock_path`. The three hand-copied flock loops are gone. Error types are
  unchanged: `RegistryLocked`, and `TimeoutError` (via its `LockTimeout` subclass).

## [0.33.0] - 2026-09-14

### Added

- **OAuth refresh rotation adapter + general rotation framework (PANT-161 / portunus-key-rotation-framework).**
  `OAuthRefreshRotationAdapter` wraps the existing `OAuthBackend`/`OAuthRefreshTokenAuth`
  path — no second implementation of the refresh grant, no drift. One adapter drives every
  stored OAuth credential through a single `run_periodic_oauth_refresh()` job;
  adding a new refresh-token credential requires no new per-provider launchd job (supersedes
  PANT-146/147/149's per-credential approach). Provider-rotated refresh tokens are persisted
  immediately via `store_oauth_credential` (confirmed live against Codex CLI's subscription
  login through `auth.openai.com/oauth/token`). `--retire-old` is rejected with a clear error
  on OAuth refresh rotation — the provider replaces the spent token as part of the grant; there
  is no superseded credential to retire. `RotationResult` is a frozen dataclass structurally
  incapable of carrying credential material: key identifiers, phase, booleans, and timestamps only.
  `rotation_adapter_for("oauth")` resolves the new adapter.

- **`OAuthRefreshTokenAuth`: optional `client_secret` + JSON request body support.**
  `client_secret` is now `Optional[str]` (a genuinely public/PKCE client has none to supply;
  sending an explicit empty secret is rejected by some token endpoints). New `request_format`
  param (`"form"` default, unchanged; `"json"` for Codex-shaped endpoints) picks the
  Content-Type and wire serialization. `OAuthBackend.access()` reads `client_secret` via
  `credential.get()` and threads `request_format` from the stored bundle.

- **GCP service-account impersonation for vault bindings.**
  `VaultBinding.impersonate_service_account` lets a stable, non-reauth-walled identity
  (e.g. a personal Google account) mint short-lived tokens for a project-scoped service account
  via `--impersonate-service-account=` alongside `--account=`. Requires
  `roles/iam.serviceAccountTokenCreator` on the target. Persisted in vault-bindings.json,
  backward-compatible with existing bundles.

- **`docs/rotation.md`** — the single human-facing answer to "what rotates, what doesn't, and
  what do I have to do by hand." Covers the non-destructive default and its rationale, the
  provider capability matrix (auto / manual / stub), the OAuth refresh flow, and an explicit
  section for `manual` providers (Linear personal API keys, GCP service-account keys) stating
  that no auto-rotation is possible and human re-issue is permanently required.

### Fixed

- Corrected stale claims in `rotation.py`'s module docstring ("No real provider API is ever
  called from this module") and `mcp_server.py`'s `portunus_rotation_status` docstring
  ("Every provider is a stub today -- no real rotation has ever fired") -- both were false
  once `OAuthRefreshRotationAdapter` landed.

## [0.32.0] - 2026-09-02

### Added

- **Session-access gate + a corrected Playwright bridge (portunus-session-access-gate).**
  `Broker.check_session_access()` gates `session load` through the exact `roles.evaluate()` seam
  `check_injectable()` already uses — a synthetic, in-memory `Reference` (never persisted),
  confirmed the policy engine is fully duck-typed and needs no new gating mechanism. `session
  store` gains optional `--org`/`--project`/`--env`/`--repo` scope metadata (additive, backward
  compatible with existing sessions); only `session load` is gated, matching `check_injectable`'s
  own fetch-only gating precedent. Re-scopes `portunus-session-vault`'s own Stories 03/05
  (confirmed unstarted, surfaced by a branch-cleanup audit — GitHub issue #136) against current
  code rather than resurrecting two years-stale branches as-is. Live-verified against a real
  Chromium browser context (not a synthetic fixture) — the proof caught and corrected a real
  documentation error along the way: `session load`'s tempfile holds the full record, not the
  bare Playwright `storageState` payload; a one-line unwrap bridges it, no new production module
  needed. See `docs/architecture.md` §21 for the full record, including the correction.

## [0.31.0] - 2026-09-02

### Added

- **OAuth credential entry dashboard (portunus-oauth-token-broker Story 05).** A new "+ Add
  OAuth credential" button in the Standalone UI opens `OAuthCredentialForm` — the same
  metadata-rich field set `AddSecretForm` already gives regular secrets, with an explicit,
  never-ambiguous choice between two credential sources: auto-fill from a detected local
  `gcloud` ADC file (read server-side only — the values are never sent to or shown in the
  browser, only a `{available: true/false}` presence check crosses that boundary) or manual
  entry (masked `client_secret`/`refresh_token` fields). Submitting chains the same two CLI
  calls a human would otherwise run by hand (`portunus oauth store`, then `portunus drop
  --backend oauth`) — no new storage/minting mechanism, no behavioral fork from a CLI-entered
  credential. Live-verified end to end: a form-submitted, auto-filled credential resolved to a
  real access token at the boundary.

## [0.30.0] - 2026-09-02

### Added

- **Settings: vault bindings visibility (fixes #128).** `/api/bindings`' GET route now supports
  listing every configured binding (`project` param is optional — the CLI's own `portunus
  bindings show` already supported this, the route just never exposed it). New "Vault bindings"
  section in Settings shows every project's backend/sync_mode/account at a glance — real, live
  data, nothing invented or presence-only. Project Explorer remains where a binding is actually
  edited (unchanged, prior deliberate scope call); this is read-only visibility/audit, which
  nothing in the UI gave an operator before this.

## [0.29.0] - 2026-09-02

### Added

- **Generic OAuth 2.0 token broker (portunus-oauth-token-broker).** The legitimate answer to
  "capture a Gmail session": Portunus is storage + minting only, never the consent flow itself
  (that stays a one-time, provider-legitimate bootstrap outside Portunus — e.g. `gcloud auth
  application-default login --scopes=...`, the same delegation precedent `portunus auth login`
  already established). New `portunus oauth store/list/remove` stores a refresh-token credential
  bundle encrypted at rest (mirrors the existing session vault's exact plumbing, under a distinct
  `oauth:` namespace, deliberately TTL-free since the provider itself is the real authority on
  validity). New `--backend oauth` mints short-lived access tokens on demand via the standard
  OAuth 2.0 refresh_token grant (`OAuthRefreshTokenAuth`, mirroring `GCPWorkloadIdentityAuth`'s
  exact shape but generic across providers), cached in-memory until near expiry. Zero
  Resolver-side changes — an oauth reference flows through the exact same
  resolve/resolve_exec/resolve_to_tempfile boundary paths every other secret already uses.
  Multiple accounts per provider is first-class: `(provider, account)` namespacing, live-verified
  with two real, distinct Google accounts minting genuinely different access tokens. See
  `docs/architecture.md` §20 for the full research/design trail, an SSL-cert environment gap
  found and documented (not a Portunus bug), and a real mid-proof mistake (a boolean-comparison
  bug briefly printed a live short-lived access token to this session's own output) disclosed and
  fixed rather than glossed over.

## [0.28.0] - 2026-09-01

### Added

- **Masked, trimmed, agent-openable secret entry (portunus-secure-entry).** `cmd_drop`'s
  `--stdin`/`--value-file` read now `.strip()`s surrounding whitespace instead of only the
  trailing newline — a copy-pasted leading/trailing space or `\r` previously corrupted the
  stored value silently; the web dashboard's `/api/drop` route inherits the fix for free.
  Omitting both `--stdin` and `--value-file` now prompts interactively via `getpass` (masked,
  entered twice, refusing on a mismatch) — for a human at their own terminal, since an agent's
  own tool-execution channel has no TTY and can't itself use this mode (verified directly:
  `getpass()` against closed/empty stdin raises `EOFError` immediately, caught and reported
  cleanly rather than as a raw traceback). The already-real `AddSecretForm` dashboard now has a
  one-click "Fulfill…" action on any `state=requested` reference (from `portunus ask "add
  ..."`), pre-filled from every metadata field the agent already captured, plus a
  `?fulfill=<name>` deep link. New **`portunus ui open [--fulfill NAME]`** is the one piece an
  agent's own non-interactive tool call can actually run itself — fire-and-forget, opens a
  browser tab pointed at that pre-filled form, refusing clearly before ever opening a
  misleading or unreachable URL. Live-verified end to end via Playwright and a real dev server —
  see `docs/architecture.md` §19.

## [0.27.0] - 2026-08-29

### Added

- **`portunus vault access export/import/verify`** — scoped, plain-JSON sharing of *working
  access* to a vault between two Portunus instances, distinct from `vault export`/`import`
  (which moves the whole vault including every value). A bundle carries registry pointers +
  bindings only — it structurally cannot contain a secret value, so it's never
  passphrase-locked. Each exported reference carries a `resolved_backend` field, computed once
  on the exporting instance (mirroring `_make_backend_router`'s own precedence) and never
  re-derived on import, since only the exporter knows its own global backend default. A
  `resolved_backend="local"` reference always lands as `state=requested` on import regardless
  of its source state — the value lives only on the source machine — while every other
  backend's pointer transfers unchanged, since the value lives with the cloud provider, not
  locally. Conflicting entries (same name, different `sm_name`/backend) are refused without
  `--force` and reported clearly, without aborting the rest of the batch. `verify` makes a real
  per-reference reachability check through the same boundary-safe `resolve_call()` a real
  `resolve`/`ask`/`mcp` call uses, translating failures into actionable `portunus drop`/`gcloud`/
  `portunus auth login` hints instead of a raw traceback; CLI-only, no MCP tool, since it can
  trigger real backend API calls across the whole registry in one invocation. Live-verified
  against a real, scoped export of the actual vault, imported and verified against a throwaway
  `--home` — see `docs/architecture.md` §18 for the full live-proof record, including a real
  finding about an unused `master.key` artifact this epic's own proof surfaced (pre-existing,
  unrelated to this feature, left as a known gap).

## [0.26.0] - 2026-08-19

### Added

- **Per-agent access control (Petitio), real and opt-in (portunus-petitio-rbac).**
  `PolicyRecord` gains `principal` (scope a policy to one agent identity; blank/`*` = everyone,
  fully backward-compatible with every existing `roles.json` record) and `"repo"` joins
  `org`/`project`/`env` as a valid scope type. New `roles.evaluate(policies, requester, ref) ->
  Decision` is the single seam all scope/precedence logic lives in (flat-OR for v1, a deliberate
  choice — every call site only ever calls this function and acts on its result, never
  reimplements matching itself, so a future precedence model is a one-function change, not a
  rewrite). Every resolve with a real requester now gets a `would-allow`/`would-deny` audit
  line. New `portunus roles enforce on|off|status` (default: off) is the explicit opt-in that
  makes a `would-deny` decision actually raise `NotAuthorized` — permissive-if-unconfigured
  holds even with enforcement on: a scope with zero configured policies always stays open. A
  brand-new `PORTUNUS_HOME` defaults to enforcement on; an existing vault's setting is never
  retroactively changed. `--principal` on `portunus roles set/delete`; Settings' roles form
  gains a principal field, `repo` as a scope option, and updated audit-only labeling. Live-
  verified against the real vault (410 references) — a matching principal allowed, a
  non-matching one denied, and every reference outside the one configured scope unaffected. See
  `docs/architecture.md` §3/§17 and `.pHive/research/petitio-rbac-synthesis.md` (the 13-agent,
  multi-provider research this epic is grounded in).
- `portunus agent init`/`portunus agent status` — a single command that wires Portunus into
  whatever AI coding agent CLIs are already on the machine (Claude Code, Codex CLI today):
  registers the MCP server for each detected harness and installs the four usage skills
  (`portunus-ask`/`portunus-drop`/`portunus-vault-setup`/`portunus-vault-audit`, previously only
  set up by hand, only in this repo) to `~/.claude/skills/` so they apply everywhere, not just
  when working inside this codebase. Idempotent — safe to re-run any time, e.g. after installing
  a new harness. `--harness claude`/`--harness codex` (repeatable) narrows `init` to one harness.
- `curl -fsSL https://mdostal.github.io/portunus/install.sh | bash` — the new top-line onboarding
  path: installs the CLI from GitHub, then runs `portunus agent init`.
- **`portunus update check`/`portunus update run`** — CLI self-update. `check` is a live,
  read-only lookup against GitHub releases (via the user's own `gh` CLI, same posture as the
  desktop app — never a token this tool holds itself). `run` always re-checks live, refuses on a
  dev/editable install (run `git pull` instead), and requires an interactive confirm or `--yes`
  before installing — never a silent unattended swap. Installs are pinned to the exact resolved
  release tag (`git+...@vX.Y.Z`), never a floating `main` HEAD. A lightweight passive check also
  runs once per CLI invocation (throttled to once per 24h, fully detached/non-blocking, disabled
  during tests and via `PORTUNUS_NO_UPDATE_CHECK=1`) and prints at most one line to stderr when a
  previously-cached check found something newer — it can never install anything itself, only
  `update run` can, verified structurally. Given this tool holds real vault access, the update
  path was deliberately built with zero legitimate reason to import any vault machinery at all.
- `SECURITY.md` (private vulnerability reporting via GitHub Security Advisories) and
  `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1) — `CONTRIBUTING.md` referenced a code of
  conduct that didn't actually exist. `pyproject.toml` gains PyPI classifiers and `Repository`/
  `Issues`/`Changelog` project URLs. `.github/PULL_REQUEST_TEMPLATE.md` added.

### Fixed

- `NotAuthorized` (the new exception above) wasn't caught anywhere `NotInjectable`/
  `ApprovalRequired` already were: `cmd_resolve` would have shown a raw Python traceback instead
  of a clean error, and — worse — `cmd_sync`/`portunus_sync`/`leakscan.get_values()` would have
  crashed their entire loop on the first policy-denied reference instead of skipping it
  gracefully like every other inaccessible reference already does. Fixed at all four sites.
- The desktop app's own auto-updater (`updater.rs`) had a real bug found while building the CLI
  version above: `gh release view --repo <repo> latest ...` treats `latest` as a literal release
  tag to look up, which fails with "release not found" unless a release happens to be tagged
  exactly `latest` — it never was, so the desktop updater's `gh` call had been failing on every
  check since it shipped, silently (the background timer only logs a warning on error). Fixed by
  omitting the tag argument entirely, which is what actually means "show the latest release."

### Changed

- Pre-release scrub: real GCP project IDs (`personalsites-487021`, `ffe-cicd`) and real personal
  email addresses used as worked examples throughout README/CHANGELOG/`.pHive/epics/**` (from
  real dogfooding sessions) replaced with placeholders (`demo-project-483920`, `demo-cicd`,
  `personal@example.com`, `work@example.com`) — 242 substitutions across 56 files, so the public
  history doesn't point at any real live infrastructure. Author name/company/site were left
  untouched (already public). The `.pHive/epics/` paper trail itself stays — only the
  identifying specifics inside it were scrubbed.
- README's "13 tools"/"35-command CLI" summary corrected to the real current counts (21 MCP
  tools, 35 CLI commands as of this release); MCP tool table gains the previously-undocumented
  `portunus_rotation_status`.
- `pyproject.toml`'s package name is now `pantheon-portunus` (the installed command is still
  `portunus`) — PyPI's existing `portunus` is an unrelated, unmaintained package
  ([`IQTLabs/portunus`](https://github.com/IQTLabs/portunus)); the README's prior
  `pipx install portunus # once published` instruction would have silently installed the wrong
  tool. Not yet actually published under either name — the new installer pulls from GitHub in
  the meantime.

## [0.25.2] - 2026-08-16

### Fixed

- Desktop app icon had a fully opaque white background baked into its rounded corners, visible
  as a white border/card artifact in the Dock and anywhere else the icon renders. Fixed by
  establishing a clean master source (`ui/src-tauri/app-icon.png`) with transparent corners and
  regenerating the full macOS/Windows icon set from it via `cargo tauri icon`. The same defect
  in the GitHub Pages landing page's hero image and favicon/apple-touch-icon assets was fixed
  directly on the `gh-pages` branch (not versioned with the app itself).

## [0.25.1] - 2026-08-16

### Fixed

- `portunus reg rm <name>` now also purges the underlying stored value from whichever backend
  actually serves the reference (today: local-encrypted only), not just the registry pointer.
  Previously the value was left orphaned in the vault forever after "removing" a reference.

## [0.25.0] - 2026-08-16

### Added

- **Git-repository history as a leak-scan target.** `portunus leak-scan config add-repo <path>`
  scans a repo's FULL history (every branch, every commit via `git log --all -p`), not just its
  current working tree -- formalizing the manual technique that verified live no leaked
  credential had ever touched this codebase's own history. Always a full re-scan per run (git
  history can be rewritten, unlike an append-only log file); reuses the existing scan engine
  unchanged via a temp dump, no second matching implementation.
- **Source classification on every finding.** `log` / `local` / `git-history`, and for
  git-history findings, whether the repo's GitHub remote is `public`, `private`, or `unknown`
  (resolved via `gh repo view`, the same gh-CLI/your-own-credential posture the desktop app's
  self-updater already uses -- never an embedded token, never a guess). A public-repo finding
  gets the loudest treatment anywhere it renders -- the single most severity-relevant fact this
  feature can surface.
- Settings gains git-repo config (add/remove, mirroring the existing scan-path UI); DetailDrawer's
  finding history now labels each entry by source ("⚠ PUBLIC repo: ...", "private repo: ...",
  "log file", "local file"). `portunus leak status --detail` and the MCP/API equivalents expose
  the full per-finding classification.

## [0.24.0] - 2026-08-16

### Added

- **LeakBadge across the UI.** A `⚠ leak: <severity>` badge now follows a leaked reference
  everywhere its name renders -- Console (plus a new "Leaked" facet), Vault Map, Project
  Explorer, and DetailDrawer (with a full expandable file:line history and a working "Mark
  rotated" action). Hover shows "leaked in N conversations" -- distinct files, not raw finding
  count. Independent from the existing rotation-requested flag -- an agent-requested rotation
  and a leak-detected one are different facts, not the same signal.
- **In-app report view.** Settings gains a "View report" button rendering `portunus report`'s
  Markdown output in-app via a small custom renderer (no new dependency -- `ui/package.json`
  stays at 3 runtime dependencies); "Download report" still saves it as a file.
- `summarize(..., detail=True)` (leakscan.py) exposes per-finding path/line detail and a
  distinct-files count for a named reference -- wired through `portunus leak status --detail`,
  `portunus_leak_status(detail=True)`, and `/api/leak-status?name=`. `detail` defaults to False,
  so no existing caller's output changes.

## [0.23.1] - 2026-08-16

### Added

- **Container image.** New `Dockerfile` packages the CLI + MCP server (not the UI) as a
  non-root image with `PORTUNUS_HOME` declared as a persistent `VOLUME` -- the real install path
  for most deployments: a sidecar container or a Kubernetes pod, not "download the desktop app."
  Targets same-pod/same-host reachability (`docker exec`, a shared pod volume, or Portunus
  starting the consumer via `resolve --exec`) rather than a network-shared broker service, since
  the MCP server is stdio-only today. `gcloud` CLI is included for GCP backend support.
- New `docker-compose.yml` -- a runnable worked example of the sidecar pattern (a `portunus`
  service + an `app` service sharing one named volume).
- README.md gains a "Running in a container" section: the persistent-volume requirement for the
  local-encrypted backend, the two real deployment shapes, a per-backend/per-environment auth
  table (GKE Workload Identity marked as the recommended production path), and a tested Podman
  rootless-UID note.

### Fixed

- Stale package description in `pyproject.toml` (still referenced "the Dostal harness") updated
  to match the project's current standalone-first positioning.

## [0.23.0] - 2026-08-15

### Added

- **Leak detection.** New `portunus leak-scan` detects whether a managed secret's actual value
  shows up somewhere it shouldn't -- logs, `.claude` conversation transcripts, shell history, or
  any other explicitly human-configured local path (never a default; nothing is scanned until a
  path is added via `portunus leak-scan config add-path`). Line-based, incremental scanning
  (per-file watermarks -- a rescan only reads newly-appended bytes) proved against real scale
  data (3.4 GB / 4,421 files found under one user's `~/.claude` alone during planning). A match
  escalates a visible severity (warn -> urgent -> critical) over `portunus leak status` as time
  passes, cleared via `portunus leak mark-rotated <name>` -- a documented human assertion, not a
  verified fact. Advisory only: proven, not asserted, that `check_injectable()`/`resolve()`
  behave identically regardless of leak status, mirroring the `roles.json` stub precedent.
- **Settings "Leak scan" section** -- configured paths, a severity-badged findings table,
  "Run scan now" and "Mark rotated." Explicit copy: this is a detective, not preventive,
  control.
- **Full MCP automation surface for leak-scan.** `portunus_leak_status` (read-only) plus, by
  explicit user decision widening the epic's own initial CLI/UI-only scope,
  `portunus_run_leak_scan`, `portunus_leak_scan_config_show/add_path/remove_path`, and
  `portunus_leak_mark_rotated` -- an MCP-connected agent can now trigger a scan, but only over
  paths a human has already configured; every tool is structurally verified to never surface a
  value or file content.
- New `.claude/skills/portunus-vault-audit` skill wrapping crawl/report/leak-scan for
  convenient session-triggered use, and a documented cron/launchd example for scheduled
  `portunus leak-scan` runs (already CI-ready: exits 1 on new findings, 0 otherwise).

## [0.22.0] - 2026-08-15

### Added

- **Metadata crawl.** New `portunus crawl [--org] [--project] [--json]` and the
  `portunus_crawl_candidates` MCP tool bundle everything already known about a reference
  missing description/purpose/org (sm_name, group, project, org, repo, its project's vault
  binding, its provider's rotation binding) into one context object -- a discovery tool, not a
  writer and not an LLM caller. Read it, then propose fields via the existing
  `portunus_suggest_metadata`. Follow-on to 0.21.0's suggest/confirm workflow, the "bulk-
  suggest" work that epic explicitly deferred.
- **Deploy-docs report.** New `portunus report [--org] [--project] [--out path]` renders
  current vault state as Markdown -- org -> project structure, each reference's known
  metadata, and an explicit Gaps section. Independent of crawl -- useful immediately as a real
  starting point for a company with no deploy documentation, whether or not any crawl-sourced
  metadata has ever been confirmed.
- **Settings "Crawl & report" section** -- lists references still missing metadata (reuses the
  existing completeness derivation), a "Fetch crawl bundle" button framed honestly as context
  for an LLM session to read (never an automatic filler), and a "Download report" button.
  `/api/crawl` and `/api/report` are thin shells over the CLI, matching every other route.

## [0.21.0] - 2026-08-15

### Added

- **LLM-suggests, human-confirms metadata.** New `portunus_suggest_metadata` MCP tool proposes
  description/purpose/tags/group -- lands in a pending sidecar, **never the live field**. A new
  `DetailDrawer` block shows "suggested by \<agent\>: '...' [Confirm] [Reject]" per pending
  field; confirm applies via the exact same `retag()` a manual edit would use, reject discards
  without ever touching the live field. `portunus metadata confirm/reject/pending`. Routing
  fields (org/provider/project/env/repo/backend) are never agent-suggestible.
- **Role/policy schema -- STUB ONLY.** `portunus roles set/delete/show` and a new Settings page
  let you record `{scope: org|project|env, role, actions}` policy records, and they genuinely
  persist -- but nothing enforces them yet. `check_injectable()`/`retag()` are byte-identical
  whether or not any policy exists (proven directly, not just asserted). Deliberate, staged
  groundwork for Petitio's future access-level engine.
- **Settings page** -- org/project hierarchy overview + the roles config above, always visibly
  labeled "not yet enforced."
- **Expanded first-run setup wizard** -- shown automatically the first time the UI opens against
  an uninitialized vault (never again once anything's configured). Explains Portunus's three
  parts, walks through choosing your first vault's backend (including the stub adapters,
  explicitly framed as "your first vault, not your only one"), an in-UI trigger for
  `gcloud auth login` if GCP is chosen, a (literally disabled) preview of the coming-soon roles
  step, and a first `discover` pass.
- **In-app About/Help page** -- what Portunus is, the component model, how to organize a large
  vault, how the suggest/confirm workflow works, best practices, and an honest disclosure that
  roles aren't enforced yet.

This completes the `portunus-vault-trust-and-access` epic (10 of 10 stories) -- the second and
final checkpoint after v0.20.0's metadata-quality/org-hierarchy half.

## [0.20.0] - 2026-08-15

### Added

- **`org` field** — an organizational umbrella one level above `project` (e.g. `firefly-events`
  spanning `demo-cicd`/`shindig`), the same flat-structured-tag pattern `provider`/`project`/
  `env`/`repo` already use. Wired through `reg add`/`retag`/`retag-bulk`/`drop` and into
  `retag()`'s collision check.
- **Sub-vault navigation** — Vault Map is now a real org → project drill-down (each level
  showing its own reference count and completeness summary) instead of one flat card wall —
  the fix for "the map is unmanageable once a vault spans 30+ repos." Built entirely on the
  `org`/`project` fields, no new store.
- **Missing-metadata warning** — a real "⚠ missing metadata" badge wherever a reference
  renders, plus a clickable Metadata facet in Console to filter down to exactly what needs
  filling in. Purely derived from existing fields, nothing new stored.
- **Custom views** (`portunus views create/add/remove/delete/show`) — named, human-curated
  reference collections for task-shaped clustering that doesn't map onto org/project/env
  ("everything for the Shindig deploy"). New `views.json` store, locked from day one (every
  mutator wraps its own load-mutate-save in one `flock` acquisition — proven with a real
  10-process concurrent-write test, zero lost entries).

### Fixed

- **`repo`/`source_files` never reached the UI** despite working end-to-end in the CLI/
  Registry already — `/api/retag` and `/api/drop` now forward both fields, and both edit forms
  (Add Secret, DetailDrawer's Move) gained the missing inputs. `portunus drop` itself was also
  missing `--source-files` entirely (only `--repo` existed) — added for symmetry with `retag`.

This is a checkpoint release — the first 4 of 10 planned stories in the
`portunus-vault-trust-and-access` epic (`.pHive/epics/portunus-vault-trust-and-access/`), the
part directly answering "get the metadata right and stop the vault feeling like one giant flat
list." Stubbed role/policy schema, an LLM-suggests/human-confirms metadata workflow, a Settings
page, an expanded setup wizard, and an in-app About/Help page are planned as a follow-on
release.

## [0.19.0] - 2026-08-14

### Added

- **Vault-binding `account`/`wif_audience` editable in Project Explorer.** Backend/sync-mode
  were already live in the UI's binding panel; `account` (a local gcloud identity) and
  `wif_audience` (the WIF provider resource name) are now too, via a new `POST /api/bindings`
  write path. Neither is a credential — account is an identity *selector* (the identity itself
  must already be authenticated locally), wif_audience is infrastructure topology — so neither
  is masked in the UI, matching the CLI flags they mirror.
- **Rotation-binding `account` hint editable in a reference's detail view**, next to the
  Auto-rotate button — a new `POST /api/rotation-status` (was GET-only). `status` (`stub`/`real`)
  stays derived from the real adapter registry and is structurally unreachable from the UI: the
  handler never reads a `status` field off the request body at all, so a stub provider can never
  be made to look real through the browser.

### Fixed

- **A stale, factually-wrong comment** in `ui/app/api/bindings/route.ts` claiming the WIF
  audience value is "never returned by `bindings show`" — verified false by direct CLI test
  (`bindings show --json` already returns the real value). Corrected while adding the new write
  path for the same field.

## [0.18.0] - 2026-08-14

### Added

- **`discover --register` eagerly warms the local cache** (CLI + MCP) for a project bound
  `sync_mode=cached` — collapses "add a key to GCP Secret Manager" from a multi-step dance
  (register, then wait on the first real resolve to trigger the cache pull) down to one step.
  The reference's `state` still lands at `requested`: it's cached sooner, not injectable sooner
  — `check_injectable` still gates every real resolve/inject/ask/MCP path exactly as before.
  Per-reference, best-effort: a cache-warm failure never fails registration itself.
- **`portunus vault export`/`portunus vault import`** — a coordinated, passphrase-locked
  portable snapshot of the vault's critical-state surface (reference registry, master key,
  encrypted values, vault bindings, legacy bindings if present, audit log + its sequence
  counter). Re-encrypted under an operator passphrase (PBKDF2-SHA256, 600k iterations) — the
  archive never carries the vault's own live decryption key. `import` fails closed on a wrong
  passphrase and refuses to touch an existing non-empty vault without `--force` (a full
  replace, never a merge). CLI-only: no MCP tool, no UI surface — an archive containing every
  secret in the vault should never be triggerable by an LLM-facing tool without a human
  directly running the command.

### Fixed

- **`vault-bindings.json` had no lock at all** — the only critical-state file without one,
  unlike the registry/audit-log/local-vault (each already fixed for a real concurrency bug
  earlier this cycle). `save_vault_bindings()` now serializes its write through a dedicated
  flock, and the new coordinated multi-file snapshot primitive backing `vault export` acquires
  every relevant lock (registry, vault, vault-bindings, audit) in one fixed order before
  reading, so an export is never caught mid-mutation.
- **Audit chain restore hazard, caught by the export/import round-trip tests themselves**:
  `.clock` (the append() sequence counter) wasn't included in what a snapshot captured —
  restoring `audit.log` without it would silently reset the counter, letting the next real
  append re-mint a `seq` that already exists in the restored chain and break the hash-chain
  invariant `verify()` checks. `.clock` now travels with `audit.log` under the same lock.

## [0.17.0] - 2026-08-15

### Added

- **`repo` + `source_files` reference metadata.** Found by inspecting the real data first: all
  342 `demo-cicd` references share one GCP project across many repos/services, with nothing
  distinguishing *which git repo* actually consumes a secret. `repo` is a new structured field
  (`find --tags repo=...` works immediately, same as provider/project/env); `source_files` is a
  list of file paths in that repo, same optional posture as `related`.
- **`portunus retag-bulk --group-prefix <p> [--repo ...] [--source-files ...] [--dry-run]`** —
  backfills every reference whose `group` starts with a prefix in one command instead of one
  `retag` per reference. `--dry-run` previews with zero writes; one reference's collision
  failure never aborts the rest of the batch (same precedent `drop-bulk` set).
- **`portunus tree --by {group,repo}`** (CLI + MCP) — the same tree render, keyed on the
  structured `repo` field instead of the free-text `group` path. A reference with no `repo`
  lands under a `(no repo set)` bucket, same non-dropping guarantee `(ungrouped)` already has.
  Project Explorer's UI tab gets a matching Group/Repo toggle.
- **`related` renders as clickable chips** in the UI's detail view instead of plain text —
  clicking one switches straight to that reference. A relationship-graph *visualization* was
  explicitly considered and deferred: `related` has 2 real data points in the whole vault today,
  not yet a substrate worth a graph renderer.

Live-verified against the real `demo-cicd` data (384 references in the vault at the time): `retag-bulk
--group-prefix demo-cicd/event-api --repo event-api --dry-run` correctly identified 91
references with zero collisions and made zero writes. The actual backfill against real
production data is an explicit follow-up for whoever owns that vault to confirm, not something
this release does unsupervised — the real data's repo naming is a judgment call, not something
to guess at automatically.

## [0.16.3] - 2026-08-15

### Fixed

- **Local vault: concurrent `store()`/`remove()` could silently lose writes.** Found live from
  a real bug report — a different session resolving a shared, `sync_mode=cached` reference saw
  Portunus serve a stale value while other sessions saw it working fine. Verified directly
  first (hashed Portunus's served value against a fresh direct GCP fetch — identical, ruling
  out an ongoing bad value), which pointed at a timing-dependent race rather than a static bug.
  `LocalEncryptedBackend.store()`'s load-mutate-flush was unlocked — the same class of bug just
  fixed in the audit chain (0.16.2), but here governing actual secret values in a codepath
  (`SyncingBackend`'s cache refresh) multiple concurrent sessions hit by design. Reproduced
  directly: 20 concurrent `store()` calls lost 14 of 20 writes and crashed twice on a shared
  temp filename. Fixed with the same `flock` idiom `Registry`/`AuditChain` already use.

## [0.16.2] - 2026-08-15

### Fixed

- **Audit chain: a concurrency race could break the hash chain.** Found on the real
  production vault — `portunus verify` reported BROKEN. `AuditChain.append()`'s
  sequence-counter increment and its read of the prior entry's hash were both unlocked; two
  processes appending close together (two `portunus resolve` calls, or a race against the MCP
  server handling a concurrent request) could read the same "last" state before either wrote,
  producing a duplicate `seq` and an unrecoverable break. Fixed with the same `flock` idiom
  `Registry` already uses. Does not retroactively repair an already-broken historical chain —
  see the fix's own notes for why that's a separate, explicit decision, not something to do
  silently.

## [0.16.1] - 2026-08-14

### Fixed

- **Desktop app: sidecar-spawned `portunus` CLI calls could hang indefinitely.** Found by
  actually installing and running the app against the real vault instead of only scratch
  vaults. The spawned CLI subprocess's working directory defaulted to wherever the sidecar
  process happened to be running from — inside the installed app, that's the bundled Next.js
  build's own `node_modules` tree, and Python's import system treats the working directory as
  an implicit module search path, so a filesystem scan over that large bundled tree could hang.
  Fixed by pinning the subprocess's working directory explicitly instead of inheriting it.

## [0.16.0] - 2026-08-14

### Added

- **Tauri desktop app (macOS).** A native menu-bar shell around the existing Next.js Vault UI
  (`ui/src-tauri/`) — no more `cd ui && npm run dev` every time; `npm run dev` stays fully
  valid alongside it. Wraps the UI's existing `output: "standalone"` build as a sidecar,
  capturing the real login-shell PATH before spawning it (GUI-launched processes get a
  near-empty one, confirmed live, not assumed) and always picking a fresh free port (never a
  hardcoded one). Tray icon: Open Vault / Check for Updates… / Launch at Login / Quit —
  closing the window hides it (sidecar keeps running); Quit explicitly kills the sidecar,
  verified against the actual Apple Event quit path (Cmd+Q/Dock), not just a raw signal.
  Single-instance enforced — a second launch focuses the existing window.
- **Self-update, without an embedded credential.** Checks this (private) repo's latest GitHub
  release via the user's own already-authenticated `gh` CLI — never a token baked into the
  shipped app, the exact credential-in-a-binary anti-pattern this project exists to prevent.
  Always asks before installing (a native dialog, never a silent unattended swap). The actual
  swap is a detached relauncher script with a required, tested failure path: verifies the new
  bundle (Info.plist + codesign) before touching anything, backs up the original during the
  swap, and restores it on any failure — verified live with a deliberately corrupted download
  (rejected cleanly, original untouched) and a simulated mid-swap failure (original correctly
  restored from backup).
- Ad-hoc signed (macOS Apple Silicon) — a deliberate v1 scope decision for a single-user,
  single-machine tool, not a gap; full Apple notarization is a separable follow-up only needed
  for public distribution. `.github/workflows/release-desktop.yml` builds and attaches the
  `.app` to the same `vX.Y.Z` release this project's Python package already ships under — one
  version number, one release, no second parallel versioning scheme.

## [0.15.0] - 2026-08-14

### Added

- **Unified metadata form.** `AddSecretForm` (the UI's create-time form) now exposes
  `kind`/`scope`/`backend` plus `description`/`purpose`/`injected_as`/`group`/`related` —
  the full field set `DetailDrawer`'s edit-time Move form already had, all wired through the
  existing `/api/drop` → `portunus drop` path. No new backend concepts; every field but one
  already had full CLI/route support.
- **`portunus drop --backend`.** Closes a confirmed, small gap: `portunus_drop`'s MCP tool and
  `drop-bulk`'s per-entry `backend` already let a caller override which backend a single
  reference uses; the CLI's one-off `drop` command didn't. Now it does, matching
  `Reference.backend`/`Registry.add`'s existing kwarg exactly.
- **Rotation provenance.** New `rotation.py`: `RotationBinding` (provider/status/account),
  keyed by provider like `VaultBinding` is keyed by project, persisted at
  `PORTUNUS_HOME/rotation-bindings.json`. Three stub `RotationAdapter`s (Vercel — the
  confirmed priority target for the first real one — GitHub, Stripe), each `.rotate()`
  unconditionally raising, matching every ARCA stub backend's own restraint. CLI
  `rotation-bindings set/show`, MCP `portunus_rotation_status` — metadata only, never a
  credential. `DetailDrawer`'s "Auto-rotate…" button (inert since v0.14.0) is now wired to
  this registry's derived real/stub state instead of a hardcoded `disabled` attribute —
  behaviorally unchanged today (every provider is still a stub) but structurally real, and
  verified live in-browser to flip both directions when a binding's status changes.
- **`docs/architecture.md` §5** — rotation provenance, including the recursive design decision
  that a future real adapter would authenticate using its own admin credential, itself just
  another Portunus-managed `Reference` resolved through the same boundary-only
  `resolver.resolve_call()` every other value uses. Aspirational — zero real adapters exist yet.

## [0.14.0] - 2026-08-14

### Added

- **Five honest ARCA stubs** — HashiCorp Vault/OpenBao, Infisical, Doppler, 1Password Secrets
  Automation, Azure Key Vault — each interface-conformant and fails closed with a clear error
  and a link to `.github/ISSUE_TEMPLATE/adapter-request.yaml`, matching
  `AWSSecretsManagerBackend`'s existing restraint. Local + GCP remain the only real backends,
  per a 10-agent research workflow where all six candidates independently recommended
  stub-only (no validated environment to build a real adapter against yet).
- **Offline-resilient sync-down.** `SyncingBackend` now falls back to the last-known-good local
  copy (`last_sync_result="stale-offline"`) when a real connectivity failure interrupts its
  recency check, instead of hard-failing — without ever marking that copy as verified-fresh.
  This is what actually makes a `sync_mode="cached"` project keep working while disconnected.
- **Petitio's first seam.** `Identity` (name + kind: human/agent/system) and an optional,
  deliberately inert `requester` parameter on `Broker.check_injectable` — every caller is
  currently allowed regardless of `requester`. Real role-based enforcement (a policy store, an
  escalation-request flow modeled on Teleport's request→review→time-boxed-grant pattern,
  researched and documented) is designed but intentionally not built this release.
- **UI: two-zone backend picker.** Real backends (Local, GCP) and honest stubs never share a
  click target — selecting a stub opens an explanatory modal and a pre-filled GitHub
  adapter-request link instead of a config flow, per OSS adapter-marketplace research (Grafana/
  Airbyte/dbt/Terraform Registry precedent).
- **`docs/architecture.md`** — this repo's first adopter-facing architecture reference, with
  four diagrams: the component model, ARCA's backend-selection precedence, Petitio today vs.
  the designed future, and the request/resolve sequence.
- New `.github/ISSUE_TEMPLATE/adapter-request.yaml` for requesting a new ARCA backend.

## [0.13.1] - 2026-08-14

### Added

- Two new Claude Code skills, installed both in-repo and at Claude Code's user scope alongside
  the existing `portunus-ask`: `portunus-drop` (store a secret you were just handed, single or
  bulk, local-vault only) and `portunus-vault-setup` (configure/check a project's backend +
  sync mode, force a sync). All three now cross-reference each other so an agent lands on the
  right one regardless of which it reaches for first.

## [0.13.0] - 2026-08-14

### Added

- **Per-project/per-reference vault routing** — closes the gap between `backend.py`'s own
  long-standing docstring claim ("selected per-Reference by provider+project") and reality (one
  global `PORTUNUS_BACKEND` env var per process). `Resolver` now routes each reference through a
  3-level precedence: the reference's own `backend` override, else its project's
  `VaultBinding.backend`, else the global `PORTUNUS_BACKEND`-selected backend as the final,
  unchanged fallback. `PORTUNUS_BACKEND=mock` always short-circuits the router entirely — a
  configured binding can never override a test/dry-run's mock mode.
- **`VaultBinding`** (renamed from `GcpProjectBinding`) gains `backend`
  (`local`/`gcp`/`aws`) and `sync_mode` (`direct`/`cached`) fields. Config lives in the new
  `PORTUNUS_HOME/vault-bindings.json`, with a migration-safe fallback to the legacy
  `gcp-bindings.json` (old schema, defaulting to `backend="gcp", sync_mode="direct"` — the real
  vault's existing bindings keep working with zero manual migration).
- **Recency-aware, pull-only sync-down cache** (`SyncingBackend`) — a project with
  `sync_mode="cached"` fetches from GCP once, caches it in the local encrypted vault, and only
  re-fetches when the remote's value has actually changed (a cheap `gcloud secrets versions
  describe` recency check on every access). GCP → local only, never the reverse. `portunus sync
  <project>` / `portunus_sync` (MCP) force an explicit recency check ahead of relying on
  incidental access timing — useful for materializing a fresh set of secrets once at deploy time.
- **`portunus bindings set --backend/--sync-mode`**, extended `bindings show`/
  `portunus_bindings_show` output.
- **`portunus_drop_bulk`** (MCP) / **`portunus drop-bulk <file.json>`** (CLI) — create many
  local-vault secrets in one call, motivated by a real "try ~100 candidate passwords safely"
  workflow. A malformed entry is reported separately without aborting the rest of the batch.
  `portunus_drop`/`drop` also gain the `backend` override parameter their own design had
  described but hadn't wired up yet.
- **UI**: Project Explorer's read-only WIF badge becomes a real per-project backend/sync_mode
  editor (new `/api/bindings` route). DetailDrawer gains a distinct, inert "Auto-rotate…" stub
  signaling the future real-key-rotation direction, kept separate from the existing, working
  manual "Rotate…" flow.

### Fixed

- Project Explorer's `load()` no longer lets one failing endpoint (`discover`, now an expected
  failure for a local-only project with no live GCP project at all) block the other two
  (`list`/`bindings`) from rendering — found via live browser testing during this release.

## [0.12.0] - 2026-08-14

### Added

- **`portunus_drop`** — the create-side counterpart to the read/inject MCP tools, letting a
  handed-off agent instance create a new secret in the local vault end-to-end without shelling
  out to the CLI. Local-vault only (fails closed with the identical message the CLI's own
  `drop` uses if the backend is `gcloud`/`aws` — Portunus still has no write path into GCP
  Secret Manager or AWS). Lands new references at `state=dropped`, mirroring `cmd_drop` exactly.
  `value` is the one argument across the whole MCP surface that flows *in* from the caller's
  context rather than out of Portunus — inherent to being handed a secret to store, not a
  boundary violation (see README's MCP section for the full reasoning). Three layers of
  scrutiny given the risk: an AST check confirming no `Return` expression references the
  `value` name, line-by-line review, and an explicit docstring instruction telling the caller
  not to echo the value back to the human after a successful store.
- **`portunus_state`** — a thin MCP wrapper over `Registry.set_state()`, mirroring `cmd_state`.
  Closes the loop `portunus_drop` deliberately leaves open (fail-closed `state=dropped` by
  default) — promotes a freshly-created secret to `state=enabled` without a CLI round-trip.
  Pure metadata; no backend or value ever touched.
- Installed the `portunus-ask` skill at Claude Code's user scope (`~/.claude/skills/`) in
  addition to this repo's copy, so other Claude Code instances see it automatically —
  previously it was only visible inside this one repo.

## [0.11.0] - 2026-08-13

### Added

- **`portunus mcp`** — a stdio [MCP](https://modelcontextprotocol.io) server, a third OSTIARIUS
  entry point (alongside the CLI and the standalone UI) so other agents/harnesses can query and
  inject Portunus secrets directly, in-process, without ever asking a human for a key. Eight
  tools: `portunus_health`, `portunus_list`, `portunus_tree`, `portunus_ask_preview`,
  `portunus_bindings_show`, `portunus_discover`, `portunus_resolve_to_tempfile`, and
  `portunus_resolve_exec` — the last two are the injection tools, both using the same dual
  `name`/`tags` addressing as the CLI's own `inject`/`ask`, never raw `{{secret:NAME}}` syntax.
- **`portunus_resolve_exec`** — the "make the call for me" tool. Runs a caller-supplied command
  with a `{{secret}}` marker substituted through a capturing `subprocess.run` (30s timeout, not
  the CLI's default `execvp`) and returns only `{stdout, stderr, returncode}` — never the
  resolved command line, on any path including timeouts/exceptions. Verified live against the
  real Google Generative AI API using the real `demo-project-483920` Gemini key: a real API
  response came back, the key itself never appeared in the tool's result.
- **`portunus auth login <email>`** / **`portunus auth status [--json]`** — bounded auth
  lifecycle through Portunus instead of bare `gcloud`. `login` is a thin wrapper around
  `gcloud auth login` (still opens a real browser); `status` cross-references every configured
  `gcp-bindings.json` account against `gcloud auth list`'s credentialed accounts, per-binding.
  Not automatic reauth by design — a single control surface, not a reauth guarantee.
- Registered `portunus mcp` in this environment (`claude mcp add --scope user portunus`) and
  verified end-to-end via a raw JSON-RPC handshake/tools-list/tools-call script (this session
  cannot attach to a server registered mid-conversation).

## [0.10.0] - 2026-08-13

### Added

- **`group`/`related` metadata.** `Reference` gains a hierarchical `group` path (e.g.
  `project-y/supabase/auth`) and explicit `related` cross-references to other reference names
  -- additive, excluded from tag-matching, same precedent as description/purpose. `--group`/
  `--related` on `reg add`/`drop`/`retag`.
- **`portunus tree [--project X] [--json]`** -- the LLM-facing hierarchy/relationship query.
  Renders every reference's group as a real tree; a reference with no group renders under an
  `(ungrouped)` bucket rather than disappearing (the common case for freshly-discovered
  projects). `related` entries not in the current result set are marked `(unresolved)`, never
  dropped or erroring.
- **UI: DetailDrawer** shows and edits group/related through the same Move form/retag path.
- **UI: Project Explorer's Registered list now renders as a nested tree**, built client-side
  from the same data already fetched -- an independent TypeScript implementation of the same
  grouping rule as the Python CLI, verified to agree exactly against real data.
- Applied to the real vault: `demo-project-483920`'s Resend key pair grouped and
  cross-linked; **all 342 real `demo-cicd` secrets organized into ~20 real application groups**
  (event-api/dev+prod, social-engine/dev+prod, shindig, game-library, monitoring,
  orchestration, venues, stripe, and more) by naming convention, replacing an undifferentiated
  flat list with a real navigable structure in both the CLI and the live UI.

## [0.9.0] - 2026-08-13

### Fixed

- **Multi-account GCP bindings.** Found live: authenticating a second GCP account
  (`gcloud auth login`) silently broke access to every project governed by the first, because
  no Portunus GCP code path passed an explicit `--account=` -- everything followed gcloud's
  single mutable "active account" pointer. Both credentials were never actually lost (`gcloud`
  already stores multiple accounts simultaneously); the fix makes every GCP call explicit.

### Added

- `GcpProjectBinding` gains `account: str` -- a local gcloud CLI identity to use per project,
  mutually exclusive with a WIF binding on the same project (a minted token already carries
  identity). `GcloudBackend.access()` (the real value-fetch/injection path) and
  `discover.py::list_gcp_secrets()` (the exact path that broke live) both pass `--account=`
  when configured.
- **`portunus bindings set/show`** -- previously no CLI command existed to configure
  `gcp-bindings.json` at all (only `save_gcp_bindings()`, called by tests). `set` is an
  upsert (only passed fields change); `show` prints real account/WIF-audience values (a
  local-CLI-reading-its-own-config trust boundary, deliberately different from the UI's
  presence-only `wif_configured`).
- Verified live against two real GCP accounts in one session:
  `portunus discover --project demo-cicd` (342 secrets, `account=work@example.com`)
  immediately followed by `portunus discover --project demo-project-483920` (36 secrets,
  `account=personal@example.com`), both succeeding regardless of which account gcloud
  considered "active" -- and confirmed the pre-fix failure mode by removing the binding and
  reproducing the exact `Permission denied` error the user hit.

## [0.8.0] - 2026-08-13

### Added

- **Metadata write support.** `portunus reg add`/`drop` gain `--description`/`--purpose`/
  `--injected-as`; `Registry.retag()` can now update all three in place (no collision check --
  they're not tag-matchable). `--injected-as` reuses the existing `_parse_tags()` helper.
- **UI: metadata display + edit.** Console/Vault Map/DetailDrawer show description/purpose/
  injected_as when set; DetailDrawer's existing Move form gains the same three fields,
  editing through the same `portunus retag` path -- no second write surface.
- **`portunus discover --json`**, plus a new `wif_configured` boolean field (from
  `load_gcp_bindings()` -- never the WIF audience string itself).
- **UI: Project Explorer** (new third tab) -- a GCP-project-scoped view combining what's
  already registered (`/api/list`), what's discoverable in live GCP Secret Manager
  (`/api/discover`) with a single "Register all" action (the CLI's `--register` has no
  per-secret selection, so the UI never implies one), and a GCP-WIF-configured indicator.

## [0.7.0] - 2026-08-13

### Added

- **Richer secret metadata.** `Reference` gains `description`/`purpose`/`injected_as`
  (`{env: "env:VAR"|"file:path"}`) -- additive, non-tag-matchable, round-trips through
  existing registry files unchanged.
- **Keyless GCP backend (Workload Identity Federation).** Ported the tested `auth.py`
  module (`GCPWorkloadIdentityAuth`, `AWSWebIdentityAuth`, `assert_no_long_lived_cloud_keys`)
  from this repo's own `dos-81-keyless-wif` branch. `GcloudBackend` is now multi-project
  aware -- `PORTUNUS_HOME/gcp-bindings.json` (`0600`) maps project -> WIF audience; two
  references pointing at different GCP projects each mint against their own binding in
  the same process. Access tokens are 0600-tempfile-then-unlink, never logged/printed/
  returned. `portunus auth gcp [--project]` reports identity/scope/expiry only.
- **GCP secret discovery.** `portunus discover --provider gcp --project <id> [--register]`
  -- read-only enumeration of what already exists in a live GCP Secret Manager project
  (names + labels + create-time, never a value; `discover.py` holds no reference to any
  backend's `access()` method at all). `--register` writes not-yet-registered secrets as
  `state=requested` placeholders, description seeded from GCP labels, local name derived
  as `<project>-<sm-name>` to avoid cross-project collisions, never overwrites an existing
  reference. Manually validated against two real GCP projects.
- **LLM-facing "list keys for project" query.** `Registry.list_by_project()` -- metadata
  only, zero-to-many, a sibling method to `resolve_by_tags()` rather than an overload of
  it. `portunus list --project <id>` and `portunus ask "what secrets are available for
  X"` (new `list` intent kind, alongside fetch/add/rotate).
- **AWS Secrets Manager backend stub.** `AWSSecretsManagerBackend` -- `access()` raises
  clearly, zero AWS SDK/network calls. `PORTUNUS_BACKEND=aws` selects it; fixes a real
  gap found during implementation where an unrecognized backend kind silently fell
  through to the local-encrypted default instead of failing closed.
- README's ARCA/OSTIARIUS sections now narrate the full multi-backend vision (pluggable
  stores selected per-Reference by provider+project) with a worked discovery example.

## [0.6.0] - 2026-08-13

### Added

- **L2 plugin lifecycle groundwork (scope 1 of 2).** `GET /api/health` -> `{"status":"ok"}` --
  a trivial liveness signal, never touches the CLI/subprocess. `next.config.mjs` gains
  `output: "standalone"` so `node .next/standalone/server.js` is a single fixed entrypoint the
  Pantheon host can supervise (`start: node`), matching Janus/Consus/Mnemosyne. `manifest.json`
  gains a `capabilities` list and `health_endpoint`.
  Researched directly against `mdostal/pantheon-v2`'s actual contract code. Registering these
  facts in that repo's shared manifests (`pantheon.gods.yaml`, `plugins.manifest.yaml`,
  `docs/PORTS.md`) is scope 2 -- a separate PR against that repo, for operator review.

## [0.5.1] - 2026-08-13

### Added

- UI: a `⟳ rotation requested` badge in Console, Vault Map, and DetailDrawer wherever a
  reference has `tags.rotation_requested=true` (set by an agent's `portunus ask "rotate ..."`
  request, v0.3.0) -- closes a display gap, no backend change.

## [0.5.0] - 2026-08-13

### Added

- **CLI exposure for session storage.** `portunus session store|load|inspect|list|remove`
  wires the v0.4.0 session-storage library API into the CLI. `store` mirrors `drop`'s
  stdin-only-in discipline; `load` mirrors `resolve`'s tempfile-only-out discipline exactly --
  a session record contains real cookies/tokens, exactly as sensitive as a secret value, so it
  gets a `0600` temp file and only the path is ever printed. `inspect`/`list` are metadata-only.
  `store`/`load`/`remove` write audit entries; `inspect`/`list` don't, matching the existing
  unaudited-read convention.

## [0.4.0] - 2026-08-13

### Fixed

- **`LocalEncryptedBackend.load_session()` now enforces its own TTL.** Previously an expired
  session was returned identically to a valid one -- `load_session()` never checked its own
  `ttl.expires_at` metadata. Raises `SessionExpired` (a `BackendError`) by default;
  `allow_expired=True` opts out for metadata-only callers.

### Added

- `list_sessions()` -- enumerates every stored session's metadata (namespace/TTL/rotation/
  `expired`), never a session payload. Skips corrupt/undecryptable entries rather than failing.
- `inspect_session()` gains an `expired: bool` field.
- CONTEXT.md documents session-storage vocabulary (`SESSION_SCHEMA`, `store_session`, etc.)
  that shipped before this release (PAN-7831) but was never written down.

## [0.3.0] - 2026-08-13

### Added

- **Agent-initiated add/rotate requests.** `portunus ask` now recognizes add/rotate language
  (`intent_kind`, `intent.py`) and routes to a *request*, never a fulfillment — an agent can
  ask for a secret to be added (`--name`/`--tags` required — free text can't safely name
  something brand new) or flag an existing one for rotation, without ever supplying or seeing
  a value. Add creates a `state=requested` placeholder (`Registry.request()`); rotate sets a
  metadata marker (`Registry.retag()`) on the existing reference. Fulfillment still requires a
  human running `portunus drop`.
- **Move/re-tag.** `portunus retag <name> --provider/--project/--env/--tags` updates a
  reference's tags in place, rejecting any change that would collide with a different existing
  reference. A Move action in the UI's DetailDrawer does the same via a new `/api/retag` route.
- **`requested` lifecycle state** — fails closed via `Broker.check_injectable` exactly like
  `dropped`/`revoked`. Found and fixed a related gap: `check_injectable` used a
  dropped/revoked *denylist* that would have silently treated `requested` (or any future new
  state) as injectable; flipped to an enabled/locked *allowlist* so new states fail closed by
  default.
- **`--home <path>`** — explicit, per-invocation vault override for `PORTUNUS_HOME` (cross-repo
  targeting). Not automatic multi-vault federated search, which remains out of scope.
- UI: a distinct `requested` state pill in Console/Vault Map.

## [0.2.0] - 2026-08-13

### Added

- **Metadata-tag lookup.** `Reference` gains structured `provider`/`project`/`env` fields plus
  an open `tags{}` dict, alongside the existing `scope`/`kind`. `Registry.resolve_by_tags()`
  resolves a partial tag query to exactly one reference, or fails closed with `NoMatch`/
  `AmbiguousMatch` — never a guess. Existing references migrate additively via
  `migrate_legacy_tags()`. A coarse file lock now serializes registry writes.
- **`portunus find --tags ...`** — CLI lookup by tags, metadata only, never a value.
- **Boundary injection adapters.** `portunus inject --tags ... --target env|file` injects a
  resolved secret directly into a process environment variable or a templated `.env`/JSON/YAML
  file, via a new `SecretAdapter` abstraction (`EnvVarAdapter`, `FileAdapter`,
  `HttpHeaderAdapter`, `HttpBodyAdapter`). Every injection is boundary-safe (the value is never
  returned, printed, or logged, including on the failure path) and produces an
  `adapter_resolution` audit entry.
- **Semantic front door.** `portunus ask "<plain-language request>"` maps free text to a tag
  set via deterministic matching against the registry's own known vocabulary (`intent.py`),
  then resolves and optionally injects. Fails closed at both the parsing and resolution layers
  — never guesses. Ships with a thin Claude skill (`.claude/skills/portunus-ask/`) so an agent
  can invoke it as a tool call.
- **Standalone UI (`ui/`).** A localhost-only Next.js app: Console (default tab — faceted
  table + detail/audit drawer), Vault Map (second tab — cards grouped by provider/project), and
  a persistent Ask Bar side panel. Every API route shells out to the same gated `portunus`
  console script rather than reimplementing any gating logic in TypeScript. The add-secret
  form is the sole human-plaintext-entry point, mirroring `portunus drop --stdin`.
- `portunus audit --json [--secret SM_NAME]` — machine-readable audit output for UI/tooling
  consumers.
- `portunus drop` now accepts `--provider`/`--env`/`--tags` so newly-added secrets can carry
  the full tag schema.

### Changed

- `portunus ask` without `--target` is now a resolve-only preview (success, not an error) —
  lets a caller see the match before committing to an injection target.

## [0.1.0] - 2026-07-07

Initial release: reference registry, OSTIARIUS boundary-only resolver, Petitio approval-gate
broker, ARCA backends (local-encrypted default, GCP Secret Manager, mock), tamper-evident
audit chain, and the `portunus` CLI (`reg`, `drop`, `resolve`, `gate`, `approve`, `grant`,
`state`, `status`, `audit`, `verify`). Arca session vault storage (TTL/rotation-metadata
browser session persistence) added in the same line via PAN-7831.
