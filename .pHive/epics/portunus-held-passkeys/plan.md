# Portunus-held site passkeys — PANT-4516

Status: planning; implementation and Linux proof are not complete.
Baseline: Portunus `d711203a09cf146db93da145fd2b65c1eedb92e6` (dev).
Requested sequence: plan, collaborative grill, security review, execute, verify.

## Existing behavior and scope

`src/portunus/passkey.py` and `docs/passkeys.md` implement verification of
human approvals. They retain public keys, not site-login private keys. Keep
that API and its storage separate from this feature; do not overload
`portunus passkey verify` or use a held site credential to approve its own use.

`totp.py` defines the registry's supported secret types. `Resolver._fetch`
blocks TOTP seeds from ordinary injection; `Resolver.otp` gates access and
returns only a derived code. Use that boundary pattern, but do not assume
its name-scoped approval is sufficient for a WebAuthn ceremony.

`bitwarden.py` currently supports login fields and custom fields, not native
passkey records. `_get_item` can read complete item JSON; `_edit_item` sends
base64 JSON through stdin. Neither is yet a validated passkey storage adapter.
The existing subprocess error/timeout handling also needs a passkey-specific
safe error boundary: raw stderr, exception causes and subprocess input must
not escape into diagnostics.

Deliver one Portunus implementation PR for storage, signing, policy, CLI and
tests. The browser integration is a separate story because it changes another
repository, `mdostal/t3code`. Do not split Portunus into layer-only stories.

## Decisions

1. Introduce `secret_type=passkey`, with immutable credential ID, RP ID and
   user handle binding. Prefer a separate `site_passkey.py` and a distinct
   `portunus site-passkey` command group. Never offer a raw-sign-digest API or
   a tool that returns the key. Use established crypto/WebAuthn libraries.
2. Initial implementation does not provide user verification: UV is false;
   requests requiring UV fail before key access. A generic approval, unlocked
   vault, browser focus or agent-provided Boolean is not user verification.
   Supporting UV later requires a separately reviewed, authenticator-bound
   local verification mechanism. It must not use a held site key recursively.
3. User presence still needs a real person. A trusted local prompt displays
   the RP, account and action and confirms the exact pending ceremony. An
   unattended agent request or focused browser alone cannot set UP. This
   allows phone-free sign-in, not silent user impersonation. Policy approval
   and the WebAuthn UP/UV facts remain separate concepts.
4. Default to a dedicated passkey-only vault identity/access boundary. A
   separate item or folder in the same accessible vault is not isolation.
   If the owner elects shared storage, document the combined compromise risk;
   do not describe it as independent second-factor protection.
5. Registration requires owner acknowledgement that a phone/security key or
   another recovery method remains usable. Portunus never removes it. A
   checklist is an acknowledgement, not proof the other method works.

## Security boundary and ceremony contract

The trusted browser main process supplies the committed main-frame origin,
not a renderer-supplied origin string. Portunus checks the origin against the
requested RP and the credential's stored RP; a credential RP must match the
requested RP exactly. For an initial narrow implementation allow exact HTTPS
host/RP matches only; reject parent-domain RP requests with a clear unsupported
result until validated suffix/public-suffix handling is added. Explicit
localhost test mode must be separate from production configuration. Reject
cross-origin frames, opaque origins, malformed URLs and unsupported extensions.
Apply a single canonical IDNA/host policy rather than string suffix matching.

Use a bounded, versioned create/get protocol over an authenticated local
channel. Bind its one-time pending record to operation, origin, RP, challenge,
account, credential selection, browser document identity and expiry. Construct
clientDataJSON within the trusted boundary and sign its exact bytes. Do not
trust caller flags for UP, UV, crossOrigin, backup state, counter or origin.
Reject unsupported algorithms/attestation/extension requests explicitly.
Define limits for challenges, credential lists, user handles and JSON size.
Return only standard public credential response fields or fixed safe errors.

A same-user shell with access to the unlocked vault, broker state or a
browser IPC capability can bypass a Python API's promises. Production needs
an OS/service isolation boundary keeping vault credentials and protected
state out of the agent identity, plus authenticated browser transport.
A CLI available to the agent must not be able to invent a trusted browser
ceremony. The concrete service identity, transport authentication and trusted
human prompt must pass security review before implementation is enabled.

Check lifecycle, caller roles and any gated approval before storage access;
bind approval to the exact ceremony and consume it once. Recheck registry
identity/state after vault reads and before releasing a response. Serialize
credential updates and cancellation. Expiry, abort, navigation and restart
invalidate pending ceremonies; retry requires new consent. Never use a
Promise timeout that leaves a signing child running.

The existing `Broker.check_after_read` only checks newly gated aliases; it
does not provide the required lifecycle/roles recheck. Add an atomic final
authorization step. `Identity.from_env` is not authenticated caller identity,
and the current default-off RBAC mode is insufficient: require an explicit
signing grant even when generic role enforcement is disabled. Protect backend
credential identity, not only a mutable reference's `secret_type`, so aliases
and retagging cannot route key material through a generic reader.

Persist registration successfully before releasing its public response.
For an ambiguous storage write, reconcile by credential ID before retrying;
never blindly create a second credential. Specify conflict detection for
concurrent item edits and preserve unrelated fields/native credentials.
Choose and document a counter/backup policy supported by the tested storage
model, not a local counter that regresses across devices. Record one signature
event per issued assertion, without challenge, signature or key contents;
ordinary policy/refusal events may be separate. Append successfully before
releasing the response, and fail closed if audit persistence fails. An audit
event means the response was issued/authorized, not that the remote site
accepted it. Test crash/retry behavior explicitly.

The private key can exist in trusted process memory and encrypted vault
storage only. The Bitwarden storage process is part of that trusted boundary;
"never leaves Portunus" excludes agent/browser access, not the necessary
encrypted vault persistence. No plaintext tempfile, command argument,
environment variable, exception, log, tracing payload or model-facing output.
Review generic resolve, exec, HTTP, file, export, copy, migration and backup
paths so no generic API can extract it. Python cannot guarantee memory
zeroization; deployment must address core dumps/swap and document that limit.

## Gate 1: prove native Bitwarden storage before choosing a schema

Use a dedicated throwaway account/item, an owner-unlocked session delivered
only to the trusted process, and pinned/reported CLI/server versions. Do not
inspect or export the owner's existing vault.

1. Register a disposable passkey through a supported Bitwarden client.
2. Read that item through `bw get item` inside a capture-only harness. Emit
   booleans and field names only. Establish whether `login.fido2Credentials`
   contains sufficient usable key material; do not print the JSON or key.
3. Create a new disposable native credential record using a library-generated
   key, then read it back. Verify a signature in memory using its public key.
4. Edit unrelated fields and verify the native record survives. Restart the
   process, sync/re-read, then verify again. Exercise malformed/absent records,
   a locked session, timeout, failed write and stderr containing a sentinel.
5. Scan captured outputs and test-created files for the in-memory sentinel
   without printing matches. Check subprocess arguments and exception chains.
   Clean up only the specific disposable items created for the probe.

Reports about `bw export` are not evidence for `bw get item`, and successful
read is not proof that create/edit preserves native credentials. If this
matrix fails, stop and record the unsupported behavior. Do not silently fall
back to custom fields or plain JSON notes. No production registration before
the probe and the separate boundary review pass.

Observed here on 2026-12-30: `bw` is absent from PATH and `BW_SESSION` is not
configured. No vault contents were read. Installing the CLI alone cannot
supply the missing owner-unlocked disposable vault. This gate is unrun.

## Browser story

Tracked separately as PANT-4519 (child of PANT-4516), currently backlog.
GitHub issues are disabled for this fork and no dedicated T3 Multica project
was found, so the cross-repository story is retained in the Portunus project.

Read-only inspection of `mdostal/t3code` found default branch `main`; querying
`dev` returned 404. Respect the operator's dev-only rule: establish an approved
working branch before code changes; do not target main.

`apps/desktop/src/preview/Passkeys.ts` has two Linux blockers: `backendFor`
selects macOS only, and metadata loading itself is restricted to packaged
macOS. Changing only `backendFor` cannot enable Linux. Preserve the existing
native macOS and Windows paths. Adapt the existing `PasskeyBackend` create/get
interface, with capability detection that fails closed when Portunus is absent.

Preserve main-frame origin derivation and focus checks; add document identity
binding (same-origin navigation must also invalidate a ceremony), cancellation
that actually stops pending work, and a trusted human confirmation path.
Do not put a Bitwarden session or a private key into Electron or its renderer.
Do not expose the signer through a renderer-controlled executable path.

## Execute and verify

After storage and trust-boundary gates pass, implement with focused tests:

| Requirement | Required evidence |
| --- | --- |
| Native vault persistence | Real disposable create/get/edit/restart matrix above |
| Registration and assertion | Independent WebAuthn verifier accepts public responses; private key never returned |
| Domain enforcement | Exact RP binding; look-alike, suffix, Unicode, URL-userinfo, port, opaque and cross-origin cases |
| Caller and policy gates | Revoked/used/gated/wrong-role requests denied before key read; post-read revocation denied |
| Human facts | UP absent without actual confirmation; UV never set; required UV refused; replayed confirmation denied |
| Credential isolation | Wrong account, allowCredentials/excludeCredentials, duplicate and discoverable credential cases |
| No generic extraction | Registry/type changes cannot route passkeys through generic resolve/export/copy/migration paths |
| Audit and failures | One signature event; safe failures on audit/vault errors; concurrent use, abort and crash/retry covered |
| Browser lifecycle | Timeout and same-origin/cross-origin navigation cancel; app restart preserves only vault credentials |
| Leak boundary | Sentinel absent from outputs, logs, tempfiles, argv, exceptions and generic API responses |

Run targeted Python tests on hive only. The full suite and Linux browser
integration gate run on dragon, per runtime instructions. Record exact
commands, versions, commits and redacted results. Do not label mocks as live
Bitwarden evidence or macOS tests as Linux proof.

Final acceptance: on an owner's visible Linux browser, register on an agreed
WebAuthn test site, authenticate, restart the browser, authenticate again,
refuse a look-alike origin, and inspect outputs/logs/test-created files without
printing private material. Retain the owner's independent recovery method.
An independent reviewer must evaluate this evidence before the review squad
merges; this plan alone does not complete PANT-4516.

## Sources

- Repository paths above, inspected at the baseline commit.
- [T3 Code passkey bridge](https://github.com/mdostal/t3code/blob/main/apps/desktop/src/preview/Passkeys.ts), read 2026-12-30; branch reference is mutable.
- [Bitwarden CLI documentation](https://bitwarden.com/help/cli/), read 2026-12-30: item operations and unlock/session model. Native passkey round-trip support remains unverified.
- [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/), read 2026-12-30: RP binding and distinct user presence/user verification semantics. The exact-host policy above is an intentionally narrower initial product scope.
