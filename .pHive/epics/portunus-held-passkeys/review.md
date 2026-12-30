# Grill and security review — PANT-4516

Date: 2026-12-30. Two independent review agents examined the proposed design
and relevant repository code. This is a design review, not implementation
verification or permission to enable production signing.

## Grill verdict

Feasible, but not ready to implement safely or claim end-to-end delivery.

- Native Bitwarden create/read/edit/restart behavior needs live evidence;
  the existing adapter does not establish native passkey support.
- The vault subprocess must be inside a protected signer boundary, with no
  agent-readable session. Document encrypted persistence as permitted.
- Persist before registration response; reconcile ambiguous writes and
  prevent concurrent edits from dropping unrelated data.
- Linux needs both backend selection and platform-independent capability
  loading in T3. T3 currently has no dev branch, and GitHub issues are disabled.
  Track its separate repository story in Multica without targeting main.
- The Linux two-sign-in proof remains mandatory and unrun.

## Security verdict

Conditional design approval only; storage and OS isolation evidence remain
blocking requirements before enabling an implementation.

- Environment-derived identity and ancestry hints cannot authenticate the
  browser. Use a protected service identity, narrow authenticated transport,
  and protected executable/configuration; verify that the agent cannot read
  vault/session/state or invoke a trusted ceremony directly.
- Require explicit fail-closed signing authority. Existing role enforcement
  is default-off and is not enough for this interface.
- `Broker.check_after_read` checks new gated aliases, not fresh revocation or
  roles. Atomically recheck lifecycle/authority, consume consent and persist
  ceremony state before response release.
- Deny generic access by backend identity as well as type. Include aliases,
  discovery, export, copy, migration and rotation in the boundary inventory.
- Do not reuse raw Bitwarden stderr or chained subprocess timeout exceptions.
  Bound captured output and sanitize every failure path.
- Keep site passkeys separate from approval-verification credentials. Truthful
  UP requires exact-ceremony human presence; UV stays false and required UV
  fails. Bind origin and document identity independently of renderer inputs.
- Audit/state failure suppresses responses; replay protection survives restart.

All findings above are incorporated as requirements in `plan.md`. They have
not been tested as implemented behavior. Gate 1 is blocked here because no
Bitwarden executable or unlocked test session is available; the deployed
isolated signer identity/transport also remains to be established.

## Evidence ledger

| Check | Result |
| --- | --- |
| Portunus baseline inspection | dev d711203a09cf146db93da145fd2b65c1eedb92e6 |
| Existing passkey purpose | Human-approval verifier; no held site-key signer |
| `command -v bw` and environment-presence check | CLI absent; BW_SESSION absent; no secrets read |
| T3 `dev` content lookup | HTTP 404; default branch query returned main |
| T3 Passkeys.ts read | darwin-only backend and packaged-darwin-only metadata |
| T3 issue lookup | GitHub issues disabled |
| Native Bitwarden round-trip | NOT RUN |
| Isolated service deployment | NOT VERIFIED |
| Linux registration/restart/sign-in | NOT RUN |
| Full local build/test gate | NOT RUN; runtime reserves heavy/full gate for dragon |

This planning delivery must not close the parent feature issue.
