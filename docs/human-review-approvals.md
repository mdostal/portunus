# Approve requests in Human Review, with a passkey

Portunus can also send a request that waits for the owner to Human Review. The owner then approves or refuses it with a passkey, for example from a phone. **Portunus checks the passkey signature itself.** Human Review saying "approved" is never enough.

This is **off by default**. Without it, nothing changes: the owner answers at the terminal (`portunus approve`, `portunus access decide`), as before.

## What gets offered

- `request-approval`: once a person has turned this on, every request that waits for the owner.
- `access request`: only requests that the approver plugin escalated to the owner. If Votum is configured, its rules still decide first. Without Votum, every request goes to the owner, and so also to Human Review.

The agent's answer then says it is waiting for the owner and includes a link:

```json
{"status": "pending", "waiting_for": "the owner",
 "message": "Waiting for the owner. They can answer in Human Review (https://review.example.com/portunus/<hash>) with a passkey, or at their terminal.",
 "human_review": {"offered": true, "url": "https://review.example.com/portunus/<hash>",
                  "request_hash": "<64 hex>", "answer_by": 1767000000}}
```

When an item is kept to the terminal, the answer says `"human_review": {"offered": false, "why": "..."}`. The same happens if the offer failed for any reason; the terminal still works.

## Set it up

Only a person can turn this on or change it: at their own terminal, or with a passkey. Agents are refused (`refused_agent`), and so is anything without a terminal (`needs_terminal`). If an authenticator factor is enrolled, the terminal also asks for its code.

```
portunus review config --enable --url https://review.example.com --approver alice
portunus review config --answer-minutes 30
portunus review config --terminal-only bank-login        # never answerable from Human Review
portunus review config --allow-powerful laptop-sudo      # lift the powerful default for one item
portunus review show                                     # the current settings (read-only)
```

- `--url` must be one of the origins in `passkey-config.json`. Passkeys only work on the site they were made for, so any other address would make every answer fail. You get `origin_mismatch` instead.
- Each `--approver` must be a person with at least one passkey (`portunus passkey list`).
- There is no way to add a passkey through this path. Passkeys are enrolled only as described in [Passkeys](passkeys.md).

To change settings with a passkey instead of at the terminal, run the command with `--hash`. It prints the `payloadHash` for exactly that change and saves nothing. Then have an existing approver sign it (`portunus passkey challenge --payload-hash <hash> --person <p>`), and run the same command with `--passkey` and the `votum.verify/1` proof on stdin. A proof for other settings, or from someone who is not already an approver, is refused (`needs_person`).

The settings live in `$PORTUNUS_HOME/human-review.json`. Every change is audited as `review_config`, with who made it and how (`terminal`, `terminal+totp` or `passkey:<person>`).

## How Human Review talks to Portunus

Human Review pulls, as it does from Votum, but through the CLI. Portunus listens on no port and holds no Human Review token.

```
portunus review list --json                      # requests waiting there
portunus review get <requestHash> --json         # the exact request document
portunus passkey challenge --payload-hash <h> --person <p>
portunus review decide --json < decision.json    # the signed answer
```

The page lives at `<url>/portunus/<requestHash>`.

### The request document (`portunus.human-request/1`)

This is what the page shows. It holds metadata only and never a value:

| Field | Meaning |
|---|---|
| `requestId`, `kind` | The Portunus request and whether it is an `approval` or `access` request |
| `question`, `item`, `itemHash` | What is asked for: the item (reference, kind, service, account…) and a hash of it |
| `reason`, `ifRefused` | The agent's reason, and what happens if the owner refuses |
| `requester` | The name the agent gave, with `"verified": false`. Portunus cannot check it |
| `scope` | `action`, `once`, `access`, `seconds` (how long access lasts) and `startsWhen: "approved"` |
| `links` | Source links the agent gave (for example the ticket) |
| `amount`, `merchant` | For payment cards |
| `approvers`, `createdAt`, `expiresAt` | Who may answer, and by when |
| `terminal` | The command that shows the same request at the terminal |

`requestHash = sha256(canonical_json(document))`. Every field is part of the hash.

### The decision (`portunus.human-decision/1`)

```json
{"format": "portunus.human-decision/1", "requestHash": "<64 hex>",
 "choice": "approve", "person": "alice", "reason": "optional",
 "proof": { "...": "the browser's WebAuthn assertion, as for passkey verify" }}
```

The passkey must sign exactly

```
payloadHash = sha256(canonical_json({requestHash, choice, reason?, person}))
```

This is the same payload as Human Review's Votum bridge (`portunus passkey challenge --payload-hash <payloadHash>`).

`decide` answers `{"accepted": true, "choice", "requestId", "status", "person", "credentialId", "channel": "human-review", "kind"}`, or `{"accepted": false, "reason", "message"}` with a non-zero exit code.

## What Portunus checks

All of these run under the same lock every answer takes, on the request as read again:

| Reason | When |
|---|---|
| `off` | Human Review approvals are switched off |
| `unknown_request` | Portunus did not offer that hash, or no longer waits for it (already answered, refused or expired) |
| `unknown_approver` | The person is not an approver, now or when the request was offered |
| `late` | The time to answer is over |
| `terminal_only` | The item is kept to the terminal (also when this changed after the offer) |
| `request_changed` | The request or the item changed after it was shown. The rebuilt document no longer matches the hash |
| `payload_mismatch`, `bad_signature`, `unknown_credential`, `unknown_challenge`, `challenge_expired`, `malformed_proof`, … | The passkey check failed. See [Passkeys](passkeys.md#check-a-proof) |
| `malformed_decision` | The decision is not one well-formed object |

The challenge is used up before anything is judged, so an answer can't be replayed. A refusal changes nothing in Portunus, and the request keeps waiting.

## After the answer

- **Approve:** for `request-approval`, the one use is granted to that requester. The 10-minute window starts at approval, not when the request was made. For `access request`, access is granted for the requested time.
- **Refuse:** the request ends in Portunus, as a refusal at the terminal would.
- **Answer in one place, closed in the other:** after an answer in Human Review, the terminal sees the request as answered. After an answer at the terminal, `review list` drops it, and a later `decide` gets `unknown_request`.
- **Human Review is down or never answers:** nothing is approved. The request waits until the terminal answers or it expires.

### Time to answer

A phone needs time: finding it, unlocking it, reading the request. A request offered to Human Review therefore waits `answer_minutes` (default 60, from 5 to 1440). Only the time to *answer* grows. The 10-minute window to *use* an approval still starts when it is given. An access request never waits longer than its own expiry.

## Audit

| Action | Detail |
|---|---|
| `review_offer` | `offered request:<id> hash:<prefix> until:<time>` |
| `review_decide` | `ok choice:<c> by:<person> passkey:<credential id> channel:human-review request:<id>` |
| `review_decide` | `refused:<reason> channel:human-review request:<id>` |
| `review_config` | What changed, by whom and how |

The request's own entries (`approve`, `access_decision`) also name the person and the channel. An access grant records the approver as `<person>:<credential id>` with the factor `human-review:passkey`.

## Items kept to the terminal

- **Rotations** are always terminal-only.
- **The most powerful items are terminal-only by default:** system, sudo, root, admin and master passwords, the login keychain, disk and vault passphrases, and recovery codes (by kind or tag). The owner can lift this for one named item with `--allow-powerful NAME`.

  *Why:* approving one of these hands over the whole machine or every other account. A phone is the device most likely to be lost, shoulder-surfed or approved by reflex. Walking to the desk costs a minute.
- Any other item can be kept to the terminal with `--terminal-only NAME`.

## Limits

Read these before you rely on this for something that matters.

- **There is one set of passkeys,** the one in the Portunus home that holds the secret. Human Review's verifier command must run with the same `PORTUNUS_HOME`, a fixed absolute command and a clean environment. Otherwise every challenge is unknown and refused.
- **Anything that runs as the same OS user can edit this home's files:** the settings, the requests, the offers and the passkeys. It could add its own passkey or approver, or approve a request directly. The agent-marker and TTY checks stop agents that use Portunus as intended, not a hostile process with file access. Only a separate system user stops that; see [Access control](access-control.md) and the [passkey limits](passkeys.md#limits).
- **The page must be trusted to show the real request.** The passkey device shows only the site's name. The page and the server behind it must show the document as `review get` returned it.
- **The requester name is not verified.** It is whatever the agent said, and the page says so.
