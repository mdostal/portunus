# Approval proofs for chats and calls

A [passkey](passkeys.md) proves that a person approved one exact thing, but it needs a browser. A chat bot, a text thread or a phone agent can't carry one. `portunus proof` gives those channels the same answer from other methods: **did this person approve exactly this, and how was it checked?**

Three programs take part:

- **The channel** (a chat bot, a phone agent) asks the person and passes what they entered straight to `portunus proof issue`.
- **Human Review** runs `portunus proof verify --json` to check the proof. This follows its channel contract (`guide/channels.md`, `human-review.proof-verify/1`).
- **Portunus** is the only one that decides whether an answer is good.

## Methods

| Method | What the person gives | Strength | Phishing-resistant | State |
|---|---|---|---|---|
| `totp` | 6-digit code from an authenticator app | 1 | no | available |
| `hardware-code` | Code from a hardware token, counter (HOTP) or time (TOTP) based | 2 | no | available |
| `key-pair` | A signature over the payload by a key they hold: Ed25519, ECDSA P-256/P-384, or RSA of 2048 bits or more (PKCS#1 v1.5 or PSS, SHA-256) | 3 | yes | available |
| `passkey` | WebAuthn on Human Review's page (`portunus passkey`) | 3 | yes | available, browser only |
| `master-pass` | Master pass in three parts, for calls | – | – | planned (PANT-3806) |

When several methods are given together, the answer's `method` is their names in sorted order, joined by `-and-` (for example `key-pair-and-totp`). The strength of a combination is the strongest method plus one for each other method, and is never more than 4. Only a combination reaches 4.

To find out how strong a method is:

```sh
portunus proof methods --json                          # every method, its strength, which are on
portunus proof methods --person alice@example.com      # also: what she has set up
portunus proof methods --method key-pair-and-totp      # {"strength": 4, "factors": [...], ...}
```

## Owner setup (own terminal, or a passkey)

No method is on until the owner turns it on. Setup is never done from a channel. Each step needs the owner at their own terminal, which uses the same rule as `portunus approve`: no agent markers, a TTY, and the approval authenticator code once one is enrolled.

```sh
portunus proof config --enable totp --enable key-pair      # turn methods on
portunus proof config --together 2                         # every answer must use two methods
portunus proof config --owner olive@example.com            # whose passkey may do setup (below)

portunus proof enroll --person alice@example.com --method totp --new-seed      # shows an otpauth:// link once
portunus proof enroll --person alice@example.com --method totp                 # asks for an existing seed
portunus proof enroll --person alice@example.com --method hardware-code --kind counter
portunus proof enroll --person alice@example.com --method key-pair --public-key alice.pem
portunus proof remove --person alice@example.com --method totp
```

- Seeds are typed into a hidden prompt, never given as arguments. Enrolment checks a current code from the app or token before it saves the seed.
- Seeds are kept encrypted in `$PORTUNUS_HOME/proof-methods.enc.json`. `proofs.json` holds public keys, counters, open proofs and failure counts.

**Using a passkey instead of the terminal.** An owner named with `config --owner` can allow a `key-pair` enrolment, or any `remove`, from their passkey. Get the hash for exactly that step, have the owner sign it with their passkey (`portunus passkey challenge`, then the browser), and pass the `votum.verify/1` request on stdin:

```sh
portunus proof setup-hash --action enroll --person alice@example.com --method key-pair --public-key alice.pem
portunus proof enroll --person alice@example.com --method key-pair --public-key alice.pem --passkey < votum-request.json
```

A `totp` or `hardware-code` seed is always set up at the terminal. A seed sent from afar would pass through a channel. `config` only works at the terminal.

## Issuing a proof (the channel)

The channel sends the Human Review challenge `payload` it was given, plus what the person entered, on **stdin**. `proof issue` has no argument for a code.

```json
{"format": "portunus.proof-issue/1",
 "payload": {"purpose": "human-review.channel-answer/1", "requestHash": "<64 hex>", "choice": "approve",
             "person": "alice@example.com", "channel": "telegram", "nonce": "...",
             "expiresAt": 1800000120000, "acknowledged": true},
 "payloadHash": "<optional: refused if it does not match>",
 "answers": [{"method": "totp", "code": "123456"},
             {"method": "key-pair", "keyId": "<32 hex>", "signature": "<base64url>"}]}
```

- Portunus computes `payloadHash` itself, as the SHA-256 of the payload's canonical JSON, the same rules Human Review uses. The proof can only stand for that request hash, choice, person and channel.
- A `key-pair` signature covers the bytes `portunus.key-pair-proof/1\n` followed by the payloadHash (64 lowercase hex, ASCII). `keyId` is the first 32 hex characters of the SHA-256 of the key's SubjectPublicKeyInfo DER. `setup-hash --public-key` and `enroll` both print it.
- The payload must not have expired, and may live at most 10 minutes. Each payload gets one proof only.

The answer:

```json
{"proof": {"type": "portunus-proof", "proofId": "<32 hex>"},
 "payloadHash": "...", "person": "alice@example.com", "channel": "telegram",
 "requestHash": "...", "choice": "approve", "method": "key-pair-and-totp",
 "factors": ["key-pair", "totp"], "strength": 4, "checkedAt": 1800000000000, "expiresAt": 1800000120000}
```

`expiresAt` (in ms) is the payload's expiry or five minutes from now, whichever comes first. The channel gives `proof` to Human Review.

## Verifying a proof (Human Review)

Human Review config: `"proofs": {"command": ["/home/you/.local/bin/portunus", "proof"]}`. It runs `portunus proof verify --json` with:

```json
{"format": "human-review.proof-verify/1", "payloadHash": "...", "person": "alice@example.com",
 "channel": "telegram", "proof": {"type": "portunus-proof", "proofId": "..."}}
```

and gets back, with exit code 0:

```json
{"verified": true, "payloadHash": "...", "person": "alice@example.com", "channel": "telegram",
 "method": "totp", "checkedBy": "portunus", "requestHash": "...", "choice": "approve",
 "factors": ["totp"], "strength": 1, "checkedAt": 1800000000000, "expiresAt": 1800000120000}
```

A proof is used up by the first attempt to verify it, good or bad. Otherwise the answer is `{"verified": false, "reason": "...", "message": "..."}` with exit code 1.

## Refusals

| Reason | Meaning |
|---|---|
| `bad_code` | The code is wrong, or was used already (a code works once) |
| `bad_signature` / `unknown_key` | The signature doesn't match this payload, or the key isn't this person's |
| `not_enrolled` | The person doesn't have that method set up |
| `replayed` | A proof was already given for this challenge |
| `too_late` / `expiry_too_far` | The challenge has expired / claims to live more than 10 minutes |
| `hash_mismatch` | The `payloadHash` given isn't the payload's hash |
| `method_off` / `not_enough_methods` | The owner hasn't turned that method on / asks for more methods together |
| `too_many_failures` | Too many wrong answers for this person; wait, or use the passkey |
| `unknown_proof` / `proof_expired` | Verify: the proof is unknown or used up / has expired |
| `payload_mismatch` / `person_mismatch` / `channel_mismatch` | Verify: the proof was given for something else |
| `refused_agent` / `needs_terminal` / `needs_owner` / `bad_authenticator_code` | Setup was not done by the owner |
| `state_unreadable` | `proofs.json` or the seed vault is damaged. Nothing is accepted until the owner looks at it |

## Wrong answers and waiting

Wrong answers (`bad_code`, `bad_signature`, `unknown_key`, `not_enrolled`, `replayed`) count **per person**, across every method and channel. After three, the person must wait 30 seconds, and each further wrong answer doubles the wait, up to an hour. A refused attempt during a wait is not counted, and a good answer clears the count.

Someone on a channel can make the owner wait on channels, but **never on the passkey**: `portunus passkey` doesn't read this count, so the owner can always answer on Human Review's page.

## What never leaks

What the person enters goes from the channel straight to Portunus on stdin. It never appears in an argument list, an answer, an error message, the audit log or the state file. Tests check this. Seeds never leave the encrypted vault.

## Audit

Every check is a line in the audit log with who (`proof:<person>`), the method, the channel, the payload and request hashes, the choice, the proof id and the result (`ok` or `refused:reason:<why>`). The actions are `proof_issue`, `proof_verify`, `proof_enroll`, `proof_remove` and `proof_config`.
