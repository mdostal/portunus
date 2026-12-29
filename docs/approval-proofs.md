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
| `master-pass` | Master pass in three parts (an image in words, a number, a phrase), for calls | 1 | no | needs its security review first ([below](#master-pass-for-calls)) |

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

## Master pass (for calls)

A phone call can't carry a code app or a key. The master pass is three parts the person says: an **image** described in words ("a ... doing ..."), a **number** and a **phrase**. It is one method among the others, with strength 1, and stays off until the owner sets it up.

**It needs an independent security review before it approves anything real.** Until the review is recorded (`MASTER_PASS_REVIEWED` in `proof.py`), `proof config --enable master-pass` is refused with `needs_review`. For testing, `--before-review` turns it on anyway; the audit line then says `review:skipped` and `proof methods` reports `"reviewed": false`.

### Setup (owner's terminal only)

```sh
portunus proof config --enable master-pass --before-review    # until the review is done
portunus proof enroll --person alice@example.com --method master-pass            # all three per call
portunus proof enroll --person alice@example.com --method master-pass --ask 2    # two of three per call
```

- Each part is typed twice into a hidden prompt. No example is shown, because people copy examples. If the two entries differ, nothing is saved (`pass_mismatch`).
- Weak parts are refused (`weak_pass`). The image and phrase need at least 3 words and 12 letters, must not be one word repeated, and must not be a well-known phrase. The number needs at least 4 digits, and must not be one digit repeated, a counting run, a year (1900 to 2099), a well-known number or the same digits twice. The image and phrase must differ, and neither may contain the number. The message names the part and the rule, never what was typed.
- Setup and changes happen only at the owner's terminal: `--passkey` is refused (`needs_terminal`), and so are agents and pipes. Enrolling again replaces the pass, and the old one stops working at once.

### What is stored

Only scrypt hashes (N=2^15, r=8, p=1, a random 16-byte salt per person), kept in the encrypted vault. The three parts are hashed **together**, never one at a time, so a stolen file can't be attacked part by part. With `--ask 2`, each pair also gets a hash, but a single part never does. Trade-off: a thief who cracks a pair can then attack the third part alone. Use `--ask 2` only when calls may be overheard.

### Spoken and written answers agree

Before hashing, every part is reduced to one form. Accents are dropped, case doesn't matter, apostrophes are dropped and other punctuation is ignored. "&" is "and". Filler words ("um", "uh", "er") are dropped. Number words become digits, read the way people say them: "Seven nine", "79", "7-9" and "seventy-nine" are all `79`; "nineteen eighty four" is `1984`; "one hundred and five" is `105`. In the number part only, "oh" is zero ("oh oh seven" is `007`). A different word is still a different answer: "a giraffe" and "the giraffe" don't match.

### On a call

```sh
portunus proof ask --person alice@example.com
# {"person": "...", "method": "master-pass", "parts": ["image", "phrase"], "entries": ["voice", "private-field"], "withCode": false}
```

The channel asks for the parts named in `parts`. It then sends them in its `proof issue` answers:

```json
{"method": "master-pass", "entry": "voice", "parts": {"image": "...", "phrase": "..."}}
```

- **`entry`** says how the pass was taken: `voice` (spoken on a call) or `private-field` (a hidden input that the channel does not keep). Anything else, such as a pass typed into a chat that keeps the message, is refused with `needs_private_entry`. In a written chat, use another method or a private field.
- **Asking for two parts (`--ask 2`).** The asked pair stays the same until it is answered right, so hanging up and calling again doesn't draw a new pair. After a good answer, the next pair is always a different one. Someone who overheard one call therefore knows only one of the next two parts. Giving parts other than the ones asked is refused with `wrong_parts`. This isn't counted as a wrong try, and it reveals nothing about the pass.
- **With a rolling code.** `proof config --pass-with-code` makes every master-pass answer also carry a `totp` or `hardware-code` answer (otherwise `needs_code`). The result is `master-pass-and-totp`, strength 2. A caller can also require it through `--together 2`, or by checking `factors` in the verified proof. `--pass-alone` turns this off again.
- **A wrong try says nothing about which part was wrong.** Every mismatch is `bad_pass`, "the master pass is wrong".

### Three tries, growing waits, the owner is told

Three wrong answers to one challenge end it (`attempt_ended`). The challenge can't be answered again, even correctly, and the channel must ask Human Review for a new one. This holds for every method. Wrong answers also count per person, with the growing wait below. When an attempt ends, or a person starts waiting, Portunus runs the owner's alert command:

```sh
portunus proof config --notify-command "/usr/local/bin/alert-owner --via sms"
```

The command gets one JSON object on stdin, with no part of what was said: `{"format": "portunus.proof-alert/1", "at": <ms>, "event": "attempt_ended" | "waiting" | "method_off", "person", "channel", "method", "failures", "waitSeconds", "reason"}`. It is given 10 seconds. A failing command never changes the answer, and it is audited as `proof_notify` `refused:reason:notify_failed`. Point it at a channel other than the one being attacked.

### After a suspected leak

```sh
portunus proof off --method master-pass --reason "overheard on a train"
```

One command switches the method off everywhere. It turns the method off in the config, forgets every person's pass, drops open proofs and asks that used it (verifying one then fails with `unknown_proof`), audits `proof_off` and alerts the owner. It needs no owner check, so an agent can pull it for the owner mid-call, because it can only make Portunus accept less. Turning the method back on and enrolling again need the owner's terminal. `off` works for any method; key-pair public keys are forgotten from state as well.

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
| `bad_pass` | Master pass: the answer is wrong. Never says which part |
| `wrong_parts` / `needs_private_entry` | Master pass: not the parts `proof ask` named (not counted) / not spoken or typed into a private field |
| `needs_code` | Master pass: the owner asks for a rolling code with it |
| `attempt_ended` | Three wrong answers to this challenge. Ask Human Review for a new one |
| `weak_pass` / `pass_mismatch` / `needs_review` | Setup: a part is too short or too common / the two entries differ / master pass is not reviewed yet |
| `state_unreadable` | `proofs.json` or the seed vault is damaged. Nothing is accepted until the owner looks at it |

## Wrong answers and waiting

Wrong answers (`bad_code`, `bad_pass`, `bad_signature`, `unknown_key`, `not_enrolled`, `replayed`) count **per person**, across every method and channel. After three, the person must wait 30 seconds, and each further wrong answer doubles the wait, up to an hour. A refused attempt during a wait is not counted, and a good answer clears the count. Separately, three wrong answers to one challenge end that challenge (`attempt_ended`) and the owner's alert command runs ([above](#three-tries-growing-waits-the-owner-is-told)).

Someone on a channel can make the owner wait on channels, but **never on the passkey**: `portunus passkey` doesn't read this count, so the owner can always answer on Human Review's page.

## What never leaks

What the person enters goes from the channel straight to Portunus on stdin. It never appears in an argument list, an answer, an error message, the audit log, the state file or an alert. The same holds for the master pass, including on the CLI path and in Python logging. Tests check this. Seeds never leave the encrypted vault.

## Audit

Every check is a line in the audit log with who (`proof:<person>`), the method, the channel, the payload and request hashes, the choice, the proof id and the result (`ok` or `refused:reason:<why>`). The actions are `proof_issue`, `proof_verify`, `proof_enroll`, `proof_remove`, `proof_config`, `proof_ask` (which parts were asked), `proof_off` and `proof_notify`.
