# Passkeys

A passkey lets Portunus prove that a specific person approved a specific thing. The person confirms with a fingerprint, face or PIN on their own device, and the answer is tied to one exact payload.

Three programs take part:

- **Human Review** shows the page and passes the browser's answers along.
- **Votum** runs `portunus passkey verify` to check an answer.
- **Portunus** is the only one that decides whether an answer is good.

For answers from a chat, a text or a call, where no browser is at hand, see [Approval proofs](approval-proofs.md).

## Set up

Install the optional library:

```sh
pip install 'pantheon-portunus[passkey]'
# or, with pipx:
pipx inject pantheon-portunus 'fido2>=2.2.1,<3'
```

Then create `$PORTUNUS_HOME/passkey-config.json`:

```json
{"rp_id": "review.example.com", "origins": ["https://review.example.com"]}
```

- `rp_id` is the domain the passkeys belong to. If you change it, everyone must enrol again.
- `origins` lists the exact page addresses allowed to use them, as the browser sends them: no path and no default port. Each must be on `rp_id` or a subdomain. Plain `http` is allowed only for `localhost`.

If this file is missing or wrong, the commands fail and say so.

## Enrol a passkey

1. At your own terminal, run `portunus passkey enroll-code --person alice@example.com`. This is refused inside an agent. For your **first** passkey, the terminal is all it takes: you don't need an authenticator app or a phone. A passkey on this computer (Touch ID, Windows Hello, a password manager or a security key) is enough.
2. Type the printed code into the Human Review page within 10 minutes.
3. Confirm on your device.

**Once one passkey exists, adding or removing one needs it** (or the authenticator code, if you set one up with `portunus approval enroll`). A bare terminal is no longer enough: anything that runs as you can open one. To use the passkey:

1. `portunus passkey setup-hash --step enroll-code --person alice@example.com` prints a `payloadHash` (for `remove`, add `--credential-id=<id>`).
2. Sign that hash with your passkey on the Human Review page. It gives you a `votum.verify/1` proof.
3. `portunus passkey enroll-code --person alice@example.com --passkey < proof.json`, then delete `proof.json`.

A proof covers one step, for one person (and, for `remove`, one passkey), once. A person who has passkeys can only be changed with one of their own. A code minted at a bare terminal stops working the moment the first passkey is registered, so two such codes can never bring in two passkeys. Setting up an authenticator with `portunus approval enroll` also needs the passkey once one exists (`--step approval-enroll`, then `approval enroll --passkey < proof.json`). Otherwise a program could set up its own authenticator and use its code instead.

Lost your only passkey and have no authenticator? No command can let you in without one, because a program could run that command too. At your own terminal, delete `passkeys.json` from `$PORTUNUS_HOME` and enrol again. That removes every passkey.

A code registers one passkey for one person. Making a new code cancels the old one. If you cancel the browser prompt you can try again with the same code, but once an answer has been sent the code is used up, even if the answer was refused.

`person` is compared exactly, so use the same spelling everywhere. It must be in Unicode NFC form, with no invisible characters and never two spaces together. Letters from other alphabets are allowed, but some look the same as Latin ones, so `portunus passkey list` marks every name that is not plain ASCII with `"nonAsciiName": true`. Check those names.

Lost a device? Find it with `portunus passkey list`, then run `portunus passkey remove --person alice@example.com --credential-id=<id>`. Write it with the `=`, because an ID can start with `-`. This also cancels the person's enrolment codes and unfinished registrations.

If `remove` fails, read its `error`:

| Error | Does the passkey still work? |
|---|---|
| `not_removed` | Assume yes. The change could not be saved. Fix the disk or the file permissions and run it again |
| `removed_not_audited` | No. Only the audit entry could not be written |
| `too_many_codes`, `factor_busy` | Yes. Wait as the message says and run it again |
| `factor_damaged` | Yes. See [`approval`](cli-reference.md#approval) to repair the authenticator |
| `master_key_damaged` | Yes. Restore `master.key` from a backup, then run it again |

## For the page

Every command prints one JSON object. On failure the exit code is 1 and the object is `{"error": "<reason>", "message": "<text>"}`. Wrong arguments give `bad_usage`, with the details on stderr. Times are whole seconds since 1970. Binary fields are base64url without padding.

### Register

`register-begin` reads this on stdin. The code goes on stdin because command arguments are visible to other processes.

```json
{"person": "alice@example.com", "code": "ABCD-EFGH-IJKL-MNOP"}
```

It prints:

```json
{"registrationId": "…", "person": "alice@example.com", "expiresAt": 1800000300, "publicKey": {"…": "…"}}
```

Pass `publicKey` to `PublicKeyCredential.parseCreationOptionsFromJSON()`, then to `navigator.credentials.create()`. Within five minutes, send the credential's `toJSON()` to `register-finish` on stdin:

```json
{
  "person": "alice@example.com",
  "code": "ABCD-EFGH-IJKL-MNOP",
  "registrationId": "…",
  "label": "Alice's phone",
  "credential": {
    "id": "…", "rawId": "…", "type": "public-key",
    "response": {"clientDataJSON": "…", "attestationObject": "…", "transports": ["internal"]}
  }
}
```

`label` and `transports` are optional. It prints:

```json
{"registered": true, "person": "alice@example.com", "credentialId": "…", "label": "Alice's phone"}
```

### Ask for an approval

`portunus passkey challenge --payload-hash <64 hex> --person alice@example.com` prints:

```json
{
  "challengeId": "…", "person": "alice@example.com", "payloadHash": "…",
  "nonce": "…", "expiresAt": 1800000300,
  "publicKey": {"challenge": "…", "rpId": "review.example.com", "allowCredentials": [], "userVerification": "required", "timeout": 300000}
}
```

`allowCredentials` lists that person's passkeys. `publicKey.challenge` is SHA-256 of the nonce bytes followed by the 32 payload hash bytes. Pass `publicKey` to `PublicKeyCredential.parseRequestOptionsFromJSON()`, then to `navigator.credentials.get()`.

### The proof

Build the proof from the challenge and the browser's answer:

```json
{
  "type": "portunus-passkey",
  "challengeId": "<challengeId from challenge>",
  "credentialId": "<credential.rawId>",
  "clientDataJSON": "<credential.response.clientDataJSON>",
  "authenticatorData": "<credential.response.authenticatorData>",
  "signature": "<credential.response.signature>",
  "userHandle": "<credential.response.userHandle>"
}
```

`userHandle` may be missing or `null`. No other fields are allowed.

## Check a proof

`portunus passkey verify --json` reads this on stdin:

```json
{"format": "votum.verify/1", "payloadHash": "…", "person": "alice@example.com", "proof": {"type": "portunus-passkey", "…": "…"}}
```

If the proof is good it exits 0 and prints:

```json
{"verified": true, "payloadHash": "…", "person": "alice@example.com", "userVerified": true, "method": "passkey", "credentialId": "…"}
```

These are the only fields it ever prints here, because Votum refuses an answer with any other.

Otherwise it exits 1 and prints `{"verified": false, "reason": "…", "message": "…"}`.

A challenge lasts five minutes and works once. **Any attempt that names it uses it up, even a failed one**, so do not run `verify` just to look. Ask for a new challenge after a refusal.

| Reason | Meaning |
|---|---|
| `malformed_request`, `malformed_proof` | The input is not in the shape above |
| `bad_usage` | Wrong command-line arguments. No challenge is used up |
| `unknown_challenge` | Never issued, or already used |
| `challenge_expired` | More than five minutes old |
| `payload_mismatch`, `person_mismatch` | The challenge was made for something or someone else |
| `unknown_credential` | Not a passkey of this person |
| `wrong_origin`, `cross_origin`, `wrong_relying_party` | Used on the wrong page, or inside a frame on another site |
| `wrong_type`, `wrong_challenge`, `wrong_user_handle` | The answer belongs to a different request or user |
| `user_not_present`, `user_not_verified` | The device did not check the person |
| `bad_signature` | The answer was changed, or signed by another key |
| `counter_regression` | The passkey's use counter did not go up, so it may have been copied. Passkeys that always report 0, as synced ones do, are fine |
| `fido2_missing`, `bad_config`, `state_unreadable`, `home_unusable`, `busy`, `internal_error` | Portunus could not check. Nothing was accepted. If the library is missing, the challenge is not used up |

## In Human Review

The same passkeys answer Portunus's own requests in Human Review: `portunus review decide` checks the answer against the exact request. See [Human Review approvals](human-review-approvals.md).

## What is stored

`$PORTUNUS_HOME/passkeys.json` (mode 0600) holds public keys, hashes of enrolment codes, and open challenges. There is no private key: that never leaves the person's device. Vault export does not include this file.

Every step, including refusals, is written to the [audit log](audit.md) with the person, payload hash, challenge ID and passkey ID where they are known. Codes and signatures are not. A new passkey is logged before it is stored, so if the log cannot be written, the passkey is not enrolled.

## Limits

Read these before you rely on a passkey for something that matters.

- **A process running as the same system user can add its own key.** It only has to edit `passkeys.json`. Neither `verify` nor the audit log's check shows this: `verify` accepts the key, and the log just has no entry for it. Only a separate system user stops it, as described in [Access control](access-control.md).
- **`PORTUNUS_HOME` decides which keys count.** A caller who controls that variable (or `DOSTAL_SECRETS_HOME`, `HOME`, `PATH` or `--home`) can point `verify` at a different key store. Any program that runs `verify` must use a fixed absolute command and a clean environment. Votum does.
- **The device does not show what is being approved.** It shows the site's name at most. The person trusts the page to show the real request, so the page and the server behind it must be trusted.
- **Portunus does not check what kind of device it is.** It asks for no attestation (`"none"`). The enrolment code is the only proof of who someone is, so give it to that person directly.
