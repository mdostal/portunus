# Portunus plug-in for Paperclip

Paperclip agents can use a key stored in Portunus without ever seeing it. The agent finds the key
by describing what it is for, then asks Portunus to run a command with the key filled in.
Portunus takes the key out of what the command prints before the agent gets the output.

Status: 0.1.0, not published. Built against `@paperclipai/plugin-sdk` 2026.1221.0.

## What the agent gets

The plug-in adds one app, **Portunus**, with two tools:

| Tool | Input | Returns |
| --- | --- | --- |
| `search_keys` | `query` (words about the key), optional `project`, `provider`, `env` | Names and descriptions of matching keys. Never a value. |
| `run_with_key` | `argv`: the program and its arguments, one string each. Write `{{secret:NAME}}` where the key goes. | `stdout`, `stderr` and `returncode` of the command, with the key replaced by `[redacted:NAME]`, and how many copies were removed. |

For example:

```json
{ "argv": ["curl", "-s", "-H", "Authorization: Bearer {{secret:weather-api}}", "https://api.example.test/today"] }
```

No tool returns a key. There is no "get" tool, on purpose.

## How it works

The plug-in's worker runs on the Paperclip server. For `run_with_key` it calls

```
portunus resolve --redact --timeout 50 --exec <argv...>
```

Portunus checks the agent may use the key (the agent is named `paperclip-agent:<agent id>` in the
Portunus audit log), puts the value into the arguments, runs the program with no shell and no
stdin, and removes the value from the output before printing one JSON object. The value exists only
inside the Portunus process and the program it starts. The worker, Paperclip's database, the run
logs and the model see only the redacted output.

Removed from the output: the value itself, its base64 (standard and URL-safe, with or without
padding), its URL-encoded forms, its hex (lower and upper case) and its JSON-escaped form.

## Install

1. Install Portunus on the Paperclip server and store the keys there (`portunus reg add NAME SM_PATH
   --description "..."`). Give each key a description an agent can search for.
2. Build and install the plug-in:

   ```sh
   cd integrations/paperclip
   npm ci && npm run build
   paperclipai plugin install --local "$PWD"
   ```

3. In the plug-in's settings, set **Portunus command** (`portunusPath`) if `portunus` is not on the
   server's `PATH`.
4. Connect the **Portunus** app for an agent and set **Allowed programs** (`allowedPrograms`), for
   example `curl`. The agent can run only those programs, named bare (`curl`, not `/usr/bin/curl`).
   Then enable `search_keys` and `run_with_key` for the agent.

## What it does not stop

Say this to anyone who relies on it:

- **Changed copies of the key.** Portunus removes the forms listed above. It does not catch part of
  the key, the key reversed, hashed, split across lines, or base64 of `user:key`. A program that
  prints those leaks the key.
- **An allowed program that sends the key somewhere.** `allowedPrograms` checks the program's name
  only. An allowed `curl` can send the key to any host the agent names. Allow as little as you can.
- **Agents on the same OS account.** An agent whose shell runs as the same user as Portunus can read
  Portunus's files and the vault login directly. Run agents as another user or in a container.
- **`ps`.** While the command runs, anyone on the machine who can list processes sees its arguments,
  key included.
- **The plug-in worker and Paperclip itself.** Plug-in workers are trusted code on the server. This
  plug-in never reads a key, but anything with the server's rights can run `portunus` itself.
- **Paperclip's own redaction.** Paperclip also redacts tool output and may overwrite part of the
  `[redacted:NAME]` marker, so the agent can see `***REDACTED***]`. The key is still gone.

## Reproduce the end-to-end test

`e2e/` holds what was used to prove the promise on a clean self-hosted Paperclip: a test API that
wants a bearer key and echoes back the header it got (the worst case for a leak), a Portunus
wrapper with a mock vault, a scripted Paperclip agent, and a scanner.

1. Make a work directory with a random key, readable only by you:

   ```sh
   mkdir -p e2e/.work/secret && umask 077
   printf 'ptk-e2e-%s' "$(openssl rand -hex 24)" > e2e/.work/secret/value
   ```

2. Start the test API: `python3 e2e/echo_api.py e2e/.work/secret/value` (listens on 127.0.0.1:3198).
3. Register the key: `PORTUNUS_BIN=<path to portunus> e2e/portunus reg add e2e-echo-api
   sm-e2e-echo-api --provider echo --description "weather api test key"`.
4. Start a new Paperclip instance in its own home (`paperclipai up -d <home>`), install the plug-in,
   set `portunusPath` to `e2e/portunus`, and connect the app for an agent with
   `allowedPrograms` = `curl`.
5. Create an agent with the `process` adapter running `node e2e/scripted-agent.mjs`, give it an
   issue, and let it run. It opens a tool-gateway session with its own run credentials, calls
   `search_keys` and then `run_with_key` with `curl`, and posts the result on the issue.
6. Back up the database (`paperclipai db:backup -d <home>`), stop Paperclip, and scan everything:

   ```sh
   python3 e2e/scan.py e2e/.work/secret/value e2e/.work/secret   # control: must find hits
   python3 e2e/scan.py e2e/.work/secret/value <home> <server log>  # must print 0 hits
   ```

   The scanner looks for the raw value, its base64, hex, URL and JSON forms, `Bearer <key>` in
   base64, UTF-16 and each half of the value. It prints paths and counts, never the value.
