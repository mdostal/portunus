# Paperclip plug-in

[Paperclip](https://github.com/paperclipai/paperclip) runs teams of AI agents. This plug-in lets
those agents use keys stored in Portunus without the key ever reaching the model, the run logs,
the tool output or Paperclip's database. Install and setup are in
[`integrations/paperclip/README.md`](https://github.com/mdostal/portunus/tree/dev/integrations/paperclip).

Status: built and tested, not published.

## The promise

An agent can find a key and use it in a command. The value never enters the model's context,
Paperclip's logs or database, or any tool output. No tool returns a value; there is no "get" tool.

## Why a plug-in and not a vault provider

Two designs were possible.

**A vault provider.** Paperclip has its own secrets, and it would be natural to let Portunus hold
them. Checked against Paperclip 2026.1221.0:

- The providers are a fixed list in the server (`server/src/secrets/provider-registry.ts`): local
  encrypted, AWS Secrets Manager, and stubs for GCP and Vault. A plug-in cannot add one.
- The provider interface (`SecretProviderModule.resolveVersion` in `server/src/secrets/types.ts`)
  returns the value as a string, and Paperclip puts it into the agent's environment when the run
  starts. The agent's shell can print it, so the model can see it.
- The plug-in SDK's `secrets.resolve` goes the other way: a plug-in reads Paperclip's secrets.

So a provider would break the promise even if Paperclip added a slot. If we propose a pluggable
provider slot to Paperclip, it is worth doing for storage (one vault instead of two), but it cannot
keep a key away from the agent by itself, and the proposal should say so.

**A plug-in with boundary-only tools (chosen).** The plug-in SDK lets a plug-in provide a connector
(`connectors.provide`) whose tools agents call through Paperclip's tool gateway. The tools run in
the plug-in's worker on the server, and only their result goes back to the agent. That is the same
boundary Portunus already keeps for MCP agents.

## How it works

- `search_keys` runs `portunus search --json` and returns names, descriptions, provider, project
  and environment. Never a value.
- `run_with_key` runs `portunus resolve --redact --timeout 50 --exec <argv>`. Portunus checks
  access (the caller is audited as `paperclip-agent:<agent id>`), fills `{{secret:NAME}}` into the
  arguments, runs the program without a shell or stdin, removes the value and its encoded forms from
  stdout and stderr, and prints one JSON object. The worker caps each stream at 65,536 characters and returns it.
- Each connection lists the programs an agent may run (`allowedPrograms`). Anything else is refused
  before Portunus starts.
- Errors reach the agent only as Portunus's own messages, never raw output.

## What it does not stop

- **Changed copies of the key.** The raw value, base64 (standard and URL-safe), URL-encoded, hex and
  JSON-escaped forms are removed. Part of the key, the key reversed, hashed, split across lines, or
  base64 of `user:key` are not.
- **An allowed program that sends the key elsewhere.** `allowedPrograms` checks names only; an allowed
  `curl` can post the key to any host.
- **Agents on the same OS account.** They can read Portunus's state and the vault login directly.
  Run agents as another user or in a container.
- **`ps`.** The key is in the running command's arguments while it runs.
- **Trusted code on the server.** Plug-in workers are trusted, and anything with the server's rights
  can run `portunus` itself.
- **Paperclip's redaction marker.** Paperclip redacts tool output too and can overwrite part of
  Portunus's `[redacted:NAME]`, so the agent may see `***REDACTED***]`. Cosmetic; the key is gone.

## End-to-end test (2027-01-02)

On a new self-hosted Paperclip 2026.1221.0 (embedded Postgres, local trusted mode):

1. The plug-in installed with `paperclipai plugin install --local` and reported ready.
2. A random test key was stored in Portunus (mock vault). A local test API accepted only
   `Bearer <key>` and echoed the header it got back, the worst case for a leak.
3. A Paperclip agent (`process` adapter, scripted) opened a tool-gateway session with its own run
   credentials, called `search_keys` and then `run_with_key` with `curl`, and posted the result on its
   issue. The API answered `authorized: true`; the echoed header came back redacted (`redacted: 1`).
4. After a database backup, every file under the Paperclip home (4,100 files: Postgres data and WAL,
   the SQL dump, run-log transcripts, plug-in data) and the server log were searched for the key in
   eleven forms. **0 hits.** The same search on the key file found it, as a control.

Not tested: an LLM-driven agent (for example `claude_local`). Paperclip runs Claude Code with its own
isolated login, and the test instance had no Anthropic credential. Such an agent calls the same tool
gateway, so the path is the same, but its transcripts were not scanned. The test kit is in
`integrations/paperclip/e2e/` to repeat it.
