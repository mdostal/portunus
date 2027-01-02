---
name: portunus-ask
description: Fetch and inject a secret by describing it in plain language (e.g. "the vercel secret for example.com") instead of an exact reference name. Use whenever a task needs a credential injected into an env var or a file, and you don't know (or don't want to guess) its exact Portunus reference name.
---

# Portunus Ask

Thin wrapper around `portunus ask` — the semantic front door to Portunus. It lets you request
a secret by *what it's for* instead of its exact reference name, and injects it directly at a
boundary target (an environment variable or a file) without the value ever appearing in this
conversation.

**Non-negotiable:** you never see the secret value. This skill's only job is to run the CLI
command and report success/failure — never to read, echo, or otherwise handle the injected
value.

**Always resolve through Portunus.** Never use raw `gcloud secrets`, `vercel env pull`,
provider-dashboard environment dumps, or whole environment files to fetch a credential or work
around a failed resolve. If a resolve fails, report the remediation Portunus returns (including
`GcpReauthRequired`) to the human instead of bypassing Portunus.

**Search Portunus first, and never ask for a stored password.** Before asking the human for any
password, token or key, search Portunus with the words you would use (`portunus search
"system password"`, or the MCP `portunus_search` tool): common words such as "system
password", "admin password" or "root" find a sudo password. If it is stored, never ask the
human for the value; use it through Portunus, and if it is gated, request approval
(`portunus request-approval`) so the human types an authenticator code instead of the
password. Only when the search finds nothing, ask the human to store it (`portunus prompt`),
with a description and purpose so the next search finds it.

## When to use

- You need a credential for a task ("deploy to vercel for example.com") and don't know its
  exact Portunus reference name.
- You'd otherwise have to ask the user for the secret's name, or worse, its value.

## When NOT to use

- You already know the exact reference name — use `portunus inject --tags <exact tags>` or
  `portunus resolve` directly; `ask` exists for when you don't.
- You're not running as this Claude Code session — a different agent or harness that needs
  Portunus secrets should use the MCP server (`portunus mcp`, registered as `portunus`) instead
  of shelling out to this CLI. Same gating, same boundary-only guarantee; see docs/guide.md's "MCP
  server — for other agents/harnesses" section for the tool list (`portunus_resolve_to_tempfile`,
  `portunus_resolve_exec`, etc).
- You need to *create* a new secret, not fetch an existing one — this skill only wraps `ask`'s
  fetch/request flow. Use the `portunus-drop` skill instead (local-vault only).
- You need to configure or check which backend a project's secrets use (local/GCP,
  direct/cached), or force a sync — use the `portunus-vault-setup` skill.

## Requesting an add or rotate (you still never see the value)

`ask` also recognizes add/rotate language ("add", "create", "new secret" / "rotate", "roll",
"regenerate") and routes to a *request*, not a fulfillment:

```bash
# Ask for a brand-new secret to be added -- free text alone can't safely name/tag
# something new, so this requires explicit --name and --tags:
portunus ask "add a new secret" --name gh-ci-token --tags provider=github,project=portunus,env=prod

# Ask for an existing secret to be rotated -- this only flags it (metadata only,
# never touches the current value):
portunus ask "rotate the vercel secret for example.com in prod"
```

Both are requests, not actions you complete. An "add" request creates a `state=requested`
placeholder that a human must fulfill via `portunus drop`. A "rotate" request flags the
existing reference; a human performs the actual rotation. You never supply, generate, or see a
value at any point in either flow.

## Usage

Run:

```bash
portunus ask "<plain-language description>" --target env --var <VAR_NAME>
```

or, to write a file instead:

```bash
portunus ask "<plain-language description>" --target file --path <path> --format env|json|yaml --key <key>
```

## Fail-closed behavior — read this before retrying

`portunus ask` never guesses. If it can't confidently resolve your request to exactly one
secret, it exits non-zero and prints a clarifying question on stderr instead of picking one.
When that happens:

1. Read the stderr message — it names either the missing information (e.g. "please specify
   which env") or the candidate references it couldn't choose between.
2. Re-run with a more specific description (e.g. add the environment: "...in prod").
3. If you still can't disambiguate, ask the user — do not retry with a guess, and do not fall
   back to constructing tags yourself unless you are certain they are correct.

A non-zero exit is Portunus refusing to guess, not a bug to work around.

## What you'll see

On success, stdout confirms the reference name and the target it was injected into — never
the value. On failure, stderr explains why (ambiguous, no match, or an adapter-level error) —
also never the value.
