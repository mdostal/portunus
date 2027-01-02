# Portunus

<!-- mcp-name: io.github.mdostal/portunus -->

<!-- shared:tagline -->
> A secret broker that finds secrets by metadata and injects them — without them ever touching your LLM. Free & open source.
<!-- /shared:tagline -->
<!-- shared:byline -->
Built by [Mathew Dostal](https://mdostal.com) — fractional CTO, Dostal Technology.
<!-- /shared:byline -->

Your coding agent writes `{{secret:weather-key}}`. Portunus checks that the key may be used, puts the real value into the command, and gives the agent only the command's output.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mdostal/portunus/dev/docs/assets/agent-session-dark.png">
  <img src="https://raw.githubusercontent.com/mdostal/portunus/dev/docs/assets/agent-session-light.png" alt="A Claude Code session. A curl command with weather-key returns the weather. The same command with billing-key is refused until a human approves it. Claude says it can't see the value of weather-key." width="860">
</picture>

For people who let Claude Code, Codex or another MCP agent run commands that need real keys. [Repeat this session yourself](https://github.com/mdostal/portunus/tree/dev/examples/agent-demo/) with a made-up key.

[Website](https://mdostal.github.io/portunus/) · [Docs](https://mdostal.github.io/portunus/docs/) · [Full guide](https://github.com/mdostal/portunus/blob/dev/docs/guide.md) · [More tools by Mathew Dostal](https://tools.mdostal.com) · [Security policy](https://github.com/mdostal/portunus/blob/dev/SECURITY.md)

## Install

Needs Python 3.10 or later.

```bash
uv tool install mdostal-portunus     # or: pipx install mdostal-portunus
portunus agent init                  # adds Portunus to Claude Code and Codex; optional
```

The package is `mdostal-portunus` and the command is `portunus`. The `portunus` package on PyPI is a different project. If the command isn't found afterwards, run `uv tool update-shell` or `pipx ensurepath` and open a new shell.

`portunus agent init` adds Portunus to Claude Code and Codex CLI if you have them. For Claude Code it also copies five skills to `~/.claude/skills/`.

Or let [the script](https://github.com/mdostal/portunus/blob/dev/scripts/install.sh) do both steps:

```bash
curl -fsSL https://mdostal.github.io/portunus/install.sh | bash
```

It uses `uv` if you have it, otherwise `pipx`, and never touches your system Python. If you have neither, it prints the one command that installs what's missing. With `uv` you don't need Python first.

Update with `uv tool upgrade mdostal-portunus` or `pipx upgrade mdostal-portunus`.

To run only the MCP server, without installing anything:

```bash
uvx --from mdostal-portunus portunus mcp
```

In an MCP client, that is the command `uvx` with the arguments `["--from", "mdostal-portunus", "portunus", "mcp"]`.

<details>
<summary>Uninstall</summary>

```bash
claude mcp remove --scope user portunus
codex mcp remove portunus
rm -r ~/.claude/skills/portunus-{ask,drop,prompt,vault-audit,vault-setup}
uv tool uninstall mdostal-portunus     # or: pipx uninstall mdostal-portunus
```

Your stored secrets stay in `~/.portunus`. Save anything you need before you delete that folder.

</details>

## Try it

```bash
# 1. Store a key from a file, so it stays out of your shell history
portunus drop weather-key weather-key --stdin < key.txt
portunus state weather-key enabled

# 2. Use it by name
portunus resolve --exec curl -H "Authorization: Bearer {{secret:weather-key}}" https://api.example.com/me

# 3. Make it ask you first, then allow 15 minutes
portunus gate weather-key
portunus approve weather-key --ttl 15m

# 4. See what happened
portunus audit
```

A new key can't be used until it's enabled. Your agent can enable it too, so put a gate on any key you want to be asked about.

Delete `key.txt` once it's stored. To skip the file, run `portunus prompt weather-key weather-key` on a computer with a desktop: a private box opens for you to type the key into. Your agent can open that box too, and the key never passes through the chat. Then enable the key as above.

## What you can do with it

- **Approve one exact command.** `portunus consent` ties your yes to the program, its arguments, the folder and the keys, for one use by default. Change any of them and it needs a new yes. Gate the key first. It doesn't check what's inside a script the program runs.
- **Find a key without knowing its name.** Agents search by provider, project or plain words. They see details such as the name, notes and account, never the value. If two keys match, Portunus refuses instead of guessing.
- **See what a change would touch.** `portunus impact` lists the projects, repos and files recorded for a key before you rotate it.
- **Rotate keys.** There are adapters for Stripe, Vercel, Resend, Neon, GCP and more. [See what's automatic and what's manual](https://github.com/mdostal/portunus/blob/dev/docs/rotation.md).
- **Look for leaked values** in the folders you choose. Findings give the file and line, never the value.
- **Check the log.** `portunus verify` catches changed entries and ones removed from the middle. It can't tell if the newest entries were cut off.

Use it from the command line, as an MCP server, as a [Paperclip plug-in](https://github.com/mdostal/portunus/blob/dev/docs/paperclip.md), as a [git credential helper](https://github.com/mdostal/portunus/blob/dev/docs/gascity.md) for git, Gas City and Gas Town, or in a [local web console](https://github.com/mdostal/portunus/blob/dev/docs/guide.md#standalone-ui).

## Where your keys can live

| Vault | Works today |
|---|---|
| Local encrypted file (the default, no account needed) | Yes |
| Google Cloud Secret Manager | Yes |
| Bitwarden, through its `bw` command | Read only, except a password change you approved |
| Infisical | Read only |
| macOS Keychain, Linux Secret Service, Windows Credential Manager | Read only |
| Chrome's saved logins, on macOS and Linux | Read only |
| 1Password, Doppler, AWS, Azure, HashiCorp Vault | Not yet. [Ask for one](https://github.com/mdostal/portunus/issues/new?template=adapter-request.yaml) |

[Set up a vault](https://github.com/mdostal/portunus/blob/dev/docs/backends.md)

## What it protects, and what it doesn't

Portunus keeps a value out of the agent's chat, out of its own output and out of its log. That stops the common accident, where a key is pasted, printed or read into the conversation. It is not a wall around a hostile agent:

- **A command can print its own key.** `echo {{secret:weather-key}}` shows it, and the agent reads the output.
- **An agent that runs as you can open your files.** That includes Portunus's own folder and any temp file it writes for a tool. To keep them apart, run the agent as another user or in a container.
- **Other programs can see a running command's arguments.** While the command runs, `ps` can show the key. On a shared machine, use a [temp file](https://github.com/mdostal/portunus/blob/dev/docs/concepts.md#injection-modes) instead.
- **Approving needs a second factor to count.** Portunus refuses `approve` when it notices it's inside an agent such as Claude Code or Codex, but a program can hide that. Run `portunus approval enroll` so that approving, or taking a gate off, needs a code from your phone. Moving approval fully out of an agent's reach is [still open](https://github.com/mdostal/portunus/issues/364).
- **A key you paste into the chat has already been seen.** Use `portunus prompt` instead.

It's made mostly by one person and nobody outside has audited it. Start with a key you can replace. If you find a hole, [report it privately](https://github.com/mdostal/portunus/security/advisories/new).

## How it compares

| | What the agent works with | Good when |
|---|---|---|
| `op run`, `doppler run` | The real values, as environment variables of the program you start. `op run` hides them in the output | You trust the program, and your keys already live there |
| A credential proxy, such as [OneCLI](https://github.com/onecli/onecli) or [Infisical Agent Vault](https://infisical.com/docs/documentation/platform/agent-vault/overview) | Network requests, with the key added on the way out | Everything you call is an API, database or server it supports |
| Portunus | A name in a command, with the value filled in when it runs | You run command-line tools, and want to approve exact commands |

From their public docs, read in January 2027. We haven't tested them side by side.

## Help

[Ask a question or report a bug](https://github.com/mdostal/portunus/issues) · [Contribute](https://github.com/mdostal/portunus/blob/dev/CONTRIBUTING.md) · [What changed](https://github.com/mdostal/portunus/blob/dev/CHANGELOG.md) · [How it's built](https://github.com/mdostal/portunus/blob/dev/docs/architecture.md)

[![mdostal/portunus MCP server](https://glama.ai/mcp/servers/mdostal/portunus/badges/score.svg)](https://glama.ai/mcp/servers/mdostal/portunus)

MIT licensed. Portunus is the Roman god of keys and doors.

<!-- shared:support -->
## Support this project

Free and open source, always. A few ways to help — or just say hi:

- **Use it, star it, file an issue.** Honestly the best support an open-source project can get. → [this project](https://github.com/mdostal/portunus)
- **Hire me.** I do fractional-CTO and consulting work — fixing and scaling tech stacks. → [mdostal.com/contact](https://mdostal.com/contact)
- **[Buy me a coffee](https://www.buymeacoffee.com/mdostal)** if it saved you time.
- **More tools like this** → [tools.mdostal.com](https://tools.mdostal.com)
- **Life outside the terminal** → [life.mdostal.com](https://life.mdostal.com)
- **What we're building at Firefly Events** — event discovery, 8,000+ events/day from 7+ sources → [ff.events](https://ff.events)

Always up for a conversation if any of it's useful to you.
<!-- /shared:support -->
