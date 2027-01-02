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
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/agent-session-dark.png">
  <img src="docs/assets/agent-session-light.png" alt="A Claude Code session. A curl command with weather-key returns the weather. The same command with billing-key is refused until a human approves it. Claude says it can't see the value of weather-key." width="860">
</picture>

For people who let Claude Code, Codex or another MCP agent run commands that need real keys. [Repeat this session yourself](examples/agent-demo/) with a made-up key.

[Website](https://mdostal.github.io/portunus/) · [Docs](https://mdostal.github.io/portunus/docs/) · [Full guide](docs/guide.md) · [Security policy](SECURITY.md)

## Install

Needs Python 3.10 or later.

```bash
curl -fsSL https://mdostal.github.io/portunus/install.sh | bash
```

[The script](scripts/install.sh) installs the current `dev` code from GitHub using `uv` if available, otherwise `pipx`. If neither is installed, it prints a command to install the `pipx` system package (Debian 12 / Ubuntu 24.04: `sudo apt-get update && sudo apt-get install -y pipx`; macOS with Homebrew: `brew install pipx`). On macOS without Homebrew it prints the [standalone uv install command](https://docs.astral.sh/uv/getting-started/installation/) instead. It does not require pip or modify system Python. `uv` can supply Python 3.10 or later; the `pipx` path requires a supported `python3`. It then adds Portunus to Claude Code and Codex CLI if you have them. For Claude Code it also copies five skills to `~/.claude/skills/`.

To choose the version and do each step yourself:

```bash
pipx install "git+https://github.com/mdostal/portunus.git@v0.34.0"
portunus agent init      # the Claude Code, Codex and skills part; optional
```

v0.34.0 is the newest release, and it's much older than this page. It has no exact-command approval, phone codes, `prompt`, `impact` or `--ttl 15m`, doesn't stop an agent approving itself, and can't read Bitwarden, Infisical or your system keychain. For those, use the script.

<details>
<summary>Uninstall</summary>

```bash
claude mcp remove --scope user portunus
codex mcp remove portunus
rm -r ~/.claude/skills/portunus-{ask,drop,prompt,vault-audit,vault-setup}
pipx uninstall pantheon-portunus
```

Your stored secrets stay in `~/.portunus`. Save anything you need before you delete that folder.

</details>

### PyPI (prepared; publication pending owner approval)

The distribution name is `pantheon-portunus`; the installed command remains `portunus`.
The `portunus` package on PyPI is a different project. After the owner publishes the
first release, install with `uv tool install pantheon-portunus` or
`pipx install pantheon-portunus`. To run the MCP server without a permanent install:

```bash
uvx --from pantheon-portunus portunus mcp
```

For an MCP client, use command `uvx` and arguments
`["--from", "pantheon-portunus", "portunus", "mcp"]` (stdio transport).
These PyPI commands require the first release to be published. Until then the
installer uses GitHub. `PORTUNUS_PACKAGE` can select a local wheel for validation
or `pantheon-portunus` after publication. Run `uv tool update-shell` or
`pipx ensurepath` after installation to make the CLI available in future shells.
For a uv installation, uninstall with `uv tool uninstall pantheon-portunus`.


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
- **Rotate keys.** There are adapters for Stripe, Vercel, Resend, Neon, GCP and more. [See what's automatic and what's manual](docs/rotation.md).
- **Look for leaked values** in the folders you choose. Findings give the file and line, never the value.
- **Check the log.** `portunus verify` catches changed entries and ones removed from the middle. It can't tell if the newest entries were cut off.

Use it from the command line, as an MCP server, as a [Paperclip plug-in](docs/paperclip.md), as a [git credential helper](docs/gascity.md) for git, Gas City and Gas Town, or in a [local web console](docs/guide.md#standalone-ui).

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

[Set up a vault](docs/backends.md)

## What it protects, and what it doesn't

Portunus keeps a value out of the agent's chat, out of its own output and out of its log. That stops the common accident, where a key is pasted, printed or read into the conversation. It is not a wall around a hostile agent:

- **A command can print its own key.** `echo {{secret:weather-key}}` shows it, and the agent reads the output.
- **An agent that runs as you can open your files.** That includes Portunus's own folder and any temp file it writes for a tool. To keep them apart, run the agent as another user or in a container.
- **Other programs can see a running command's arguments.** While the command runs, `ps` can show the key. On a shared machine, use a [temp file](docs/concepts.md#injection-modes) instead.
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

[Ask a question or report a bug](https://github.com/mdostal/portunus/issues) · [Contribute](CONTRIBUTING.md) · [What changed](CHANGELOG.md) · [How it's built](docs/architecture.md)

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
