# Git credentials: Gas City, Gas Town and plain git

`portunus git-credential` is a [git credential helper](https://git-scm.com/docs/gitcredentials).
When git, [Gas City](https://github.com/gastownhall/gascity) or
[Gas Town](https://github.com/gastownhall/gastown) fetches a private https repository, the token
comes from the Portunus vault. It is never in `~/.git-credentials`, a `token_file`, an environment
variable, a URL or a log.

Status: built and tested against Gas City 1.6.2 and git. Gas Town: see [below](#gas-town).

## Set up

1. Store the token and bind the remotes it is for. `bind` is for the owner, at their own
   terminal: it refuses to run inside an agent, because a binding decides which host receives the
   token.

    ```sh
    portunus prompt gh-acme-read gh-acme-read --kind token --enable
    portunus git-credential bind github.com/acme gh-acme-read
    ```

    A pattern is `host` or `host/path-prefix`. Use https only; plain http is refused. The longest
    matching prefix wins, on `/` boundaries: `github.com/acme` covers `github.com/acme/widgets` but
    not `github.com/acmeco`. The username sent to the remote is `x-access-token` unless you pass
    `--username`.

2. Point your tool at Portunus. Pick one.

    **Gas City, one remote** (a rule in the city's `.gc/credentials.toml`, or `--global` for
    `$GC_HOME/credentials.toml`):

    ```sh
    gc import credential add github.com/acme --helper 'portunus git-credential token github.com/acme'
    ```

    The file then holds only the command, not the token. gc runs it for each fetch and uses its
    output as the password.

    **Gas City, every remote.** This is gc's last-resort command layer. It speaks the full git
    protocol, so one setting covers every remote you have bound:

    ```sh
    export GC_GIT_CREDENTIAL_COMMAND='portunus git-credential get'
    ```

    **Plain git and Gas Town:**

    ```sh
    git config --global credential.https://github.com.helper '!portunus git-credential'
    git config --global credential.https://github.com.useHttpPath true
    ```

    `useHttpPath` makes git send the repository path. Without it, git sends only the host, and
    only a host-wide binding (`bind github.com ...`) matches.

3. Check it: `portunus git-credential status` shows the bound remotes, the allowed callers and
   the three setup lines.

Gated references work as they do everywhere else: until a human runs `portunus approve <name>`,
the fetch fails with a message that says so.

## Why Gas City needs its own setting

Gas City runs git with `-c credential.helper=` followed by its own helper (`gc git-credential`).
The empty helper entry removes every helper in the user's git config, so a Portunus helper in
`~/.gitconfig` is never asked. Instead, gc answers from three layers, in order:

1. The rules in `credentials.toml`. Each rule has `helper`, `token_file`, `token_env` or
   `ssh_key_file`.
2. `GC_GIT_CREDENTIAL_COMMAND`.
3. `GH_TOKEN` or `GITHUB_TOKEN` for github.com, skipped when a command layer is set.

Portunus plugs into layer 1 as a `helper` or into layer 2 as the command. The setting covers
`gc import add`, `install` and `upgrade`, `gc rig add` and `gc doctor --fix`. Sources:
`cmd/gc/cmd_git_credential.go`, `internal/gitcred/` and
`docs/guides/beads-cloud-credentials.md` in the Gas City repository.

## Gas Town

Gas Town (1.2.1) clones with plain `git clone` (`internal/git/git.go`). It passes the process
environment through and does not override `credential.helper`. The plain-git setup above is
therefore the Gas Town setup, and `gt` is on the helper's list of allowed callers. That git path
was tested end to end. `gt rig add` itself was not: it needs a running Dolt server for beads
before it clones.

## Guard rails

This is the second path in Portunus that writes a value to stdout; the first is
[`t3 op`](t3-code.md). It is fenced the same way:

- **Off until bound.** A remote with no binding gets git's "no answer" (empty output, exit 0), so
  git moves on to the next helper.
- **https only.** A bound remote asked for over http is refused.
- **Never to a terminal.**
- **Only for git.** Skipping any shells in between, the nearest parent process must be `git`,
  `git-remote-https` (and the other `git-remote-*` helpers), `gc` or `gt`, or a name listed in
  `PORTUNUS_GIT_PARENTS`. Agent CLIs (`claude`, `codex`, `node` and others) and interpreters
  (`python*`) are always refused. An agent that types `portunus git-credential get` in its own
  shell gets nothing.
- **Through the broker.** Each read goes through the resolver, so lifecycle state, the approval
  gate and role policy apply. Nothing is cached.
- **Wire-safe.** A value with a newline, carriage return or NUL in it is refused, not written.
- **Audited without the value.** Each answer is logged as `git_credential_read` / `ok`, and each
  refusal of a bound remote as `denied:<reason>`. `bind` and `unbind` are logged as
  `git_credential_config_changed`. Neither the request nor the value is logged.
- `store` and `erase` do nothing. The token already lives in Portunus, so git has nothing to save
  or forget.

## What it does not stop

- **Anything that can run git as you.** `git credential fill` is git asking, so the parent check
  passes. The control that holds is the approval gate: gate the reference
  (`portunus gate gh-acme-read`) and each use needs a human's approval.
- **Changing a binding by hand.** `git-credentials.json` in the Portunus home is a 0600 file owned
  by you. An agent running as you can edit it, just as it can edit the rest of the Portunus
  home. Run agents as another user or in a container.
- **Git's own memory.** A `credential.helper` such as `cache` or `store` later in *your* git
  config can keep the token after Portunus has handed it over. gc clears these for its own
  fetches. For plain git, don't configure them for hosts Portunus serves.

## How it was tested

- `tests/test_gitcred.py` has 61 tests: patterns, prefix matching, the wire format, every
  refusal, the `token` verb, the CLI, and a check that no path writes the value to the audit log.
- End to end on macOS, with an empty `HOME` and no `GH_TOKEN`: a new Gas City 1.6.2 city
  (`gc init --template minimal`), the token stored in a new Portunus home, and a private GitHub
  repository.
    - With no rule, `gc import add https://github.com/<owner>/<private-repo>` failed with
      "authentication required".
    - With the `helper` rule, gc fetched and cloned the repository into its cache.
    - With `GC_GIT_CREDENTIAL_COMMAND` instead of a rule, it fetched again.
    - A plain `git clone` with the plain-git setup also worked.
    - The token was then searched for in every file under the test `HOME`, the gc cache, the city
      and the Portunus home, and in new files in the temp dirs. It was found in none of them. The
      vault file holds only ciphertext.
    - A direct `portunus git-credential token ...` from the agent's shell was refused ("the calling
      process is claude") and printed nothing.
