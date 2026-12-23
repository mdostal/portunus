# Approval prompts

An approval prompt is a window, a T3 Code card or a terminal message from Portunus. It asks whether an agent may use one of your secrets. Nothing is shared until you approve it with a code from your authenticator app.

## What it looks like

```
Use your Visa ending 4242?

What: Visa ••••4242, Firefly business
    stored as visa-work: "Business card", used for "hosting bills"
For: "Vercel", "$20.00"
Why: "Renew the Pro plan before it lapses tonight"
If not: "the site drops to the free plan"
Who: "auriga-build" (name not verified)
    claude, in /pantheon/code/auriga
Access: read once, within 10 minutes of your answer
Source: github.com (https://github.com/example/auriga/issues/88)
Request: 3f2a91c0

Details: http://127.0.0.1:7781/?request=3f2a91c0

Type the code from "Portunus: you@laptop" in your authenticator app.
Didn't expect this? Choose Refuse. Nothing is shared.
```

The words are the same on every surface.

| Row | What it tells you | Where it comes from |
|---|---|---|
| What | The card, login or key, and whose it is | Portunus's records |
| For | The shop and the amount | The agent |
| Why, If not | The task, and what happens if you refuse | The agent |
| Who | A name, then the program and folder that asked | The name comes from the agent and is not checked. Portunus looks up the program and folder itself |
| Access | How often and how long the secret can be read | Portunus |
| Source | The ticket, pull request or T3 thread | The agent gives the links. Portunus adds the thread |
| Request | The id, also used in lists and in the audit log | Portunus |

Text in quotes was written by somebody else. "No ticket or thread linked" and "account not recorded" mean what they say.

## When to expect one

- An agent you are working with needs a gated secret, or asks for a login it has not used before.
- A payment needs a card.
- Something wants to change a password.

You should be able to match the task in the prompt to work you know about.

## If you did not expect it

1. **Choose Refuse.** On a T3 Code card, dismiss the card. With kdialog the button is called Cancel.
2. Do not type a code. A code is the only thing that approves a request.
3. Look at the request: open the Details link, or run the command the prompt gives, `portunus requests show <id>`. It lists earlier requests under the same name and the audit entries.
4. Stop the program named under Who if you do not know it.

Refusing never shares anything, and the agent can ask again with a better reason.

## "TEST VAULT"

A prompt starts with **TEST VAULT** when the vault is not your own `~/.portunus`. Somebody is trying something out, and your real secrets are not involved. If you did not start the test, refuse it. This also appears if you keep your real vault elsewhere with `PORTUNUS_HOME`.

## The details page

The dashboard shows a request at `?request=<id>`, with the same rows, earlier requests, and the audit entries. You can answer there. Approving needs the same authenticator code as everywhere else. If no authenticator is enrolled, the page can only refuse and shows the command to approve in your own terminal.

A prompt shows the link only when the dashboard on this machine is running and can show that request. Otherwise it shows the terminal command.

## Record whose a secret is

Add an account, such as an email or a business name. It is a label, never a secret.

```sh
portunus retag visa-work --account "Firefly business"
portunus retag gh-login --account you@example.com --description "Personal GitHub login"
```

The dashboard has the same field in a secret's Edit form.

If your authenticator was enrolled before this version, the prompt says "the "Portunus" entry" without a name. Run `portunus approval enroll --replace` to record it.

## For agents: ask so that a person can say yes

| Give | Good | Refused or poor |
|---|---|---|
| Reason (`--purpose`) | `Renew the deploy key so the release can go out` | `test`, `deploy`, `need access` |
| If refused (`--if-refused`) | `the release waits until tomorrow` | nothing |
| Link (`--link`) | the ticket or pull request, `https://github.com/org/repo/issues/12` | a home page, or a link with a token in it |
| Payment (`--merchant`, `--amount`) | `Vercel`, `$20.00` | nothing |

- An agent's reason is refused when it is empty, one word or a placeholder. It needs at least two words that name the task.
- MCP calls must also give `if_refused`. The command line only reminds you, so that older scripts keep working.
- A person at a terminal is not stopped, but the prompt says that the reason does not explain the task.
- Links must use `https`. A local address may use `http`. Up to five.
- **Trying something out?** Set `PORTUNUS_PROMPT_SURFACE=cli` and a throwaway `PORTUNUS_HOME`. Then no window opens on the owner's desktop.

## Limits

- The program and folder are read from the running processes. A program that runs as you can start another one to hide behind. Read them as a hint.
- Any program that runs as you can draw a window, or start a web page on this machine that looks like the dashboard. If a prompt seems odd, check the id with `portunus requests show <id>` before you type a code.
- kdialog cannot rename the buttons of its password window, so it says OK and Cancel.
