# Approval prompts

An approval prompt is a window, a T3 Code card or a terminal message from Portunus. It asks whether an agent may use one of your secrets. Nothing is shared until you approve it with a code from your authenticator app.

## What it looks like

```
Use your Visa ending 4242?

What: Visa ••••4242, Firefly business
    stored as visa-work: "Business card", used for "hosting bills"
For: "Vercel", "$20.00"
Why: "Renew the Pro plan before it lapses tonight"
If you refuse: "the site drops to the free plan"
Who: "auriga-build" (name not verified)
    Seen by Portunus: program "claude", folder "/pantheon/code/auriga" (a hint, can be faked)
Access: read once, within 10 minutes of your answer
Source: github.com (https://github.com/example/auriga/issues/88)
Request: 3f2a91c0

Details: http://127.0.0.1:7781/?request=3f2a91c0

Type the code from "Portunus: you@laptop" in your authenticator app.
Didn't expect this? Choose Refuse. Nothing is shared.
```

The words are the same on every surface. T3 Code drops line breaks, so its card shows them as one paragraph, always with the terminal command. A link in a card is shown without `https://`, so that T3 Code does not make a button of an agent's link.

| Row | What it tells you | Where it comes from |
|---|---|---|
| What | The card, login or key, and whose it is | Portunus's records |
| For | The shop and the amount | The agent |
| Why, If you refuse | The task, and what happens if you refuse | The agent |
| Who | A name, then the program and folder that asked | The name comes from the agent and is not checked. Portunus looks up the program and folder itself, but a program can fake them. If the program is not a known agent, the agent above it is shown too |
| Access | How often and how long the secret can be read. For a password or key change: that the current one will be replaced and stops working wherever it is used | Portunus |
| Sent to | Only for a password or key change: the service, every target and address the new value goes to, and the other settings of the rotation. Refuse if you do not know one of them | Portunus's records |
| Source | The ticket, pull request or T3 thread | The agent |
| Request | The id, also used in lists and in the audit log | Portunus |

Text in quotes was written by somebody else. "Not explained", "No ticket or thread linked" and "account not recorded" mean what they say. "Portunus does not know which card this is. Refuse if unsure." means that the card's brand and last four digits were never recorded.

## When to expect one

- An agent you are working with needs a gated secret, or asks for a login it has not used before.
- A payment needs a card.
- Something wants to change a password.

You should be able to match the task in the prompt to work you know about.

## If you did not expect it

1. **Choose Refuse.** On a T3 Code card, choose Decline. With kdialog the button is called Cancel.
2. Do not type a code. A code is the only thing that approves a request.
3. Look at the request: open the Details link, or run the command the prompt gives, `portunus requests show <id>`. It lists earlier requests under the same name and the audit entries.
4. Stop the program named under Who if you do not know it.

Refusing never shares anything, and the agent can ask again with a better reason.

## "TEST VAULT"

A prompt starts with **TEST VAULT** when the vault is not your default one, `~/.portunus`, and names the folder. Usually somebody is trying something out. But any vault can hold real secrets, so check the folder, and refuse if you do not know it. This also appears if you keep your own vault elsewhere with `PORTUNUS_HOME`.

## When you answer

- The first answer counts. If the request was already answered, or has expired, your answer changes nothing and the message says so.
- You approve what you saw. If the item, one of its tags, a reference that its tags name, or the store its value is read from changed after the request was made or after the page was loaded, the approval is refused. Refuse the request and let the agent ask again.
- An agent cannot change what a gated item says about itself. See [Access control](access-control.md#approval-windows).

### How long you allow it

The code alone allows it **once**, within 10 minutes. To allow more, add a length after the code, in the T3 Code card or the window: `123456 s` for this session (12 hours), or `123456 7d` for a number of days (up to 90). In a terminal, `portunus approve --request <id> --for session` or `--for 7d`. A rotation is always allowed once.

A lasting approval of an item lets every use of it by that agent through. When the agent asked with an exact command (`request-approval --exec`, or the MCP `command` argument), the prompt has a **Command** row, and whatever you allow covers only that command. Anything else needs a new approval.

The first prompt before an authenticator is enrolled says how to add one: run `portunus approval enroll` in your own terminal and scan the QR code it shows, or type the setup key into an authenticator app or password manager.

## The details page

The dashboard shows a request at `?request=<id>`, with the same rows, earlier requests, and the audit entries. You can answer there. Approving needs the same authenticator code as everywhere else. If no authenticator is enrolled, the page can only refuse and shows the command to approve in your own terminal.

Lines underlined there are not proven: they come from the agent, or are hints that it can fake.

A prompt shows the link only when the dashboard of this vault is running and can show that request. The dashboard writes its address and a secret to `dashboard.json` in the vault's folder, readable only by you, and proves to each prompt that it knows the secret. An address in the agent's environment is not used. Without that proof the prompt shows the terminal command.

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
- Links must use `https`. A local address may use `http`. Up to five. Links with a token, key, signature or code in them are refused.
- **Trying something out?** Set `PORTUNUS_PROMPT_SURFACE=cli` and a throwaway `PORTUNUS_HOME`. Then no window opens on the owner's desktop.

## Limits

- The program and folder are read from the running processes. A program that runs as you can start another one to hide behind. The thread id is what the requester says.
- Any program that runs as you can draw a window, or start a web page on this machine that looks like the dashboard. If a prompt seems odd, check the id with `portunus requests show <id>` before you type a code.
- kdialog cannot rename the buttons of its password window, so it says OK and Cancel.
