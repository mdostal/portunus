## Per-agent access control (Petitio)

Petitio is Portunus's policy layer. It sits between every resolution request and the vault backend, enforcing two kinds of gates: a lifecycle/approval gate (always active) and a role-based access control (RBAC) system (configurable, default off).

---

## Default behavior: fully open

A reference with no configured policy is always resolvable by any caller. This is the "permissive-if-unconfigured" posture: enforcement only ever narrows access for a scope that has at least one policy record. A fresh vault has no records — every resolve succeeds.

---

## Role-based access control

RBAC policies persist in `PORTUNUS_HOME/roles.json` (0600). Each policy record covers one scope dimension and one principal.

### Scope dimensions

Policies match references by one of four dimensions:

| Scope type | Matches |
|------------|---------|
| `org` | References whose `org` field equals the scope value |
| `project` | References whose `project` field equals the scope value |
| `env` | References whose `env` field equals the scope value |
| `repo` | References whose `repo` field equals the scope value |

### Setting a policy

```bash
portunus roles set \
  --scope-type project \
  --scope-value my-project \
  --role dev \
  --actions read,test \
  --principal my-agent-name
```

`--principal` names which agent or identity the policy applies to. Omit it (or pass `*`) to apply the record to everyone. Two records with the same scope and role but different principals are stored independently.

`--actions` is a comma-separated list of free-text strings; Portunus records them as-is and does not interpret them at enforcement time — they exist for documentation and for a future policy engine to act on.

### Viewing policies

```bash
# Show all configured policies
portunus roles show

# Filter by dimension
portunus roles show --scope-type project --scope-value my-project
```

### Deleting a policy

```bash
portunus roles delete \
  --scope-type project \
  --scope-value my-project \
  --role dev \
  --principal my-agent-name
```

---

## Activating enforcement

By default, policy evaluation runs in **audit-only mode**: every resolve logs a `would-allow` or `would-deny` result to the audit chain but never raises an error. This lets you review the audit log before committing to enforcement.

Turn enforcement on or off:

```bash
portunus roles enforce on
portunus roles enforce off
portunus roles enforce status   # check current state
```

When enforcement is on, a `would-deny` decision raises `NotAuthorized` and aborts the resolve. The permissive-if-unconfigured rule still applies: a scope with zero policy records always allows, regardless of the enforcement setting.

---

## Concrete example: multi-agent system

Say you have two agents: `agent-prod` (handles production deploys) and `agent-dev` (general development). You want `agent-prod` to have access to production references and `agent-dev` to be blocked from them.

```bash
# Grant agent-prod access to the production project
portunus roles set \
  --scope-type env \
  --scope-value prod \
  --role deployer \
  --actions read \
  --principal agent-prod

# Confirm audit-only mode shows the right behavior before enabling enforcement
portunus audit

# Enable enforcement
portunus roles enforce on
```

After this, `agent-dev` attempting to resolve a `prod` reference will log `would-deny` and — with enforcement on — receive a `NotAuthorized` error. `agent-prod` resolves normally.

---

## Approval gate

Separate from RBAC, individual references can require explicit human approval before any resolve is allowed.

```bash
# Require approval on a reference
portunus gate my-ref

# Grant a time-boxed approval (measured in audit-clock ticks, default 3)
portunus approve my-ref --ttl 5

# Remove the gate
portunus gate my-ref --off
```

A plain `portunus approve` is scoped to the **reference name only**, not to the requesting identity: any caller can resolve the reference until the approval expires. `--once` limits it to a single resolve. Approvals that answer an agent's request (below) are bound to the requester.

### Approval windows

An agent can ask for an approval but cannot grant one.

- **Self-approval is refused.** `portunus approve`, `portunus approval enroll` and `portunus approval remove` exit 1 when an agent marker is set in the environment (`DOSTAL_AGENT`, `PORTUNUS_AGENT`, `AI_AGENT`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CODEX_THREAD_ID`, `CODEX_CI`, `T3CODE_THREAD_ID`, `MULTICA_AGENT_ID`), and the attempt is audited as `refused:agent requester:<who> marker:<variable>`.
- **The agent asks, and explains.** `portunus request-approval <name> --purpose ... --if-refused ... --link ... --amount ... --merchant ...` (MCP `portunus_request_approval`) records a request, audited as `approval_request requested:<id> requester:<who>`. A reason that does not name a task is refused. Requests expire after 15 minutes. [Approval prompts](approval-prompts.md) shows what the human sees.
- **The human approves with a factor the agent cannot reach.** `portunus approval enroll` registers a TOTP authenticator app; keep it on your phone. Every approval, and turning a gate off, then needs a current 6-digit code. Other commands that change or copy the registry and vault do not ask for it, so a program that runs as you and hides that it is an agent can still get round a gate. A code is accepted once, and never an older one after a newer one, so a code seen once cannot be replayed. The human can answer in a T3 Code card, a desktop dialog, or by running `portunus approve <name> --request <id>`.
- **Codex.** Approve, turn gates off and start the console from your own terminal, not one Codex opened. Codex starts MCP servers without its marker, so a request made through MCP belongs to another name than its shell. Use MCP for both steps, or set the same `PORTUNUS_AGENT` for both.
- **Guessing is slow.** After three wrong codes in a row the next try must wait 30 seconds. Each further wrong code doubles the wait, up to 15 minutes. Codes you type (terminal, dialog, dashboard) share one count. Codes in a file an agent hands over, as with a T3 Code card, have their own, so an agent handing over wrong codes cannot slow you down: answer at your terminal instead. Tries during the wait are refused without being checked and do not extend it. A good code clears only its own count. The agent's path also stops after 20 wrong codes a day; you can still answer in a dialog, the dashboard or your terminal. Someone who only has the agent's path has about a 1 in 16,700 chance of a hit in a day, and about 2.2% if nobody stops them for a year. Someone who can use both paths has about 1 in 2,700 in a day and 12% in a year. Every wrong code is in the audit log.
- **Damaged files refuse.** If `approval-factor.json` or `approval-factor.enc.json` is unreadable, or only the first is missing, every command that needs a code refuses. Only when both are gone does Portunus treat the factor as not enrolled. To recover, see [`approval`](cli-reference.md#approval).
- **Exactly one resolve.** The approval is single-use: the first resolve claims it with an atomic rename, so of two concurrent resolves only one gets through. It is bound to the requester (`DOSTAL_AGENT`, `PORTUNUS_AGENT` or `MULTICA_AGENT_NAME`, else `agent:$USER`): another caller gets `ApprovalRequired`, audited as `approval-not-for:<who>`, and does not use it up. It must be used within 10 minutes. Non-consuming checks such as leak-scan and sync do not use it up.
- **Audited.** The `approve` line records `approved:<approver> requester:<who> channel:<t3|dialog:<surface>|cli> request:<id> factor:totp uses:1`. Wrong codes are audited as `refused:bad-code`; three wrong codes or choosing Refuse deny the request.
- **One answer.** Every answer, from any surface, is given under one lock: Portunus reads the request again and checks that it still waits, has not expired, and is about the same item as shown. A second answer changes nothing and says so. An item that changed is audited as `refused:item-changed`.
- **An agent cannot rewrite what you are shown.** On a gated reference an agent cannot change `sm_name`, `backend`, `project`, `provider`, `kind`, `account`, card facts, `description`, `injected_as`, `repo`, `scope` or any tag except `rotation_requested`, cannot remove it or its gate, cannot delete its stored value, and cannot register its value under a second name. It can still suggest a description, purpose or tags (MCP `portunus_suggest_metadata`) for you to confirm with `portunus metadata confirm`, and store a new value. MCP callers always count as agents. The refusal names the field and is audited.
- **The gate belongs to the value, not only to the name.** Each time an agent reads or uses a reference, Portunus works out where the value comes from, including its own cached copies and the local fallback. If a gated reference reads from the same place, that reference must be approved too. If several gated references lead to one value, each needs its own approval. If Portunus cannot tell where a name leads and there is a gated item in the same store, the read is refused. Agents also cannot register names in the form Portunus uses for its own copies (`<project>:<name>`, `session:...`, `oauth:...`). A stored name with a colon is compared by its last part, in every spelling and whatever the project, so `other:pay` is refused while a `pay` is gated.
- **Rotating needs its own approval.** Inside an agent, `rotation run`, `rotation roll`, `rotate zernio` and `reset` on a gated item need `portunus request-approval <name> --action rotate`. The prompt lists where the value is sent and every tag that steers the rotation. An approval to read does not allow a rotation, or the reverse. A plain `portunus approve <name>` allows both. An agent cannot add targets of its own (`rotate zernio --target`, `--also-update-chrome`), and cannot rotate the item under a second name.
- **Destinations are fixed too.** If a gated item's tags name another reference, such as a deploy key in `rotation_targets` or anything in a tag that ends in `_ref`, an agent cannot change that reference, store another value in it, or register it if it does not exist yet. Another key there would send your value to another account.
- **Bitwarden names.** An item given by its name is looked up with `bw`, and the answer is kept for 60 seconds. This happens only when a gated Bitwarden item exists and the names leave it open. If the lookup fails, the read is refused. Use item ids to avoid this.
- **The store settings of gated items are fixed too.** An agent cannot change the vault binding or the Infisical mapping of a project that a gated item follows.
- **No whole-vault copies.** If the vault has a gated item, or its registry cannot be read, `portunus vault export` and `portunus vault import` are refused inside an agent. Your own backup jobs keep working as long as no agent marker is set in their environment.

Without an enrolled factor, `portunus approve` keeps working at a human's terminal but warns, and requests can only be approved there.

**What this does not cover.**

- What an agent set before you gated the item. Read the "Sent to" row in the first rotation prompt, and check the tags with `portunus reg json` when you gate something.
- The network of the agent. A command that an agent starts uses the agent's environment, including its `PATH` and proxy settings.
- Two copies of a value in two places. If you store one password in Bitwarden and again in the local vault, gate both.
- Infisical imports and secret references. Portunus compares project, environment, folder and name. It does not see that one Infisical secret takes its value from another.
- The dashboard. It counts as whoever started its server, so one you started yourself does not count as an agent. Anyone who can use it can do what it offers, so keep its [write credential](http-routes.md) on.

**Limits.** The markers and the factor stop an agent from approving by accident or by asking Portunus. They are not an operating-system boundary: a process running as your user with raw access to `~/.portunus` could write an approval file itself. It could also hide its markers and use `portunus approve` as if it were you, or fake the dialog program: its wrong codes then count as yours and can keep you waiting for as long as it runs, so stop it first. To close both, run agents as a different OS user from the one that owns the vault.

---

## Exact-command consent (`portunus consent`)

An approval window is scoped to a reference name: while it is live, any matching resolve passes. **Exact-command consent** (PANT-1792) is the narrower grant: a human approves one exact invocation, and Portunus enforces the binding at the execution boundary.

Each grant binds:

- the **caller** (the same requester identity approval windows use),
- the **resolved executable identity** — canonical path plus SHA-256 of the file's bytes, so editing or swapping the binary invalidates the grant,
- the **exact ordered argument vector**, with `{{secret:NAME}}` placeholders intact,
- the **canonical working directory**,
- the **runtime identity** (hostname, uid, interpreter), and
- the **exact set of secret references** the argv names.

```bash
# agent: ask for one exact command (prints a value-free preview)
portunus consent request --scope once --exec vercel deploy --token {{secret:vercel-token}}
# human: review the preview, then approve (authenticator code when enrolled)
portunus consent approve <grant-id>
# agent: run it — values enter only the child's argv
portunus consent exec --exec vercel deploy --token {{secret:vercel-token}}
```

Scopes: `once` is consumed atomically (of concurrent attempts exactly one delivers); `task` permits repeated exact matches until `consent end-task <id>` revokes them; `persistent` permits exact matches until revoked or invalidated by an identity change. Changed arguments, executable, directory, runtime, caller or secret references all require fresh consent. Wildcard arguments and opaque shell evaluation (`sh -c '...'`) are refused in this path — what the human reviewed must be exactly what runs.

The same human-only rules apply: an agent marker refuses `consent approve`/`deny`, and an enrolled TOTP factor is required to approve. Before delivery, Portunus rechecks the binding and the existing vault policy (lifecycle state, roles enforcement) per reference; a consent proof satisfies a gated reference's approval gate only through `consent exec`, never through plain `resolve`. Previews, grant records and the audit chain hold placeholders, names, hashes and grant ids — never a resolved value.

The same limits as above apply: this is a boundary against honest mistakes and prompt-injected instructions, not against an adversarial co-resident process with raw access to `~/.portunus`.

---

## Grant

`portunus grant` records an intended widening of access for a named member **in the audit log only**. It makes no IAM change: nothing is sent to GCP (no `add-iam-policy-binding`) or any other provider, and `roles.json` is not touched. Apply the real permission yourself:

```bash
portunus grant my-ref some-member@example.com
```
