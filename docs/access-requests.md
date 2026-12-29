# Access requests (password-manager items)

An agent that needs a password-manager item it has not been granted asks for it. An approver decides. Every step is written to the audit chain. No secret value appears in a request, a decision, an audit line, an error or an MCP response.

Access requests sit on top of the approval gate: a gated reference resolves only while an approval is live. A grant from an access request is exactly such an approval, bound to one item and one requester and given an expiry. With no grant, nothing resolves.

## The flow

```
agent:    portunus access request bw-github --purpose "Renew the deploy key so the release can go out" \
              --if-refused "the release waits" --link https://github.com/org/repo/issues/12 --duration 30m
approver: granted (scope + expiry) | denied | escalated
owner:    portunus access decide <id> grant|deny      # only for escalated requests
agent:    resolves {{secret:bw-github}} until the grant expires
```

| Step | What happens |
|---|---|
| request | Records the requester (from the agent marker, e.g. `DOSTAL_AGENT`), the item, the purpose, what happens if refused, links, the duration (default `1h`, max `24h`) and the action (`read` or `rotate`). Audit: `access_request`. A `read` of an ungated item returns `{"needed": false}`: no request is needed |
| decide | The configured approver sees the request and the item's **metadata** (name, provider, kind, account, project, env, tags, description, whether this is the requester's first request) and the same `view` the owner would see, never its value |
| granted | A `read` grant is a time-boxed approval of that one item for that one requester (`scope: read:<item>:<requester>`). It lasts the approver's TTL or the requested duration, whichever is shorter. Another requester, or another item, is still refused. Audit: `access_decision` |
| denied | Nothing resolves. Audit: `access_decision` |
| escalated | The request waits for the owner, whose answer is recorded (`decided_by`, `escalated: true`). An unanswered escalation expires after 24 hours. Audit: `access_escalate`, then `access_decision` |
| expiry | Once the grant expires the item fails closed again, and the request is listed as `expired` |

### The owner's answer

Escalations use the same surface selection as `request-approval`. With an enrolled authenticator, Portunus offers a T3 Code card inside a T3 thread or opens an available desktop dialog. The prompt is described in [Approval prompts](approval-prompts.md). A valid code grants the displayed scope.

- Choosing Refuse in the desktop dialog or exhausting its three code attempts denies the request.
- For T3, call the returned `card` tool and follow `then` with the private file path it returns. Pass the path without reading the file. The file is deleted once it is read. A wrong code denies the request. Declining the card leaves it pending until the owner decides or it expires.
- If no factor or usable prompt is available, relay `ask_human_to_run`. The owner can also find the request in `portunus requests list` and answer at their terminal.

```
portunus access decide <id> grant [--ttl 30m] [--code <authenticator code>]
portunus access decide <id> deny
portunus requests refuse <id>            # no code needed
```

The first answer counts. If the request was already answered or has expired, a later one changes nothing and says so. If the item changed after the request was made, a grant is refused, and so is a rotation granted before the change.

`decide` is refused inside an agent (same rule as `portunus approve`). When an authenticator factor is enrolled it needs a valid code. Every refused code is audited as `refused:<reason>`, whichever way it came in.

When [Human Review approvals](human-review-approvals.md) are on, an escalated request is also offered there, and the owner can answer it with a passkey. The approver plugin (Votum, for example) still decides first.

## The approver

The approver is a plugin: any object with `name` and `decide(request, context) -> Decision`. Configure it in `$PORTUNUS_HOME/approver.json`:

```json
{"type": "owner"}
{"type": "votum", "command": ["votum", "decide", "--json"], "timeout": 10}
{"type": "command", "name": "my-approver", "command": ["/usr/local/bin/my-approver"]}
{"type": "python", "factory": "my_pkg.approvers:make"}
```

- **No file:** every request escalates to the owner.
- **A file that is unreadable or names an unknown type:** the request is refused with an error. It never falls back silently.
- **`python`:** `factory` is called with the config dict and returns the approver.

### The Votum adapter (command contract)

Votum has no released API yet. Its planned surface is a CLI, so the adapter runs a command. This contract is Portunus's side and is **provisional** until Votum ships.

The command receives the request on **stdin**:

```json
{
  "kind": "portunus.access_request",
  "version": 1,
  "request": {"id": "…", "name": "bw-github", "requester": "auriga-build", "purpose": "…",
              "if_refused": "the release waits", "action": "read", "duration_seconds": 1800,
              "links": [{"label": "github.com", "url": "https://github.com/org/repo/issues/12"}],
              "created_at": 1766400000, "…": "…"},
  "context": {"first_time_requester": false,
              "item": {"name": "bw-github", "provider": "github", "kind": "password",
                       "account": "you@example.com", "description": "", "project": "", "env": "",
                       "card": {}, "tags": {}},
              "view": {"question": "Use your GitHub password?", "rows": [], "claims": {}, "facts": {}, "…": "…"}}
}
```

`card` is `{"brand": "visa", "last4": "4242"}` for a card whose details are recorded. `if_refused` is empty when the agent did not say.

It prints a verdict on **stdout** and exits 0:

```json
{"verdict": "approved", "ttl_seconds": 900, "rationale": "low-risk read"}
```

| Verdict | Outcome |
|---|---|
| `approved`, `granted`, `allow` | granted |
| `rejected`, `denied`, `deny` | denied |
| `tied`, `no-quorum`, `pending`, `escalated`, `escalate` | escalated to the owner |

**Unreachable means fail closed.** A missing binary, a timeout, a non-zero exit, output that is not JSON, or an unknown verdict is treated as "approver unreachable". The request is audited as `approver-unreachable`, escalated to the owner, and grants nothing.

## The floor

Some requests always go to the owner, whatever the approver says. An approver can deny them, but never grant them on its own:

- a **rotation** (`--action rotate`);
- a **financial** item (kind `card`, `bank`, `financial` or `payment`; or tag `category`/`type` in `financial`, `payment`, `bank`, `billing`; or `financial: true`);
- the **first request** a requester ever makes.

## Rotation

Rotation uses the same request and decision path:

```
portunus access request bw-github --purpose "password in a breach list" --action rotate
portunus access decide <id> grant           # the owner (rotation is always escalated)
portunus access rotate <id>                 # the requester, once
```

Only the Bitwarden `password` field supports rollback. Portunus refuses custom fields before consuming the grant or writing anything.

`rotate` generates a new value. It writes the value to the password manager first, which keeps the old value in the item's password history. It then changes it at the provider through the provider's site rotator. If the provider step fails, the password manager is reverted to the previous password and the result says `writeback_reverted`. The value is never returned, logged or audited. A rotate grant can be used once (`used`) and only by its requester.

A provider with no site rotator is refused before anything changes, so the stored copy is never changed on its own. Site rotators are registered in `portunus.access.SITE_ROTATORS` (`provider -> callable(ref, new_value)`).

Bitwarden write-back (`bitwarden.set_field`) uses `bw edit item <id>` with the encoded item on stdin, never on argv. It needs an unlocked session (`BW_SESSION`), which stays with the human.

## Listing

```
portunus requests list                 # open access requests first, then requested references
portunus requests list --access [--open] [--json]
portunus access list [--open] [--json]
```

MCP: `portunus_access_request(name, purpose, duration="1h", action="read", request_id="", code_file="", if_refused="", links=[], amount="", merchant="")`, `portunus_access_requests(open_only=False)`, `portunus_access_rotate(request_id)`.

## Limitations

- The approval gate stores one live approval per reference. A grant to a second requester for the same item replaces the first requester's grant.
- `SITE_ROTATORS` starts empty. Wiring the existing rotation adapters (`portunus rotation`) into it is follow-up work, so rotation is refused for every provider until then.
