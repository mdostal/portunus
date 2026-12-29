"""OSTIARIUS — the MCP entry point.

A third gatekeeper surface alongside cli.py (the terminal) and the UI's API
routes: an MCP (Model Context Protocol) stdio server so other agents and
harnesses -- not just this one Claude Code session -- can query and inject
Portunus secrets directly. Same rule as everywhere else in this codebase: a
tool's return value must never contain a resolved secret value, on any path
including exceptions. Unlike the UI (a different language runtime shelling
out to the CLI), this module calls the Portunus library directly -- same
package, same process, no subprocess boundary needed for that reason alone.
"""
from __future__ import annotations

import subprocess
from typing import List, Optional

from mcp.server.fastmcp import FastMCP

from .backend import BackendError, SyncingBackend, load_vault_bindings
from .broker import ApprovalRequired, Identity, NotAuthorized, NotInjectable
from .cli import (
    _build as _build_cli, _build_tree, _collision_message, _eager_sync_down, _TREE_KEY_FNS, _wif_configured,
)
from .crawl import crawl_candidates
from .impact import impact as impact_of
from .health import run_health
from .localvault import written_backend_kind
from .leakscan import (
    add_scan_path,
    load_leak_status,
    load_scan_paths,
    mark_rotated,
    remove_scan_path,
    run_scan,
    summarize,
)
from .discover import DiscoverError, diff_against_registry, list_gcp_secrets, register_discovered
from .search import search_references
from . import bitwarden
from .intent import AmbiguousIntent, classify_intent_kind, parse_intent
from .registry import (
    SUGGESTIBLE_FIELDS, AmbiguousMatch, IdentityLocked, NoMatch, Registry,
)
from .requests import request_states
from .resolver import NotTotp, UnknownReference
from .routing import reference_metadata
from . import totp as totp_mod
from .rotation import load_rotation_bindings, rotation_adapter_for, rotation_audit_data

MCP_INSTRUCTIONS = """\
Always resolve credentials through Portunus, using its metadata search and boundary-only
resolve tools. Never use raw `gcloud secrets`, `vercel env pull`, provider-dashboard environment dumps, or whole environment files to obtain or work around a credential.
Never read a resolved tempfile into agent context. If a resolve fails, report that remediation to the human exactly as
Portunus returns it (including GcpReauthRequired) instead of working around it with another
provider or credential-access path.
Search Portunus first: before asking the human for any password, token or key, call
portunus_search with the words you would use ("system password", "admin password" and "root"
all find a sudo password). Never ask the human for a password that is stored in Portunus; use
it through Portunus, and if it is gated call portunus_request_approval so the human approves
with an authenticator code. Only if nothing is found, ask them to store it with portunus_prompt,
including a description and purpose.
"""


def _build():
    """The CLI's stack, for callers that are always agents, marked or not."""
    registry, backend, broker, resolver = _build_cli()
    if registry is not None:
        registry.by_agent = True
    return registry, backend, broker, resolver


mcp = FastMCP("portunus", instructions=MCP_INSTRUCTIONS)


class AddressError(Exception):
    """Raised when a tool's name/tags addressing can't identify a reference
    before resolution -- distinct from NoMatch/AmbiguousMatch, which mean
    "addressing was well-formed but resolution failed/was ambiguous"."""


def _resolve_address(registry: Registry, name: str, tags: Optional[dict]):
    """Dual addressing (Grill H1, portunus-mcp-server): resolve by exact
    name if given, else by tags. Mirrors the CLI's own inject/ask dual-
    addressing convention -- the caller never writes {{secret:NAME}}
    placeholder syntax, it just names what it wants."""
    if name:
        try:
            return registry.require(name)
        except KeyError:
            raise AddressError(f"unknown reference: {name}")
    if tags:
        return registry.resolve_by_tags(**tags)  # NoMatch/AmbiguousMatch propagate
    raise AddressError("name or tags is required")


@mcp.tool()
def portunus_health(shallow: bool = False) -> dict:
    """Health of this Portunus install -- the same read-only deep self-check
    as `portunus health --json`: {status: ok|degraded|down, checks: [{name,
    ok, detail}]}. Checks PORTUNUS_HOME permissions, that the registry
    parses, the audit chain and clock, and backend reachability. Never
    resolves a secret value. `shallow=True` is a pure liveness answer for
    this MCP process that touches nothing (mirrors /api/health?shallow=1)."""
    if shallow:
        return {"status": "ok", "checks": []}
    return run_health()


@mcp.tool()
def portunus_list(project: str) -> list:
    """List every secret registered for `project` -- metadata only
    (name, description, purpose, state, tags, etc), never a value.
    Use this to find the exact reference name you need before calling
    portunus_resolve_to_tempfile or portunus_resolve_exec."""
    registry = Registry()
    bindings = load_vault_bindings()
    return [reference_metadata(ref, bindings) for ref in registry.list_by_project(project)]


@mcp.tool()
def portunus_describe(name: str) -> dict:
    """Describe one reference by name, including effective backend and source."""
    ref = Registry().get(name)
    if ref is None:
        return {"error": f"unknown reference: {name}"}
    return reference_metadata(ref, load_vault_bindings())


@mcp.tool()
def portunus_consumers(name: str) -> dict:
    """List the recorded consumers of a reference as metadata."""
    ref = Registry().get(name)
    if ref is None:
        return {"error": f"unknown reference: {name}"}
    return {"name": ref.name, "consumers": ref.consumers}


@mcp.tool()
def portunus_consumers_add(
    name: str, consumer: str, kind: str = "service",
    host: str = "", via: str = "", note: str = "",
) -> dict:
    """Record or update consumer metadata for a named reference."""
    try:
        ref = Registry().add_consumer(name, consumer, kind=kind, host=host, via=via, note=note)
    except KeyError:
        return {"error": f"unknown reference: {name}"}
    except ValueError as exc:
        return {"error": str(exc)}
    return {"name": ref.name, "consumers": ref.consumers}


@mcp.tool()
def portunus_consumers_rm(
    name: str, consumer: str, host: Optional[str] = None,
    kind: Optional[str] = None, via: Optional[str] = None,
) -> dict:
    """Remove recorded consumers by name, optionally filtered by host, kind or via."""
    try:
        ref = Registry().remove_consumer(name, consumer, host=host, kind=kind, via=via)
    except KeyError:
        return {"error": f"unknown reference: {name}"}
    return {"name": ref.name, "consumers": ref.consumers}


@mcp.tool()
def portunus_uses(consumer: str, host: Optional[str] = None) -> list:
    """List references used by a consumer name or family, optionally on a given host."""
    return Registry().used_by(consumer, host=host)


@mcp.tool()
def portunus_search(
    query: str,
    project: str = "",
    provider: str = "",
    env: str = "",
    state: str = "",
) -> list:
    """Free-text search across all registered secrets -- metadata only,
    never a value. Matches case-insensitively against each reference's name,
    sm_name, description, purpose, tags (keys and values), and group path.
    Returns zero to many results; an empty list means no matches.

    All filter params are optional narrow-down scopes that combine with the
    text query (AND semantics). Empty string means "no filter" -- the FastMCP
    convention for optional parameters.

    Results are sorted: enabled references first, then alphabetically by name.

    Examples:
        portunus_search("linear")          -- all references mentioning "linear"
        portunus_search("token", project="example-project")  -- tokens in one project
        portunus_search("stripe", env="prod")         -- prod Stripe credentials
        portunus_search("discord", state="enabled")   -- live Discord tokens only
        portunus_search("vercel", provider="vercel", env="prod")  -- combined
    """
    registry = Registry()
    results = search_references(
        registry,
        query,
        project=project or None,
        provider=provider or None,
        env=env or None,
        state=state or None,
    )
    bindings = load_vault_bindings()
    return [reference_metadata(ref, bindings) for ref in results]


@mcp.tool()
def portunus_tree(project: str = "", by: str = "group") -> dict:
    """Render secrets by group hierarchy + related links -- metadata only,
    never a value. Same shape as `portunus tree --json`: {ungrouped, tree,
    refs}. A reference with no value for the active facet appears in
    `ungrouped`, never dropped. `by` is "group" (default, unchanged) or
    "repo" -- same nesting logic, keyed on the structured repo field
    instead of the free-text group path."""
    if by not in _TREE_KEY_FNS:
        return {"error": f"invalid by={by!r} -- want one of {sorted(_TREE_KEY_FNS)}"}
    registry = Registry()
    refs = list(registry)
    if project:
        refs = [r for r in refs if r.project == project]
    key_fn, _bucket_label = _TREE_KEY_FNS[by]
    if not refs:
        return {"ungrouped": [], "tree": {}, "refs": {}}
    ungrouped, tree, refs_meta = _build_tree(refs, key_fn=key_fn)
    return {"ungrouped": sorted(ungrouped), "tree": tree, "refs": refs_meta}


@mcp.tool()
def portunus_impact(name: str, max_depth: Optional[int] = None, suggest: bool = True) -> dict:
    """Blast radius of one reference -- "if this rotates, what breaks?".
    Walks `related` transitively in both directions and returns every
    reached reference (nodes/edges) plus a summary of the projects, repos,
    source files, envs and injection targets they're wired into. Same shape
    as `portunus impact --json`. `suggested_related` lists references that
    share a repo/source file/group with this one but aren't linked -- a
    proposal for a human, never applied. Metadata only, never a value."""
    if max_depth is not None and max_depth < 1:
        return {"error": "max_depth must be at least 1"}
    try:
        return impact_of(Registry(), name, max_depth=max_depth, suggest=suggest)
    except KeyError:
        return {"error": f"no reference {name!r} in registry"}


@mcp.tool()
def portunus_ask_preview(request: str) -> dict:
    """Preview what secret a plain-language request would resolve to --
    metadata only, never a value, never injects anything. Only handles
    fetch requests (e.g. "the vercel secret for example.com in prod"); a
    request that reads as an add/rotate/list request is rejected with a
    clear message rather than silently executing that other behavior.
    Fails closed on anything ambiguous or unrecognized -- never guesses."""
    registry = Registry()
    intent_kind = classify_intent_kind(request.lower())
    if intent_kind != "fetch":
        return {
            "error": f"not a fetch request (classified as {intent_kind!r}) -- "
            "portunus_ask_preview only previews fetch requests"
        }
    try:
        tag_set = parse_intent(request, registry)
    except AmbiguousIntent as exc:
        return {"error": exc.clarifying_question}
    try:
        ref = registry.resolve_by_tags(**tag_set)
    except NoMatch:
        return {"error": f"no reference matches the inferred tags: {dict(tag_set)!r}"}
    except AmbiguousMatch as exc:
        return {"error": f"ambiguous match: {exc.candidates}"}
    return reference_metadata(ref, load_vault_bindings())


@mcp.tool()
def portunus_bindings_show(project: str = "") -> dict:
    """Show configured per-project vault bindings (backend/sync_mode/
    account/WIF audience) -- one project or all. Same values as
    `portunus bindings show --json`."""
    bindings = load_vault_bindings()
    if project:
        binding = bindings.get(project)
        if binding is None:
            return {}
        bindings = {project: binding}
    return {
        p: {
            "account": b.account, "wif_audience": b.wif_audience,
            "backend": b.backend, "sync_mode": b.sync_mode,
        }
        for p, b in bindings.items()
    }


@mcp.tool()
def portunus_rotation_status(provider: str = "") -> dict:
    """Show configured per-provider rotation bindings (status/account) --
    one provider or all. Metadata only, never a credential -- rotation
    adapters resolve their own admin token via the normal boundary-only
    resolver, never a value this tool could see. Same values as
    `portunus rotation-bindings show --json`. Real adapters: `oauth`
    (wraps OAuthBackend -- drives every stored OAuth refresh credential
    through a single job), `gcp` (service-account key create/verify/
    store), `resend` (API key), `grafana-cloud` (access policy token),
    `youtrack` (JetBrains Hub permanent token), `vercel` (access token),
    `neon` (Postgres role-password reset; needs --retire-old), `upstash`
    (Redis REST token via password reset; needs --retire-old), `github`
    (OAuth App token reset; other GitHub token types are refused per
    reference as manual/not-applicable) and `stripe` (API key roll via the
    v2 IAM preview API), `github-password` (web-account password reset
    through the account's inbox, `portunus reset`). Manual (no programmatic
    path exists): sentry."""
    bindings = load_rotation_bindings()
    if provider:
        binding = bindings.get(provider)
        if binding is None:
            return {}
        bindings = {provider: binding}
    result = {}
    for p, b in bindings.items():
        adapter = rotation_adapter_for(p)
        capability = adapter.capability() if adapter is not None else "unknown"
        result[p] = {"status": b.status, "account": b.account, "capability": capability}
    return result


@mcp.tool()
def portunus_rotation_audit() -> dict:
    """Inventory what is stored vs. what can actually be rotated: group all
    registry references and OAuth credentials by provider, join each to its
    rotation capability (auto/manual/unknown), and report counts per
    capability with the specific reference names and any un-retired
    superseded key IDs. Metadata only -- never a credential value.

    Returns:
      providers: {provider: {capability, refs, oauth_accounts,
                              superseded_key_ids}}
      totals:    {auto, manual, unknown}
      unreadable_oauth_count: int
    """
    registry = Registry()
    rotation_bindings = load_rotation_bindings()
    local_backend = None
    try:
        from .localvault import LocalEncryptedBackend
        local_backend = LocalEncryptedBackend()
    except Exception:
        pass
    return rotation_audit_data(registry, rotation_bindings, local_backend)


@mcp.tool()
def portunus_liveness_check(names: Optional[List[str]] = None, all: bool = False) -> dict:
    """Probe stored credentials against their provider's own API with one
    cheap, read-only authenticated call -- the same as `portunus liveness
    check --json`. Each result is live / dead (provider rejected the key) /
    unknown (no adapter, not resolvable, network error, unexpected status).
    The value is resolved only into the outbound request header; the
    response body is never read. Results are recorded to the persisted
    liveness status (see portunus_liveness_status) and the audit log.
    Pass `names`, or `all=True` for every reference whose provider has a
    liveness adapter."""
    from . import liveness

    registry, audit, broker, resolver = _build()
    if all:
        refs = liveness.checkable_references(registry)
    else:
        refs = []
        for name in names or []:
            ref = registry.get(name)
            if ref is None:
                return {"error": f"unknown reference: {name}"}
            refs.append(ref)
    results = []
    for ref in refs:
        result = liveness.check_reference(ref, resolver)
        liveness.audit_liveness(audit, ref, result)
        results.append(result)
    liveness.record_results(results)
    return {"results": [r.to_dict() for r in results]}


@mcp.tool()
def portunus_liveness_status(failing: bool = False) -> dict:
    """Last recorded liveness verdict per reference (`portunus liveness
    status --json`). A non-live reference keeps `first_failed_at` until a
    live check clears it, so the age of a dead key is visible. Metadata
    only -- never touches a backend or a value. `failing=True` lists only
    non-live references, oldest failure first."""
    from . import liveness

    statuses = liveness.load_liveness_status()
    rows = liveness.failing(statuses) if failing else sorted(
        statuses.values(), key=lambda st: st.ref_name)
    return {"statuses": [st.to_dict() for st in rows]}


@mcp.tool()
def portunus_parity_check(names: Optional[List[str]] = None, all: bool = False,
                          targets: Optional[List[str]] = None) -> dict:
    """Compare one reference's value across the places it is supposed to
    live -- the same as `portunus parity check --json`. Each result groups
    target names by equal value (`in_sync` when there is one group and no
    unreadable target); values are compared as per-call HMACs inside the
    resolver boundary, so no value or reusable fingerprint is ever returned.
    Targets come from the reference's `parity_targets` tag, or `targets`:
    `ref`, `gcp[:<project>]`, `local`, `convex:<deploy-key-ref>[:<VAR>]`.
    Pass `names`, or `all=True` for every reference with that tag."""
    from .cli import run_parity

    results, error = run_parity(names, all, targets, _build)
    if error:
        return {"error": error}
    return {"results": [r.to_dict() for r in results]}


@mcp.tool()
def portunus_bitwarden_search(query: str = "", register: bool = False) -> dict:
    """Read-only: search the human's Bitwarden vault (via the `bw` CLI) for
    items -- returns id, name, username, URIs and custom-field NAMES only,
    never a password or other value. Use when portunus_search comes up empty
    for a login that may live in Bitwarden (e.g. a social-media account).

    With register=True, login items are written as state=requested,
    backend=bitwarden placeholders (never injectable until a human enables
    them; name collisions are reported, never overwritten), so later
    portunus_search calls find them. Requires an unlocked vault (BW_SESSION
    exported in Portunus's environment); returns {"error": ...} otherwise.
    Mirrors `portunus bitwarden list [--search Q] [--register] --json`."""
    try:
        items = bitwarden.list_items(query)
    except bitwarden.BitwardenError as exc:
        return {"error": str(exc)}
    out: dict = {"items": [i.to_dict() for i in items]}
    if register:
        registry, audit, _broker, _resolver = _build()
        report = bitwarden.register_items(registry, items)
        for name in report.registered:
            audit.append("bitwarden_register", name, "requested")
        out.update(registered=report.registered,
                   already_registered=report.already_registered,
                   conflicts=report.conflicts)
    return out


@mcp.tool()
def portunus_discover(project: str, register: bool = False) -> dict:
    """Read-only: list what already exists in a live GCP Secret Manager
    project (names + labels + create-time only, never a value). With
    register=True, writes not-yet-registered secrets as state=requested
    placeholders (never overwrites an existing reference -- a naming
    collision is reported, not silently replaced), then warms the local
    cache for any newly-registered reference under a sync_mode=cached
    project. Mirrors `portunus discover [--register] --json` exactly -- one
    safety-reviewed implementation, three entry points (CLI, UI, MCP)."""
    registry, _audit, _broker, resolver = _build()
    account = ""
    impersonate_service_account = ""
    binding = load_vault_bindings().get(project)
    if binding:
        account = binding.account
        impersonate_service_account = binding.impersonate_service_account
    try:
        discovered = list_gcp_secrets(
            project, account=account, impersonate_service_account=impersonate_service_account
        )
    except DiscoverError as exc:
        return {"error": str(exc)}

    if register:
        report = register_discovered(registry, project, discovered)
        sync_results = _eager_sync_down(registry, resolver, report.registered)
        return {
            "registered": report.registered,
            "conflicts": report.conflicts,
            "already_registered": report.already_registered,
            "wif_configured": _wif_configured(project),
            "sync_results": sync_results,
        }

    already, not_yet = diff_against_registry(registry, project, discovered)
    return {
        "already_registered": already,
        "not_yet_registered": [
            {"sm_name": d.sm_name, "labels": d.labels, "create_time": d.create_time}
            for d in not_yet
        ],
        "wif_configured": _wif_configured(project),
    }


@mcp.tool()
def portunus_crawl_candidates(org: str = "", project: str = "") -> dict:
    """Discovery only -- bundles known context (sm_name, group, project,
    org, repo, its project's VaultBinding, its provider's RotationBinding)
    for every reference still missing description/purpose/org, optionally
    scoped by org/project. Never a value, never a mutation. Read this
    bundle, then call portunus_suggest_metadata for whichever fields you
    have a real proposal for -- this tool never writes anything itself."""
    registry, *_ = _build()
    return {"candidates": crawl_candidates(registry, org=org, project=project)}


@mcp.tool()
def portunus_leak_status(name: str = "", detail: bool = False) -> dict:
    """Read-only leak-scan status: severity (warn/urgent/critical),
    finding count, and first/last-detected timestamps for one reference
    (name set) or every reference with active findings (name omitted).
    NEVER a file path's content, NEVER a value, NEVER a match excerpt --
    only already-computed status. This specific tool never triggers a scan
    itself -- see portunus_run_leak_scan for the tool that does.

    `detail=True` additionally includes `findings` (path/line_number/
    timestamps per occurrence -- still never a value) and `distinct_files`
    (unique file count, not raw finding count -- the same secret can match
    many lines of one transcript without that meaning many separate
    leaks)."""
    statuses = load_leak_status()
    if name:
        status = statuses.get(name)
        if status is None:
            result = {"ref_name": name, "severity": None, "finding_count": 0,
                       "first_detected_at": None, "last_detected_at": None}
            if detail:
                result["findings"] = []
                result["distinct_files"] = 0
            return result
        return summarize(status, detail=detail)
    return {"statuses": [summarize(s, detail=detail) for s in statuses.values() if s.findings]}


@mcp.tool()
def portunus_run_leak_scan() -> dict:
    """Runs a real leak-scan over the CURRENTLY CONFIGURED scan paths (see
    portunus_leak_scan_config_show) and persists any new findings -- the
    same operation `portunus leak-scan` performs from the CLI.

    Unlike portunus_leak_status, this tool can cause Portunus to read the
    content of every file matching a configured scan path (e.g. .claude
    transcripts, logs, shell history) and compare it against decrypted
    secret values in memory. By explicit user decision (design-discussion.md
    §2 addendum) an MCP-connected agent may trigger this. It returns only
    {ref_name, path, line_number} per NEW finding -- never a value, never
    file content beyond the fact that a match occurred at that location.

    This tool cannot scan anything outside the human-configured path set --
    it has no path argument. Add paths first via
    portunus_leak_scan_config_add_path."""
    registry, audit, broker, resolver = _build()
    result = run_scan(registry, broker, resolver.backend, backend_for=resolver.backend_for)
    if not result.configured_paths and not result.configured_repos:
        return {"configured": False, "findings": []}
    audit.append("leak-scan", "*", f"{len(result.findings)}-new-findings")
    for finding in result.findings:
        audit.append("leak-scan-finding", finding.ref_name, finding.path)
    return {
        "configured": True,
        "findings": [
            {"ref_name": f.ref_name, "path": f.path, "line_number": f.line_number}
            for f in result.findings
        ],
    }


@mcp.tool()
def portunus_leak_scan_config_show() -> dict:
    """Read-only: the currently configured leak-scan path globs. Empty by
    default -- nothing is scanned until a human or agent explicitly adds a
    path."""
    return {"paths": load_scan_paths()}


@mcp.tool()
def portunus_leak_scan_config_add_path(glob: str) -> dict:
    """Add a path glob to the leak-scan configuration (e.g.
    "~/.claude/projects/**/*.jsonl"). Idempotent. Returns the full
    resulting path list -- never touches a value or scans anything itself."""
    return {"paths": add_scan_path(glob)}


@mcp.tool()
def portunus_leak_scan_config_remove_path(glob: str) -> dict:
    """Remove a path glob from the leak-scan configuration. Idempotent --
    removing an unconfigured path is a harmless no-op. Returns the full
    resulting path list."""
    return {"paths": remove_scan_path(glob)}


@mcp.tool()
def portunus_leak_mark_rotated(name: str) -> dict:
    """A human or agent's own assertion that reference `name` has been
    rotated at its provider -- Portunus cannot independently verify this.
    Clears active findings and resets the escalation clock; also
    invalidates the watermark for every file where this reference had a
    finding, so a genuinely premature mark-rotated will still be caught by
    a later scan rather than silently protected by an already-advanced
    watermark."""
    _, audit, _, _ = _build()
    mark_rotated(name)
    audit.append("leak-mark-rotated", name, "ok")
    return {"ref_name": name, "marked_rotated": True}


@mcp.tool()
def portunus_suggest_metadata(
    name: str, description: str = "", purpose: str = "",
    group: str = "", tags: Optional[dict] = None,
    consumers: Optional[List[dict]] = None,
) -> dict:
    """Propose description/purpose/group/tags/consumers for a reference -- lands in a
    provenance sidecar, NEVER the live field. A human must explicitly
    confirm (`portunus metadata confirm <name> <field>`, or the UI's
    accept/reject control) before it takes effect on the real reference.
    Routing fields (org/provider/project/env/repo/backend) are never
    suggestible here -- those carry resolution-time consequences and stay
    human-only, direct `portunus retag`."""
    registry, _audit, _broker, _resolver = _build()
    fields: dict = {}
    if description:
        fields["description"] = description
    if purpose:
        fields["purpose"] = purpose
    if group:
        fields["group"] = group
    if tags:
        fields["tags"] = tags
    if consumers:
        fields["consumers"] = consumers
    if not fields:
        return {"error": f"at least one of {SUGGESTIBLE_FIELDS} is required"}
    try:
        ref = registry.suggest_metadata(name, by=Identity.from_env().name, fields=fields)
    except KeyError:
        return {"error": f"unknown reference: {name}"}
    except ValueError as exc:
        return {"error": str(exc)}
    return {"name": ref.name, "suggested_fields": list(fields.keys())}


@mcp.tool()
def portunus_resolve_to_tempfile(name: str = "", tags: Optional[dict] = None) -> dict:
    """Resolve one secret to a 0600 temp file and return its PATH -- never
    the value. Address it by exact reference `name` (from a prior
    portunus_list/portunus_tree/portunus_ask_preview call) OR by `tags`
    (e.g. {"provider": "gcp", "project": "demo"}) -- give one, not both.
    Fails closed on anything ambiguous, unknown, or not currently
    injectable (dropped/revoked/requested/gated). You are responsible for
    not reading the file's contents back into your own response -- treat
    the path as a pointer to hand to another tool/command, not something
    to inspect yourself."""
    registry, _audit, broker, resolver = _build()
    try:
        ref = _resolve_address(registry, name, tags)
    except AddressError as exc:
        return {"error": str(exc)}
    except NoMatch:
        return {"error": f"no reference matches tags: {tags!r}"}
    except AmbiguousMatch as exc:
        return {"error": f"ambiguous match: {exc.candidates}"}

    placeholder = f"{{{{secret:{ref.name}}}}}"
    try:
        path = resolver.resolve_to_tempfile(placeholder)
    except UnknownReference:
        return {"error": f"unknown reference: {ref.name}"}
    except (NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return {"error": str(exc)}
    except BackendError as exc:
        return {"error": str(exc)}
    return {"path": path}


class _ExecTimeout(Exception):
    """Sentinel: the subprocess timed out. Deliberately carries no cmd/argv
    attribute -- str(subprocess.TimeoutExpired) embeds the resolved command
    line, which may contain a substituted secret value."""


class _ExecFailed(Exception):
    """Sentinel: subprocess.run() raised something other than a timeout
    (e.g. an invalid executable). Deliberately carries no argv attribute --
    OSError's own message embeds the argv it was given."""


def _capturing_runner(resolved_argv):
    """The runner Resolver.resolve_exec() calls with the fully-substituted
    argv -- this is the ONLY place in the process that ever holds a resolved
    secret value for this tool. Never re-raises the underlying exception:
    both subprocess.TimeoutExpired and OSError carry the resolved argv on
    their own attributes/message, so a bare sentinel is raised instead."""
    try:
        return subprocess.run(resolved_argv, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        raise _ExecTimeout() from None
    except OSError:
        raise _ExecFailed() from None


@mcp.tool()
def portunus_resolve_exec(argv: List[str], name: str = "", tags: Optional[dict] = None) -> dict:
    """Run a command with one secret substituted in, and return only the
    command's result -- never the secret or the resolved command line.
    Address the secret by exact reference `name` (from a prior
    portunus_list/portunus_tree/portunus_ask_preview call) OR by `tags` --
    give one, not both (same dual addressing as portunus_resolve_to_tempfile).
    In `argv`, write the literal marker "{{secret}}" wherever the value
    should be substituted, e.g.
    ["curl", "-H", "x-goog-api-key: {{secret}}", "https://..."] -- you do
    not need to know or write the reference's own {{secret:NAME}} syntax,
    Portunus builds that from the resolved reference.

    Returns {"stdout": ..., "stderr": ..., "returncode": ...} from the
    subprocess (30s timeout). A non-zero returncode is NOT treated as a
    tool-level error -- it is returned normally for you to interpret; that
    is the wrapped command's own success/failure semantics, not Portunus's.
    Fails closed (an "error" key only) on unknown/ambiguous/non-injectable
    addressing or a timeout/exec failure -- never a resolved value.

    Portunus cannot control what the command you supply chooses to print:
    if your own command echoes its arguments back (e.g. `echo {{secret}}`),
    the secret will appear in its stdout, and that stdout IS returned to
    you as-is. This tool's guarantee is only that Portunus's own return path
    never independently contains the resolved command line or a value
    Portunus itself extracted -- it is not a guarantee about a command that
    deliberately echoes its own input."""
    registry, _audit, broker, resolver = _build()
    try:
        ref = _resolve_address(registry, name, tags)
    except AddressError as exc:
        return {"error": str(exc)}
    except NoMatch:
        return {"error": f"no reference matches tags: {tags!r}"}
    except AmbiguousMatch as exc:
        return {"error": f"ambiguous match: {exc.candidates}"}

    placeholder = f"{{{{secret:{ref.name}}}}}"
    template_argv = [arg.replace("{{secret}}", placeholder) for arg in argv]

    try:
        result = resolver.resolve_exec(template_argv, runner=_capturing_runner)
    except UnknownReference:
        return {"error": f"unknown reference: {ref.name}"}
    except (NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return {"error": str(exc)}
    except BackendError as exc:
        return {"error": str(exc)}
    except _ExecTimeout:
        return {"error": "command timed out after 30s"}
    except _ExecFailed:
        return {"error": "command failed to start"}
    return {"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode}


@mcp.tool()
def portunus_drop(
    name: str,
    sm_name: str,
    value: str,
    scope: str = "",
    kind: str = "",
    provider: str = "",
    project: str = "",
    env: str = "",
    tags: Optional[dict] = None,
    description: str = "",
    purpose: str = "",
    injected_as: Optional[dict] = None,
    group: str = "",
    related: Optional[list] = None,
    backend: str = "",
    repo: str = "",
    source_files: Optional[list] = None,
) -> dict:
    """Create a new LOCAL-VAULT secret -- the harness-side counterpart to
    `portunus drop`. Restricted to the local-encrypted backend only, same as
    the CLI (fails closed with the identical message if PORTUNUS_BACKEND is
    gcloud/aws -- Portunus has no write path into GCP Secret Manager or AWS
    yet, that's a separate, not-yet-built capability). Lands at
    state="dropped" (fail-closed); call portunus_state(name, "enabled")
    separately to make it injectable. `tags`/`injected_as` are plain dicts,
    `related` is a plain list of reference names -- no CLI-style comma-
    separated string parsing. `backend` optionally overrides which backend
    THIS reference routes to later (e.g. "gcp") once you've dropped it here
    locally -- empty (the normal case) records backend="local", because
    that is where the value was written: the ref resolves from the local
    vault even when its project's binding is GCP, until it is explicitly
    synced or migrated (portunus#242). The return carries the recorded
    `backend` so you can see where it went. `repo` is
    the git repo that consumes this secret (distinct from `project`, which
    can be one cloud project shared by many repos); `source_files` is a
    plain list of file paths in that repo, same posture as `related`.

    `value` is the one place in this tool's surface where a secret flows IN
    from your own context rather than out of Portunus -- that's inherent to
    being handed a brand-new secret to store, not a boundary violation.
    Portunus's own guarantee: this tool's return never contains the value,
    it is never logged, and it never appears in the audit chain. You are
    responsible for not echoing the value back to the human or your own
    output after a successful store -- Portunus can't undo you already
    having it."""
    registry, _audit, broker, resolver = _build()
    local_backend = resolver.backend
    if not hasattr(local_backend, "store"):
        return {
            "error": "drop requires the local-encrypted backend "
            "(unset PORTUNUS_BACKEND or set it to unset/local)"
        }
    if not value:
        return {"error": "empty secret value; nothing dropped"}
    try:
        ref = registry.add(
            name, sm_name, scope=scope, kind=kind, state="dropped",
            provider=provider, project=project, env=env, tags=tags,
            description=description, purpose=purpose, injected_as=injected_as,
            group=group, related=related, backend=written_backend_kind(local_backend, backend),
            repo=repo, source_files=source_files, reject_collisions=True,
        )
    except AmbiguousMatch as exc:
        return {"error": _collision_message(name, exc)}
    except (IdentityLocked, ValueError) as exc:
        return {"error": str(exc)}
    local_backend.store(ref.sm_name, value)
    del value
    broker.audit.append("drop", ref.sm_name, "stored")
    return {"name": ref.name, "sm_name": ref.sm_name, "state": ref.state,
            "backend": ref.backend}


@mcp.tool()
def portunus_prompt(
    name: str,
    sm_name: str,
    provider: str = "",
    project: str = "",
    org: str = "",
    env: str = "",
    kind: str = "password",
    tags: Optional[dict] = None,
    description: str = "",
    purpose: str = "",
    group: str = "",
    enable: bool = False,
    gate: bool = False,
    confirm: bool = False,
    surface: str = "auto",
    timeout: int = 300,
    value_file: str = "",
    scope: str = "",
    repo: str = "",
    value_files: Optional[dict] = None,
    secret_type: str = "",
) -> dict:
    """Ask the HUMAN to type a secret into Portunus directly -- use this
    instead of portunus_drop whenever the human hasn't already pasted the
    value to you (a sudo password, a master credential). The value goes
    from a human-facing surface into the local vault and never enters your
    context.

    Outside T3 Code it opens a surface on the human's desktop (password
    dialog, then a fresh terminal window as fallback) and blocks until the
    human answers, cancels, or `timeout` seconds pass.

    Inside T3 Code (surface="auto" picks "t3" there; you can also ask for
    surface="t3") the surface is T3 Code's secret card, and it takes two
    calls because only you can raise that card:
      1. Call this tool. It stores nothing and returns {"stored": False,
         "pending": True, "surface": "t3", "card": {"tool", "arguments"},
         "then": {"tool", "arguments"}}.
      2. Call the card tool named in "card" (mcp__t3-code__request_secret)
         with exactly those arguments. It returns {"status": "saved",
         "file": "<path>"}. Never read, print or copy that file.
      3. Call this tool again with the arguments in "then", with value_file
         set to that path. Portunus stores the value, deletes the file and
         returns the usual metadata plus "file_removed".
    If the result has file_removed False, delete the path yourself without
    reading it. If the human declines the card, make no second call.

    kind="card" stores a payment card (number, expiry, CVC, name, postal
    code) as ONE reference. Portunus checks it (Luhn, expiry not in the
    past, CVC length) before storing, and it is only ever shown as brand
    plus last four ("visa ••••4242", the "card" field of the result and of
    portunus_list). Desktop surfaces show one form (zenity) or ask one
    field at a time. Inside T3 Code the first call returns "cards": one
    card tool call per field (name and postal are optional, skip them if
    the human does); then call this tool once with value_files mapping each
    field to the path its card returned, e.g. {"number": "<path>",
    "expiry": "<path>", "cvc": "<path>"}. A card that fails a check is not
    stored and its files are deleted -- ask the human to enter it again.

    Returns metadata only: {"name", "state", "stored": True, "gated",
    "surface"}, {"cancelled": True} or {"error"} -- never the value, its
    length or a hash. Lands state="dropped" unless enable=True; gate=True
    additionally requires `portunus approve` before each use. `description`
    is shown to the human in the prompt, so say what it's for.
    surface="ui" instead opens the dashboard's fulfill deep link and
    returns {"pending": True} immediately (the human finishes in the
    browser). Fails with an error, not a hang, when there is no desktop
    session to show a prompt on.

    secret_type="totp" asks the human for a 2FA setup key (otpauth:// URI or
    base32 seed) -- afterwards only portunus_otp reads it, as the current
    code; the seed never resolves anywhere else. secret_type="recovery_code"
    stores a one-time 2FA recovery code, always gated, burned (state=used)
    after it resolves once."""
    from . import prompt as prompt_mod
    from .cli import _open_ui

    registry, _audit, broker, resolver = _build()
    if surface != "auto" and surface not in prompt_mod.SURFACES:
        return {"error": f"unknown surface: {surface}"}
    req = prompt_mod.PromptRequest(
        name=name, sm_name=sm_name, scope=scope, kind=kind, org=org, provider=provider,
        project=project, env=env, tags=dict(tags or {}), description=description,
        purpose=purpose, group=group, repo=repo, enable=enable, gate=gate, confirm=confirm,
        secret_type=secret_type,
    )
    return prompt_mod.run_prompt(
        req, registry, broker, resolver.backend, surface=surface,
        open_ui=_open_ui, timeout=timeout, value_file=value_file,
        value_files=dict(value_files) if value_files else None,
    )


@mcp.tool()
def portunus_request_approval(
    name: str,
    purpose: str = "",
    amount: str = "",
    merchant: str = "",
    surface: str = "auto",
    request_id: str = "",
    code_file: str = "",
    if_refused: str = "",
    links: Optional[list] = None,
    action: str = "read",
    command: Optional[List[str]] = None,
) -> dict:
    """Ask the HUMAN to allow ONE use of an approval-gated reference.

    You cannot approve yourself: `portunus approve` refuses inside an agent.
    Instead, call this with:
      - `purpose`: the task, in a short sentence a stranger understands, such
        as "Renew the Pro plan before it lapses tonight". One word or "test"
        is refused.
      - `if_refused`: what happens when the human says no. Required.
      - `links`: where this comes from, such as the ticket or pull request
        (https, or a local address). Without one the human is told so.
      - `amount` and `merchant` for a payment.
      - `action="rotate"` to change the item with `portunus rotation run`,
        `rotation roll`, `rotate zernio` or `reset`. The human then sees where the
        value is sent. An approval to read does not cover this, or the reverse.
    The human sees that text next to what Portunus itself knows (the card or
    account, your program and folder) and approves with a code from their authenticator app, which you cannot
    reach. By default an approval lets exactly one resolve through, by you,
    within ten minutes, and the audit log records requester, approver and channel.

    In a T3 Code thread (surface t3) this is two calls: the first returns a
    `card` to show with mcp__t3-code__request_secret; call this tool again
    with `request_id` and `code_file` set to the path the card returned. Do
    not read that file. With a desktop dialog the human answers inline.
    Otherwise the result is pending with `ask_human_to_run`: tell the human
    to run that command. Never returns a secret value.

    The human chooses how long: once, this session (12 hours) or a number of
    days (`options` lists the exact command for each). Pass `command` (an
    argv with {{secret:NAME}} where the value goes) to ask for that exact
    command only: the human sees it, a lasting approval covers nothing else,
    and you run it with `portunus consent exec --exec ...`. When no
    authenticator is set up yet, `setup_authenticator` says how; pass it on.
    """
    from . import approval as approval_mod

    registry, _audit, broker, _resolver = _build()
    return approval_mod.run_request(
        registry, broker, name, purpose=purpose, amount=amount, merchant=merchant,
        surface=surface, request_id=request_id, code_file=code_file,
        if_refused=if_refused, links=links or [], strict=True, action=action,
        command=command or (),
    )


@mcp.tool()
def portunus_access_request(name: str, purpose: str = "", duration: str = "1h",
                            action: str = "read", request_id: str = "",
                            code_file: str = "", if_refused: str = "",
                            links: Optional[list] = None, amount: str = "",
                            merchant: str = "") -> dict:
    """Ask for access to a gated (password-manager) item you have not been
    granted. Say the task in `purpose` ("Renew the deploy key so the release
    can go out"; one word or "test" is refused), what happens when the owner
    says no in `if_refused` (required), and where it comes from in `links`
    (ticket or pull request). For a payment add `amount` and `merchant`. Records who you are, the item, `purpose` and `duration` (30m,
    2h, up to 1d) -- never a value -- and sends it to the configured approver
    (Votum, or the owner when none is set). The answer is `status`:
    granted (resolve the item normally until `expires_at`), denied, or
    escalated (call `card` and follow `then` with the returned code_file path
    without reading it, or relay `ask_human_to_run` if no card is available). `action="rotate"` asks to rotate the item instead; a
    granted rotation is used with portunus_access_rotate. Every step is in
    the audit chain."""
    from . import access as access_mod

    _registry, _audit, broker, _resolver = _build()
    if request_id or code_file:
        return access_mod.complete_card(broker, name, request_id, code_file)
    return access_mod.submit(broker, name, purpose, duration=duration, action=action,
                             if_refused=if_refused, links=links or [], amount=amount,
                             merchant=merchant, strict=True)


@mcp.tool()
def portunus_access_requests(open_only: bool = False) -> dict:
    """List access requests: requester, item, purpose, action, status
    (pending / granted / denied / escalated / expired / used), who decided
    and why, and when a grant expires. Metadata only."""
    from . import access as access_mod

    from . import request_log

    registry, *_ = _build()
    reqs = access_mod.list_requests(include_closed=not open_only)
    others = request_log.known()
    return {"requests": [{**r.to_dict(), "view": request_log.view(r, registry, others=others)}
                         for r in reqs]}


@mcp.tool()
def portunus_access_rotate(request_id: str) -> dict:
    """Use a granted rotate request once: Portunus generates a new password,
    writes it to the password manager (the old one stays in its password
    history) and changes it at the provider; if the provider step fails the
    password manager is put back. Only works for providers Portunus can
    rotate. Never returns the new value."""
    from . import access as access_mod

    _registry, _audit, broker, _resolver = _build()
    return access_mod.rotate(broker, request_id)


@mcp.tool()
def portunus_otp(name: str = "", tags: Optional[dict] = None) -> dict:
    """Current 2FA code for a totp reference -- use it to answer a TOTP
    prompt (GitHub sign-in, sudo mode, ...). Returns {"code",
    "seconds_left", "period", "digits"}; if seconds_left is small, wait for
    the next period before typing it. Never returns the seed or the
    otpauth URI, on any path. Address by exact `name` or by `tags`, like
    portunus_resolve_to_tempfile. Gated like any resolve (lifecycle state,
    `portunus approve` if the reference is gated, roles) and every code
    handed out is written to the audit chain."""
    registry, _audit, _broker, resolver = _build()
    try:
        ref = _resolve_address(registry, name, tags)
    except AddressError as exc:
        return {"error": str(exc)}
    except NoMatch:
        return {"error": f"no reference matches tags: {tags!r}"}
    except AmbiguousMatch as exc:
        return {"error": f"ambiguous match: {exc.candidates}"}
    try:
        return resolver.otp(ref.name)
    except UnknownReference:
        return {"error": f"unknown reference: {ref.name}"}
    except (NotTotp, totp_mod.TotpError) as exc:
        return {"error": str(exc)}
    except (NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return {"error": str(exc)}
    except BackendError as exc:
        return {"error": str(exc)}


@mcp.tool()
def portunus_browser_fill(name: str, fields: List[dict], tab: str = "", cdp: str = "") -> dict:
    """Type a secret into fields of a browser tab the human can see -- the
    value goes from the vault to the page over the Chrome DevTools protocol
    and never through you. Returns only what was typed where:
    {"name", "tab_origin", "fields": [{key, selector, origin, typed, method}]}
    where `typed` is a character count.

    `name`: exact reference name; `name#key` sets the default key for a
    structured secret (a card stores number, exp_month, exp_year, cvc, name,
    postal; derived keys: expiry (MM/YY), exp_mm, exp_yy, exp_yyyy).
    `fields`: [{"selector": "<CSS>", "key": "<key>", "frame": "<origin>"}].
    Each selector must match exactly one element across the tab and all its
    frames, cross-origin iframes (e.g. Stripe's) included; `frame` narrows
    the search to frames on one origin. `key` omitted: the whole value (or
    the #key of `name`). `tab`: a target id or a fragment of the tab's URL or
    title (required when more than one tab is open). `cdp`: a loopback
    DevTools endpoint (default $PORTUNUS_BROWSER_CDP or
    http://127.0.0.1:9222).

    Refused, before the value is fetched, unless the tab's origin AND every
    field's frame origin are on the reference's allowed origins -- set by a
    human with `portunus browser allow <name> <origin>`; you cannot change
    that list. Gated like any resolve: a gated reference needs `portunus
    approve` first. Every field typed is written to the audit chain with
    the origin it went to."""
    from . import browser_fill
    try:
        ref_name, default_key = browser_fill.split_ref(name)
        specs = []
        for f in fields or []:
            if not isinstance(f, dict) or not f.get("selector"):
                return {"error": "each field needs a selector"}
            frame = browser_fill.normalize_origin(f["frame"]) if f.get("frame") else ""
            specs.append(browser_fill.FieldSpec(key=str(f.get("key") or default_key),
                                                selector=str(f["selector"]), frame=frame))
    except ValueError as exc:
        return {"error": str(exc)}
    _registry, _audit, _broker, resolver = _build()
    try:
        return browser_fill.fill(resolver, ref_name, specs, tab=tab, cdp=cdp)
    except UnknownReference:
        return {"error": f"unknown reference: {ref_name}"}
    except (browser_fill.BrowserFillError, NotInjectable, ApprovalRequired, NotAuthorized,
            BackendError) as exc:
        return {"error": str(exc)}


@mcp.tool()
def portunus_drop_bulk(entries: List[dict]) -> dict:
    """Create many LOCAL-VAULT secrets in one call -- the bulk counterpart
    to portunus_drop, for cases like importing ~100 candidate passwords/
    keys at once (e.g. trying each one against a wallet-unlock operation
    via portunus_resolve_exec later, without ever seeing which one worked
    until you check the result). Each entry takes the same fields as
    portunus_drop (name, sm_name, value required; scope/kind/provider/
    project/env/tags/description/purpose/injected_as/group/related/backend
    optional). The backend gate is checked ONCE upfront, not per-entry --
    same fail-closed message as portunus_drop. A malformed entry (empty
    value, missing required field) is reported under "failed" and does NOT
    abort the rest of the batch -- every valid entry still lands, exactly
    like calling portunus_drop N times would. Returns {"created": [names],
    "failed": [{"name", "error"}]} -- names and error strings only, never a
    value, on any entry, on any path."""
    registry, _audit, broker, resolver = _build()
    local_backend = resolver.backend
    if not hasattr(local_backend, "store"):
        return {
            "error": "drop requires the local-encrypted backend "
            "(unset PORTUNUS_BACKEND or set it to unset/local)"
        }
    created: List[str] = []
    failed: List[dict] = []
    for entry in entries:
        entry_name = entry.get("name", "")
        try:
            entry_value = entry.get("value", "")
            if not entry_value:
                raise ValueError("empty secret value; nothing dropped")
            ref = registry.add(
                entry_name, entry.get("sm_name", ""),
                scope=entry.get("scope", ""), kind=entry.get("kind", ""), state="dropped",
                provider=entry.get("provider", ""), project=entry.get("project", ""),
                env=entry.get("env", ""), tags=entry.get("tags"),
                description=entry.get("description", ""), purpose=entry.get("purpose", ""),
                injected_as=entry.get("injected_as"), group=entry.get("group", ""),
                related=entry.get("related"),
                backend=written_backend_kind(local_backend, entry.get("backend", "")),
                reject_collisions=True,
            )
            local_backend.store(ref.sm_name, entry_value)
            del entry_value
            broker.audit.append("drop", ref.sm_name, "stored")
            created.append(ref.name)
        except AmbiguousMatch as exc:
            failed.append({"name": entry_name, "error": _collision_message(entry_name, exc)})
        except (IdentityLocked, ValueError, KeyError) as exc:
            failed.append({"name": entry_name, "error": str(exc)})
    return {"created": created, "failed": failed}


@mcp.tool()
def portunus_state(name: str, state: str) -> dict:
    """Change a reference's lifecycle state -- the harness-side counterpart
    to `portunus state <name> <state>`. Valid states: enabled, locked,
    dropped, revoked, requested, used. Typically used to promote a freshly
    portunus_drop-ped secret (state=dropped) to state=enabled so it becomes
    injectable. Pure metadata -- no backend, no value, ever touched."""
    registry, *_ = _build()
    try:
        ref = registry.set_state(name, state)
    except KeyError:
        return {"error": f"unknown reference: {name}"}
    except ValueError as exc:
        return {"error": str(exc)}
    return {"name": ref.name, "state": ref.state}


@mcp.tool()
def portunus_requests() -> list:
    """List every `state=requested` reference -- the secrets agents have asked
    a human to add but nobody has fulfilled yet. Returns one object per
    reference: {name, sm_name, ask_count (how many times agents tried to
    resolve it while requested), first_ts, last_asked_ts, last_actor}. Pure
    metadata, never a value. Use portunus_requests_fill to fulfill one."""
    registry, audit, _broker, _resolver = _build()
    return request_states([r for r in registry if r.state == "requested"],
                          audit.entries())


@mcp.tool()
def portunus_requests_fill(name: str, surface: str = "auto", gate: bool = False) -> dict:
    """Fulfill one `state=requested` reference by routing the HUMAN through
    `portunus_prompt` -- the value goes from a human-facing surface into the
    vault and never enters your context, and the reference is promoted to
    state=enabled (so it can resolve afterwards). Address by exact `name`.
    `surface`/`gate` behave exactly as on portunus_prompt. The reference's own
    metadata (provider/project/env/tags/description) is carried into the
    prompt so the collision and routing guards still apply."""
    from . import prompt as prompt_mod
    from .cli import _open_ui

    registry, _audit, broker, resolver = _build()
    ref = registry.get(name)
    if ref is None:
        return {"error": f"unknown reference: {name}"}
    if ref.state != "requested":
        return {"error": f"{name} is {ref.state}, not requested -- nothing to fill"}
    req = prompt_mod.PromptRequest(
        name=ref.name, sm_name=ref.sm_name or ref.name, scope=ref.scope,
        kind=ref.kind or "password", org=ref.org, provider=ref.provider,
        project=ref.project, env=ref.env, tags=dict(ref.tags),
        description=ref.description, purpose=ref.purpose, group=ref.group,
        repo=ref.repo, enable=True, gate=gate, secret_type=ref.secret_type or "",
    )
    return prompt_mod.run_prompt(
        req, registry, broker, resolver.backend, surface=surface, open_ui=_open_ui,
    )


@mcp.tool()
def portunus_sync(project: str) -> dict:
    """Force a recency check (and re-fetch if stale) for every cached-mode
    reference in a project -- the harness-side counterpart to
    `portunus sync <project>`. Ahead of relying on incidental access
    timing: the deploy use case is materializing a fresh set of secrets
    once, not a live Secret Manager round-trip per secret per instance.
    Returns {"synced": [names], "already_fresh": [names], "failed":
    [{"name", "error"}]} -- names and error strings only, never a value.
    References not currently injectable, or not routed through a
    sync_mode="cached" project binding, are silently skipped -- nothing to
    sync, not a failure."""
    registry, _audit, broker, resolver = _build()
    synced, fresh, failed = [], [], []
    for ref in registry.list_by_project(project):
        try:
            gated_ref = broker.check_injectable(ref.name, requester=Identity.from_env(), consume=False)
        except (NotInjectable, ApprovalRequired, NotAuthorized):
            continue
        backend = resolver.backend_for(gated_ref) if resolver.backend_for else resolver.backend
        if not isinstance(backend, SyncingBackend):
            continue
        try:
            backend.access(gated_ref.sm_name, project=gated_ref.project)
        except BackendError as exc:
            failed.append({"name": ref.name, "error": str(exc)})
            continue
        (synced if backend.last_sync_result == "synced" else fresh).append(ref.name)
    return {"synced": synced, "already_fresh": fresh, "failed": failed}


def run_server() -> None:
    """Entry point for `portunus mcp` -- starts the stdio MCP server."""
    mcp.run()
