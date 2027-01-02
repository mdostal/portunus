"""OSTIARIUS — the ``portunus`` engine tool agents call.

Registry management, policy (gate/approve/grant), the audit chain, and the
boundary-only resolver. No subcommand ever prints a secret value to stdout;
``resolve`` either execs a command with the value in argv, or writes a 0600
temp file and prints its *path*.

The two exceptions are ``t3 op``, the 1Password-CLI-compatible reader the T3
Code server spawns, and ``git-credential``, the git credential helper git,
Gas City and Gas Town call. Each writes a value to a pipe, never a terminal,
and only after a human has turned it on. Their guard rails are in ``t3.py``
and ``gitcred.py``.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import webbrowser
from datetime import datetime, timezone
from urllib.parse import quote, urlparse
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from . import agent_setup
from . import card as card_mod
from . import describe as describe_mod
from . import diagnose as diagnose_mod
from . import health as health_mod
from . import prompt as prompt_mod
from . import gitcred as gitcred_mod
from . import t3 as t3_mod
from . import totp as totp_mod
from . import update as update_mod
from .audit import AuditChain
from .auth import AuthError, EnvOIDCTokenSource, GCPWorkloadIdentityAuth
from . import anthropic_federation
from .identity_token import (
    DEFAULT_REFRESH_MARGIN as IDENTITY_TOKEN_REFRESH_MARGIN,
    SOURCES as IDENTITY_TOKEN_SOURCES,
    IdentityTokenMinter,
    TokenRefresher,
    decode_claims as decode_identity_claims,
)
from . import bitwarden, browser_fill, chrome_discovery, chrome_writeback, chrome_writeback_update
from .backend import (
    AWSSecretsManagerBackend, AzureKeyVaultBackend, BackendError, BitwardenBackend, ChromeBackend, KeychainBackend, DopplerBackend,
    GcloudBackend, InfisicalBackend, MockBackend, OAuthBackend, OnePasswordConnectBackend,
    SyncingBackend,
    LocalFallbackBackend,
    VaultBinding, VaultServerBackend, gcp_reauth_remediation, is_not_found, load_vault_bindings,
    save_vault_bindings,
)
from .backup import ExportError, export_archive, import_archive
from . import routing as routing_mod
from .routing import REMOTE_STORE_KINDS
from .paths import home, home_path
from .profiles import PROVIDERS as PROFILE_PROVIDERS, ProfileError, add_profile, emit_mcp_headers, load_profiles, remove_profile, use_profile
from .rotation import (
    RotationBinding, capability_for_status, load_rotation_bindings,
    rotation_audit_data, update_rotation_bindings,
)
from .views import ViewError, add_to_view, create_view, delete_view, load_views, remove_from_view
from .roles import (
    PolicyError,
    VALID_SCOPE_TYPES,
    delete_policy,
    enforcement_is_on,
    load_policies,
    set_enforcement,
    set_policy,
)
from .crawl import crawl_candidates, generate_report
from . import impact as impact_mod
from .leakscan import (
    add_scan_path,
    add_scan_repo,
    load_leak_status,
    load_scan_paths,
    load_scan_repos,
    mark_rotated,
    remove_scan_path,
    remove_scan_repo,
    run_scan,
    summarize,
)
from .discover import DiscoverError, list_gcp_secrets, register_discovered
from .localvault import (LocalEncryptedBackend, MasterKeyError, SessionExpired,
                         written_backend_kind)
from .broker import ApprovalRequired, Broker, Identity, NotAuthorized, NotInjectable
from .adapters import AdapterError, EnvVarAdapter, FileAdapter, describe_file
from .intent import AmbiguousIntent, classify_intent_kind, parse_intent
from .plaintext import clean, word
from .plaintext import quote as quote_text
from .registry import (CONSUMER_KINDS, SUGGESTIBLE_FIELDS, AmbiguousMatch, IdentityLocked, NoMatch,
                       Reference, Registry, check_account)
from .requests import format_age, request_states
from . import access as access_mod
from . import infisical as infisical_mod
from . import places
from . import request_log, request_view
from .resolver import NotTotp, Resolver, UnknownReference
from .vault_transfer import build_bundle, import_bundle, verify_access, write_bundle

# Distinct exit codes so scripts can branch on the failure mode without
# parsing stderr text. 1 is the pre-existing generic-error code (_err()).
EXIT_NO_MATCH = 3
EXIT_AMBIGUOUS = 4


def _err(msg: str) -> int:
    print(f"portunus: {msg}", file=sys.stderr)
    return 1


def _make_backend_router(vault_bindings, audit, fallback_backend, mappings=None):
    """The actual per-project/per-reference router (portunus-vault-routing).
    3-level precedence: (1) ref.backend, if set, wins outright; (2) else the
    reference's project VaultBinding.backend (wrapped in a recency-aware
    SyncingBackend when that project's sync_mode="cached"); (3) else
    `fallback_backend` (today's global PORTUNUS_BACKEND-selected backend,
    unchanged). Backend instances are constructed once and cached for this
    router's lifetime, not reconstructed per call -- including the shared
    SyncingBackend, so its sync-state file sees every cached-mode access
    regardless of which project triggered it."""
    instances: dict = {}

    def _for_kind(kind: str):
        if kind in instances:
            return instances[kind]
        if kind == "local":
            inst = LocalEncryptedBackend()
        elif kind == "gcp":
            inst = GcloudBackend(bindings=vault_bindings, audit=audit)
        elif kind == "aws":
            inst = AWSSecretsManagerBackend()
        elif kind == "vault":
            inst = VaultServerBackend()
        elif kind == "infisical":
            inst = InfisicalBackend(local_backend=_for_kind("local"), audit=audit,
                                    mappings=mappings)
        elif kind == "doppler":
            inst = DopplerBackend()
        elif kind == "onepassword":
            inst = OnePasswordConnectBackend()
        elif kind == "azure":
            inst = AzureKeyVaultBackend()
        elif kind == "oauth":
            inst = OAuthBackend(local_backend=_for_kind("local"), audit=audit)
        elif kind == "chrome":
            inst = ChromeBackend(audit=audit)
        elif kind == "bitwarden":
            inst = BitwardenBackend(audit=audit)
        elif kind == "keychain":
            inst = KeychainBackend(audit=audit)
        else:
            inst = fallback_backend
        instances[kind] = inst
        return inst

    def _synced_gcp():
        if "synced-gcp" not in instances:
            instances["synced-gcp"] = SyncingBackend(
                _for_kind("gcp"), _for_kind("local"), home() / "sync-state.json",
                audit=audit, where="gcp",
            )
        return instances["synced-gcp"]

    def _with_local_fallback(kind: str):
        """A remote store, but a reference whose value was written to the
        local vault (drop/prompt/rotation) still resolves: on a remote
        NOT_FOUND the plain local value is served, loudly (#246)."""
        if kind not in REMOTE_STORE_KINDS:
            return _for_kind(kind)
        key = f"fallback-{kind}"
        if key not in instances:
            instances[key] = LocalFallbackBackend(
                _for_kind(kind), _for_kind("local"), audit=audit, where=kind,
            )
        return instances[key]

    def router(ref):
        route = routing_mod.resolve_backend(ref, vault_bindings)
        if route.source == "global-fallback":
            return fallback_backend
        if (route.kind == "gcp" and route.source != "ref-override"
                and vault_bindings[ref.project].sync_mode == "cached"):
            return _synced_gcp()
        return _with_local_fallback(route.kind)

    return router


def _build(project: str = ""):
    registry = Registry()
    audit = AuditChain()
    broker = Broker(registry, audit)
    backend_kind = routing_mod.global_backend_kind()
    if backend_kind == "mock":
        # For local dry-runs only; values come from PORTUNUS_MOCK_<SM_NAME>.
        # Always wins outright -- never routed through vault-bindings.json,
        # a safety rail for tests/dry-runs (grill H2, portunus-vault-routing).
        values = {}
        for k, v in os.environ.items():
            if k.startswith("PORTUNUS_MOCK_"):
                values[k[len("PORTUNUS_MOCK_"):].lower().replace("_", "-")] = v
        backend = MockBackend(values)
        return registry, audit, broker, Resolver(registry, backend, broker)

    vault_bindings = broker.bindings = load_vault_bindings()
    broker.mappings = infisical_mod.Mappings()
    if backend_kind == "gcp":
        backend = GcloudBackend(
            project=project or os.environ.get("PORTUNUS_GCP_PROJECT", ""),
            bindings=vault_bindings,
            audit=audit,
        )
    elif backend_kind == "aws":
        # Stub: fails clearly rather than silently falling through to the
        # local-encrypted default (grill V1 -- the real pre-epic gap).
        backend = AWSSecretsManagerBackend()
    else:
        # Stage 1 default: the local-encrypted ARCA tier. No plaintext ever
        # leaves this machine, let alone an LLM context.
        backend = LocalEncryptedBackend()

    backend_for = _make_backend_router(vault_bindings, audit, backend, broker.mappings)
    return registry, audit, broker, Resolver(registry, backend, broker, backend_for=backend_for)


# --- subcommand handlers -------------------------------------------------
def cmd_reg(args) -> int:
    if args.action in ("show", "json", "missing"):
        registry = Registry()
    else:
        registry, audit, broker, resolver = _build()
    if args.action == "show":
        if not len(registry):
            print("(empty registry)")
            return 0
        bindings = load_vault_bindings()
        for ref in registry:
            route = routing_mod.resolve_backend(ref, bindings)
            gate = "  [gated]" if ref.approval == "required" else ""
            print(f"  {{{{secret:{ref.name}}}}}  ->  {ref.sm_name}  "
                  f"(scope={ref.scope}, kind={ref.kind}, state={ref.state}){gate}  "
                  f"backend: {route.display()}")
        return 0
    if args.action == "missing":
        refs = describe_mod.undescribed(registry)
        if args.json:
            print(json.dumps([describe_mod.report(r) for r in refs], indent=2))
            return 0
        if not refs:
            print("every entry has a description and a purpose")
            return 0
        for ref in refs:
            missing = describe_mod.missing_fields(ref) or ["tags"]
            print(f"  {ref.name:<32} missing: {', '.join(missing)}")
            print(f"    {describe_mod.fix_command(ref, describe_mod.suggested_tags(ref))}")
        return 0
    if args.action == "add":
        try:
            injected_as = _parse_tags(args.injected_as) if args.injected_as else None
            related = _parse_related(args.related) if args.related else None
        except ValueError as exc:
            return _err(str(exc))
        description, purpose, tags = _ask_describe(
            args.name, args.sm_name, args.kind, args.description or "", args.purpose or "",
            {}, interactive=sys.stdin.isatty(),
        )
        try:
            ref = registry.add(args.name, args.sm_name, scope=args.scope,
                               kind=args.kind, org=args.org or "", project=args.project or "",
                               provider=args.provider,
                               description=description, purpose=purpose, tags=tags,
                               injected_as=injected_as, group=args.group or "", related=related,
                               repo=args.repo or "", reject_collisions=True,
                               account=args.account)
        except AmbiguousMatch as exc:
            _err(_collision_message(args.name, exc))
            return EXIT_AMBIGUOUS
        except ValueError as exc:
            return _err(str(exc))
        print(f"registered {{{{secret:{ref.name}}}}} -> {ref.sm_name}")
        _warn_undescribed(ref)
        sharing = _refs_sharing_value(registry, resolver, ref)
        if sharing:
            _err(
                f"warning: {{{{secret:{ref.name}}}}} shares stored value {ref.sm_name!r} "
                f"in the same backend with: {', '.join(sharing)} -- they resolve to the "
                "same secret, and purging it for one affects all of them"
            )
        _hint_consumer_reuse(registry, ref)
        return 0
    if args.action == "rm":
        ref = registry.get(args.name)
        if ref is None:
            print("no such reference")
            return 0
        # Default: drop the registry pointer only. Purging the stored value is
        # opt-in (--purge-value), because several references may share one
        # backend + sm_name -- an unconditional purge silently destroyed a
        # value other references still resolved to (portunus#247 / PANT-1407).
        if not getattr(args, "purge_value", False):
            registry.remove(args.name)
            print(
                f"removed {{{{secret:{args.name}}}}} -- registry entry only "
                f"(stored value {ref.sm_name!r} kept; pass --purge-value to delete it)"
            )
            return 0
        registry.check_agent_value(ref, "or delete its stored value")
        sharing = _refs_sharing_value(registry, resolver, ref)
        if sharing:
            return _err(
                f"refusing to purge stored value {ref.sm_name!r}: still used by "
                f"{', '.join(sharing)} in the same backend. Nothing was removed. "
                "Run without --purge-value to drop only this registry entry."
            )
        # Not every backend supports a programmatic remove (GCP Secret Manager
        # deletion is deliberately out of scope here -- a human should do
        # that explicitly in the console); the registry entry is still
        # removed either way.
        backend = _backend_of(resolver, ref)
        purged_value = False
        if hasattr(backend, "remove"):
            try:
                purged_value = bool(backend.remove(ref.sm_name))
            except Exception:
                purged_value = False
        registry.remove(args.name)
        if purged_value:
            print(f"removed {{{{secret:{args.name}}}}} -- registry entry and stored value both purged")
        else:
            print(
                f"removed {{{{secret:{args.name}}}}} -- registry entry only "
                "(this backend does not support automatic value removal)"
            )
        return 0
    if args.action == "json":
        if args.with_backend:
            bindings = load_vault_bindings()
            data = {r.name: routing_mod.reference_metadata(r, bindings) for r in registry}
        else:
            data = {r.name: r.to_dict() for r in registry}
        print(json.dumps(data, indent=2))
        return 0
    return _err(f"unknown reg action: {args.action}")


def _backend_of(resolver, ref):
    return resolver.backend_for(ref) if resolver.backend_for else resolver.backend


def _storage_kinds(backend) -> set:
    """The storage tiers a backend instance reads/writes, as a set of classes.
    Compared by class, not identity: the router builds a separate
    LocalEncryptedBackend for the fallback and for kind="local", but both
    hit the same on-disk vault. A SyncingBackend counts as both its remote
    and its local cache tier. Over-matching is deliberate -- a false
    "shared" only blocks a purge, a false "unshared" loses data."""
    kinds = {type(backend)}
    for attr in ("remote", "local"):
        inner = getattr(backend, attr, None)
        if inner is not None and not isinstance(inner, (str, bytes, os.PathLike)):
            kinds.add(type(inner))
    return kinds


def _hint_consumer_reuse(registry, ref) -> None:
    signature = (ref.provider, ref.kind, ref.project)
    if not ref.kind or not (ref.project or ref.provider):
        return
    for other in sorted(registry, key=lambda other: other.name):
        if other.name != ref.name and (other.provider, other.kind, other.project) == signature:
            _err(f"Is this the same credential as {other.name}? "
                 f"If so, use `{request_view.command('consumers', 'add', other.name)} <consumer>` "
                 "to record reuse.")
            break


def _ask_describe(name: str, sm_name: str, kind: str, description: str, purpose: str,
                  tags: dict, interactive: bool):
    """PANT-3856: an entry nobody can find by search gets asked for again.
    At a terminal, ask for the description and purpose that are missing
    and offer host/user tags for a machine login (Enter skips any of them).
    Returns (description, purpose, tags). Never sees a value."""
    from .registry import Reference

    if not interactive:
        return description, purpose, tags
    draft = Reference(name=name, sm_name=sm_name, kind=kind, description=description,
                      purpose=purpose, tags=dict(tags))
    examples = {"description": "e.g. sudo password for this Mac",
                "purpose": "e.g. running admin commands such as brew upgrades"}
    answers = {}
    try:
        for field_name in describe_mod.missing_fields(draft):
            answers[field_name] = input(
                f"{field_name} -- {'what it is' if field_name == 'description' else 'what it is for'} "
                f"({examples[field_name]}; Enter to skip): ").strip()
        draft.description = answers.get("description", description) or description
        draft.purpose = answers.get("purpose", purpose) or purpose
        suggested = describe_mod.suggested_tags(draft)
        if suggested:
            shown = ",".join(f"{k}={v}" for k, v in suggested.items())
            reply = input(f"add tags {shown} so agents can tell it apart? [Y/n] ").strip().lower()
            if reply in ("", "y", "yes"):
                tags = {**tags, **suggested}
    except EOFError:
        pass
    return draft.description, draft.purpose, tags


def _warn_undescribed(ref) -> None:
    """Saved without a description or purpose: say how agents will miss it."""
    if not describe_mod.needs_attention(ref):
        return
    missing = describe_mod.missing_fields(ref)
    what = " and ".join(missing) if missing else "tags"
    _err(f"note: {ref.name} has no {what}, so an agent searching Portunus may not find "
         f"it and will ask you for it instead. Add it with:\n  "
         f"{describe_mod.fix_command(ref, describe_mod.suggested_tags(ref))}\n"
         "  (`portunus reg missing` lists every entry like this)")


def _consumer_line(consumer: dict) -> str:
    details = [consumer["kind"]]
    details.extend(consumer[key] for key in ("host", "via", "note") if consumer.get(key))
    return f"{consumer['name']} ({', '.join(details)})"


def cmd_consumers(args) -> int:
    registry = Registry()
    try:
        if args.ref is None:
            if any(value is not None for value in (args.kind, args.host, args.via, args.note)):
                return _err("consumer options require add or rm")
            ref = registry.require(args.action_or_ref)
        elif args.action_or_ref == "add" and args.consumer:
            ref = registry.add_consumer(
                args.ref, args.consumer, kind=args.kind or "service",
                host=args.host or "", via=args.via or "", note=args.note or "",
            )
        elif args.action_or_ref == "rm" and args.consumer and args.note is None:
            ref = registry.remove_consumer(
                args.ref, args.consumer, host=args.host, kind=args.kind, via=args.via,
            )
        else:
            return _err("usage: portunus consumers <ref> or consumers add|rm <ref> <consumer>")
    except KeyError as exc:
        return _err(str(exc))
    except ValueError as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps(ref.consumers))
    else:
        print("\n".join(_consumer_line(consumer) for consumer in ref.consumers)
              or "(no consumers recorded)")
    return 0


def cmd_uses(args) -> int:
    matches = Registry().used_by(args.consumer, host=args.host)
    if args.json:
        print(json.dumps(matches))
    elif not matches:
        print("(no matching references)")
    else:
        for match in matches:
            consumers = ", ".join(_consumer_line(consumer) for consumer in match["consumers"])
            print(f"{match['name']}  {consumers}")
    return 0


def _refs_sharing_value(registry, resolver, ref) -> list:
    """Names of other references whose sm_name equals ref's and that resolve
    to the same storage backend -- i.e. would lose their value if ref's
    stored value were purged. Metadata only; never touches a value."""
    mine = _storage_kinds(_backend_of(resolver, ref))
    return sorted(
        other.name for other in registry
        if other.name != ref.name and other.sm_name == ref.sm_name
        and mine & _storage_kinds(_backend_of(resolver, other))
    )


def _parse_tags(raw: str) -> dict:
    """Parse "k=v,k2=v2" into {"k": "v", "k2": "v2"}."""
    tags = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if not pair:
            continue
        if "=" not in pair:
            raise ValueError(f"invalid --tags entry (want k=v): {pair!r}")
        k, v = pair.split("=", 1)
        tags[k.strip()] = v.strip()
    return tags


def _parse_related(raw: str) -> list:
    """Parse "name1,name2" into ["name1", "name2"] -- trims whitespace, drops
    blank entries. Deliberately not _parse_tags(): related is a bare name
    list, not k=v pairs."""
    return [name.strip() for name in raw.split(",") if name.strip()]


def cmd_find(args) -> int:
    """Find a reference by tags. Metadata-only -- never builds a Resolver or
    touches a backend, since no value is ever fetched here."""
    try:
        partial_tags = _parse_tags(args.tags)
    except ValueError as exc:
        return _err(str(exc))
    registry = Registry()
    try:
        ref = registry.resolve_by_tags(**partial_tags)
    except AmbiguousMatch as exc:
        _err(f"ambiguous match for {partial_tags!r}: {', '.join(exc.candidates)}")
        return EXIT_AMBIGUOUS
    except NoMatch:
        _err(f"no reference matches tags: {partial_tags!r}")
        return EXIT_NO_MATCH
    print(f"  {{{{secret:{ref.name}}}}}  ->  {ref.sm_name}  "
          f"(provider={ref.provider}, project={ref.project}, env={ref.env}, "
          f"scope={ref.scope}, kind={ref.kind}, tags={ref.tags}, state={ref.state})")
    return 0


def _adapter_from_args(args):
    """Build (adapter, adapter_kwargs, target_desc) from --target/--var/--path/
    --format/--key. Adapters validate their own params (empty var_name/path/
    key) and raise AdapterError -- no redundant pre-check here."""
    if args.target == "env":
        return EnvVarAdapter(), {"var_name": args.var}, f"env:{args.var}"
    return (
        FileAdapter(),
        {"path": args.path, "fmt": args.format, "key": args.key,
         "mode": args.mode, "group": args.group,
         "replace": bool(getattr(args, "replace", False))},
        f"file:{args.path}",
    )


def _inject_resolved_ref(resolver, broker, ref, args, audit_action: str) -> int:
    """Shared boundary-injection dispatch for cmd_inject and cmd_ask: resolve
    an adapter from args, inject via Resolver.resolve_call's boundary-callable
    sink (value never returned/printed/logged), and write one audit_action
    entry (ref, target descriptor -- never the value) on success or failure."""
    adapter, adapter_kwargs, target_desc = _adapter_from_args(args)
    template = f"{{{{secret:{ref.name}}}}}"
    try:
        resolver.resolve_call(template, boundary=lambda v: adapter.inject(v, **adapter_kwargs))
    except (UnknownReference, NotInjectable, ApprovalRequired, NotAuthorized, BackendError, AdapterError) as exc:
        broker.audit.append(audit_action, ref.sm_name, f"error:{target_desc}")
        return _err(str(exc))
    broker.audit.append(audit_action, ref.sm_name, f"ok:{target_desc}")
    message = f"injected {{{{secret:{ref.name}}}}} -> {target_desc}"
    if getattr(args, "json", False):
        result = {"message": message}
        if args.target == "file":
            # Who can actually read what was written (PANT-1142): "ok" alone
            # only says Portunus wrote it, not that the caller can open it.
            result["file"] = describe_file(args.path)
        print(json.dumps(result))
    else:
        print(message)
    return 0


def cmd_inject(args) -> int:
    """Resolve a reference by tags and inject its value at a boundary target.

    The value only ever flows resolver -> adapter -> target via
    Resolver.resolve_call's boundary-callable sink -- it is never returned,
    printed, or logged here, on either the success or failure path.
    """
    try:
        partial_tags = _parse_tags(args.tags)
    except ValueError as exc:
        return _err(str(exc))

    registry, _audit, broker, resolver = _build()
    try:
        ref = registry.resolve_by_tags(**partial_tags)
    except AmbiguousMatch as exc:
        _err(f"ambiguous match for {partial_tags!r}: {', '.join(exc.candidates)}")
        return EXIT_AMBIGUOUS
    except NoMatch:
        _err(f"no reference matches tags: {partial_tags!r}")
        return EXIT_NO_MATCH

    return _inject_resolved_ref(resolver, broker, ref, args, "adapter_resolution")


def _cmd_ask_add(args, registry, broker) -> int:
    """Agent-requested add: free text alone can't safely name/tag a
    brand-new secret (there's no existing vocabulary to match it against),
    so this requires explicit --name/--tags rather than guessing from the
    request text. Creates a value-less state=requested placeholder --
    fulfillment (the actual value) still requires a human running
    `portunus drop`."""
    if not args.name or not args.tags:
        return _err(
            "an 'add' request needs --name and --tags "
            "(e.g. --name vercel-example --tags provider=vercel,project=example.com) -- "
            "free text alone can't safely name a brand-new secret"
        )
    try:
        partial_tags = _parse_tags(args.tags)
    except ValueError as exc:
        return _err(str(exc))

    structured = {k: partial_tags.pop(k) for k in ("provider", "project", "env") if k in partial_tags}
    ref = registry.request(args.name, tags=partial_tags, **structured)
    broker.audit.append("semantic_op", ref.sm_name or args.name, "requested:add")
    print(
        f"requested {{{{secret:{ref.name}}}}} (state=requested) -- "
        f"a human can fulfill it via `{request_view.command('drop', ref.name)} <sm_name> --stdin`"
    )
    return 0


def _cmd_ask_rotate(tag_set, registry, broker) -> int:
    """Agent-requested rotate: flags an EXISTING reference for rotation via
    a tags marker -- never touches its value or lifecycle state. Only
    applies to a reference resolve_by_tags can already find; there's
    nothing to rotate otherwise, so this fails closed exactly like fetch."""
    try:
        ref = registry.resolve_by_tags(**tag_set)
    except AmbiguousMatch as exc:
        broker.audit.append("semantic_op", "-", f"ambiguous-resolve:{','.join(exc.candidates)}")
        _err(f"request resolves to more than one reference ({', '.join(exc.candidates)}); "
             f"please specify more (e.g. env)")
        return EXIT_AMBIGUOUS
    except NoMatch:
        broker.audit.append("semantic_op", "-", f"no-match:{tag_set!r}")
        _err(f"no reference matches the inferred tags: {tag_set!r} -- nothing to rotate")
        return EXIT_NO_MATCH

    registry.retag(ref.name, tags={**ref.tags, "rotation_requested": "true"})
    broker.audit.append("semantic_op", ref.sm_name, "requested:rotate")
    print(
        f"flagged {{{{secret:{ref.name}}}}} for rotation -- "
        f"{_ask_rotate_next_step(ref)}"
    )
    return 0


def _ask_rotate_next_step(ref) -> str:
    """What to tell the requester after flagging. If the provider has an
    automatic adapter (e.g. Stripe since PANT-1409), point at the one
    command that rotates without the value ever entering chat; otherwise the
    human paths. Metadata-only: never resolves the value."""
    from .rotation import rotation_adapter_for

    provider = ref.provider or (ref.sm_name.split(":")[0] if ":" in ref.sm_name else "")
    adapter = rotation_adapter_for(provider) if provider else None
    if adapter is not None and getattr(adapter, "capability", lambda: "stub")() == "auto":
        return (
            f"rotate it automatically with `{request_view.command('rotation', 'run', ref.name)}` "
            f"(add --retire-old if the old value leaked)"
        )
    return "a human can rotate it via the UI or `portunus drop` a new value"


def _cmd_ask_list(tag_set, registry, broker, *, as_json=False) -> int:
    """Agent-facing "what secrets exist for project X" query. Metadata only,
    zero-to-many, never a value -- routes through Registry.list_by_project(),
    which has no path to a backend at all. Requires a project in the
    inferred tags (a list without a project has nothing to scope the
    browse to); fails closed with a clear message otherwise, same
    no-guessing discipline as fetch/rotate."""
    project = tag_set.get("project", "")
    if not project:
        broker.audit.append("semantic_op", "-", "list-no-project")
        return _err(
            "a 'list' request needs a recognizable project "
            "(e.g. \"what secrets are available for example.com\")"
        )
    refs = registry.list_by_project(
        project, provider=tag_set.get("provider") or None, env=tag_set.get("env") or None,
    )
    broker.audit.append("semantic_op", f"project:{project}", f"listed:{len(refs)}")
    if as_json:
        bindings = load_vault_bindings()
        print(json.dumps([routing_mod.reference_metadata(r, bindings) for r in refs]))
        return 0
    if not refs:
        print(f"no references found for project={project}")
        return 0
    _print_reference_list(refs)
    return 0


def _print_reference_list(refs) -> None:
    """Metadata only, never a value."""
    bindings = load_vault_bindings()
    for ref in sorted(refs, key=lambda r: r.name):
        print(
            f"  {{{{secret:{ref.name}}}}}  ->  {ref.sm_name}  "
            f"(provider={ref.provider}, env={ref.env}, state={ref.state})"
        )
        print(f"    backend:     {routing_mod.resolve_backend(ref, bindings).display()}")
        if ref.card:
            print(f"    card:        {card_mod.display(ref.card)}")
        if ref.account:
            print(f"    account:     {ref.account}")
        if ref.description:
            print(f"    description: {ref.description}")
        if ref.purpose:
            print(f"    purpose:     {ref.purpose}")
        if ref.injected_as:
            print(f"    injected_as: {ref.injected_as}")


def cmd_list(args) -> int:
    """portunus list --project <id> -- direct CLI access to list_by_project(),
    the same metadata-only method the LLM-facing `ask` list intent uses."""
    registry = Registry()
    refs = registry.list_by_project(args.project, provider=args.provider or None, env=args.env or None)
    if args.json:
        bindings = load_vault_bindings()
        print(json.dumps([routing_mod.reference_metadata(r, bindings)
                          for r in sorted(refs, key=lambda r: r.name)]))
        return 0
    if not refs:
        print(f"no references found for project={args.project}")
        return 0
    _print_reference_list(refs)
    return 0


def cmd_search(args) -> int:
    """Free-text search across the registry -- metadata only, never a value."""
    from .search import search_references
    registry = Registry()
    results = search_references(
        registry,
        args.query,
        project=args.project or None,
        provider=args.provider or None,
        env=args.env or None,
        state=args.state or None,
    )
    if args.json:
        bindings = load_vault_bindings()
        print(json.dumps([routing_mod.reference_metadata(r, bindings) for r in results]))
        return 0
    if not results:
        scope_parts = []
        if args.project:
            scope_parts.append(f"project={args.project}")
        if args.provider:
            scope_parts.append(f"provider={args.provider}")
        if args.env:
            scope_parts.append(f"env={args.env}")
        if args.state:
            scope_parts.append(f"state={args.state}")
        scope_note = f" ({', '.join(scope_parts)})" if scope_parts else ""
        print(f"no matches for {args.query!r}{scope_note}")
        return 0
    if args.project:
        _print_reference_list(results)
        return 0
    by_project: dict = {}
    for ref in results:
        by_project.setdefault(ref.project or "(no project)", []).append(ref)
    for proj in sorted(by_project):
        print(f"{proj}:")
        _print_reference_list(by_project[proj])
    return 0


def cmd_ask(args) -> int:
    """Semantic front door: natural-language request -> parse_intent -> a tag
    set -> resolve_by_tags -> the same boundary-injection dispatch as inject.

    Fails closed at BOTH layers: parse_intent() on an unrecognizable/
    conflicting request, resolve_by_tags() on an under-specified-but-
    recognized request that still matches more than one reference. Neither
    layer ever guesses. The raw request text is never written to the audit
    log -- only the resolved tag set / outcome.

    add/rotate intents (see classify_intent_kind) never supply or see a
    value -- an agent can only REQUEST that a human fulfill an add (via
    Registry.request(), a value-less placeholder) or rotate (a metadata
    flag on the existing reference) -- the value still flows exclusively
    through the existing harness-side-only `drop` path.
    """
    intent_kind = classify_intent_kind(args.request.lower())
    if args.target and intent_kind == "fetch":
        registry, _audit, broker, resolver = _build()
    else:
        registry = Registry()
        broker = Broker(registry, AuditChain())

    if intent_kind == "add":
        return _cmd_ask_add(args, registry, broker)

    try:
        tag_set = parse_intent(args.request, registry)
    except AmbiguousIntent as exc:
        broker.audit.append("semantic_op", "-", f"ambiguous-intent:{','.join(exc.candidates)}")
        return _err(exc.clarifying_question)

    if intent_kind == "rotate":
        return _cmd_ask_rotate(tag_set, registry, broker)

    if intent_kind == "list":
        return _cmd_ask_list(tag_set, registry, broker, as_json=args.json)

    try:
        ref = registry.resolve_by_tags(**tag_set)
    except AmbiguousMatch as exc:
        broker.audit.append("semantic_op", "-", f"ambiguous-resolve:{','.join(exc.candidates)}")
        _err(f"request resolves to more than one reference ({', '.join(exc.candidates)}); "
             f"please specify more (e.g. env)")
        return EXIT_AMBIGUOUS
    except NoMatch:
        broker.audit.append("semantic_op", "-", f"no-match:{tag_set!r}")
        _err(f"no reference matches the inferred tags: {tag_set!r}")
        return EXIT_NO_MATCH

    if not args.target:
        # Resolve-only: a legitimate success case, not a failure -- lets a
        # caller (e.g. the UI's Ask Bar) preview the match before committing
        # to an injection target. Metadata only, same as `find`.
        broker.audit.append("semantic_op", ref.sm_name, "resolved-only")
        if args.json:
            print(json.dumps(routing_mod.reference_metadata(ref, load_vault_bindings())))
        else:
            print(f"  {{{{secret:{ref.name}}}}}  ->  {ref.sm_name}  "
                  f"(provider={ref.provider}, project={ref.project}, env={ref.env}, "
                  f"state={ref.state}) -- add --target to inject")
        return 0

    return _inject_resolved_ref(resolver, broker, ref, args, "semantic_op")


def cmd_retag(args) -> int:
    """Update a reference's provider/project/env/tags in place. Metadata
    only -- never touches a value. Delegates entirely to Registry.retag()
    for the collision check (no hand-rolled CLI-level tag merge)."""
    registry, _audit, broker, _resolver = _build()
    try:
        tags = _parse_tags(args.tags) if args.tags else None
        injected_as = _parse_tags(args.injected_as) if args.injected_as else None
        related = _parse_related(args.related) if args.related else None
        source_files = _parse_related(args.source_files) if args.source_files else None
    except ValueError as exc:
        return _err(str(exc))

    kwargs = {}
    if args.org:
        kwargs["org"] = args.org
    if args.provider:
        kwargs["provider"] = args.provider
    if args.project:
        kwargs["project"] = args.project
    if args.env:
        kwargs["env"] = args.env
    if tags is not None:
        kwargs["tags"] = tags
    if args.description:
        kwargs["description"] = args.description
    if args.purpose:
        kwargs["purpose"] = args.purpose
    if injected_as is not None:
        kwargs["injected_as"] = injected_as
    if args.group:
        kwargs["group"] = args.group
    if related is not None:
        kwargs["related"] = related
    if args.repo:
        kwargs["repo"] = args.repo
    if source_files is not None:
        kwargs["source_files"] = source_files
    if getattr(args, "backend", ""):
        # "default" clears the pin so the ref follows its project's
        # VaultBinding again -- metadata only, it never moves a value.
        kwargs["backend"] = "" if args.backend == "default" else args.backend
    if args.account is not None:
        kwargs["account"] = args.account

    try:
        ref = registry.retag(args.name, **kwargs)
    except ValueError as exc:
        return _err(str(exc))
    except AmbiguousMatch as exc:
        _err(f"retagging {args.name!r} would collide with: {', '.join(exc.candidates)}")
        return EXIT_AMBIGUOUS
    except KeyError:
        _err(f"unknown reference: {args.name}")
        return EXIT_NO_MATCH

    broker.audit.append("retag", ref.sm_name, "ok")
    print(f"  {{{{secret:{ref.name}}}}}  ->  {ref.sm_name}  "
          f"(org={ref.org}, provider={ref.provider}, project={ref.project}, env={ref.env}, "
          f"account={ref.account}, tags={ref.tags}, backend={ref.backend or '(binding)'})")
    return 0


def _session_backend(resolver):
    """Sessions are a LocalEncryptedBackend-only capability -- not part of
    the generic SecretBackend protocol GcloudBackend/MockBackend implement.
    Mirrors drop's exact same hasattr check."""
    backend = resolver.backend
    if not hasattr(backend, "store_session"):
        return None
    return backend


def _oauth_backend(resolver):
    """OAuth credential commands are a LocalEncryptedBackend-only
    capability -- not part of the generic SecretBackend protocol
    GcloudBackend/MockBackend implement. Mirrors _session_backend's exact
    same hasattr check."""
    backend = resolver.backend
    if not hasattr(backend, "store_oauth_credential"):
        return None
    return backend


def cmd_oauth_store(args) -> int:
    """Store an OAuth credential bundle. Mirrors session store's
    stdin-only-in discipline exactly: the credential JSON comes from
    stdin or a local file, never an inline argv flag."""
    _registry, _audit, broker, resolver = _build()
    backend = _oauth_backend(resolver)
    if backend is None:
        return _err("oauth commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")

    if args.stdin:
        raw = sys.stdin.read()
    else:
        try:
            raw = Path(args.value_file).read_text()
        except OSError as exc:
            return _err(f"cannot read --value-file: {exc}")
    try:
        credential = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _err(f"invalid credential JSON: {exc}")

    _registry.check_agent_store(
        Reference(name="", sm_name=f"{args.provider}:{args.account}", backend="oauth"))
    try:
        backend.store_oauth_credential(args.provider, args.account, credential)
    except ValueError as exc:
        return _err(str(exc))

    key = backend.oauth_key(args.provider, args.account)
    broker.audit.append("oauth_store", key, "stored")
    print(f"stored oauth credential for {args.provider} / {args.account}")
    return 0


def cmd_oauth_list(args) -> int:
    """Metadata for every stored OAuth credential -- never a credential
    field."""
    _registry, _audit, _broker, resolver = _build()
    backend = _oauth_backend(resolver)
    if backend is None:
        return _err("oauth commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")
    credentials = backend.list_oauth_credentials()
    if args.json:
        print(json.dumps(credentials))
    else:
        if not credentials:
            print("(no oauth credentials stored)")
        for view in credentials:
            ns = view["namespace"]
            print(f"  {ns['provider']} / {ns['account']}")
    return 0


def cmd_oauth_remove(args) -> int:
    """Remove a stored OAuth credential. Confirms by namespace only."""
    _registry, _audit, broker, resolver = _build()
    backend = _oauth_backend(resolver)
    if backend is None:
        return _err("oauth commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")
    _registry.check_agent_value(
        Reference(name="", sm_name=f"{args.provider}:{args.account}", backend="oauth"),
        "or delete its stored value")
    existed = backend.remove_oauth_credential(args.provider, args.account)
    if not existed:
        return _err(f"no such oauth credential: {args.provider} / {args.account}")
    key = backend.oauth_key(args.provider, args.account)
    broker.audit.append("oauth_remove", key, "removed")
    print(f"removed oauth credential for {args.provider} / {args.account}")
    return 0


def cmd_browser_profiles(args) -> int:
    """List discovered Chrome profiles + which store protects each.
    Metadata only -- calls chrome_discovery directly, never chrome_crypto,
    so this command is structurally incapable of printing a password."""
    rows = [
        {
            "dir_name": p.dir_name,
            "display_name": p.display_name,
            "store": chrome_discovery.classify_store(p),
        }
        for p in chrome_discovery.discover_profiles()
    ]
    if args.json:
        print(json.dumps(rows))
        return 0
    if not rows:
        print("(no Chrome profiles found)")
        return 0
    for r in rows:
        print(f"  {r['dir_name']}  ({r['display_name']})  -- protected by: {r['store']}")
    return 0


def cmd_browser_list(args) -> int:
    """List (origin, username) pairs for one Chrome profile's saved logins.
    Same metadata-only guarantee as cmd_browser_profiles."""
    profile = next((p for p in chrome_discovery.discover_profiles() if p.dir_name == args.profile), None)
    if profile is None:
        return _err(f"no such Chrome profile: {args.profile!r}")

    logins = chrome_discovery.list_logins(profile)
    if args.json:
        print(json.dumps([{"origin_url": l.origin_url, "username_value": l.username_value} for l in logins]))
        return 0
    if not logins:
        print(f"(no saved logins in profile {args.profile!r})")
        return 0
    for l in logins:
        print(f"  {l.origin_url}  {l.username_value}")
    return 0


def cmd_browser_update(args) -> int:
    """Set a Chrome saved login's password to a Portunus reference's value.

    Runs chrome_writeback.plan() (metadata only). With --dry-run it prints the
    plan and never resolves --from. Otherwise it asks for consent (an
    interactive confirm, or --yes; Chrome itself does not ask before updating,
    spike F1), then chrome_writeback_update.update() delivers the value through
    Chrome's own password store, verifies it by SHA-256 read-back and appends
    exactly one chrome.writeback audit entry. Neither value is ever printed.
    """
    try:
        target = _chrome_target(Registry(), args.target)
    except ValueError as exc:
        return _err(str(exc))

    user_data_dir = Path(args.user_data_dir).expanduser() if args.user_data_dir else None
    try:
        write_plan = chrome_writeback.plan(target, args.source, user_data_dir=user_data_dir)
    except chrome_writeback.WritebackError as exc:
        return _err(str(exc))

    def describe(out) -> None:
        print(f"  target:         {write_plan.target_ref}", file=out)
        print(f"  from reference: {write_plan.source_ref}", file=out)
        print(f"  profile:        {write_plan.profile}", file=out)
        print(f"  origin:         {write_plan.origin}", file=out)
        print(f"  username:       {write_plan.username}", file=out)
        print(f"  store:          {', '.join(write_plan.stores)}", file=out)
        if write_plan.account_store_match:
            print("  note:           this login is in the Google-account store (Login Data For Account)", file=out)
        print(f"  chrome running: {'yes' if write_plan.chrome_running else 'no'}", file=out)
        print(f"  driver: {write_plan.driver}  -- {write_plan.driver_note}", file=out)

    if args.dry_run:
        if args.json:
            print(json.dumps({**write_plan.as_dict(), "dry_run": True}))
            return 0
        print("chrome write-back plan (dry run, nothing written):")
        describe(sys.stdout)
        print("  (--from not resolved)")
        return 0

    return _browser_update_deliver(args, write_plan, user_data_dir, describe)


def _browser_update_deliver(args, write_plan, user_data_dir, describe) -> int:
    """The non-dry-run half of `browser update`: consent, then deliver, verify
    and audit through chrome_writeback_update. Kept out of cmd_browser_update
    so the dry-run handler stays structurally unable to resolve anything."""
    if not args.yes and not sys.stdin.isatty():
        return _err("browser update: Chrome applies an update without asking, so Portunus asks instead -- "
                    "re-run in a terminal to confirm, or pass --yes. Nothing was changed.")

    def confirm(_plan) -> bool:
        print("chrome write-back plan:", file=sys.stderr)
        describe(sys.stderr)
        return input("overwrite this saved password? [y/N] ").strip().lower() in ("y", "yes")

    _registry, audit, _broker, resolver = _build()
    try:
        result = chrome_writeback_update.update(
            resolver, write_plan, user_data_dir, audit,
            yes=args.yes, confirm=confirm, target_name=args.target, binary=args.chrome,
        )
    except chrome_writeback.WritebackError as exc:
        return _err(str(exc))

    if args.json:
        print(json.dumps(result.as_dict()))
        return 0 if result.ok else 1
    if result.ok:
        print(f"updated Chrome saved login {result.target} from {result.source_ref}: verified "
              f"(SHA-256 of Chrome's read-back matches; neither value printed)")
        return 0
    if result.result == chrome_writeback_update.RESULT_VERIFY_FAILED:
        v = result.verify
        return _err(f"browser update: verify_failed -- checked Chrome's {v.store} store ({v.store_file}), "
                    f"{v.rows} matching row(s): {result.error}. Retry: {result.retry_command()}")
    if result.result == chrome_writeback_update.RESULT_DISMISSED:
        return _err("browser update: cancelled, nothing was written")
    return _err(f"browser update: {result.audit_result.split(':from=')[0]}: {result.error}")


def _chrome_target(registry, name: str) -> str:
    """The `chrome:<profile>:<origin>:<username>` sm_name for `name`: a raw
    chrome ref as-is, or a registered chrome reference's sm_name."""
    if name.startswith("chrome:"):
        return name
    ref = registry.get(name)
    if ref is None:
        raise ValueError(f"no such reference: {name!r} (pass a registered chrome reference "
                         "or 'chrome:<profile>:<origin>:<username>')")
    if ref.backend != "chrome" and not ref.sm_name.startswith("chrome:"):
        raise ValueError(f"{name!r} is not a chrome reference (backend {ref.backend or 'default'!r})")
    return ref.sm_name


def _add_chrome_sink_args(parser) -> None:
    """`--also-update-chrome` on rotation runs (PANT-2973, deferred Q4)."""
    parser.add_argument("--also-update-chrome", default="", metavar="CHROME_REF",
                        help="after the rotation stores its new value, also set this Chrome saved login "
                             "(registered chrome reference or chrome:<profile>:<origin>:<username>) to it, "
                             "verified by digest; a Chrome failure never fails or undoes the rotation")
    parser.add_argument("--user-data-dir", default="",
                        help="with --also-update-chrome: the Portunus-owned Chrome test profile root (required)")
    parser.add_argument("--chrome", default="",
                        help="with --also-update-chrome: Chrome binary "
                             "(default $PORTUNUS_CHROME_BINARY, else found on PATH)")


def _chrome_sink_plan(args, registry, source_ref: str):
    """Preflight `--also-update-chrome` BEFORE the rotation starts, so a typo
    or a missing test profile stops the run while nothing has changed.
    Returns (write_plan, user_data_dir), or (None, None) without the flag.
    Raises ValueError. Metadata only: ``source_ref`` is not resolved. A dry
    run writes nothing, so it needs no consent."""
    if not getattr(args, "also_update_chrome", ""):
        return None, None
    if not args.user_data_dir:
        raise ValueError("--also-update-chrome needs --user-data-dir <test-profile>: write-back only "
                         "works on Portunus-owned Chrome test profiles")
    if not getattr(args, "yes", False) and not getattr(args, "dry_run", False) and not sys.stdin.isatty():
        raise ValueError("--also-update-chrome: Chrome applies an update without asking, so Portunus asks "
                         "instead -- re-run in a terminal to confirm, or pass --yes. Nothing was changed.")
    source = registry.get(source_ref)
    if registry.agent() and source is not None and source.approval == "required":
        raise ValueError(f"--also-update-chrome is refused inside an agent: {source_ref!r} is gated, and "
                         "the approval of a rotation does not show this profile. Rotate first, then "
                         "ask for `portunus browser update`. Nothing was changed.")
    target = _chrome_target(registry, args.also_update_chrome)
    user_data_dir = Path(args.user_data_dir).expanduser()
    try:
        write_plan = chrome_writeback.plan(target, source_ref, user_data_dir=user_data_dir)
    except chrome_writeback.WritebackError as exc:
        raise ValueError(f"--also-update-chrome: {exc}") from exc
    if write_plan.driver != chrome_writeback.DRIVER_CDP_TEST_PROFILE:
        raise ValueError(f"--also-update-chrome: no write-back driver for this profile: {write_plan.driver_note}")
    return write_plan, user_data_dir


def _chrome_sink_push(args, write_plan, user_data_dir, resolver, audit) -> bool:
    """After a rotation stored its new value: push it into the Chrome test
    profile through chrome_writeback_update.update() (consent, digest verify,
    one chrome.writeback audit entry). Reports on stderr only and never
    raises: the rotation already happened and stays as it is. True on a
    verified update."""
    def confirm(plan) -> bool:
        print(f"also update Chrome saved login {plan.username} at {plan.origin} "
              f"(profile {plan.profile}) to the new value of {plan.source_ref}?", file=sys.stderr)
        return input("overwrite this saved password? [y/N] ").strip().lower() in ("y", "yes")

    retry = shlex.join(["portunus", "browser", "update", args.also_update_chrome,
                        "--from", write_plan.source_ref, "--user-data-dir", args.user_data_dir]
                       + (["--chrome", args.chrome] if args.chrome else []))
    try:
        result = chrome_writeback_update.update(
            resolver, write_plan, user_data_dir, audit,
            yes=args.yes, confirm=confirm, target_name=args.also_update_chrome, binary=args.chrome,
        )
    except chrome_writeback.WritebackError as exc:
        _err(f"rotation kept; Chrome not updated: {exc}. Retry: {retry}")
        return False
    except Exception as exc:  # noqa: BLE001 -- the rotation must survive any Chrome failure
        _err(f"rotation kept; Chrome not updated: {type(exc).__name__}. Retry: {retry}")
        return False
    if result.ok:
        print(f"also updated Chrome saved login {result.target}: verified "
              f"(SHA-256 of Chrome's read-back matches; neither value printed)", file=sys.stderr)
        return True
    _err(f"rotation kept; Chrome not updated: {result.audit_result.split(':from=')[0]}: {result.error}. "
         f"Retry: {retry}")
    return False


def _fill_specs(raw_name: str, raw_fields) -> tuple:
    """(name, [FieldSpec]) from `name[#key]` and repeated KEY=SELECTOR.
    A field with an empty KEY takes the key after `#` in the name, if any."""
    name, default_key = browser_fill.split_ref(raw_name)
    specs = []
    for raw in raw_fields or []:
        spec = browser_fill.parse_field_spec(raw)
        if not spec.key:
            spec.key = default_key
        specs.append(spec)
    return name, specs


def cmd_browser_fill(args) -> int:
    """Type a reference (or keys of a structured one) into fields of a
    browser tab over CDP. Prints what was typed where -- character counts and
    origins, never the value (PANT-1400)."""
    try:
        name, specs = _fill_specs(args.name, args.field)
    except ValueError as exc:
        return _err(str(exc))
    _registry, _audit, _broker, resolver = _build()
    try:
        result = browser_fill.fill(resolver, name, specs, tab=args.tab, cdp=args.cdp)
    except (browser_fill.BrowserFillError, UnknownReference, NotInjectable, ApprovalRequired,
            NotAuthorized, BackendError) as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps(result))
        return 0
    for f in result["fields"]:
        label = f"{name}#{f['key']}" if f["key"] else name
        print(f"typed {f['typed']} characters of {{{{secret:{label}}}}} into {f['selector']} "
              f"on {f['origin']} (tab {result['tab_origin']}, via {f['method']})")
    return 0


def cmd_browser_allow(args) -> int:
    """Add origins a reference may be typed into by `browser fill`. A human
    control, like `approve`: deliberately not exposed over MCP."""
    registry = Registry()
    ref = registry.get(args.name)
    if ref is None:
        return _err(f"unknown reference: {args.name}")
    try:
        added = [browser_fill.normalize_origin(o) for o in args.origins]
    except ValueError as exc:
        return _err(str(exc))
    ref = registry.set_allowed_origins(args.name, list(ref.allowed_origins) + added)
    AuditChain().append("browser_allow", ref.sm_name, f"allowed:{','.join(added)}")
    print(f"{args.name} may be typed into: {', '.join(ref.allowed_origins)}")
    return 0


def cmd_browser_disallow(args) -> int:
    registry = Registry()
    ref = registry.get(args.name)
    if ref is None:
        return _err(f"unknown reference: {args.name}")
    if args.all:
        drop = set(ref.allowed_origins)
    elif not args.origins:
        return _err("name at least one ORIGIN, or pass --all")
    else:
        try:
            drop = {browser_fill.normalize_origin(o) for o in args.origins}
        except ValueError as exc:
            return _err(str(exc))
    ref = registry.set_allowed_origins(args.name, [o for o in ref.allowed_origins if o not in drop])
    AuditChain().append("browser_allow", ref.sm_name, f"removed:{','.join(sorted(drop)) or '-'}")
    print(f"{args.name} may be typed into: {', '.join(ref.allowed_origins) or '(nowhere)'}")
    return 0


def cmd_browser_origins(args) -> int:
    ref = Registry().get(args.name)
    if ref is None:
        return _err(f"unknown reference: {args.name}")
    if args.json:
        print(json.dumps({"name": ref.name, "allowed_origins": list(ref.allowed_origins)}))
    else:
        print(f"{ref.name} may be typed into: {', '.join(ref.allowed_origins) or '(nowhere)'}")
    return 0


def cmd_infisical_map(args) -> int:
    """Map a Portunus project to an Infisical project/environment (topology
    only -- never a credential). Only explicitly passed fields change."""
    from . import infisical
    try:
        mappings = infisical.load_mappings()
    except infisical.InfisicalError as exc:
        return _err(str(exc))
    Registry().check_agent_project(args.project, ("", "infisical"))
    if args.remove:
        if mappings.pop(args.project, None) is None:
            return _err(f"no Infisical mapping for {args.project!r}")
        infisical.save_mappings(mappings)
        print(f"removed Infisical mapping for {args.project}")
        return 0
    old = mappings.get(args.project)
    project_id = args.project_id or (old.project_id if old else "")
    environment = args.env or (old.environment if old else "")
    if not project_id or not environment:
        return _err("--project-id and --env are required for a new mapping")
    m = infisical.InfisicalMapping(
        project=args.project, project_id=project_id, environment=environment,
        secret_path=args.path or (old.secret_path if old else "/"),
        site_url=args.site_url or (old.site_url if old else ""),
        client_id_ref=args.client_id_ref or (old.client_id_ref if old else infisical.DEFAULT_CLIENT_ID_REF),
        client_secret_ref=args.client_secret_ref
        or (old.client_secret_ref if old else infisical.DEFAULT_CLIENT_SECRET_REF),
    )
    mappings[args.project] = m
    infisical.save_mappings(mappings)
    print(f"{args.project} -> infisical project {m.project_id} env {m.environment} path {m.secret_path}")
    return 0


def cmd_infisical_status(args) -> int:
    """Show Infisical mappings and where credentials would come from. With
    --check, perform a universal-auth login per site (never prints a token)."""
    from . import infisical
    try:
        mappings = infisical.load_mappings()
    except infisical.InfisicalError as exc:
        return _err(str(exc))
    client = infisical.Client(local_reader=LocalEncryptedBackend().access)
    rows = []
    for name, m in sorted(mappings.items()):
        addr = infisical.parse_address("_probe", name, mappings)
        row = {**{k: v for k, v in m.__dict__.items()}, "site_url": addr.site_url,
               "credentials": client.credential_source(addr)}
        if args.check:
            try:
                client._token(addr)
                row["login"] = "ok"
            except infisical.InfisicalError as exc:
                row["login"] = str(exc)
        rows.append(row)
    if args.json:
        print(json.dumps({"mappings": rows, "default_site_url": infisical.default_site_url()}))
        return 0
    if not rows:
        print("no Infisical mappings (full `infisical:<project-id>:<env>:<path/NAME>` "
              f"addresses still work against {infisical.default_site_url()})")
    for r in rows:
        print(f"{r['project']}: project {r['project_id']} env {r['environment']} path {r['secret_path']} "
              f"@ {r['site_url']} -- credentials from {r['credentials']}"
              + (f" -- login: {r['login']}" if "login" in r else ""))
    return 1 if any(r.get("login", "ok") != "ok" for r in rows) else 0


def cmd_bitwarden_status(args) -> int:
    """Show whether the Bitwarden vault is reachable/unlocked. Metadata only."""
    try:
        st = bitwarden.status()
    except bitwarden.BitwardenError as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps(st))
        return 0
    print(f"bitwarden: {st.get('status') or 'unknown'}"
          + (f" ({st['userEmail']})" if st.get("userEmail") else "")
          + (f" @ {st['serverUrl']}" if st.get("serverUrl") else ""))
    if st.get("status") != "unlocked":
        print(f"  -> {bitwarden.LOCKED_REMEDIATION}")
    return 0


def cmd_bitwarden_list(args) -> int:
    """List Bitwarden items (names/usernames/URIs only, never a value);
    --register writes login items as state=requested, backend=bitwarden
    placeholders so `portunus search` finds them."""
    try:
        items = bitwarden.list_items(args.search)
    except bitwarden.BitwardenError as exc:
        return _err(str(exc))
    report = None
    if args.register:
        registry, audit, _broker, _resolver = _build()
        report = bitwarden.register_items(registry, items)
        for name in report.registered:
            audit.append("bitwarden_register", name, "requested")
    if args.json:
        out = {"items": [i.to_dict() for i in items]}
        if report is not None:
            out.update(registered=report.registered,
                       already_registered=report.already_registered,
                       conflicts=report.conflicts)
        print(json.dumps(out))
        return 0
    if not items:
        print("(no matching Bitwarden items)")
    for i in items:
        uri = i.uris[0] if i.uris else ""
        print(f"  {i.id}  {i.name}  {i.username}  {uri}".rstrip())
    if report is not None:
        print(f"registered {len(report.registered)} (state=requested), "
              f"{len(report.already_registered)} already registered, "
              f"{len(report.conflicts)} name conflicts")
        for c in report.conflicts:
            print(f"  conflict: {c}")
    return 0


def cmd_session_store(args) -> int:
    """Store a browser/login session. Mirrors drop's stdin-only-in
    discipline exactly: the session JSON blob comes from stdin or a local
    file, never an inline argv flag."""
    _registry, _audit, broker, resolver = _build()
    backend = _session_backend(resolver)
    if backend is None:
        return _err("session commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")

    if args.stdin:
        raw = sys.stdin.read()
    else:
        try:
            raw = Path(args.value_file).read_text()
        except OSError as exc:
            return _err(f"cannot read --value-file: {exc}")
    try:
        session_obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _err(f"invalid session JSON: {exc}")

    try:
        backend.store_session(
            args.site, args.account, session_obj,
            ttl_seconds=args.ttl_seconds,
            rotation_interval_seconds=args.rotation_interval_seconds,
            org=args.org, project=args.project, env=args.env, repo=args.repo,
        )
    except ValueError as exc:
        return _err(str(exc))

    key = backend.session_key(args.site, args.account)
    broker.audit.append("session_store", key, "stored")
    print(f"stored session for {args.site} / {args.account} (ttl={args.ttl_seconds}s)")
    return 0


def cmd_session_load(args) -> int:
    """Load a session's full record (including real cookies/tokens) --
    exactly as sensitive as a secret value, so it gets the identical
    0600-tempfile, path-only-printed treatment as `resolve`."""
    _registry, _audit, broker, resolver = _build()
    backend = _session_backend(resolver)
    if backend is None:
        return _err("session commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")

    key = backend.session_key(args.site, args.account)
    try:
        scope = backend.inspect_session(args.site, args.account).get("scope", {})
    except BackendError as exc:
        return _err(str(exc))
    try:
        broker.check_session_access(
            args.site, args.account,
            org=scope.get("org", ""), project=scope.get("project", ""),
            env=scope.get("env", ""), repo=scope.get("repo", ""),
            requester=Identity.from_env(),
        )
    except NotAuthorized as exc:
        return _err(str(exc))
    try:
        record = backend.load_session(args.site, args.account, allow_expired=args.allow_expired)
    except SessionExpired as exc:
        broker.audit.append("session_load", key, "denied-expired")
        return _err(f"{exc} -- pass --allow-expired to load it anyway")
    except BackendError as exc:
        return _err(str(exc))

    fd, path = tempfile.mkstemp(prefix="portunus-session-")
    try:
        os.fchmod(fd, stat.S_IRUSR | stat.S_IWUSR)  # 0600
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps(record))
    except BaseException:
        os.unlink(path)
        raise
    broker.audit.append("session_load", key, "ok")
    print(path)  # path only, never the record
    return 0


def cmd_session_inspect(args) -> int:
    """Metadata only -- namespace/ttl/rotation/expired, never a payload."""
    _registry, _audit, _broker, resolver = _build()
    backend = _session_backend(resolver)
    if backend is None:
        return _err("session commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")
    try:
        view = backend.inspect_session(args.site, args.account)
    except BackendError as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps(view))
    else:
        print(f"  {args.site} / {args.account}  expired={view['expired']}  "
              f"ttl={view['ttl']}  rotation={view['rotation']}")
    return 0


def cmd_session_list(args) -> int:
    """Metadata for every stored session -- never a payload."""
    _registry, _audit, _broker, resolver = _build()
    backend = _session_backend(resolver)
    if backend is None:
        return _err("session commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")
    sessions = backend.list_sessions()
    if args.json:
        print(json.dumps(sessions))
    else:
        if not sessions:
            print("(no sessions stored)")
        for view in sessions:
            ns = view["namespace"]
            print(f"  {ns['site']} / {ns['account']}  expired={view['expired']}")
    return 0


def cmd_session_remove(args) -> int:
    """Remove a stored session. Confirms by namespace only."""
    _registry, _audit, broker, resolver = _build()
    backend = _session_backend(resolver)
    if backend is None:
        return _err("session commands require the local-encrypted backend "
                     "(unset PORTUNUS_BACKEND or set it to unset/local)")
    existed = backend.remove_session(args.site, args.account)
    if not existed:
        return _err(f"no such session: {args.site} / {args.account}")
    key = backend.session_key(args.site, args.account)
    broker.audit.append("session_remove", key, "removed")
    print(f"removed session for {args.site} / {args.account}")
    return 0



def _collision_message(name: str, exc: AmbiguousMatch) -> str:
    others = [c for c in exc.candidates if c != name]
    return (f"{name!r} would have exactly the same tags as {', '.join(others)} -- "
            "two references must differ in at least one tag (e.g. add --tags key=<which>) "
            "so they can be resolved and retagged independently; nothing was stored")


def _warn_unpushed(ref) -> None:
    """An explicit remote backend on a drop: the value is still only local."""
    if ref.backend in REMOTE_STORE_KINDS:
        print(f"note: {ref.name}'s value was written to the LOCAL vault; it resolves from "
              f"there until {ref.sm_name} exists in {ref.backend} (for gcp: `portunus "
              f"doctor --fix-routing --push --apply`)", file=sys.stderr)


def _clean_value(raw: str, keep_whitespace: bool) -> str:
    """Default: trim surrounding whitespace (pasted keys often carry a stray
    space or newline). With keep_whitespace (--keep-whitespace, implied by
    --kind password) only the single line terminator stdin/a file adds is
    removed -- a password may really start or end with a space."""
    if not keep_whitespace:
        return raw.strip()
    if raw.endswith("\r\n"):
        return raw[:-2]
    if raw.endswith("\n"):
        return raw[:-1]
    return raw


def cmd_drop(args) -> int:
    """Put a secret INTO Arca. Harness-side only: the value never enters the
    LLM chat, ~/.claude, or a provider — it comes from stdin, a local file
    the human/harness prepared out-of-band, or (portunus-secure-entry Story
    02) an interactive masked prompt for a human at their own terminal --
    never from an inline argv flag.

    Lands in state=dropped (fail-closed); `portunus state <name> enabled` is
    the separate, explicit step that makes it injectable.
    """
    registry, _, broker, resolver = _build()
    backend = resolver.backend
    if not hasattr(backend, "store"):
        return _err(
            "drop requires the local-encrypted backend "
            "(unset PORTUNUS_BACKEND or set it to unset/local)"
        )
    secret_type = _SECRET_TYPE_ARGS[args.secret_type]
    keep = (args.keep_whitespace or args.kind == "password") and not secret_type
    if args.qr:
        try:
            value = totp_mod.decode_qr(args.qr)
        except totp_mod.TotpError as exc:
            return _err(str(exc))
        if not secret_type:
            secret_type = totp_mod.SECRET_TYPE_TOTP
        elif secret_type != totp_mod.SECRET_TYPE_TOTP:
            return _err("--qr only imports a totp seed")
    elif args.stdin:
        value = _clean_value(sys.stdin.readline(), keep)
    elif args.value_file:
        try:
            value = _clean_value(Path(args.value_file).read_text(), keep)
        except OSError as exc:
            return _err(f"cannot read --value-file: {exc}")
    else:
        # Interactive mode: for a HUMAN at their own terminal, not an
        # agent's tool call -- an agent's own (necessarily non-interactive)
        # tool-execution channel has no TTY; getpass() against closed/empty
        # stdin raises EOFError immediately (verified directly), caught
        # below and reported cleanly rather than a raw traceback. Prompted
        # twice, since masked input has zero visual feedback -- the same
        # reason passwd/ssh-keygen confirm twice.
        try:
            value = _clean_value(getpass.getpass("value: "), keep)
            confirm = _clean_value(getpass.getpass("value (confirm): "), keep)
        except EOFError:
            return _err(
                "no interactive input available -- use --stdin or --value-file "
                "in a non-interactive context (e.g. from an agent)"
            )
        if value != confirm:
            return _err("values did not match, nothing dropped")
    if not value:
        return _err("empty secret value; nothing dropped")
    try:
        value, typed_meta = prompt_mod.prepare_typed_value(secret_type, value)
    except totp_mod.TotpError as exc:
        return _err(f"{exc}; nothing dropped")
    try:
        extra_tags = _parse_tags(args.tags) if args.tags else {}
        injected_as = _parse_tags(args.injected_as) if args.injected_as else {}
        related = _parse_related(args.related) if args.related else []
        source_files = _parse_related(args.source_files) if args.source_files else []
    except ValueError as exc:
        return _err(str(exc))
    description, purpose, extra_tags = _ask_describe(
        args.name, args.sm_name, args.kind, args.description, args.purpose, extra_tags,
        interactive=not args.stdin and sys.stdin.isatty(),
    )
    try:
        ref = registry.add(
            args.name, args.sm_name, scope=args.scope, kind=args.kind, state="dropped",
            org=args.org, provider=args.provider, project=args.project, env=args.env,
            tags=extra_tags, description=description, purpose=purpose,
            injected_as=injected_as, group=args.group, related=related,
            # Pin on write (#246): the value goes to the local vault, so the
            # reference says so -- never "" left to follow a remote binding.
            backend=written_backend_kind(backend, args.backend or ""), repo=args.repo,
            source_files=source_files, reject_collisions=True, secret_type=secret_type,
            account=args.account,
        )
    except AmbiguousMatch as exc:
        _err(_collision_message(args.name, exc))
        return EXIT_AMBIGUOUS
    except ValueError as exc:
        return _err(f"{exc}; nothing dropped")
    backend.store(ref.sm_name, value)
    _warn_unpushed(ref)
    _hint_consumer_reuse(registry, ref)
    del value  # scrub our local reference promptly
    broker.audit.append("drop", ref.sm_name, "stored")
    _warn_undescribed(ref)
    if secret_type == totp_mod.SECRET_TYPE_TOTP:
        who = "/".join(p for p in (typed_meta.get("issuer"), typed_meta.get("account")) if p)
        print(
            f"dropped totp {ref.name} -> {ref.sm_name} ({who or 'no label'}, "
            f"{typed_meta['digits']} digits/{typed_meta['period']}s/{typed_meta['algorithm']}; "
            f"state=dropped; run `{request_view.command('state', ref.name, 'enabled')}`, then `{request_view.command('otp', ref.name)}`)"
        )
        return 0
    if secret_type == totp_mod.SECRET_TYPE_RECOVERY_CODE:
        broker.gate(ref.name, on=True)
        print(
            f"dropped recovery code {ref.name} -> {ref.sm_name} (gated, one-time: it moves to "
            f"state=used after it resolves once; run `{request_view.command('state', ref.name, 'enabled')}`)"
        )
        return 0
    print(
        f"dropped {{{{secret:{ref.name}}}}} -> {ref.sm_name} "
        f"(backend={ref.backend or 'default'}, state=dropped; "
        f"run `{request_view.command('state', ref.name, 'enabled')}` to allow injection)"
    )
    return 0


# --type on drop/prompt -> Reference.secret_type
_SECRET_TYPE_ARGS = {
    "secret": "",
    "totp": totp_mod.SECRET_TYPE_TOTP,
    "recovery-code": totp_mod.SECRET_TYPE_RECOVERY_CODE,
}


def cmd_otp(args) -> int:
    """Print the CURRENT code of a totp reference and its seconds left --
    never the seed or the otpauth URI. Gated and audited like any resolve."""
    _, _, _, resolver = _build()
    try:
        result = resolver.otp(args.name)
    except UnknownReference:
        return _err(f"unknown reference: {args.name}")
    except (NotTotp, totp_mod.TotpError) as exc:
        return _err(str(exc))
    except (NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return _err(str(exc))
    except BackendError as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps(result))
    else:
        print(f"{result['code']}  ({result['seconds_left']}s left)")
    return 0


def cmd_prompt(args) -> int:
    """Ask the HUMAN for a secret through an out-of-band surface (desktop
    password dialog, a fresh terminal window, pinentry, or the dashboard)
    and store it directly -- built for agents, which can run this but never
    see the value. Prints one JSON object of metadata only: {"name",
    "state", "stored": true}, {"cancelled": true} or {"error"}. Exit codes:
    0 stored (or pending, for --surface ui and the first call of --surface
    t3), 2 cancelled, 1 error.

    --surface t3 (what auto picks inside a T3 Code thread) prints a handoff
    naming the T3 Code card tool to call; --value-file PATH then stores what
    that card saved and deletes the file.

    --kind card asks for a payment card's fields (number, expiry, CVC,
    name, postal code), checks them (Luhn, expiry not in the past) and
    stores them as one reference shown only as brand + last four. Its t3
    completion takes --value-file FIELD=PATH once per field."""
    value_file = ""
    value_files: dict = {}
    for item in args.value_file or []:
        key, sep, path = item.partition("=")
        if sep and not os.path.isabs(item) and key in (card_mod.FIELD_KEYS + ("card",)):
            if key in value_files:
                return _err(f"--value-file {key}= given twice")
            value_files[key] = path
        elif value_file or value_files:
            return _err("--value-file takes one PATH, or FIELD=PATH per card field (--kind card)")
        else:
            value_file = item
    if value_file and value_files:
        return _err("--value-file takes one PATH, or FIELD=PATH per card field (--kind card)")
    if value_files and args.kind != card_mod.KIND:
        return _err("--value-file FIELD=PATH is only for --kind card")
    registry, _, broker, resolver = _build()
    try:
        tags = _parse_tags(args.tags) if args.tags else {}
        if args.account:
            tags["account"] = check_account(args.account)
    except ValueError as exc:
        return _err(str(exc))
    req = prompt_mod.PromptRequest(
        name=args.name, sm_name=args.sm_name, scope=args.scope, kind=args.kind,
        org=args.org, provider=args.provider, project=args.project, env=args.env,
        tags=tags, description=args.description, purpose=args.purpose,
        group=args.group, repo=args.repo, enable=args.enable, gate=args.gate,
        confirm=args.confirm, secret_type=_SECRET_TYPE_ARGS[args.secret_type],
    )
    result = prompt_mod.run_prompt(
        req, registry, broker, resolver.backend, surface=args.surface,
        open_ui=_open_ui, timeout=args.timeout, value_file=value_file,
        value_files=value_files or None, cli=True,
    )
    if args.home and "cli" in result.get("then", {}):
        # The completing call has to land in the same vault.
        result["then"]["cli"][1:1] = ["--home", args.home]
    print(json.dumps(result))
    if "error" in result:
        return 1
    if result.get("cancelled"):
        return 2
    return 0


# --- T3 Code ---------------------------------------------------------------
def cmd_t3_status(args) -> int:
    """Report how the T3 Code integration is set up -- never mutates
    anything and never reads a value."""
    report = t3_mod.status()
    if args.json:
        print(json.dumps(report))
        return 0
    launcher = report["launcher"]
    print(f"reader: {'enabled' if report['enabled'] else 'disabled (run `portunus t3 enable`)'}")
    if not launcher["installed"]:
        print("launcher: no `op` on PATH (run `portunus t3 install-shim`)")
    elif launcher["ours"]:
        print(f"launcher: {launcher['path']} (Portunus)")
    else:
        print(f"launcher: {launcher['path']} is NOT the Portunus launcher "
              "(probably the 1Password CLI)")
    print(f"T3 Code thread: {'yes' if report['in_t3_thread'] else 'no'} "
          f"(T3CODE_THREAD_ID {'set' if report['in_t3_thread'] else 'not set'}); "
          f"`portunus prompt` picks the {report['prompt_surface']} surface")
    provider = report["provider"]
    print("In T3 Code: Settings -> Secrets -> Add provider")
    print(f"  kind:    {provider['kind']}")
    print(f"  name:    {provider['name']}")
    print(f"  account: {provider['account']}")
    print(f"reference format: {report['reference_format']}")
    return 0


def _cmd_t3_set_enabled(on: bool) -> int:
    t3_mod.set_enabled(on)
    AuditChain().append("t3_config_changed", "-", f"reader {'enabled' if on else 'disabled'}")
    if on:
        print("T3 Code reader: enabled. T3 Code can now read enabled references through the "
              "`op` launcher (gated references still need `portunus approve`).")
    else:
        print("T3 Code reader: disabled.")
    return 0


def cmd_t3_enable(args) -> int:
    """Turn the T3 Code reader on. Until this runs, `portunus t3 op` (the
    `op` launcher) refuses every read."""
    return _cmd_t3_set_enabled(True)


def cmd_t3_disable(args) -> int:
    return _cmd_t3_set_enabled(False)


def cmd_t3_install_shim(args) -> int:
    """Write the `op` launcher T3 Code's 1Password provider will run."""
    try:
        result = t3_mod.install_shim(args.dir or None, force=args.force)
    except (t3_mod.ShimError, OSError) as exc:
        return _err(str(exc))
    print(f"installed {result['path']} -> {' '.join(result['command'])} t3 op")
    for warning in result["warnings"]:
        print(f"portunus: warning: {warning}", file=sys.stderr)
    if not t3_mod.is_enabled():
        print("the reader is still disabled: run `portunus t3 enable`")
    return 0


def cmd_t3_uninstall_shim(args) -> int:
    try:
        result = t3_mod.uninstall_shim(args.dir or None)
    except (t3_mod.ShimError, OSError) as exc:
        return _err(str(exc))
    if not result["removed"]:
        print("no Portunus launcher found; nothing removed")
        return 0
    for path in result["removed"]:
        print(f"removed {path}")
    return 0


def cmd_t3_ref(args) -> int:
    """Print the reference to type into T3 Code for one Portunus reference
    name. A name, never a value."""
    registry = Registry()
    if args.name not in registry:
        return _err(f"unknown reference: {args.name}")
    try:
        print(t3_mod.t3_reference(args.name))
    except t3_mod.BadReference as exc:
        return _err(str(exc))
    return 0


def cmd_git_credential_bind(args) -> int:
    """Answer git for a remote with a reference's value. Until a remote is
    bound, `portunus git-credential get` answers nothing for it.

    For the owner, never an agent: a binding decides which host receives the
    token, so an agent that could bind a host it controls and then clone from
    it would walk off with the value. Best effort (markers can be unset); the
    approval gate is what holds."""
    from . import approval as approval_mod

    marker = approval_mod.agent_marker()
    if marker:
        gitcred_mod.config_changed(f"refused:agent marker:{marker}")
        return _err(f"refused: this is running inside an agent ({marker} is set). Binding a "
                    "remote decides where a token is sent; ask the owner to run this at their "
                    "own terminal.")
    if Registry().get(args.reference) is None:
        return _err(f"no reference named {args.reference!r}; add it first (portunus reg add)")
    try:
        binding = gitcred_mod.bind(args.match, args.reference, args.username)
    except gitcred_mod.BadMatch as exc:
        return _err(str(exc))
    gitcred_mod.config_changed(f"bind {binding.match} -> {binding.reference}")
    print(f"bound https://{binding.match} -> {binding.reference} (username {binding.username})")
    print("plain git / Gas Town:  git config --global "
          f"credential.https://{binding.match.split('/')[0]}.helper '!portunus git-credential'")
    print("Gas City, all hosts:   export GC_GIT_CREDENTIAL_COMMAND='portunus git-credential get'")
    print(f"Gas City, this remote: gc import credential add {binding.match} "
          f"--helper 'portunus git-credential token {binding.match}'")
    return 0


def cmd_git_credential_unbind(args) -> int:
    try:
        removed = gitcred_mod.unbind(args.match)
    except gitcred_mod.BadMatch as exc:
        return _err(str(exc))
    if not removed:
        return _err("no binding for that remote")
    gitcred_mod.config_changed(f"unbind {gitcred_mod.normalize_match(args.match)}")
    print("unbound")
    return 0


def cmd_git_credential_list(args) -> int:
    bindings = gitcred_mod.load_bindings()
    if args.json:
        print(json.dumps([b.to_dict() for b in bindings], indent=2))
        return 0
    if not bindings:
        print("no remotes bound (portunus git-credential bind <host[/path]> <reference>)")
    for b in bindings:
        print(f"https://{b.match}  ->  {b.reference}  (username {b.username})")
    return 0


def cmd_git_credential_status(args) -> int:
    report = gitcred_mod.status()
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"bound remotes: {len(report['bindings'])} ({report['bindings_file']})")
    print(f"allowed callers: {', '.join(report['allowed_parents'])}")
    print(f"plain git / Gas Town:  {report['git_config']}")
    print(f"Gas City, all hosts:   {report['gascity_command_layer']}")
    print(f"Gas City, one remote:  {report['gascity_rule']}")
    return 0


def cmd_t3_op(args) -> int:
    """The 1Password-CLI-compatible entry point. main() normally routes
    `t3 op` here before argparse sees op's own flags."""
    return t3_mod.op_main(args.argv, _build)


def cmd_tty_entry(args) -> int:
    """Internal: the masked prompt that `prompt` runs inside a spawned
    terminal window. Not meant to be called directly."""
    return prompt_mod.tty_entry(args.fifo, args.banner, card=args.card)


def cmd_drop_bulk(args) -> int:
    """Bulk counterpart to `drop` -- one JSON file of entries, each with the
    same fields `drop` accepts (name/sm_name/value required). The backend
    gate is checked once upfront; a malformed entry is reported under
    "failed" and does not abort the rest of the batch. Never prints a value
    on any path, including a failed entry's error message."""
    registry, _, broker, resolver = _build()
    backend = resolver.backend
    if not hasattr(backend, "store"):
        return _err(
            "drop requires the local-encrypted backend "
            "(unset PORTUNUS_BACKEND or set it to unset/local)"
        )
    try:
        entries = json.loads(Path(args.entries_file).read_text())
    except OSError as exc:
        return _err(f"cannot read entries file: {exc}")
    except json.JSONDecodeError as exc:
        return _err(f"malformed JSON in entries file: {exc}")

    created: list = []
    failed: list = []
    for entry in entries:
        entry_name = entry.get("name", "")
        try:
            value = entry.get("value", "")
            if not value:
                raise ValueError("empty secret value; nothing dropped")
            ref = registry.add(
                entry_name, entry.get("sm_name", ""),
                scope=entry.get("scope", ""), kind=entry.get("kind", ""), state="dropped",
                provider=entry.get("provider", ""), project=entry.get("project", ""),
                env=entry.get("env", ""), tags=entry.get("tags"),
                description=entry.get("description", ""), purpose=entry.get("purpose", ""),
                injected_as=entry.get("injected_as"), group=entry.get("group", ""),
                related=entry.get("related"),
                backend=written_backend_kind(backend, entry.get("backend", "")),
                reject_collisions=True, account=entry.get("account"),
            )
            backend.store(ref.sm_name, value)
            del value
            broker.audit.append("drop", ref.sm_name, "stored")
            _warn_unpushed(ref)
            created.append(ref.name)
        except AmbiguousMatch as exc:
            failed.append({"name": entry_name, "error": _collision_message(entry_name, exc)})
        except IdentityLocked as exc:
            _audit_locked(exc)
            failed.append({"name": entry_name, "error": str(exc)})
        except (ValueError, KeyError) as exc:
            failed.append({"name": entry_name, "error": str(exc)})

    if args.json:
        print(json.dumps({"created": created, "failed": failed}))
        return 0
    for name in created:
        print(f"  dropped  {name}")
    for entry in failed:
        print(f"  failed   {entry['name']}: {entry['error']}")
    return 0


def cmd_retag_bulk(args) -> int:
    """Bulk counterpart to `retag` -- selects every reference whose `group`
    starts with --group-prefix (a plain string prefix, no query language)
    and applies the same Registry.retag() to each. One reference's
    collision failure is reported under "failed" and does not abort the
    rest of the batch, same precedent as drop_bulk. --dry-run reports what
    WOULD change and makes zero writes -- required given this can touch
    dozens of real references in one call."""
    registry, _audit, broker, _resolver = _build()
    try:
        source_files = _parse_related(args.source_files) if args.source_files else None
    except ValueError as exc:
        return _err(str(exc))

    kwargs = {}
    if args.org:
        kwargs["org"] = args.org
    if args.repo:
        kwargs["repo"] = args.repo
    if source_files is not None:
        kwargs["source_files"] = source_files

    matched = [ref.name for ref in registry if ref.group.startswith(args.group_prefix)]

    if args.dry_run:
        if args.json:
            print(json.dumps({"would_update": matched}))
        else:
            for name in matched:
                print(f"  would update  {name}")
        return 0

    updated: list = []
    failed: list = []
    for name in matched:
        try:
            registry.retag(name, **kwargs)
            updated.append(name)
        except AmbiguousMatch as exc:
            failed.append({"name": name, "error": f"would collide with: {', '.join(exc.candidates)}"})
        except IdentityLocked as exc:
            _audit_locked(exc)
            failed.append({"name": name, "error": str(exc)})
        except KeyError as exc:
            failed.append({"name": name, "error": str(exc)})

    if args.json:
        print(json.dumps({"updated": updated, "failed": failed}))
        return 0
    for name in updated:
        print(f"  updated  {name}")
    for entry in failed:
        print(f"  failed   {entry['name']}: {entry['error']}")
    return 0


def _resolve_redacted(resolver, args) -> int:
    """`resolve --redact --exec`: one JSON object on stdout, success or not,
    so a program (the Paperclip plug-in) can read it. Errors name the
    reference, never a value or the resolved command line."""
    from .resolver import ExecFailed, ExecTimeout

    def fail(msg: str) -> int:
        print(json.dumps({"error": msg}))
        return 1

    if not args.exec_argv:
        return fail("--redact needs --exec cmd args...")
    if not 0 < args.timeout <= 600:
        return fail("--timeout must be between 0 and 600 seconds")
    try:
        result = resolver.run_redacted(args.exec_argv, timeout=args.timeout)
    except UnknownReference as exc:
        return fail(f"unknown reference {{{{secret:{exc.args[0]}}}}}")
    except (NotInjectable, ApprovalRequired, NotAuthorized, BackendError) as exc:
        return fail(str(exc))
    except ExecTimeout:
        return fail(f"command timed out after {args.timeout:g}s")
    except ExecFailed:
        return fail("command failed to start")
    print(json.dumps(result))
    return 0


def cmd_resolve(args) -> int:
    _, _, _, resolver = _build()
    if getattr(args, "redact", False):
        return _resolve_redacted(resolver, args)
    try:
        if args.exec_argv:
            resolver.resolve_exec(args.exec_argv)  # does not return on success
            return 0
        text = sys.stdin.read() if args.stdin else (args.text or "")
        path = resolver.resolve_to_tempfile(text)
        print(path)  # path only, never the value
        if not sys.stdout.isatty():
            # GH #230: `... | portunus resolve --stdin | vercel env add` stores
            # this PATH as the value. Say so where a pipe can't swallow it.
            print(
                "portunus: resolve printed a temp-file PATH, not the value"
                + (" (the file keeps the template's trailing newline)" if text.endswith("\n") else "")
                + " -- to hand the value to a command use `portunus resolve --exec cmd ... {{secret:NAME}}`",
                file=sys.stderr,
            )
        return 0
    except UnknownReference as exc:
        return _err(f"unknown reference {{{{secret:{exc.args[0]}}}}}")
    except (NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return _err(str(exc))
    except BackendError as exc:
        return _err(str(exc))


def cmd_gate(args) -> int:
    _, _, broker, _ = _build()
    if args.off:
        # Removing the gate is a standing approval, so it needs the same code.
        from . import approval as approval_mod

        current = broker.registry.get(args.name)
        if current is not None and current.approval == "required":
            # An agent is refused below (IdentityLocked); don't spend a code on it.
            if not approval_mod.agent_marker():
                try:
                    _check_factor(args)
                except approval_mod.FactorError as exc:
                    broker.audit.append("gate", current.sm_name,
                                        f"refused:{exc.reason} channel:cli")
                    return _err(f"refused: {exc}")
    try:
        ref = broker.gate(args.name, on=not args.off)
    except KeyError:
        return _err(f"unknown reference: {args.name}")
    print(f"gate {'OFF' if args.off else 'ON'}: {ref.sm_name}")
    return 0


_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _parse_ttl(raw: str):
    """`--ttl 3` keeps the original meaning (audit-clock ticks); `--ttl 90s`,
    `30m`, `2h`, `1d` is wall-clock time. Returns ("ticks"|"seconds", n)."""
    raw = raw.strip().lower()
    if raw.isdigit():
        return "ticks", int(raw)
    if len(raw) >= 2 and raw[-1] in _DURATION_UNITS and raw[:-1].isdigit():
        return "seconds", int(raw[:-1]) * _DURATION_UNITS[raw[-1]]
    raise ValueError(f"invalid --ttl {raw!r}: use a tick count (3) or a duration (90s, 30m, 2h, 1d)")


def _refuse_agent_approval(broker, name: str, what: str,
                           ask: str = "portunus request-approval") -> Optional[int]:
    """An agent may ask for an approval but never grant one (GH #251)."""
    from . import approval as approval_mod

    marker = approval_mod.agent_marker()
    if not marker:
        return None
    ref = broker.registry.get(name) if name else None
    broker.audit.append(what, ref.sm_name if ref else (name or "-"),
                        f"refused:agent requester:{word(approval_mod.requester_name())} "
                        f"marker:{marker}")
    return _err(f"refused: {what} looks like it is running inside an agent ({marker} is "
                "set). An agent cannot approve its own access. Ask for it with "
                f"`{ask}` and let the human approve.")


def _read_factor_code(args, prompt_text: str = "authenticator code: ") -> str:
    code = getattr(args, "code", None)
    if code:
        return code.strip()
    if not sys.stdin.isatty():
        return ""
    return getpass.getpass(prompt_text).strip()


def _check_factor(args, prompt_text: str = "authenticator code: ") -> str:
    """"totp" after a good code, or "" when no factor is enrolled. Every
    command that needs the code goes through here. Raises FactorError when
    the code is wrong or cannot be checked; damaged files never read as "no
    factor"."""
    from . import approval as approval_mod

    if not approval_mod.factor_enrolled():
        return ""
    if not approval_mod.verify_code(_read_factor_code(args, prompt_text)):
        raise approval_mod.FactorError("the authenticator code did not match (pass --code or "
                                       "type it when asked)", "bad-code")
    return "totp"


def _print_request(registry, req) -> str:
    """What the owner is about to answer, in the same words as the window.
    Returns what stands for the item as shown, to give back with the answer."""
    from . import approval as approval_mod
    from . import request_view

    view = request_log.view(req, registry)
    lines = [view["text"]]
    if approval_mod.factor_entry():
        lines += ["", request_view.entry_line(approval_mod.factor_entry())]
    print("\n".join(lines) + "\n", file=sys.stderr)
    return view["item_hash"]


def cmd_approve(args) -> int:
    from . import approval as approval_mod

    _, _, broker, _ = _build()
    req = None
    if args.request:
        try:
            req = approval_mod.load_request(args.request)
        except approval_mod.RequestError as exc:
            return _err(str(exc))
        args.name = args.name or req.name       # the id says which item it is
    if not args.name:
        _err("name a reference, or a request with --request")
        raise SystemExit(2)     # a usage error, like argparse's own
    refused = _refuse_agent_approval(broker, args.name, "approve")
    if refused is not None:
        return refused
    if broker.registry.get(args.name) is None:
        return _err(f"unknown reference: {args.name}")
    shown = ""
    if req is not None:
        if req.name != args.name:
            return _err(f"request {req.id} is for {req.name}, not {args.name}")
        if req.status != "pending":
            return _err(str(approval_mod.already(req)))
        shown = args.shown or _print_request(broker.registry, req)
    elif args.for_choice:
        return _err("--for picks how long to allow an agent's request; pass --request ID "
                    "(or use --ttl for a direct approval)")
    choice = args.for_choice or "once"
    try:
        label, _ = approval_mod.parse_choice(choice)
    except approval_mod.RequestError as exc:
        return _err(str(exc))
    if req is not None:
        print(f"allowing: {approval_mod.describe_choice(label)}"
              + ("" if args.for_choice or req.action != "read" else
                 " (or --for session, or --for 7d for a number of days)"),
              file=sys.stderr)
    try:
        factor = _check_factor(args)
    except approval_mod.FactorError as exc:
        ref = broker.registry.get(args.name)
        broker.audit.append("approve", ref.sm_name, f"refused:{exc.reason} channel:cli"
                            + (f" request:{req.id}" if req else ""))
        return _err(f"refused: {exc}")
    if not factor:
        print("warning: no approval factor is enrolled, so anything that can run "
              "`portunus` as you can approve.\n" + approval_mod.SETUP_AUTHENTICATOR,
              file=sys.stderr)
    approver = os.environ.get("USER") or "unknown"
    if req is not None:
        try:
            req = approval_mod.answer(broker, req.id, "approved", approver, "cli",
                                      factor=factor, shown=shown, choice=choice)
        except approval_mod.RequestError as exc:
            return _err(str(exc))
        print(f"approved request {req.id}: {clean(approval_mod.granted(req, 'cli')['note'], 400)}")
        return 0
    try:
        unit, amount = _parse_ttl(str(args.ttl or "3"))
    except ValueError as exc:
        return _err(str(exc))
    if amount <= 0:
        return _err("--ttl must be positive")
    kwargs = dict(approver=approver, once=args.once, channel="cli", factor=factor)
    if unit == "seconds":
        broker.approve(args.name, ttl_seconds=amount, **kwargs)
    else:
        broker.approve(args.name, ttl=amount, **kwargs)
    once = " (one resolve)" if args.once else ""
    if unit == "seconds":
        print(f"approved {args.name} for {args.ttl} (wall-clock){once}")
    else:
        print(f"approved {args.name} for the next {amount} access(es){once}")
    return 0


def cmd_approvals(args) -> int:
    """List the gate status of every gated reference (GH #257) -- or, with
    --name, of one reference whether gated or not. Metadata only: gate
    on/off, whether an approval is live and its time box, and whether an
    access is waiting on a human. --pending keeps only the waiting ones."""
    registry, _, broker, _ = _build()
    if args.name:
        try:
            rows = [broker.approval_status(args.name)]
        except KeyError:
            return _err(f"unknown reference: {args.name}")
    else:
        rows = [broker.approval_status(r.name) for r in registry if r.approval == "required"]
    # An agent's open request-approval (GH #251) is a pending approval too,
    # and the factor decides whether approving needs an authenticator code.
    from . import approval as approval_mod

    try:
        factor = approval_mod.factor_enrolled()
    except approval_mod.FactorError as exc:
        factor = True   # a code is needed, and none can be checked
        print(f"warning: {exc}", file=sys.stderr)
    asked = {}
    for req in approval_mod.pending_requests():
        asked[req.name] = req  # sorted by id; one open request per row is enough
    for r in rows:
        r["factor_required"] = factor
        req = asked.get(r["name"])
        r["request"] = None
        if req is not None and r["gated"]:
            r["request"] = {
                "id": req.id, "requester": req.requester, "summary": req.summary(),
                "view": request_log.view(req, registry),
                "expires_in_seconds": max(0, int(req.expires_at - time.time())),
            }
            r["pending"] = r["pending"] or not r["approved"]
    if not args.name and args.pending:
        rows = [r for r in rows if r["pending"]]
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    if not rows:
        print("no gated references" if not args.pending else "no pending approvals")
        return 0
    for r in rows:
        if r["approved"]:
            if r["expires_at"] is not None:
                left = max(0, int(r["expires_at"] - time.time()))
                box = f"approved until {datetime.fromtimestamp(r['expires_at'], timezone.utc):%Y-%m-%d %H:%M} UTC ({left // 60}m left)"
            else:
                box = f"approved for {r['ticks_left']} more access(es)"
            if r["single_use"]:
                box += ", one use"
            if r["approved_for"]:
                box += f", only for {clean(r['approved_for'])}"
        elif r["pending"]:
            box = "PENDING approval"
            if r["request"]:
                box += f" (request {r['request']['id']}: {r['request']['view']['question']})"
        else:
            box = "gated" if r["gated"] else "not gated"
        print(f"{clean(r['name'], 200):<32} {r['state']:<10} {box}")
    return 0


def cmd_approval(args) -> int:
    from . import approval as approval_mod

    registry, _, broker, _ = _build()
    if args.action == "status":
        pending = approval_mod.pending_requests()
        problem = ""
        try:
            enrolled = approval_mod.factor_enrolled()
        except approval_mod.FactorError as exc:
            enrolled, problem = None, str(exc)
        out = {"factor_enrolled": enrolled, **({"factor_error": problem} if problem else {}),
               "pending": [{"request_id": r.id, "name": r.name, "requester": r.requester,
                            "summary": r.summary(), "view": request_log.view(r, registry),
                            "command": approval_mod.human_instruction(r),
                            "expires_in_seconds": max(0, int(r.expires_at - time.time()))}
                           for r in pending]}
        if args.json:
            print(json.dumps(out, indent=2))
            return 1 if problem else 0
        print("approval factor: "
              + (f"DAMAGED -- {problem}" if problem else "enrolled" if enrolled
                 else "not enrolled"))
        if not pending:
            print("no pending requests")
        for r in out["pending"]:
            print(f"  {r['request_id']}  {r['view']['question']}  \"{r['view']['claims']['reason']}\""
                  f"  (expires in {r['expires_in_seconds'] // 60}m) -> "
                  f"{r['command']}")
        return 1 if problem else 0
    refused = _refuse_agent_approval(broker, "", f"approval-{args.action}")
    if refused is not None:
        return refused
    with_passkey = getattr(args, "passkey", False)
    if not sys.stdin.isatty() and not getattr(args, "code", None) and not with_passkey:
        return _err(f"`portunus approval {args.action}` needs a terminal")
    try:
        if args.action == "enroll" and approval_mod.factor_enrolled() and not args.replace:
            return _err("an approval factor is already enrolled (use --replace)")
        factor = _check_factor(args, "current authenticator code: ")
        # Set when nothing proved the owner yet because no passkey existed:
        # one may appear while the prompts wait, so enrolling checks again.
        recheck = False
        if args.action == "enroll" and not factor:
            refused, recheck = _approval_enroll_passkey(args, broker.audit)
            if refused is not None:
                return refused
        if args.action == "remove":
            if not factor:
                return _err("no approval factor is enrolled")
            approval_mod.remove_factor()
    except approval_mod.FactorError as exc:
        broker.audit.append(f"approval-{args.action}", "-", f"refused:{exc.reason}")
        return _err(f"refused: {exc}")
    if args.action == "remove":
        broker.audit.append("approval-remove", "-", "removed:totp")
        print("approval factor removed")
        return 0
    return _approval_enroll(broker.audit, recheck_passkey=recheck)


ENROLL_INTRO = """\
An authenticator is optional. It adds a 6-digit code to every approval, so a
program running as you cannot approve on its own, and it lets you approve from
T3 Code, a dialog or `portunus approve`.

You don't need it to add your first passkey. If this computer has Touch ID,
Windows Hello, a password manager or a security key, a passkey may be all you
need (it approves in Human Review): type skip and run
  portunus passkey enroll-code --person <you>
"""

ENROLL_HOW = ("Scan the QR code with an authenticator app, or add the key by hand to a "
              "desktop authenticator or password manager (1Password, Bitwarden, KeePassXC, "
              "Authy), then type the 6-digit code it shows.")

_ALT_ON, _ALT_OFF = "\x1b[?1049h\x1b[H\x1b[2J", "\x1b[?1049l"


def _private_screen() -> bool:
    """The setup key is only ever drawn on a terminal screen, never into a
    pipe, a file or a log that would keep it."""
    return sys.stdout.isatty()


def _approval_enroll_passkey(args, audit) -> tuple:
    """With no authenticator but a passkey already set up, setting one up
    needs that passkey (GH #362): otherwise a program with a terminal could
    enroll its own authenticator and use it to add passkeys.

    Returns (refusal exit code or None, whether no passkey existed yet)."""
    from . import passkey as pk

    if not pk.any_passkey():
        return None, True
    if not getattr(args, "passkey", False):
        audit.append("approval-enroll", "-", "refused:needs_passkey")
        return _err("refused: a passkey is already set up, so setting up an authenticator "
                    "needs it. Get the hash with `portunus passkey setup-hash --step "
                    "approval-enroll`, sign it with your passkey on the review page, and pass "
                    "the proof on stdin: `portunus approval enroll --passkey < proof.json`."), False
    try:
        request = pk.parse_object(sys.stdin.read(pk.MAX_INPUT + 1))
        signer = pk.check_owner_passkey(audit, request, "approval-enroll", "")
    except (ValueError, pk.PasskeyError) as exc:
        audit.append("approval-enroll", "-", "refused:needs_passkey")
        return _err(f"refused: {exc if isinstance(exc, pk.PasskeyError) else 'a passkey proof (votum.verify/1) must come on stdin'}"), False
    audit.append("approval-enroll", "-",
                 f"passkey:{hashlib.sha256(signer.encode('utf-8')).hexdigest()[:12]}")
    return None, False


class _PasskeyAppeared(Exception):
    """A passkey was registered while `approval enroll` waited at its prompts."""


def _enroll_factor(secret: str, code: str, account: str, recheck_passkey: bool) -> None:
    """Save the factor. When no passkey existed at the start, check again
    under the passkey lock, so a passkey registered meanwhile (which takes the
    same lock) can't be followed by an authenticator nobody proved."""
    from . import approval as approval_mod
    from . import passkey as pk

    if not recheck_passkey:
        approval_mod.enroll(secret, code, account=account)
        return
    with pk._locked():
        if pk.any_passkey():
            raise _PasskeyAppeared()
        approval_mod.enroll(secret, code, account=account)


def _show_setup_key(uri: str, secret: str) -> None:
    from . import qr

    reason = qr.can_draw(uri, sys.stdout)
    if not reason:
        print(qr.terminal(uri))
    print(f"setup key: {' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))}")
    print(ENROLL_HOW)
    if reason:
        print(f"(No QR code here: {reason}. Type page to see it in your browser on this "
              "computer.)")


def _serve_setup_page(uri: str, secret: str) -> None:
    from .setup_page import PAGE_SECONDS, SetupPage

    page = SetupPage(uri, secret, on_event=lambda msg: print(msg))
    print(f"Open this on this computer, in a private window if you like (it works once, "
          f"for {PAGE_SECONDS // 60} minutes):\n  {page.url}\nPress Ctrl-C to close it.")
    try:
        outcome = page.run()
    except KeyboardInterrupt:
        page.close()
        print("\npage closed")
        return
    if outcome == "expired":
        print("the page timed out without being opened; type page for a new one")


def _approval_enroll(audit, recheck_passkey: bool = False) -> int:
    from . import approval as approval_mod
    from . import passkey as pk

    print(ENROLL_INTRO)
    try:
        go = getpass.getpass("Press Enter to set it up now, or type skip: ").strip().lower()
    except (KeyboardInterrupt, EOFError):
        go = "skip"
    if go == "skip":
        audit.append("approval-enroll", "-", "skipped")
        print("\nskipped; nothing was switched on")
        return 0
    if not _private_screen():
        audit.append("approval-enroll", "-", "refused:not_a_screen")
        return _err("the setup key is shown only on a terminal screen; run this in a terminal "
                    "without sending its output to a file or another program")
    secret = approval_mod.new_secret()
    account = f"{os.environ.get('USER', 'user')}@{socket.gethostname()}"
    if request_view.test_vault():
        account += " (test vault)"  # so its entry cannot be mistaken for the real one
    uri = approval_mod.provisioning_uri(secret, account)
    result, problem = "", ""
    # The key is drawn on the terminal's other screen: when this ends, the
    # screen goes back to what was there, and the key is not in the scrollback.
    try:
        sys.stdout.write(_ALT_ON)
        sys.stdout.flush()
        _show_setup_key(uri, secret)
        tries = 0
        while not result:
            answer = getpass.getpass("type the 6-digit code it shows (or page, or skip): ")
            answer = answer.strip()
            if answer.lower() == "skip":
                result = "skipped"
            elif answer.lower() == "page":
                _serve_setup_page(uri, secret)
            else:
                try:
                    _enroll_factor(secret, answer, account, recheck_passkey)
                    result = "enrolled"
                except _PasskeyAppeared:
                    result = "refused:needs_passkey"
                    problem = ("a passkey was set up while this waited, so setting up an "
                               "authenticator now needs it: run `portunus approval enroll "
                               "--passkey` with a proof")
                except pk.PasskeyError as exc:
                    result, problem = "failed", str(exc)
                except approval_mod.FactorError as exc:
                    tries += 1
                    if exc.reason != "bad-code" or tries >= 3:
                        result, problem = "failed", str(exc)
                    else:
                        print(f"{exc}")
    except (KeyboardInterrupt, EOFError):
        result = "stopped"
    finally:
        sys.stdout.write(_ALT_OFF)
        sys.stdout.flush()
    if result == "enrolled":
        audit.append("approval-enroll", "-", "enrolled:totp")
        print("approval factor enrolled. Approvals from T3 Code, a dialog or "
              "`portunus approve` now need a code from that app.")
        return 0
    audit.append("approval-enroll", "-", result)
    if result in ("failed", "refused:needs_passkey"):
        return _err(f"{problem}; nothing was switched on")
    print(f"{result}; nothing was switched on. The key you saw is not kept: run "
          "`portunus approval enroll` again for a new one (and delete any entry you added).")
    return 0 if result == "skipped" else 1


def _add_context_args(parser) -> None:
    """What the owner needs to judge a request (GH #345)."""
    parser.add_argument("--if-refused", default="",
                        help="what happens when the owner says no, e.g. 'the release waits "
                             "until tomorrow' (shown to the owner)")
    parser.add_argument("--link", action="append", metavar="URL",
                        help="where this comes from: a ticket or pull request. https, or http for "
                             "a local address. Repeatable")


def cmd_request_approval(args) -> int:
    from . import approval as approval_mod

    registry, _, broker, _ = _build()
    out = approval_mod.run_request(
        registry, broker, args.name, purpose=args.purpose or "", amount=args.amount or "",
        merchant=args.merchant or "", surface=args.surface, request_id=args.request or "",
        code_file=args.code_file or "", cli=True, if_refused=args.if_refused or "",
        links=args.link or [], action=args.action, command=args.exec_argv or (),
    )
    print(json.dumps(out, indent=2))
    if out.get("error"):
        return 1
    return 0 if out.get("approved") or out.get("pending") else 1


def cmd_consent(args) -> int:
    """Exact-command secret consent (PANT-1792): a grant bound to caller,
    executable identity, exact argv, directory, runtime and secret refs.
    request/exec are the agent's side; approve/deny are the human's (an
    agent marker is refused, same as `approve`). Every output is value-free:
    previews and records keep {{secret:NAME}} placeholders intact."""
    from . import approval as approval_mod
    from . import command_consent as cc

    action = args.consent_action
    registry, audit, broker, resolver = _build()

    if action == "request":
        try:
            binding = cc.build_binding(args.exec_argv)
            for name in binding.refs:
                if registry.get(name) is None:
                    return _err(f"unknown reference: {name}")
            ttl = cc.parse_duration(args.ttl) if args.ttl else None
            grant = cc.create_request(binding, scope=args.scope,
                                      task=args.task or cc.current_task(),
                                      purpose=args.purpose or "", ttl_seconds=ttl)
        except cc.ConsentError as exc:
            return _err(str(exc))
        audit.append("consent_request", cc.secret_label(binding.refs, registry),
                     f"requested:{grant.id} scope:{grant.scope} caller:{binding.caller}")
        p = cc.preview(binding, grant.scope, grant.task, grant.purpose,
                       grant.expires_at, status="pending")
        if args.json:
            print(json.dumps({"pending": True, "grant_id": grant.id, "preview": p,
                              "ask_human_to_run": f"portunus consent approve {grant.id}",
                              "expires_in_seconds": cc.REQUEST_TTL}, indent=2))
        else:
            print(cc.format_preview(p))
            print(f"\npending grant {grant.id} -- a human approves with:")
            print(f"  portunus consent approve {grant.id}")
        return 0

    if action in ("approve", "deny"):
        refused = _refuse_agent_approval(broker, "", f"consent-{action}",
                                         ask="portunus consent request --exec ...")
        if refused is not None:
            return refused
        factor = ""
        scope, ttl = "", None
        if action == "approve":
            try:
                label, ttl = approval_mod.parse_choice(args.for_choice or "")
            except approval_mod.RequestError as exc:
                return _err(str(exc))
            try:
                pending = cc.load_grant(args.grant_id)
            except cc.ConsentError:
                pending = None      # decide() says so, after the factor is checked
            if args.for_choice:
                scope = "once" if ttl is None else (
                    "task" if label == "session" and pending and pending.task
                    else "persistent")
            if pending is not None:
                print(cc.format_preview(cc.preview(pending.binding, scope or pending.scope,
                                                   pending.task, pending.purpose,
                                                   pending.expires_at, status=pending.status)),
                      file=sys.stderr)
            try:
                factor = _check_factor(args)
            except approval_mod.FactorError as exc:
                audit.append("consent_approve", "-", f"refused:{exc.reason} channel:cli")
                return _err(f"refused: {exc}")
        approver = os.environ.get("USER") or "unknown"
        try:
            grant = cc.decide(args.grant_id, "active" if action == "approve" else "denied",
                              approver=approver, channel="cli", factor=factor,
                              scope=scope, ttl_seconds=ttl)
        except cc.ConsentError as exc:
            return _err(str(exc))
        audit.append(f"consent_{action}", cc.secret_label(grant.binding.refs, registry),
                     f"{action}:{grant.id} approver:{approver} scope:{grant.scope}"
                     + (f" factor:{factor}" if factor else ""))
        if action == "deny":
            print(f"denied grant {grant.id}")
            return 0
        window = (f"until {datetime.fromtimestamp(grant.expires_at, timezone.utc):%Y-%m-%d %H:%M} UTC"
                  if grant.expires_at else "no wall-clock expiry")
        print(f"approved grant {grant.id}: {grant.scope} scope, {window}")
        print(cc.format_preview(cc.preview(grant.binding, grant.scope, grant.task,
                                           grant.purpose, grant.expires_at)))
        return 0

    if action == "exec":
        try:
            cc.consent_exec(resolver, broker, args.exec_argv)  # execs; does not return
            return 0
        except cc.ConsentRequired as exc:
            print(f"portunus: {exc}", file=sys.stderr)
            if exc.preview:
                print(cc.format_preview(exc.preview), file=sys.stderr)
            print("request consent with: portunus consent request --exec ...",
                  file=sys.stderr)
            return 1
        except cc.ConsentError as exc:
            return _err(str(exc))
        except UnknownReference as exc:
            return _err(f"unknown reference {{{{secret:{exc.args[0]}}}}}")
        except (NotInjectable, ApprovalRequired, NotAuthorized, BackendError) as exc:
            return _err(str(exc))

    if action == "list":
        grants = cc.list_grants(status=args.status or "")
        if args.json:
            print(json.dumps([g.to_dict() for g in grants], indent=2))
            return 0
        if not grants:
            print("no consent grants")
            return 0
        for g in grants:
            box = g.status
            if g.expires_at and g.status in ("pending", "active"):
                left = max(0, int(g.expires_at - time.time()))
                box += f" ({left // 60}m left)"
            print(f"{g.id}  {g.scope:<10} {box:<22} {g.binding.caller}  "
                  f"{os.path.basename(g.binding.exe_path)}  "
                  f"{','.join(g.binding.refs)}  uses:{g.uses}")
        return 0

    if action == "show":
        try:
            grant = cc.load_grant(args.grant_id)
        except cc.ConsentError as exc:
            return _err(str(exc))
        p = cc.preview(grant.binding, grant.scope, grant.task, grant.purpose,
                       grant.expires_at, status=grant.status)
        p.update(grant_id=grant.id, approver=grant.approver, channel=grant.channel,
                 uses=grant.uses, created_at=grant.created_at, decided_at=grant.decided_at)
        if args.json:
            print(json.dumps(p, indent=2))
        else:
            print(cc.format_preview(p))
            print(f"grant:      {grant.id} ({grant.status})")
            if grant.approver:
                print(f"approver:   {grant.approver} via {grant.channel}")
            print(f"uses:       {grant.uses}")
        return 0

    if action == "revoke":
        try:
            grant = cc.revoke(args.grant_id)
        except cc.ConsentError as exc:
            return _err(str(exc))
        audit.append("consent_revoke", cc.secret_label(grant.binding.refs, registry),
                     f"revoked:{grant.id}")
        print(f"revoked grant {grant.id}")
        return 0

    # end-task
    try:
        revoked = cc.end_task(args.task)
    except cc.ConsentError as exc:
        return _err(str(exc))
    for g in revoked:
        audit.append("consent_end_task", cc.secret_label(g.binding.refs, registry),
                     f"revoked:{g.id} task:{args.task}")
    print(f"task {args.task}: revoked {len(revoked)} grant(s)")
    return 0


def cmd_grant(args) -> int:
    _, _, broker, _ = _build()
    try:
        ref = broker.grant(args.name, args.member)
    except KeyError:
        return _err(f"unknown reference: {args.name}")
    print(
        f"recorded grant {args.member} -> {ref.sm_name} in the audit log only "
        f"-- no IAM change was made"
    )
    return 0


def cmd_state(args) -> int:
    registry, *_ = _build()
    try:
        registry.set_state(args.name, args.state)
    except KeyError:
        return _err(f"unknown reference: {args.name}")
    print(f"{args.name}: state={args.state}")
    return 0


def cmd_requests(args) -> int:
    """List every `state=requested` reference with its ask count and age --
    the refs agents have asked a human to add but nobody has fulfilled yet.
    Metadata only, never a value."""
    registry, audit, _broker, _resolver = _build()
    if args.access:
        return cmd_access_list(args)
    states = request_states([r for r in registry if r.state == "requested"],
                            audit.entries())
    if args.json:
        print(json.dumps(states))
        return 0
    open_access = access_mod.list_requests(include_closed=False)
    if open_access:
        print("access requests (PANT-2977; all of them: portunus requests list --access):")
        _print_access_requests(open_access, registry)
    from . import approval as approval_mod

    asked = approval_mod.pending_requests()
    if asked:
        print("waiting for a one-use approval:")
        others = request_log.known()
        for req in asked:
            _print_waiting(req, registry, others)
    if not states:
        print("no requested references")
        return 0
    for s in states:
        age = ""
        if s["first_ts"] is not None:
            age = f", {format_age(s['first_ts'])} old"
        who = f", last by {clean(s['last_actor'], 60)}" if s["last_actor"] else ""
        print(f"  {{{{secret:{s['name']}}}}}  ->  {s['sm_name']}  "
              f"(asked {s['ask_count']}x{age}{who})")
        print(f"    fill:  {request_view.command('requests', 'fill', s['name'])}")
    return 0


def _find_request(request_id: str):
    try:
        return request_log.load(request_id)
    except request_log.UnknownRequest:
        return None


def cmd_requests_show(args) -> int:
    """One request, either kind, by the id every prompt shows. Read-only."""
    registry, audit, _broker, _ = _build()
    req = _find_request(args.request_id)
    if req is None:
        return _err("no request with that id in this vault")
    out = request_log.details(req, registry, audit)
    if args.json:
        print(json.dumps(out, indent=2))
        return 0
    print(out["view"]["text"].rsplit("\n\n", 1)[0])
    state = req.status + (f" by {clean(out['approver'], 60)}" if out["approver"] and not out["waiting"] else "")
    print(f"\nStatus: {state}")
    if out["waiting"]:
        print(f"Approve: {out['approve_command']}\nRefuse:  {out['refuse_command']}")
    if out["earlier"]:
        print(f"\nEarlier requests under this name ({out['earlier_count']}):")
        for r in out["earlier"]:
            print(f"  {r['id']:<12}  {r['status']:<9} {r['name']}  \"{r['reason']}\"")
    if out["audit"]:
        print("\nAudit entries:")
        for e in out["audit"]:
            print(f"  #{e['seq']} {clean(e['action'], 40)}: {clean(e['result'], 400)}")
    return 0


def cmd_requests_refuse(args) -> int:
    _, _, broker, _ = _build()
    req = _find_request(args.request_id)
    if req is None:
        return _err("no request with that id in this vault")
    refused = _refuse_agent_approval(broker, req.name, "refuse_request",
                                     ask="portunus access request")
    if refused is not None:
        return refused
    try:
        request_log.refuse(broker, req)
    except (request_log.UnknownRequest, access_mod.AccessError) as exc:
        return _err(str(exc))
    print(f"refused request {req.id}. Nothing was shared.")
    return 0


def _access_line(r) -> str:
    until = ""
    if r.status in ("granted", "escalated") and r.expires_at:
        until = f", until {time.strftime('%Y-%m-%d %H:%M', time.localtime(r.expires_at))}"
    why = f" -- {clean(r.reason)}" if r.reason else ""
    return (f"  {r.id}  {r.status:<9} {r.action:<6} {r.name}  by {clean(r.requester, 60)}"
            f"  for {quote_text(r.purpose)}{until}{why}")


def _print_waiting(req, registry, others) -> None:
    text = request_log.view(req, registry, others=others)["text"].rsplit("\n\n", 1)[0]
    print("\n".join(f"  {line}".rstrip() for line in text.splitlines()))
    print(f"    approve:  {request_log.approve_command(req)}")
    print(f"    refuse:   {request_view.command('requests', 'refuse', req.id)}\n")


def _print_access_requests(reqs, registry) -> None:
    """A waiting request in full, the same as its window. Others on one line."""
    if not reqs:
        print("no access requests")
        return
    others = request_log.known()
    for r in reqs:
        if request_log.waiting(r):
            _print_waiting(r, registry, others)
        else:
            print(_access_line(r))


def cmd_access_request(args) -> int:
    """An agent asks for a gated item it has not been granted (PANT-2977).
    Prints the request and its decision; never a value."""
    _, _, broker, _ = _build()
    if args.request_id or args.code_file:
        result = access_mod.complete_card(broker, args.name, args.request_id, args.code_file)
    else:
        result = access_mod.submit(broker, args.name, args.purpose, duration=args.duration,
                                   action=args.action, amount=args.amount,
                                   merchant=args.merchant, if_refused=args.if_refused,
                                   links=args.link or [])
    print(json.dumps(result, indent=2))
    return 1 if "error" in result else 0


def cmd_access_decide(args) -> int:
    """The owner answers an escalated request. Refused inside an agent; needs
    the authenticator code once a factor is enrolled (same as `approve`)."""
    from . import approval as approval_mod

    _, _, broker, _ = _build()
    try:
        req = access_mod.load(args.request_id)
    except access_mod.AccessError as exc:
        return _err(str(exc))
    refused = _refuse_agent_approval(broker, req.name, "access_decide",
                                     ask="portunus access request")
    if refused is not None:
        return refused
    shown = args.shown or _print_request(broker.registry, req)
    try:
        factor = _check_factor(args)
    except approval_mod.FactorError as exc:
        broker.audit.append("access_decision", req.sm_name or req.name,
                            f"refused:{exc.reason} request:{req.id} channel:cli")
        return _err(f"refused: {exc}")
    ttl = None
    if args.ttl:
        try:
            ttl = access_mod.parse_duration(args.ttl)
        except access_mod.AccessError as exc:
            return _err(str(exc))
    try:
        req = access_mod.owner_decide(broker, req.id, args.outcome, ttl=ttl, factor=factor,
                                      shown=shown)
    except access_mod.AccessError as exc:
        return _err(str(exc))
    print(_access_line(req))
    return 0


def cmd_access_rotate(args) -> int:
    """Use a granted rotate request: password-manager write-back, then the
    provider change. Never prints the new value."""
    _, _, broker, _ = _build()
    result = access_mod.rotate(broker, args.request_id)
    print(json.dumps(result, indent=2))
    return 1 if "error" in result else 0


def cmd_access_list(args) -> int:
    reqs = access_mod.list_requests(include_closed=not args.open)
    registry = Registry()
    if args.json:
        others = request_log.known()
        print(json.dumps([{**r.to_dict(), "view": request_log.view(r, registry, others=others)}
                          for r in reqs]))
        return 0
    _print_access_requests(reqs, registry)
    return 0


def _passkey_human(args, audit, action: str) -> str:
    """Who may add or remove a passkey (GH #362). Never an agent. With
    --passkey, an existing passkey signed for exactly this step ("passkey").
    Otherwise the authenticator code once one is enrolled ("totp"). A bare
    terminal ("terminal") only while no passkey exists at all: anything that
    runs as you with a terminal of its own passes that, so once there is one
    passkey it takes that passkey, or the authenticator, to add another."""
    from . import approval as approval_mod
    from . import passkey as pk

    def refuse(reason: str, message: str, detail: str = ""):
        pk.record_refusal(audit, action, args.person, reason + detail)
        raise pk.PasskeyError(reason, message)

    marker = approval_mod.agent_marker()
    if marker:
        refuse("refused_agent", f"this looks like it is running inside an agent ({marker} is "
               "set). Only a person can do this, at their own terminal.", f" marker:{marker}")
    step = "enroll-code" if action == "passkey_enroll_code" else "remove"
    if getattr(args, "passkey", False):
        try:
            request = pk.parse_object(sys.stdin.read(pk.MAX_INPUT + 1))
        except (ValueError, pk.PasskeyError):
            refuse("needs_passkey", "a passkey proof (votum.verify/1) must come on stdin")
        try:
            args.passkey_signer = pk.check_owner_passkey(
                audit, request, step, args.person,
                credential_id=getattr(args, "credential_id", "") or "")
        except pk.PasskeyError as exc:
            refuse(exc.reason, str(exc))
        return "passkey"
    try:
        if _check_factor(args):
            return "totp"
    except approval_mod.FactorError as exc:
        refuse("bad_authenticator_code" if exc.reason == "bad-code"
               else exc.reason.replace("-", "_"), str(exc))
    if not sys.stdin.isatty():
        refuse("needs_terminal", "a person must run this at their own terminal")
    if pk.any_passkey():
        refuse("needs_passkey", pk.NEEDS_PASSKEY)
    if action == "passkey_enroll_code":
        print("note: this is your first passkey, so this terminal is all it takes. Once it is "
              "registered, adding or removing a passkey needs that passkey (or an "
              "authenticator code, if you set one up with `portunus approval enroll`).",
              file=sys.stderr)
    return "terminal"


def cmd_passkey(args) -> int:
    """Passkeys: prove a person approved an exact payload. Always one JSON
    object on stdout; exit 0 only when the step was accepted."""
    from . import passkey as pk

    action = args.passkey_action
    try:
        return _run_passkey(args, action, pk, AuditChain())
    except pk.PasskeyError as exc:
        reason, message = exc.reason, str(exc)
    except OSError:     # the state home or the audit log cannot be used
        reason, message = "home_unusable", "the Portunus home cannot be read or written"
    except Exception:   # callers parse stdout, so never a traceback instead of JSON
        reason, message = "internal_error", "unexpected error; nothing was accepted"
    if action == "verify":
        print(json.dumps({"verified": False, "reason": reason, "message": message}))
    else:
        print(json.dumps({"error": reason, "message": message}))
    return 1


def _run_passkey(args, action: str, pk, audit) -> int:
    if action == "verify":
        try:
            text = sys.stdin.read(pk.MAX_INPUT + 1)
        except ValueError:      # not UTF-8
            text = ""
        out = pk.verify(audit, text)
        print(json.dumps(out))
        return 0 if out["verified"] is True else 1
    if action == "setup-hash":
        if (args.step == "approval-enroll") == bool(args.person):
            raise pk.PasskeyError("bad_parameters", "--person is for enroll-code and remove, "
                                                    "not approval-enroll")
        if bool(args.credential_id) != (args.step == "remove"):
            raise pk.PasskeyError("bad_parameters", "--credential-id goes with remove, and "
                                                    "only with remove")
        print(json.dumps({"step": args.step, "person": args.person,
                          "payloadHash": pk.owner_step_hash(args.step, args.person,
                                                            args.credential_id)}, indent=2))
        return 0
    if action == "enroll-code":
        by = _passkey_human(args, audit, "passkey_enroll_code")
        out = pk.mint_code(audit, args.person, by=by,
                           signer=getattr(args, "passkey_signer", "") if by == "passkey" else "")
    elif action == "remove":
        _passkey_human(args, audit, "passkey_remove")
        out = pk.remove(audit, args.person, args.credential_id)
    elif action in ("register-begin", "register-finish"):
        try:
            body = pk.parse_object(sys.stdin.read(pk.MAX_INPUT + 1))
        except (ValueError, pk.PasskeyError):
            pk.record_refusal(audit, "passkey_" + action.replace("-", "_"), None,
                              "malformed_request")
            raise pk.PasskeyError("malformed_request", "stdin must be one JSON object") from None
        out = (pk.register_begin if action == "register-begin" else pk.register_finish)(audit, body)
    elif action == "challenge":
        out = pk.create_challenge(audit, args.payload_hash, args.person)
    else:
        out = pk.list_passkeys(audit, args.person)
    print(json.dumps(out, indent=2))
    return 0


def cmd_review(args) -> int:
    """Human Review approvals with a passkey (PANT-4150). Always one JSON
    object on stdout; exit 0 only when the step was accepted. See
    docs/human-review-approvals.md."""
    from . import human_review as hr

    action = args.review_action
    audit = AuditChain()
    try:
        return _run_review(args, action, hr, audit)
    except hr.ReviewError as exc:
        reason, message = exc.reason, str(exc)
    except OSError:
        reason, message = "home_unusable", "the Portunus home cannot be read or written"
    except Exception:
        reason, message = "internal_error", "unexpected error; nothing was accepted"
    if action == "config" and reason not in ("bad_config",):
        try:
            audit.append("review_config", "human-review", f"refused:{reason}")
        except Exception:
            pass
    print(json.dumps({"accepted": False, "reason": reason, "message": message}
                     if action == "decide" else {"error": reason, "message": message}))
    return 1


def _review_human(args, audit, hr, new: dict) -> str:
    """Who may change the Human Review settings: a person at their own
    terminal (no agent markers, the authenticator code once one is enrolled),
    or, with --passkey, a passkey of an approver already named, signed for
    exactly the new settings. Never Human Review itself, never an agent."""
    from . import approval as approval_mod
    from . import passkey as pk

    if args.passkey:
        try:
            request = pk.parse_object(sys.stdin.read(pk.MAX_INPUT + 1))
        except (ValueError, pk.PasskeyError):
            raise hr.ReviewError("needs_person", "a passkey proof (votum.verify/1) must come "
                                                 "on stdin") from None
        return "passkey:" + word(hr.check_setup_passkey(audit, request, new))
    marker = approval_mod.agent_marker()
    if marker:
        raise hr.ReviewError("refused_agent", f"this looks like it is running inside an agent "
                             f"({marker} is set). Only a person can change this, at their own "
                             "terminal or with a passkey.")
    try:
        if _check_factor(args):
            return "terminal+totp"
    except approval_mod.FactorError as exc:
        raise hr.ReviewError("bad_authenticator_code" if exc.reason == "bad-code"
                             else exc.reason.replace("-", "_"), str(exc)) from None
    if not sys.stdin.isatty():
        raise hr.ReviewError("needs_terminal", "a person must run this at their own terminal, "
                                               "or pass --passkey with a passkey proof on stdin")
    return "terminal"


def _run_review(args, action: str, hr, audit) -> int:
    if action == "list":
        print(json.dumps(hr.listing(), indent=2))
        return 0
    if action == "show":
        config = hr.load_config()
        print(json.dumps({**config, "settingsHash": hr.setup_hash(config)}, indent=2))
        return 0
    if action == "get":
        _, _, broker, _ = _build()
        print(json.dumps(hr.get(broker, args.request_hash), indent=2))
        return 0
    if action == "decide":
        _, _, broker, _ = _build()
        try:
            text = sys.stdin.read(64 * 1024 + 1)
        except ValueError:      # not UTF-8
            text = ""
        out = hr.decide(broker, text)
        print(json.dumps(out, indent=2))
        return 0 if out.get("accepted") is True else 1
    current = hr.load_config()
    new = hr.config_change(
        current, enable=True if args.enable else False if args.disable else None,
        url=args.url, add_approvers=args.approver or [],
        remove_approvers=args.remove_approver or [], answer_minutes=args.answer_minutes,
        terminal_only=args.terminal_only or [], not_terminal_only=args.not_terminal_only or [],
        allow_powerful=args.allow_powerful or [],
        disallow_powerful=args.disallow_powerful or [])
    if args.hash:
        print(json.dumps({"payloadHash": hr.setup_hash(new), "settings": new}, indent=2))
        return 0
    if new == current:
        print(json.dumps({**current, "changed": False}, indent=2))
        return 0
    by = _review_human(args, audit, hr, new)
    hr.save_config(audit, new, by)
    print(json.dumps({**new, "changed": True, "by": by}, indent=2))
    return 0


def _proof_human(args, audit, action: str) -> str:
    """Who may set a proof method up or remove it: the owner at their own
    terminal (the same rule as `passkey enroll-code`), or, with --passkey, a
    passkey of a configured owner signed for exactly this step. Never a
    channel. Returns how the owner was proven."""
    from . import approval as approval_mod
    from . import proof as pr

    def refuse(reason: str, message: str, detail: str = ""):
        pr.record_refusal(audit, action, getattr(args, "person", None), reason + detail)
        raise pr.ProofError(reason, message)

    if getattr(args, "passkey", False):
        try:
            request = pr.parse_object(sys.stdin.read(pr.MAX_INPUT + 1))
        except (ValueError, pr.ProofError):
            refuse("needs_owner", "a passkey proof (votum.verify/1) must come on stdin")
        try:
            owner = pr.check_setup_passkey(audit, request, action.split("_", 1)[1], args.person,
                                           args.method, getattr(args, "_key_id", ""))
        except pr.ProofError as exc:
            refuse(exc.reason, str(exc))
        return f"passkey:{hashlib.sha256(owner.encode('utf-8')).hexdigest()[:12]}"
    marker = approval_mod.agent_marker()
    if marker:
        refuse("refused_agent", f"this looks like it is running inside an agent ({marker} is "
               "set). Only the owner can do this, at their own terminal or with a passkey.",
               f" marker:{marker}")
    try:
        if _check_factor(args):
            return "terminal+totp"
    except approval_mod.FactorError as exc:
        refuse("bad_authenticator_code" if exc.reason == "bad-code"
               else exc.reason.replace("-", "_"), str(exc))
    if not sys.stdin.isatty():
        refuse("needs_terminal", "the owner must run this at their own terminal, or pass "
               "--passkey with a passkey proof on stdin")
    return "terminal"


def cmd_proof(args) -> int:
    """Approval proofs for channels. Always one JSON object on stdout; exit 0
    only when the step was accepted."""
    from . import proof as pr

    action = args.proof_action
    try:
        return _run_proof(args, action, pr, AuditChain())
    except pr.ProofError as exc:
        reason, message = exc.reason, str(exc)
    except OSError:
        reason, message = "home_unusable", "the Portunus home cannot be read or written"
    except Exception:
        reason, message = "internal_error", "unexpected error; nothing was accepted"
    if action == "verify":
        print(json.dumps({"verified": False, "reason": reason, "message": message}))
    else:
        print(json.dumps({"error": reason, "message": message}))
    return 1


def _proof_stdin(pr) -> str:
    try:
        return sys.stdin.read(pr.MAX_INPUT + 1)
    except ValueError:      # not UTF-8
        return ""


def _run_proof(args, action: str, pr, audit) -> int:
    if action == "verify":
        out = pr.verify(audit, _proof_stdin(pr))
        print(json.dumps(out))
        return 0 if out["verified"] is True else 1
    if action == "issue":
        out = pr.issue(audit, _proof_stdin(pr))
    elif action == "methods":
        out = pr.strength(args.method) if args.method else pr.methods(args.person)
    elif action == "setup-hash":
        key_id = pr.key_id_of(_read_public_key(args, pr)) if args.public_key else ""
        out = {"payloadHash": pr.setup_hash(args.action, args.person, args.method, key_id),
               "person": args.person, "action": args.action, "method": args.method}
        if key_id:
            out["keyId"] = key_id
    elif action == "config":
        _proof_human_terminal_only(args, audit, pr)
        notify_command = None
        if args.notify_command is not None:
            try:
                notify_command = shlex.split(args.notify_command)
            except ValueError:
                raise pr.ProofError("bad_parameters", "the alert command cannot be split into "
                                                      "words") from None
        out = pr.configure(audit, args.enable or [], args.disable or [], args.together,
                           args.owner or [], args.drop_owner or [],
                           pass_with_code=args.pass_with_code, notify_command=notify_command,
                           before_review=args.before_review)
    elif action == "ask":
        out = pr.ask(audit, args.person)
    elif action == "off":
        out = pr.off(audit, args.method, args.reason)
    elif action == "remove":
        pr._need_person(args.person)
        by = _proof_human(args, audit, "proof_remove")
        out = pr.remove(audit, args.person, args.method, by=by)
    else:
        out = _proof_enroll(args, audit, pr)
    print(json.dumps(out, indent=2))
    return 0


def _proof_human_terminal_only(args, audit, pr) -> None:
    args.passkey = False
    args.person = None
    _proof_human(args, audit, "proof_config")


def _read_public_key(args, pr) -> str:
    try:
        text = Path(args.public_key).read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        raise pr.ProofError("bad_key", "the public key file cannot be read") from None
    if len(text) > 64 * 1024:
        raise pr.ProofError("bad_key", "that is not a PEM public key")
    return text


_MASTER_PASS_PROMPTS = {
    "image": "an image you can picture, described in at least three words",
    "number": "a number of at least four digits, not a year or a simple pattern",
    "phrase": "a phrase of at least three words that is not a well-known saying",
}


def _ask_master_pass(pr) -> dict:
    """The three parts, each typed twice into a hidden prompt. No example is
    shown: an example is what people copy. The parts never reach a log."""
    print("Master pass: three parts you will say on a call. They need not be related; one idea "
          "for all three is easier to remember. Capitals, punctuation and 'seven nine' versus "
          "'79' do not matter; a different word does.", file=sys.stderr)
    parts = {}
    for name, rule in _MASTER_PASS_PROMPTS.items():
        first = getpass.getpass(f"{name} ({rule}): ")
        again = getpass.getpass(f"{name} again: ")
        if pr.mp.normalize(first, name == "number") != pr.mp.normalize(again, name == "number"):
            raise pr.ProofError("pass_mismatch", f"the two {name} parts differ; nothing was saved")
        parts[name] = first
    return parts


def _proof_enroll(args, audit, pr):
    pr._need_person(args.person)
    if args.method == "key-pair":
        if not args.public_key:
            raise pr.ProofError("bad_key", "key-pair needs --public-key FILE (PEM)")
        pem = _read_public_key(args, pr)
        args._key_id = pr.key_id_of(pem)
        by = _proof_human(args, audit, "proof_enroll")
        return pr.enroll_key_pair(audit, args.person, pem, by=by)
    if args.passkey:
        # A seed, or a master pass, has to be typed at the terminal; a passkey
        # from afar cannot carry it without a channel seeing it.
        # A seed has to be typed or shown at the terminal; a passkey from afar
        # cannot carry it without a channel seeing it.
        pr.record_refusal(audit, "proof_enroll", args.person, "needs_terminal")
        raise pr.ProofError("needs_terminal", f"{args.method} is set up at the owner's terminal")
    by = _proof_human(args, audit, "proof_enroll")
    if args.method == "master-pass":
        return pr.enroll_master_pass(audit, args.person, _ask_master_pass(pr), ask=args.ask,
                                     by=by)
    if args.new_seed:
        if not sys.stderr.isatty():
            raise pr.ProofError("needs_terminal", "--new-seed shows the seed on the terminal, "
                                                  "and stderr is not one")
        seed = pr.new_seed()
        code = _show_seed_and_ask(pr.provisioning_uri(seed, args.person), seed)
    else:
        seed = getpass.getpass("seed (base32, from the token or app setup): ")
        code = getpass.getpass("a current code from it, to confirm: ")
    return pr.enroll_code_method(audit, args.person, args.method, seed, code,
                                 kind=args.kind, digits=args.digits, period=args.period,
                                 algorithm=args.algorithm, by=by)


def _show_seed_and_ask(uri: str, seed: str) -> str:
    """A new seed for a proof method (GH #362): a QR code and the key in
    groups, on stderr's other screen, so neither stays in the scrollback."""
    from . import qr

    reason = qr.can_draw(uri, sys.stderr)
    sys.stderr.write(_ALT_ON)
    try:
        print("Add this to the authenticator app (it is shown only here, once).",
              file=sys.stderr)
        if not reason:
            print(qr.terminal(uri), file=sys.stderr)
        print(f"setup key: {' '.join(seed[i:i + 4] for i in range(0, len(seed), 4))}",
              file=sys.stderr)
        print(ENROLL_HOW, file=sys.stderr)
        if reason:
            print(f"(No QR code here: {reason}.)", file=sys.stderr)
        sys.stderr.flush()
        return getpass.getpass("a current code from it, to confirm: ")
    finally:
        sys.stderr.write(_ALT_OFF)
        sys.stderr.flush()


def cmd_requests_fill(args) -> int:
    """Fulfill one `state=requested` reference by routing the human through
    `portunus prompt` -- the value never enters the agent's context, lands in
    the vault, and the reference is promoted to `enabled`. """
    registry, audit, broker, resolver = _build()
    ref = registry.get(args.name)
    if ref is None:
        return _err(f"unknown reference: {args.name}")
    if ref.state != "requested":
        return _err(f"{args.name} is {ref.state}, not requested -- nothing to fill")
    req = prompt_mod.PromptRequest(
        name=ref.name, sm_name=ref.sm_name or ref.name, scope=ref.scope,
        kind=ref.kind or "password", org=ref.org, provider=ref.provider,
        project=ref.project, env=ref.env, tags=dict(ref.tags),
        description=ref.description, purpose=ref.purpose, group=ref.group,
        repo=ref.repo, enable=True, gate=args.gate, confirm=False,
        secret_type=ref.secret_type or "",
    )
    result = prompt_mod.run_prompt(
        req, registry, broker, resolver.backend, surface=args.surface,
        open_ui=_open_ui, timeout=args.timeout, cli=True,
    )
    print(json.dumps(result))
    if "error" in result:
        return 1
    if result.get("cancelled"):
        return 2
    return 0


def cmd_status(args) -> int:
    registry, *_ = _build()
    ref = registry.get(args.name)
    if ref is None:
        return _err(f"unknown reference: {args.name}")
    print(f"reference:     {ref.name}")
    print(f"sm_name:       {ref.sm_name}")
    print(f"state:         {ref.state}")
    print(f"approval-gate: {'yes' if ref.approval == 'required' else 'no'}")
    if ref.card:
        print(f"card:          {card_mod.display(ref.card)}")
    if ref.secret_type:
        print(f"secret-type:   {ref.secret_type}")
    return 0


def _window_args(args):
    """(since, until) epoch bounds from --since/--until, or raises ValueError.
    A bare date for --until means the end of that day."""
    since = diagnose_mod.parse_when(args.since) if args.since else None
    until = diagnose_mod.parse_when(args.until, end_of_day=True) if args.until else None
    if since is not None and until is not None and since > until:
        raise ValueError("--since is after --until")
    return since, until


def _untimed_note(untimed: int) -> None:
    if untimed:
        print(f"note: {untimed} older audit entr{'y' if untimed == 1 else 'ies'} predate "
              "timestamps and cannot be placed in a time window", file=sys.stderr)


def cmd_audit(args) -> int:
    if args.n == "reseal":
        audit = AuditChain()
        info = audit.reseal(reason=getattr(args, "reason", ""))
        if args.json:
            print(json.dumps(info, indent=2))
            return 0
        e = info["entry"]
        print(f"archived old log ({info['old_entries']} entries) -> {info['archive']}")
        print(f"resealed audit chain at seq {e['seq']} (anchored to {info['old_tail']})")
        return 0
    if args.n == "keygen":
        return _audit_keygen(args)
    if args.n == "export":
        return _audit_export(args)
    n_limit = None
    if args.n is not None:
        try:
            n_limit = int(args.n)
        except ValueError:
            return _err(f"invalid audit argument {args.n!r}: expected an integer count, "
                        "'reseal', 'keygen' or 'export'")
    try:
        since, until = _window_args(args)
    except ValueError as exc:
        return _err(str(exc))
    audit = AuditChain()
    entries = audit.entries()
    if args.secret:
        entries = [e for e in entries if e.get("secret") == args.secret]
    if args.project:
        names = set()
        for ref in Registry():
            if diagnose_mod.in_project(ref, args.project):
                names.update(n for n in (ref.name, ref.sm_name) if n)
        entries = [e for e in entries if e.get("secret") in names]
    if args.changes:
        entries = [e for e in entries if diagnose_mod.is_change(e)]
    entries, untimed = diagnose_mod.in_window(entries, since, until)
    # A window bounds the query on its own; the default tail of 25 only
    # applies when no window was given or n was passed explicitly.
    if n_limit is not None or (since is None and until is None):
        entries = entries[-(n_limit if n_limit is not None else 25):]
    if args.json:
        print(json.dumps(entries, indent=2))
        return 0
    print(f"{'seq':<4} {'when (UTC)':<17} {'actor':<14} {'action':<10} {'secret':<28} result")
    for e in entries:
        print(f"{str(e.get('seq', '?')):<4} {diagnose_mod.format_ts(e.get('ts')):<17} "
              f"{clean(e.get('actor'), 1000)[:14]:<14} "
              f"{clean(e.get('action')):<10} {clean(e.get('secret'), 1000)[:28]:<28} "
              f"{clean(e.get('result'), 1000)}")
    _untimed_note(untimed)
    return 0


def cmd_diagnose(args) -> int:
    """Reverse rotation diagnosis (GitHub #208): what changed in a time
    window, ranked by proximity to the project that broke. --check re-runs
    liveness on the nearest candidates. Metadata only, never a value."""
    if not args.since:
        return _err("--since is required (e.g. --since 2026-10-10 or --since 14d)")
    try:
        since, until = _window_args(args)
    except ValueError as exc:
        return _err(str(exc))
    registry, audit, _broker, resolver = _build()
    report = diagnose_mod.diagnose(audit.entries(), registry, since, until,
                                   project=args.project, include_all=args.all_actions)

    checks = {}
    if args.check:
        from . import liveness
        tiers = ("project", "related") if args.project else diagnose_mod.TIERS
        results = []
        for cand in report["candidates"]:
            ref = registry.get(cand["reference"]) if cand["reference"] else None
            if ref is None or cand["tier"] not in tiers:
                continue
            result = liveness.check_reference(ref, resolver)
            liveness.audit_liveness(audit, ref, result)
            results.append(result)
            checks[ref.name] = result
            cand["liveness"] = result.to_dict()
        liveness.record_results(results)

    if args.json:
        print(json.dumps(report, indent=2))
        return 2 if any(r.status == "dead" for r in checks.values()) else 0

    window = (f"{diagnose_mod.format_ts(since)} .. "
              f"{diagnose_mod.format_ts(until) if until is not None else 'now'}")
    scope = f" near project {args.project!r}" if args.project else ""
    kind = "audit events" if args.all_actions else "changes"
    if not report["candidates"]:
        print(f"no {kind} recorded in {window}{scope}")
        _untimed_note(report["untimed_entries"])
        return 0
    print(f"{kind} in {window}{scope}, most likely first:")
    tier = None
    for cand in report["candidates"]:
        if args.project and cand["tier"] != tier:
            tier = cand["tier"]
            print({"project": f"\n  in {args.project}:",
                   "related": "\n  related (linked or same group):",
                   "elsewhere": "\n  elsewhere:"}[tier])
        label = clean(cand["reference"]
                      or f"{cand['audit_name']} (no matching reference)", 200)
        noun = "event(s)" if args.all_actions else "change(s)"
        print(f"    {label}  provider={cand['provider'] or '-'}  {len(cand['events'])} {noun}")
        for ev in cand["events"]:
            print(f"      #{ev['seq']} {diagnose_mod.format_ts(ev['ts'])}  "
                  f"{clean(ev['action'], 60)}  {clean(ev['result'], 400)}  "
                  f"by {clean(ev['actor'], 60)}")
        result = checks.get(cand["reference"] or "")
        if result is not None:
            print(f"      liveness now: {result.status.upper()}  {result.detail}")
            if result.status == "dead" and cand["injected_as"]:
                targets = ", ".join(f"{k}={v}" for k, v in sorted(cand["injected_as"].items()))
                print(f"      re-inject once fixed -> {targets}")
    _untimed_note(report["untimed_entries"])
    if not args.check:
        print("\nre-verify the nearest candidates now with --check "
              "(or `portunus liveness check <name>`)")
    return 2 if any(r.status == "dead" for r in checks.values()) else 0


def _audit_keygen(args) -> int:
    from . import audit_export

    info = audit_export.keygen(AuditChain(), rotate=args.rotate)
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    verb = "rotated" if info["rotated"] else "created" if info["created"] else "existing"
    print(f"{verb} audit keys in {info['keys_dir']}")
    print(f"  HMAC key id (entry signatures): {info['hmac_kid']}")
    print(f"  Ed25519 key id (export signatures): {info['sign_key_id']}")
    if info["retired_hmac_kids"]:
        print(f"  retired HMAC key ids kept for old entries: {', '.join(info['retired_hmac_kids'])}")
    print("publish the Ed25519 key id out of band so bundle recipients can pin it "
          "(verify-offline.py --key-id)")
    return 0


def _audit_export(args) -> int:
    from . import audit_export

    try:
        info = audit_export.export_bundle(AuditChain(), Path(args.out) if args.out else None)
    except audit_export.ExportRefused as exc:
        return _err(f"audit export refused: {exc}")
    if args.json:
        print(json.dumps(info, indent=2))
        return 0
    print(f"exported audit bundle -> {info['out']}")
    print(f"  entries: {info['entry_count']}  chain_hash: {info['chain_hash'][:16]}...  "
          f"key id: {info['sign_key_id']}")
    print(f"  verify offline: python3 {info['out']}/verify-offline.py {info['out']} "
          f"--key-id {info['sign_key_id']}")
    return 0


def cmd_verify(args) -> int:
    audit = AuditChain()
    result = audit.check(signatures=not args.chain_only)
    if not result["ok"]:
        print(f"audit chain: BROKEN at line {result['line']}: {result['reason']} "
              f"({result['entries']} entries verified before it)")
        return 2
    print(f"audit chain: INTACT ({result['entries']} entries)")
    if result["signatures"] == "checked":
        legacy = (f", {result['unsigned']} unsigned from before signing began"
                  if result["unsigned"] else "")
        print(f"signatures: OK ({result['signed']} signed{legacy})")
    elif result["signatures"] == "no-key":
        print(f"signatures: not checked (no audit key in {audit.keys_dir}; "
              f"{result['signed']} signed entries)")
    else:
        print("signatures: not checked (--chain-only)")
    return 0


def cmd_health(args, *, command="health") -> int:
    """Read-only deep self-check -- see health.py. Exits 0/1/2 for
    ok/degraded/down so a Docker HEALTHCHECK or supervisor can act on it."""
    result = health_mod.run_health()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"portunus {command}: {result['status'].upper()}")
        for check in result["checks"]:
            mark = "ok  " if check["ok"] else "FAIL"
            if check.get("warning"):
                mark = "WARN"
            print(f"  {mark} {check['name']:<14} {check['detail']}")
    return health_mod.exit_code(result)


def _routing_state():
    """(registry, bindings, local vault key names, mismatches) -- metadata only."""
    registry = Registry()
    bindings = load_vault_bindings()
    keys = routing_mod.local_vault_keys(home())
    return registry, bindings, keys, routing_mod.find_mismatches(registry, bindings, keys)


def _probe_remote(backend, kind: str, sm_name: str, project: str) -> str:
    """'present' | 'absent' | 'unknown: <why>' -- a metadata-only recency
    probe (gcp `versions describe`); other kinds can't be probed yet."""
    if kind != "gcp":
        return f"unknown: {kind} cannot be probed"
    try:
        backend.latest_version(sm_name, project=project)
        return "present"
    except (BackendError, AuthError, ValueError) as exc:
        if is_not_found(exc):
            return "absent"
        return f"unknown: {str(exc)[:160]}"


def _push_local_value(local, gcp, ref_sm_name: str, project: str) -> None:
    """Copy a local-only value into GCP, read it back to verify, then drop
    the plain local copy (it would otherwise shadow nothing but still read
    as a routing mismatch). The value never leaves this process's memory."""
    value = local.access(ref_sm_name)
    try:
        gcp.push(ref_sm_name, value, project=project)
        if gcp.access(ref_sm_name, project=project) != value:
            raise BackendError(f"read-back of {ref_sm_name} from gcp did not match; "
                               "local copy kept")
    finally:
        del value
    local.remove(ref_sm_name)


def cmd_doctor(args) -> int:
    """Check vault health, or dry-run a routing repair unless --apply is given."""
    if not args.fix_routing:
        if args.apply or args.push or args.prefer or args.no_probe:
            return _err("routing repair options require --fix-routing")
        return cmd_health(args, command="doctor")
    registry, bindings, _keys, mismatches = _routing_state()
    audit = AuditChain()
    local = LocalEncryptedBackend()
    gcp = GcloudBackend(bindings=bindings, audit=audit)

    plan = []
    for m in mismatches:
        if args.push:
            if m.routes_to != "gcp":
                plan.append((m, "skip", f"--push supports gcp only (routes to {m.routes_to})"))
            else:
                plan.append((m, "push", "copy the local value into GCP, verify, drop local copy"))
            continue
        remote = "unknown: not probed (--no-probe)" if args.no_probe else \
            _probe_remote(gcp, m.routes_to, m.sm_name, m.project)
        if remote == "absent" or args.prefer == "local":
            why = (f"not in {m.routes_to}" if remote == "absent"
                   else f"--prefer local ({m.routes_to}: {remote})")
            plan.append((m, "pin-local", why))
        elif args.prefer == "remote":
            plan.append((m, "pin-remote",
                         f"--prefer remote ({m.routes_to}: {remote}); local copy becomes a fallback"))
        elif remote == "present":
            plan.append((m, "skip", f"value exists in BOTH local and {m.routes_to} -- "
                                    "choose with --prefer local|remote"))
        else:
            plan.append((m, "skip", f"{m.routes_to} {remote} -- choose with --prefer local|remote"))

    results = []
    failed = 0
    for m, action, why in plan:
        outcome = "planned" if action != "skip" else "skipped"
        if args.apply and action != "skip":
            try:
                if action == "pin-local":
                    registry.retag(m.name, backend="local")
                elif action == "pin-remote":
                    registry.retag(m.name, backend=m.routes_to)
                elif action == "push":
                    registry.check_agent_value(registry.require(m.name), "or move its stored value")
                    _push_local_value(local, gcp, m.sm_name, m.project)
                outcome = "applied"
                audit.append("routing-fix", m.sm_name, f"ok:{action}")
            except IdentityLocked as exc:
                _audit_locked(exc)
                outcome, why = "failed", str(exc)
                failed += 1
            except (BackendError, AuthError, KeyError, ValueError) as exc:
                outcome, why = "failed", str(exc)[:200]
                audit.append("routing-fix", m.sm_name, f"error:{action}")
                failed += 1
        if outcome == "skipped" and args.apply:
            failed += 1
        results.append({**m.to_dict(), "action": action, "reason": why, "outcome": outcome})

    if args.json:
        print(json.dumps({"dry_run": not args.apply, "mismatches": results}, indent=2))
    else:
        if not results:
            print("routing ok: every reference resolves from where its value is")
        else:
            head = "would" if not args.apply else "did"
            print(f"{len(results)} reference(s) route to a remote backend but their value "
                  f"is in the local vault ({'dry run' if not args.apply else 'applied'}):")
            for r in results:
                print(f"  {r['outcome']:<8} {r['action']:<10} {r['name']}  "
                      f"(project={r['project'] or '-'}, routes_to={r['routes_to']}) -- {r['reason']}")
            if not args.apply:
                print(f"re-run with --apply to make these changes ({head} change nothing yet)")
    return 1 if failed else 0


def _routing_report() -> dict:
    """For `vault status`: the health routing check, standalone."""
    _registry, _bindings, _keys, mismatches = _routing_state()
    return {"ok": not mismatches, "mismatches": [m.name for m in mismatches],
            "detail": (routing_mod.summarize(mismatches) if mismatches
                       else "every reference resolves from where its value is")}


def cmd_auth_gcp(args) -> int:
    """Mint a GCP WIF access token and report identity/scope/expiry -- never the token.

    When the project's binding (or --service-account) names a service
    account, the federated token is exchanged for that account's token via
    the IAM Credentials API -- the keyless, no-gcloud-login path."""
    audit = AuditChain()
    project = args.project or os.environ.get("PORTUNUS_GCP_PROJECT", "")
    bindings = load_vault_bindings()
    binding = bindings.get(project)
    audience = args.audience
    if not audience and binding:
        audience = binding.wif_audience
    if not audience:
        audience = os.environ.get("PORTUNUS_GCP_WIF_AUDIENCE", "")
    service_account = args.service_account
    if not service_account and binding:
        service_account = binding.impersonate_service_account
    try:
        auth = GCPWorkloadIdentityAuth(
            audience=audience, token_source=EnvOIDCTokenSource(), audit=audit,
            service_account=service_account,
        )
        minted = auth.mint()
    except AuthError as exc:
        return _err(str(exc))
    sa_note = f" service_account={minted.service_account}" if minted.service_account else ""
    print(
        "gcp:wif ok "
        f"identity={minted.identity}{sa_note} scope={minted.scope} expires_at={minted.expires_at}"
    )
    return 0


def cmd_auth_login(args) -> int:
    """Thin wrapper around `gcloud auth login <email>` -- still opens a real
    browser; Portunus doesn't remove that step, this is just the one command
    to remember. Never touches a secret value -- only the account email and
    gcloud's own status output."""
    if shutil.which("gcloud") is None:
        return _err("gcloud CLI not found on PATH")
    try:
        proc = subprocess.run(
            ["gcloud", "auth", "login", args.email], capture_output=True, text=True, timeout=300,
        )
    except subprocess.TimeoutExpired:
        return _err(f"gcloud auth login timed out for {args.email}")
    if proc.returncode != 0:
        return _err(f"gcloud auth login failed for {args.email}: {proc.stderr.strip()[:200]}")
    print(f"authenticated: {args.email}")
    return 0


def _probe_gcloud_account(
    account: str, impersonate_service_account: str = "", credential_file: str = "",
) -> bool:
    """True iff gcloud can mint a token for `account` (or, when set, the
    `credential_file` identity) right now, without a prompt. Being listed in
    `gcloud auth list` is not enough: a Workspace account whose session hit
    its reauth policy is still listed but fails every call. The minted token
    lands in proc.stdout and is dropped here -- only the exit code is used."""
    cmd = ["gcloud", "auth", "print-access-token"]
    kwargs = {}
    if credential_file:
        kwargs["env"] = {
            **os.environ,
            "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE": str(Path(credential_file).expanduser()),
        }
    else:
        cmd.append(f"--account={account}")
    if impersonate_service_account:
        cmd.append(f"--impersonate-service-account={impersonate_service_account}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30, **kwargs)
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def _wif_credential_state() -> str:
    """Local, no-network readiness of the harness OIDC token WIF mints from:
    "ready", "no-oidc-token", "oidc-unreadable" or "oidc-expired". Never
    reads more of the token than EnvOIDCTokenSource itself does."""
    try:
        EnvOIDCTokenSource().get()
    except AuthError as exc:
        msg = str(exc)
        if "expired" in msg or "expiry" in msg:
            return "oidc-expired"
        if "not readable" in msg:
            return "oidc-unreadable"
        return "no-oidc-token"
    return "ready"


def _binding_credential_state(binding, credentialed=None):
    """(mode, state) for one GCP vault binding -- see cmd_auth_status.
    `credentialed` is `gcloud auth list`'s account set; None skips the
    listed-or-not check and relies on the mint probe alone."""
    if binding.wif_audience:
        return "wif", _wif_credential_state()
    if binding.credential_file:
        if not Path(binding.credential_file).expanduser().is_file():
            return "credential-file", "missing"
        if _probe_gcloud_account("", binding.impersonate_service_account, binding.credential_file):
            return "credential-file", "ok"
        return "credential-file", "expired"
    if binding.account:
        if credentialed is not None and binding.account not in credentialed:
            return "account", "missing"
        if _probe_gcloud_account(binding.account, binding.impersonate_service_account):
            return "account", "ok"
        return "account", "expired"
    return "ambient", "unchecked"


def cmd_profile_add(args) -> int:
    registry = Registry()
    try:
        p = add_profile(args.provider, args.name, account=args.account, ref=args.ref, note=args.note, known_ref=lambda r: r in registry)
    except ProfileError as exc:
        return _err(str(exc))
    print(f"added {args.provider} profile {p.name}" + (f" ({p.account})" if p.account else f" (ref {p.ref})"))
    return 0


def cmd_profile_use(args) -> int:
    try:
        p = use_profile(args.provider, args.name)
    except ProfileError as exc:
        return _err(str(exc))
    extra = f": gcloud now uses {p.account}" if args.provider == "gcloud" else ": reconnect the PostHog MCP server (/mcp) to pick it up"
    print(f"{args.provider} profile {p.name} is active{extra}")
    return 0


def cmd_profile_list(args) -> int:
    data = load_profiles()
    providers = [args.provider] if args.provider else list(data)
    if args.json:
        print(json.dumps({pr: {"active": data[pr].active, "profiles": {n: {"account": p.account, "ref": p.ref, "note": p.note} for n, p in data[pr].profiles.items()}} for pr in providers}))
        return 0
    for pr in providers:
        print(f"{pr}:")
        if not data[pr].profiles:
            print("  (none)")
        for n, p in sorted(data[pr].profiles.items()):
            mark = "*" if n == data[pr].active else " "
            print(f"  {mark} {n:<16} {p.account or p.ref}" + (f"  -- {p.note}" if p.note else ""))
    return 0


def cmd_profile_remove(args) -> int:
    try:
        remove_profile(args.provider, args.name)
    except ProfileError as exc:
        return _err(str(exc))
    print(f"removed {args.provider} profile {args.name}")
    return 0


def cmd_mcp_headers(args) -> int:
    """headersHelper boundary sink. The value goes only to stdout when stdout is Claude Code's pipe (see
    profiles.emit_mcp_headers); errors go to stderr and name the profile, never the value."""
    _, _, _, resolver = _build()
    try:
        emit_mcp_headers(args.provider, resolver, sys.stdout)
    except ProfileError as exc:
        return _err(str(exc))
    except UnknownReference as exc:
        return _err(f"the active {args.provider} profile points at a missing reference {exc.args[0]!r}")
    except (NotInjectable, ApprovalRequired, NotAuthorized, BackendError) as exc:
        return _err(str(exc))
    return 0


def cmd_auth_status(args) -> int:
    """Report, per configured GCP binding, whether Portunus can get a
    credential for it right now -- before a write is attempted, not after it
    fails. Modes: `wif` (keyless: harness OIDC token -> STS [-> service
    account]), `account` (a local gcloud identity, optionally impersonating a
    service account; probed with a real token mint so an expired / reauth-
    required session shows as EXPIRED, not authenticated), `ambient`
    (whatever gcloud considers active -- unchecked). `--strict` exits 1 when
    any binding isn't usable. Account emails, service account emails and
    states are not secret values; no token is ever printed."""
    bindings = load_vault_bindings()
    if not bindings:
        if args.json:
            print(json.dumps({}))
        else:
            print("no bindings configured")
        return 0

    have_gcloud = shutil.which("gcloud") is not None
    credentialed = set()
    if have_gcloud and any(
        b.account and not b.wif_audience and not b.credential_file for b in bindings.values()
    ):
        try:
            proc = subprocess.run(
                ["gcloud", "auth", "list", "--format=json"], capture_output=True, text=True, timeout=30,
            )
            if proc.returncode == 0:
                credentialed = {entry.get("account", "") for entry in json.loads(proc.stdout or "[]")}
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            credentialed = set()

    report = {}
    for project, binding in bindings.items():
        mode, state = _binding_credential_state(binding, credentialed)
        unpinned = binding.backend == "gcp" and mode == "ambient"
        entry = {
            "account": binding.account,
            "authenticated": state in ("ok", "ready"),
            "mode": mode,
            "state": state,
            "impersonate_service_account": binding.impersonate_service_account,
            "credential_file": binding.credential_file,
        }
        if unpinned:
            entry["warning"] = (
                "unpinned GCP binding -- depends on gcloud's single mutable active account; "
                f"pin with `portunus bindings set {shlex.quote(project)} --account <acct>` "
                "(or --wif-audience / --credential-file)"
            )
        report[project] = entry

    unusable = [p for p, info in report.items() if info["state"] not in ("ok", "ready", "unchecked")]
    if args.json:
        print(json.dumps(report))
    else:
        labels = {
            "ok": "authenticated", "ready": "ready (keyless)", "missing": "MISSING",
            "expired": "EXPIRED -- reauth required",
            "no-oidc-token": "NO OIDC TOKEN", "oidc-unreadable": "OIDC TOKEN UNREADABLE",
            "oidc-expired": "OIDC TOKEN EXPIRED",
            "unchecked": "WARN: unpinned -- depends on gcloud's single mutable active account (unchecked)",
        }
        for project, info in report.items():
            who = info["account"] or "(no account set)"
            if info["mode"] == "wif":
                who = "wif"
            elif info["mode"] == "credential-file":
                who = f"credential-file {info['credential_file']}"
            if info["impersonate_service_account"]:
                who += f" -> {info['impersonate_service_account']}"
            print(f"{project}: {who} -- {labels[info['state']]}")
            if info.get("warning"):
                print(f"  warning: {info['warning']}")
        for project in unusable:
            info = report[project]
            if info["mode"] == "credential-file":
                if info["state"] == "missing":
                    print(f"  fix: credential file not found -- re-point it with "
                          f"`portunus bindings set {shlex.quote(project)} --credential-file <path>`")
                else:
                    print("  fix: the credential file was rejected (revoked/disabled key, or a "
                          "missing impersonation grant) -- issue a new key and re-point it with "
                          f"`portunus bindings set {shlex.quote(project)} --credential-file <path>`")
            elif info["state"] == "expired":
                print(
                    f"  fix: gcloud auth login {info['account']} --no-activate"
                    "  (keeps your active account unchanged)"
                )
                print(f"  avoid next time: {gcp_reauth_remediation(project, bindings[project])}")
            elif info["state"] == "missing" and info["account"]:
                print(f"  fix: gcloud auth login {info['account']} --no-activate")
    if args.strict and unusable:
        return 1
    return 0


def cmd_gcp_add_version(args) -> int:
    """Write a new Secret Manager version through the project's binding
    (WIF -> service account, or --account [+ impersonation]), after a
    credential preflight -- so an expired login fails here with the fix,
    not halfway through. The value comes from stdin or a file, never argv,
    and is never printed or audited."""
    if shutil.which("gcloud") is None:
        return _err("gcloud CLI not found on PATH")
    bindings = load_vault_bindings()
    binding = bindings.get(args.project)
    if binding is not None and binding.backend != "gcp":
        return _err(f"{args.project} is bound to backend={binding.backend}, not gcp")
    if binding is not None and not args.skip_preflight:
        mode, state = _binding_credential_state(binding)
        if state not in ("ok", "ready", "unchecked"):
            hint = ""
            if mode == "account":
                hint = f" -- {gcp_reauth_remediation(args.project, binding)}"
            elif mode == "credential-file":
                hint = (" -- check the file, or re-point it with "
                        f"`portunus bindings set {shlex.quote(args.project)} --credential-file <path>`")
            return _err(f"credential preflight failed for {args.project}: {mode}/{state}{hint}")
    if args.stdin:
        value = _clean_value(sys.stdin.read(), args.keep_whitespace)
    else:
        try:
            value = _clean_value(Path(args.value_file).read_text(), args.keep_whitespace)
        except OSError as exc:
            return _err(f"cannot read --value-file: {exc.strerror or 'unreadable'}")
    if not value:
        return _err("empty secret value; nothing written")
    Registry().check_agent_store(
        Reference(name="", sm_name=args.secret, project=args.project, backend="gcp"))
    audit = AuditChain()
    backend = GcloudBackend(project=args.project, bindings=bindings, audit=audit)
    try:
        version = backend.add_version(args.secret, value, project=args.project)
    except (BackendError, AuthError) as exc:
        del value
        audit.append("gcp-add-version", args.secret, "error")
        return _err(str(exc))
    del value
    audit.append("gcp-add-version", args.secret, "ok")
    print(f"added version to {args.project}/{args.secret}: {version or '(created)'}")
    return 0


def _wif_configured(project: str) -> bool:
    """True iff `project` has a vault-bindings.json entry with a non-empty
    wif_audience. Boolean only -- the audience string itself is never
    returned by this helper's callers (matches `portunus auth gcp`'s own
    restraint: identity/scope/expiry only, never the audience/token)."""
    bindings = load_vault_bindings()
    binding = bindings.get(project)
    return bool(binding and binding.wif_audience)


def _eager_sync_down(registry, resolver, names: List[str]) -> Dict[str, str]:
    """Warm the local encrypted cache immediately for freshly-registered
    references under a sync_mode=cached project (portunus-vault-backup story
    01) -- reuses SyncingBackend.access() exactly as `cmd_sync` does, purely
    for its cache-populating side effect. Deliberately bypasses
    Broker.check_injectable: the reference's `state` stays "requested"
    throughout, so every real resolve/inject/ask/MCP path remains fully
    fail-closed exactly as before -- only the local cache gets populated.
    Best-effort and per-reference: a fetch failure here never fails
    registration itself, and the fetched value is never captured into
    anything that escapes this function."""
    results: Dict[str, str] = {}
    for name in names:
        ref = registry.get(name)
        if ref is None:
            continue
        backend = resolver.backend_for(ref) if resolver.backend_for else resolver.backend
        if not isinstance(backend, SyncingBackend):
            continue  # not a cached-mode reference -- nothing to warm
        try:
            backend.access(ref.sm_name, project=ref.project)
        except BackendError as exc:
            results[name] = f"sync-failed: {exc}"
            continue
        results[name] = "synced"
    return results


def cmd_discover(args) -> int:
    """Read-only: list what already exists in a live GCP project (names/labels
    only, never a value). --register writes not-yet-registered ones as
    state=requested placeholders. See discover.py -- this command never
    touches SecretBackend.access() directly; --register additionally warms
    the local cache for sync_mode=cached projects via _eager_sync_down()."""
    registry, _audit, _broker, resolver = _build()
    account = ""
    impersonate_service_account = ""
    credential_file = ""
    binding = load_vault_bindings().get(args.project)
    if binding:
        account = binding.account
        impersonate_service_account = binding.impersonate_service_account
        credential_file = binding.credential_file
    try:
        discovered = list_gcp_secrets(
            args.project, account=account, impersonate_service_account=impersonate_service_account,
            credential_file=credential_file,
        )
    except DiscoverError as exc:
        return _err(str(exc))

    if args.register:
        report = register_discovered(registry, args.project, discovered)
        sync_results = _eager_sync_down(registry, resolver, report.registered)
        if args.json:
            print(json.dumps({
                "registered": report.registered,
                "conflicts": report.conflicts,
                "already_registered": report.already_registered,
                "wif_configured": _wif_configured(args.project),
                "sync_results": sync_results,
            }))
            return 0
        for name in report.registered:
            note = ""
            status = sync_results.get(name)
            if status == "synced":
                note = " (cache warmed)"
            elif status is not None:
                note = f" ({status})"
            print(f"registered  {name} (state=requested){note}")
        for name in report.conflicts:
            print(f"conflict    {name} -- already points at a different secret, skipped")
        for name in report.already_registered:
            print(f"unchanged   {name} (already registered)")
        return 0

    from .discover import diff_against_registry
    already, not_yet = diff_against_registry(registry, args.project, discovered)
    if args.json:
        print(json.dumps({
            "already_registered": already,
            "not_yet_registered": [
                {"sm_name": d.sm_name, "labels": d.labels, "create_time": d.create_time}
                for d in not_yet
            ],
            "wif_configured": _wif_configured(args.project),
        }))
        return 0
    for name in already:
        print(f"registered      {name}")
    for d in not_yet:
        label_note = f" labels={d.labels}" if d.labels else ""
        print(f"not-registered  {d.sm_name}{label_note}")
    return 0


def _bindings_to_save(registry) -> dict:
    """The bindings a command changes and saves. Not the one that
    PORTUNUS_GCP_PROJECT stands for when an agent asks: saving it would move
    that project for everybody."""
    return places.file_bindings() if registry.agent() else load_vault_bindings()


def cmd_bindings_set(args) -> int:
    """Upsert one project's vault binding -- only explicitly-passed fields
    change, preserving whichever field wasn't passed (mirrors Registry.
    retag()'s only-passed-fields-change pattern). Identity-selector/topology
    strings only (account email, WIF audience) -- never a credential."""
    registry = Registry()
    bindings = _bindings_to_save(registry)
    existing = bindings.get(args.project)
    account = args.account if args.account else (existing.account if existing else "")
    wif_audience = (
        args.wif_audience if args.wif_audience else (existing.wif_audience if existing else "")
    )
    impersonate_service_account = (
        args.impersonate_service_account if args.impersonate_service_account
        else (existing.impersonate_service_account if existing else "")
    )
    backend = args.backend if args.backend else (existing.backend if existing else "gcp")
    sync_mode = args.sync_mode if args.sync_mode else (existing.sync_mode if existing else "direct")
    credential_file = existing.credential_file if existing else ""
    cred_arg = getattr(args, "credential_file", "")
    if cred_arg == "none":
        credential_file = ""
    elif cred_arg:
        # Store an absolute path (the MCP server / daemon may run from another
        # cwd). The file is read by gcloud, never by Portunus.
        cred_path = Path(cred_arg).expanduser().resolve()
        if not cred_path.is_file():
            return _err(f"--credential-file not found: {cred_path}")
        if cred_path.stat().st_mode & 0o077:
            print(f"warning: {cred_path} is readable by group/other -- run `chmod 600 {cred_path}`",
                  file=sys.stderr)
        credential_file = str(cred_path)
    new_binding = VaultBinding(
        project=args.project, wif_audience=wif_audience, account=account,
        impersonate_service_account=impersonate_service_account,
        backend=backend, sync_mode=sync_mode, credential_file=credential_file,
    )
    # Never silently strand local values (#246): references in this project
    # that follow the binding but whose value is in the local vault would
    # start resolving from a remote store that doesn't have them.
    if backend != (existing.backend if existing else "") or args.push or args.pin_local:
        registry.check_agent_project(args.project)
    stranded = routing_mod.rerouted_by_binding(
        registry, args.project, backend, routing_mod.local_vault_keys(home()),
        previous_backend=existing.backend if existing else "local",
    )
    if stranded and not (args.pin_local or args.push or args.force):
        print(f"refusing: binding {args.project} to {backend} would reroute "
              f"{len(stranded)} reference(s) whose value is in the LOCAL vault:", file=sys.stderr)
        for ref in stranded:
            print(f"  {ref.name}  ({ref.sm_name}, state={ref.state})", file=sys.stderr)
        push_hint = "  --push       copy them into GCP first (verified), then bind\n" \
            if backend == "gcp" else ""
        print("re-run with one of:\n"
              "  --pin-local  keep them resolving from the local vault (backend=local)\n"
              f"{push_hint}"
              "  --force      bind anyway (they resolve from the local copy only while the "
              "remote says NOT_FOUND)", file=sys.stderr)
        return 1
    if stranded and args.push:
        if backend != "gcp":
            return _err(f"--push supports gcp only, not {backend}")
        audit = AuditChain()
        gcp = GcloudBackend(bindings={**bindings, args.project: new_binding}, audit=audit)
        local = LocalEncryptedBackend()
        for ref in stranded:
            registry.check_agent_value(ref, "or move its stored value")
        for ref in stranded:
            try:
                _push_local_value(local, gcp, ref.sm_name, args.project)
            except (BackendError, AuthError) as exc:
                audit.append("routing-fix", ref.sm_name, "error:push")
                return _err(f"push of {ref.name} failed, binding NOT changed: {exc}")
            audit.append("routing-fix", ref.sm_name, "ok:push")
            print(f"  pushed  {ref.name} -> gcp {args.project}/{ref.sm_name}")
    elif stranded and args.pin_local:
        for ref in stranded:
            registry.retag(ref.name, backend="local")
            print(f"  pinned  {ref.name} -> backend=local")
    elif stranded:
        print(f"warning: --force: {len(stranded)} local-only reference(s) now route to "
              f"{backend}: {', '.join(r.name for r in stranded)}", file=sys.stderr)
    bindings[args.project] = new_binding
    save_vault_bindings(bindings)
    print(
        f"binding set: {args.project} (backend={backend}, sync_mode={sync_mode}, "
        f"account={account or '-'}, wif_audience={wif_audience or '-'}, "
        f"impersonate_service_account={impersonate_service_account or '-'}, "
        f"credential_file={credential_file or '-'})"
    )
    return 0


def cmd_rotation_bindings_set(args) -> int:
    """Upsert one provider's rotation binding -- only explicitly-passed
    fields change (mirrors cmd_bindings_set's own only-passed-fields-change
    pattern). `account` is a free-text context hint (e.g. a Vercel team
    slug) -- never a credential."""
    def _upsert(bindings):
        existing = bindings.get(args.provider)
        status = args.status if args.status else (existing.status if existing else "stub")
        account = args.account if args.account else (existing.account if existing else "")
        bindings[args.provider] = RotationBinding(provider=args.provider, status=status, account=account)

    b = update_rotation_bindings(_upsert)[args.provider]
    print(f"rotation binding set: {args.provider} (status={b.status}, account={b.account or '-'})")
    return 0


def cmd_rotation_bindings_show(args) -> int:
    """Show one or all rotation bindings -- status/account only, never a
    credential (there is no credential to show; rotation adapters resolve
    their own admin token via the normal boundary-only resolver)."""
    bindings = load_rotation_bindings()
    if args.provider:
        b = bindings.get(args.provider)
        if b is None:
            if args.json:
                print(json.dumps({}))
            else:
                print(f"no rotation binding configured for {args.provider}")
            return 0
        bindings = {args.provider: b}
    if args.json:
        print(json.dumps({
            provider: {"status": b.status, "account": b.account}
            for provider, b in bindings.items()
        }))
        return 0
    if not bindings:
        print("(no rotation bindings configured)")
        return 0
    for provider, b in sorted(bindings.items()):
        status_str = (
            f"{b.status} [no programmatic rotation -- human re-issue required]"
            if b.status == "manual"
            else b.status
        )
        print(f"  {provider}  status={status_str}  account={b.account or '-'}")
    return 0


def cmd_rotation_run(args) -> int:
    """Run a real rotation for a single reference.

    Looks up the reference by name, resolves its provider's rotation adapter,
    and drives it through the full create→verify→store cycle. With
    ``--retire-old`` the superseded key is also retired: DISABLED where the
    provider supports it (GCP -- deletion is left to a grace-period sweep),
    DELETED where it has no disable (Resend, Vercel; Google Cloud API keys,
    which Google can undelete for 30 days). Only the key
    identifier is reported; no credential material ever reaches stdout.
    """
    from .rotation import rotation_adapter_for, RotationAdapterError

    registry, audit, broker, resolver = _build()
    ref = registry.get(args.ref_name)
    if ref is None:
        _err(f"no reference {args.ref_name!r} in registry")
        return 1

    provider = ref.provider or (ref.sm_name.split(":")[0] if ":" in ref.sm_name else "")
    if not provider:
        _err(
            f"reference {args.ref_name!r} has no provider set -- "
            "set it with `portunus reg add --provider gcp ...`"
        )
        return 1

    adapter = rotation_adapter_for(provider)
    if adapter is None:
        _err(
            f"no rotation adapter registered for provider {provider!r} -- "
            "check `portunus rotation-bindings show`"
        )
        return 1
    try:
        chrome_plan, chrome_dir = _chrome_sink_plan(args, registry, ref.name)
    except ValueError as exc:
        return _err(str(exc))

    # Blast-radius preview BEFORE anything runs (PANT-1122), on stderr so
    # the "rotated ..." stdout line scripts parse stays unchanged. A real
    # rotation that reaches other references needs a confirm (or --yes).
    blast = impact_mod.impact(registry, ref.name, suggest=False)
    cap = getattr(adapter, "capability", lambda: "stub")()
    if cap != "auto" or not blast["summary"]["other_references"] or args.yes:
        print(impact_mod.summary_line(blast), file=sys.stderr)
    else:
        print(impact_mod.render_text(blast), file=sys.stderr)
        if not sys.stdin.isatty():
            _err(
                f"rotating {ref.name!r} touches other references -- review "
                f"`portunus impact {shlex.quote(ref.name)}` and re-run with --yes"
            )
            return 1
        answer = input("continue? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            _err("rotation cancelled")
            return 1
    if cap == "manual":
        # A manual adapter's rotate() only raises, carrying the human
        # re-issue instructions -- surface those rather than "stub".
        try:
            adapter.rotate(ref, resolver=resolver, retire_old=args.retire_old)
        except RotationAdapterError as exc:
            _err(str(exc))
        return 1
    if cap != "auto":
        _err(
            f"rotation adapter for {provider!r} is a stub (capability={cap!r}) -- "
            "no real rotation is possible; see docs/rotation.md"
        )
        return 1

    try:
        with broker.rotation(ref):
            result = adapter.rotate(ref, resolver=resolver, retire_old=args.retire_old)
    except (NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return _err(str(exc))
    except RotationAdapterError as exc:
        _err(str(exc))
        audit.append("rotate", ref.sm_name, "error")
        return 1

    print(
        f"rotated {result.ref_name}  "
        f"provider={result.provider}  phase={result.phase}  "
        f"retired_old={result.retired_old}"
        + (f"  key_id={result.key_id}" if result.key_id else "")
    )
    if chrome_plan is not None:
        _chrome_sink_push(args, chrome_plan, chrome_dir, resolver, audit)
    return 0


def cmd_rotation_roll(args) -> int:
    """Rotate a reference and push the new value to every consumer in its
    `rotation_targets` tag, verify, then delete the old key; roll everything
    back on failure (GH #230). Prints spec names and key ids, never a value."""
    from . import rollout
    from .rotation import RotationAdapterError

    registry, audit, broker, resolver = _build()
    ref = registry.get(args.ref_name)
    if ref is None:
        return _err(f"no reference {args.ref_name!r} in registry")
    provider = ref.provider
    factory = rollout.ROLLABLE.get(provider)
    if factory is None:
        return _err(
            f"provider {provider!r} has no roll support yet (supported: "
            f"{', '.join(sorted(rollout.ROLLABLE))}) -- use `portunus rotation run`"
        )
    try:
        plan = rollout.build_plan(ref, registry, resolver, skip=tuple(args.skip_target or ()))
    except RotationAdapterError as exc:
        return _err(str(exc))
    try:
        chrome_plan, chrome_dir = _chrome_sink_plan(args, registry, ref.name)
    except ValueError as exc:
        return _err(str(exc))
    chrome_line = (f"  then Chrome   {chrome_plan.target_ref} in {chrome_dir} (verified by digest; "
                   "a Chrome failure does not undo the roll)") if chrome_plan is not None else ""
    if args.dry_run:
        for line in rollout.describe_plan(ref, plan, args.keep_old):
            print(line)
        if chrome_line:
            print(chrome_line)
        return 0
    if not args.yes:
        for line in rollout.describe_plan(ref, plan, args.keep_old):
            print(line, file=sys.stderr)
        if chrome_line:
            print(chrome_line, file=sys.stderr)
        if not sys.stdin.isatty():
            return _err(f"rolling {ref.name!r} writes to every target above -- re-run with --yes")
        if input("continue? [y/N] ").strip().lower() not in ("y", "yes"):
            return _err("roll cancelled")

    local_backend = LocalEncryptedBackend()
    adapter = factory(local_backend, audit)
    try:
        with broker.rotation(ref):
            result = rollout.roll_everywhere(
                ref, adapter, plan, resolver, local_backend, audit=audit,
                provider=provider, keep_old=args.keep_old,
            )
    except (RotationAdapterError, NotInjectable, ApprovalRequired, NotAuthorized, BackendError) as exc:
        return _err(str(exc))
    print(
        f"rolled {result.ref_name}  provider={result.provider}  key_id={result.key_id}  "
        f"targets={len(result.written)}  retired_old={result.retired_old}"
    )
    for spec in result.verified:
        print(f"  verified     {spec}")
    for spec in result.unverifiable:
        print(f"  not checked  {spec}  (write-only target)")
    if chrome_plan is not None:
        _chrome_sink_push(args, chrome_plan, chrome_dir, resolver, audit)
    if result.retire_error:
        _err(f"new key is live everywhere, but the old key was not deleted: {result.retire_error}")
        return 1
    return 0


def _zernio_ref(registry, args):
    """Pick the one Zernio reference `rotate zernio` acts on: --ref, or the
    live zernio references narrowed by kind, --env and --webhook."""
    from .liveness import provider_for
    from .zernio import WEBHOOK_TAG, zernio_kind

    if args.ref:
        ref = registry.get(args.ref)
        if ref is None:
            raise ValueError(f"no reference {args.ref!r} in registry")
        return ref
    kind = "webhook-secret" if (args.webhook or args.webhook_secret) else "api-key" if args.api_key else ""
    if not kind:
        raise ValueError("say what to rotate: --webhook <id> / --webhook-secret, --api-key, or --ref NAME")
    found = [r for r in registry
             if provider_for(r) == "zernio" and r.state not in ("dropped", "revoked")
             and zernio_kind(r) == kind
             and (not args.env or r.env == args.env)
             and (not args.webhook or (r.tags or {}).get(WEBHOOK_TAG) == args.webhook)]
    if len(found) != 1:
        names = ", ".join(r.name for r in found) or "none"
        raise ValueError(f"expected exactly one zernio {kind} reference, found {len(found)} ({names}) -- "
                         "narrow with --env/--webhook or pass --ref NAME (the reference needs "
                         "provider=zernio or a liveness_provider=zernio tag)")
    return found[0]


def cmd_rotate_zernio(args) -> int:
    """Roll a Zernio webhook secret or API key and push it to every target
    (Vercel / Convex env vars, local vault) in one ordered flow. Metadata
    only on stdout/stderr -- never a value. See docs/zernio-rotation.md."""
    from .envtargets import TargetSpecError
    from .zernio import ZernioRotation, ZernioRotationError, targets_for, zernio_kind

    registry, audit, broker, resolver = _build()
    try:
        ref = _zernio_ref(registry, args)
        targets = targets_for(ref, args.target)
        if registry.held_for_owner(ref.name) and not set(targets) <= set(targets_for(ref, None)):
            raise ValueError(f"refused: {ref.name!r} is gated, so an agent can send it only to the "
                             "targets in its zernio_targets tag")
    except (ValueError, TargetSpecError) as exc:
        _err(str(exc))
        return 1
    kind = zernio_kind(ref)
    if args.rollback and kind != "webhook-secret":
        _err("--rollback applies to a webhook secret only")
        return 1

    interactive = sys.stdin.isatty()

    def confirm(question: str) -> bool:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")

    flow = ZernioRotation(resolver, registry=registry, audit=audit,
                          confirm=confirm if interactive else None,
                          redeploy=not args.no_redeploy)

    def run(dry_run: bool):
        if args.push_only:
            return flow.push(ref, targets, dry_run=dry_run)
        if args.rollback:
            return flow.rollback_webhook_secret(ref, targets, dry_run=dry_run)
        if kind == "webhook-secret":
            return flow.rotate_webhook_secret(ref, targets, dry_run=dry_run, retire_old=args.retire_old)
        if kind == "api-key":
            return flow.rotate_api_key(ref, targets, dry_run=dry_run, retire_old=args.retire_old)
        raise ZernioRotationError(f"{ref.name!r} is not a recognised Zernio credential -- set the "
                                  "'liveness_kind' tag to webhook-secret or api-key")

    def show(report) -> None:
        if args.json:
            print(json.dumps({"ref_name": report.ref_name, "kind": report.kind, "dry_run": report.dry_run,
                              "steps": [{"name": s.name, "detail": s.detail} for s in report.steps],
                              "key_id": report.key_id, "replayed": list(report.replayed),
                              "retired_old": report.retired_old}, indent=2))
            return
        head = "plan" if report.dry_run else "done"
        print(f"rotate zernio {report.kind} {report.ref_name} -- {head}")
        for step in report.steps:
            print(f"  {step.name:<9} {step.detail}")

    try:
        if args.dry_run or not args.yes:
            show(run(dry_run=True))
            if args.dry_run:
                return 0
            if not interactive:
                _err("not a terminal -- review the plan above and re-run with --yes")
                return 1
            if not confirm("run it?"):
                _err("cancelled")
                return 1
        with broker.rotation(ref):
            if args.yes:
                run(dry_run=True)       # the preflight
            show(run(dry_run=False))
    except (ZernioRotationError, NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        _err(str(exc))
        return 1
    return 0


def cmd_reset(args) -> int:
    """Reset a web account's password through the account's own inbox
    (PANT-1402): request the reset email, read the link with the inbox's
    API key, store a new password, submit it headless. Metadata only on
    stdout/stderr -- never the password or the reset link. See
    docs/inbox-reset.md."""
    from .inbox_reset import HumanCheckRequired, InboxPasswordReset, ResetError

    registry, audit, broker, resolver = _build()
    ref = registry.get(args.name)
    if ref is None:
        return _err(f"no reference {args.name!r} in registry")
    interactive = sys.stdin.isatty()
    flow = InboxPasswordReset(resolver, registry=registry, audit=audit)

    def show(report) -> None:
        if args.json:
            print(json.dumps({"ref_name": report.ref_name, "provider": report.provider,
                              "dry_run": report.dry_run,
                              "steps": [{"name": s.name, "detail": s.detail} for s in report.steps],
                              "warnings": list(report.warnings),
                              "needs_person": report.needs_person}, indent=2))
            return
        print(f"reset {report.provider} {report.ref_name} -- {'plan' if report.dry_run else 'done'}")
        for step in report.steps:
            print(f"  {step.name:<9} {step.detail}")
        for warning in report.warnings:
            print(f"  warning   {warning}")
        if report.needs_person:
            print(f"  person    {report.needs_person}")

    try:
        if args.dry_run or not args.yes:
            show(flow.reset(ref, dry_run=True, force=args.force))
            if args.dry_run:
                return 0
            if not interactive:
                return _err("not a terminal -- review the plan above and re-run with --yes")
            if input("run it? [y/N] ").strip().lower() not in ("y", "yes"):
                return _err("cancelled")
        with broker.rotation(ref):
            if args.yes:
                flow.reset(ref, dry_run=True, force=args.force)     # the preflight
            show(flow.reset(ref, force=args.force))
    except HumanCheckRequired as exc:
        _err(f"stopped for a person: {exc}")
        return 2
    except (ResetError, NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return _err(str(exc))
    return 0


def _ago(ts) -> str:
    if not ts:
        return "-"
    secs = max(0, int(time.time()) - int(ts))
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if secs >= size:
            return f"{secs // size}{unit}"
    return f"{secs}s"


def cmd_liveness_check(args) -> int:
    """Probe stored credentials against their provider's own API. Exit 0
    when every probed reference is live, 2 if any is dead, 1 if any check
    could not reach a verdict. Never prints a value or a response body."""
    from . import liveness

    registry, audit, broker, resolver = _build()
    if args.all:
        refs = liveness.checkable_references(registry)
        if not refs:
            print("(no references with a liveness adapter -- providers: "
                  f"{', '.join(liveness.liveness_providers()) or 'none registered'})")
            return 0
    else:
        if not args.names:
            return _err("name a reference to check, or pass --all")
        refs = []
        for name in args.names:
            ref = registry.get(name)
            if ref is None:
                return _err(f"no reference {name!r} in registry")
            refs.append(ref)

    results = []
    for ref in refs:
        result = liveness.check_reference(ref, resolver)
        liveness.audit_liveness(audit, ref, result)
        results.append(result)
    statuses = liveness.record_results(results)

    if args.json:
        print(json.dumps({"results": [r.to_dict() for r in results]}))
    else:
        for r in results:
            st = statuses[r.ref_name]
            since = f"  failing for {_ago(st.first_failed_at)}" if r.status != liveness.LIVE else ""
            print(f"  {r.status.upper():8} {r.ref_name}  provider={r.provider or '-'}  {r.detail}{since}")

    if any(r.status == liveness.DEAD for r in results):
        return 2
    if any(r.status != liveness.LIVE for r in results):
        return 1
    return 0


def cmd_liveness_status(args) -> int:
    """Show the last persisted liveness verdict per reference (metadata only)."""
    from . import liveness

    statuses = liveness.load_liveness_status()
    rows = liveness.failing(statuses) if args.failing else sorted(
        statuses.values(), key=lambda st: st.ref_name)
    if args.json:
        print(json.dumps({"statuses": [st.to_dict() for st in rows]}))
        return 0
    if not rows:
        print("(no failing references)" if args.failing else "(no liveness checks recorded)")
        return 0
    for st in rows:
        line = (f"  {st.status.upper():8} {st.ref_name}  provider={st.provider or '-'}  "
                f"checked {_ago(st.last_checked_at)} ago")
        if st.status != liveness.LIVE:
            line += f"  failing for {_ago(st.first_failed_at)} ({st.consecutive_failures} checks)"
        print(line)
    return 0


def _parity_backend(kind: str, audit):
    """A backend for a `<backend>[:<project>]` parity target. KeyError for an
    unknown kind (reported as a bad target spec)."""
    if kind == "gcp":
        return GcloudBackend(bindings=load_vault_bindings(), audit=audit)
    if kind == "local":
        return LocalEncryptedBackend()
    raise KeyError(kind)


def run_parity(names, all_refs: bool, targets, build=None) -> tuple:
    """Shared by `portunus parity check` and the MCP tool. Returns
    (results, error) -- error is set only for an unknown reference name.
    Results carry target names only, never a value."""
    from . import liveness

    registry, audit, broker, resolver = (build or _build)()
    if all_refs:
        refs = liveness.parity_references(registry)
    else:
        refs = []
        for name in names or []:
            ref = registry.get(name)
            if ref is None:
                return [], f"no reference {name!r} in registry"
            refs.append(ref)
    results = []
    for ref in refs:
        specs = list(targets) if targets else liveness.parity_specs(ref)
        try:
            fetchers = liveness.parity_fetchers(
                ref, specs, registry, broker, resolver, lambda kind: _parity_backend(kind, audit))
        except liveness.ParityTargetError as exc:
            # A bad spec is a finding about this reference, not a reason to
            # stop an unattended sweep. Its text names targets, never values.
            result = liveness.ParityResult(ref.name, (), {"targets": f"ParityTargetError: {exc}"})
            liveness.audit_parity(audit, ref, result)
            results.append(result)
            continue
        result = liveness.parity_check(ref.name, fetchers)
        liveness.audit_parity(audit, ref, result)
        results.append(result)
    return results, ""


def cmd_parity_check(args) -> int:
    """Compare a reference's value across its targets (GCP, the local vault,
    a Convex deployment, ...). Exit 0 when every reference is in sync, 2 if
    any has drifted, 1 if a target could not be read. Never prints a value
    or a fingerprint -- only which targets agree."""
    from . import liveness

    if not args.all and not args.names:
        return _err("name a reference to check, or pass --all")
    results, error = run_parity(args.names, args.all, args.target)
    if error:
        return _err(error)
    if args.all and not results:
        print(f"(no references with a {liveness.PARITY_TAG!r} tag)")
        return 0

    if args.json:
        print(json.dumps({"results": [r.to_dict() for r in results]}))
    else:
        for r in results:
            state = "IN SYNC" if r.in_sync else ("DRIFT" if len(r.groups) > 1 else "ERROR")
            groups = "  |  ".join(", ".join(g) for g in r.groups) or "-"
            print(f"  {state:8} {r.ref_name}  agree: {groups}")
            for target, exc in sorted(r.errors.items()):
                print(f"           unreadable: {target} ({exc})")

    if any(len(r.groups) > 1 for r in results):
        return 2
    if any(not r.in_sync for r in results):
        return 1
    return 0


def cmd_rotation_audit(args) -> int:
    """Walk everything Portunus knows about -- registry references, vault
    bindings, and list_oauth_credentials() -- group by provider, join to
    rotation capability, and report counts per capability with the reference
    names behind each. Never prints a credential value."""
    registry = Registry()
    rotation_bindings = load_rotation_bindings()

    # Best-effort: list OAuth credentials from the local vault. If the vault
    # is unavailable or the backend isn't local-encrypted, skip gracefully.
    local_backend = None
    try:
        local_backend = LocalEncryptedBackend()
    except Exception:
        pass

    report = rotation_audit_data(registry, rotation_bindings, local_backend)

    if args.json:
        print(json.dumps(report))
        return 0

    providers = report["providers"]
    totals = report["totals"]
    unreadable = report["unreadable_oauth_count"]

    if not providers:
        print("(no references or bindings found -- vault is empty)")
        return 0

    total_refs = sum(totals.values())
    print(f"  -- rotation audit -- {len(providers)} providers  {total_refs} refs")
    print()

    for capability in ("auto", "manual", "unknown"):
        group = {p: e for p, e in providers.items() if e["capability"] == capability}
        if not group:
            continue
        cap_total = totals[capability]
        if capability == "auto":
            label = f"AUTO ({cap_total} refs -- programmatic rotation available)"
        elif capability == "manual":
            label = f"MANUAL ({cap_total} refs -- human re-issue required)"
        else:
            label = f"UNKNOWN ({cap_total} refs -- rotation story not established)"
        print(f"  {label}")
        for prov, entry in sorted(group.items()):
            prov_label = prov or "(no provider)"
            ref_names = entry["refs"]
            oauth_accts = entry["oauth_accounts"]
            superseded = entry["superseded_key_ids"]
            parts = []
            if ref_names:
                parts.append(f"refs: {', '.join(ref_names)}")
            if oauth_accts:
                parts.append(f"oauth: {', '.join(oauth_accts)}")
            if superseded:
                parts.append(f"superseded: {', '.join(superseded)}")
            detail = "  |  ".join(parts) if parts else "(no refs)"
            print(f"    {prov_label}  {detail}")
        print()

    if unreadable:
        print(f"  note: {unreadable} OAuth credential(s) were unreadable and skipped")
    return 0


def cmd_bindings_show(args) -> int:
    """Show one or all vault bindings -- real account/wif_audience values,
    not presence-only. A local CLI reading the operator's own 0600
    vault-bindings.json is the same trust boundary as `cat`ing it directly."""
    bindings = load_vault_bindings()
    if args.project:
        binding = bindings.get(args.project)
        if binding is None:
            if args.json:
                print(json.dumps({}))
            else:
                print(f"no binding configured for {args.project}")
            return 0
        bindings = {args.project: binding}
    if args.json:
        print(json.dumps({
            proj: {
                "account": b.account, "wif_audience": b.wif_audience,
                "impersonate_service_account": b.impersonate_service_account,
                "backend": b.backend, "sync_mode": b.sync_mode,
                "credential_file": b.credential_file,
            }
            for proj, b in bindings.items()
        }))
        return 0
    if not bindings:
        count = sum(
            routing_mod.resolve_backend(ref, bindings).source == "global-fallback"
            for ref in Registry()
        )
        print(f"(no bindings configured) {count} reference(s) use the global fallback")
        return 0
    for proj, b in bindings.items():
        print(
            f"  {proj}  backend={b.backend}  sync_mode={b.sync_mode}  "
            f"account={b.account or '-'}  wif_audience={b.wif_audience or '-'}  "
            f"impersonate_service_account={b.impersonate_service_account or '-'}  "
            f"credential_file={b.credential_file or '-'}"
        )
    return 0


def cmd_sync(args) -> int:
    """Force a recency check (and re-fetch if stale) for every cached-mode
    reference in a project -- ahead of relying on incidental access timing
    (the deploy use case: materialize a fresh .env once, not a live SM
    round-trip per secret per instance). Metadata-only report: names and
    error strings, never a value."""
    registry, _, broker, resolver = _build()
    synced, fresh, failed = [], [], []
    for ref in registry.list_by_project(args.project):
        try:
            gated_ref = broker.check_injectable(ref.name, requester=Identity.from_env(), consume=False)
        except (NotInjectable, ApprovalRequired, NotAuthorized):
            continue  # not currently injectable/authorized -- nothing to sync, not a failure
        backend = resolver.backend_for(gated_ref) if resolver.backend_for else resolver.backend
        if not isinstance(backend, SyncingBackend):
            continue  # not a cached-mode reference -- nothing to report
        try:
            backend.access(gated_ref.sm_name, project=gated_ref.project)
        except BackendError as exc:
            failed.append({"name": ref.name, "error": str(exc)})
            continue
        (synced if backend.last_sync_result == "synced" else fresh).append(ref.name)

    if args.json:
        print(json.dumps({"synced": synced, "already_fresh": fresh, "failed": failed}))
        return 0
    for name in synced:
        print(f"  synced        {name}")
    for name in fresh:
        print(f"  already-fresh {name}")
    for entry in failed:
        print(f"  failed        {entry['name']}: {entry['error']}")
    if not (synced or fresh or failed):
        print("(no cached-mode references for this project)")
    return 0


def _keepalive_once(args):
    from . import keepalive as keepalive_mod

    registry, audit, _broker, resolver = _build()
    router = resolver.backend_for or (lambda _ref: resolver.backend)
    return keepalive_mod.run_keepalive(
        registry, router, load_vault_bindings(), audit=audit,
        projects=args.project or (), promote=not args.dry_run,
        refresh=not args.no_refresh,
    )


def _print_keepalive(report) -> None:
    order = ("promoted", "requested-available-upstream", "upstream-unreadable",
             "missing-upstream", "unbound-project", "requested-no-upstream",
             "stale", "error", "synced", "fresh", "live")
    for status in order:
        for e in (x for x in report.entries if x.status == status):
            detail = f"  -- {e.detail}" if e.detail else ""
            print(f"  {status:<29} {e.name}  project={e.project or '-'}{detail}")
    for alert in report.open_alerts:
        new = " (NEW)" if alert in report.new_alerts else ""
        print(f"  ALERT{new}: {alert.account} sign-in expired for "
              f"{', '.join(alert.projects)} -- fix: {alert.fix}")
    for account in report.cleared_alerts:
        print(f"  alert cleared: {account} reads again")
    counts = {s: report.count(s) for s in order if report.count(s)}
    print(f"{report.host}: " + (", ".join(f"{n} {s}" for s, n in counts.items()) or "nothing to check"))


def cmd_keepalive_run(args) -> int:
    """Promote readable `requested` GCP references to enabled, refresh
    cached-mode references, and raise ONE alert per expired backend sign-in
    (PANT-1553). --every N repeats forever, for a launchd/systemd timer or a
    foreground loop. Metadata only: names, states, accounts, never a value."""
    from . import keepalive as keepalive_mod

    while True:
        report = _keepalive_once(args)
        if args.json:
            print(json.dumps(report.to_dict()), flush=True)
        else:
            _print_keepalive(report)
            sys.stdout.flush()
        if not args.every:
            break
        time.sleep(max(60, args.every))
    bad = (keepalive_mod.UNREADABLE, keepalive_mod.STALE, keepalive_mod.ERROR)
    return 1 if any(e.status in bad for e in report.entries) else 0


def cmd_keepalive_report(args) -> int:
    """Per-host report of every requested/stale reference and open sign-in
    alerts; --peer FILE (another host's `keepalive report --json`) adds what
    each host has that the other lacks. Metadata only."""
    from . import keepalive as keepalive_mod

    peers = []
    for path in args.peer or ():
        try:
            peers.append(json.loads(Path(path).expanduser().read_text()))
        except (OSError, json.JSONDecodeError) as exc:
            return _err(f"cannot read peer report {path}: {exc}")
    report = keepalive_mod.build_host_report(Registry(), peers)
    if args.json:
        print(json.dumps(report))
        return 0
    print(f"host {report['host']}  (last keepalive run: {report['last_run_at'] or 'never'})")
    if not report["attention"]:
        print("  no requested or stale entries")
    for e in report["attention"]:
        detail = f"  -- {e['detail']}" if e["detail"] else ""
        print(f"  {e['state']:<10} {e['status']:<29} {e['name']}  project={e['project'] or '-'}{detail}")
    for a in report["open_alerts"]:
        print(f"  ALERT: {a['account']} sign-in expired since {a['since']} "
              f"({', '.join(a['projects'])}) -- fix: {a['fix']}")
    for peer_host, diff in report["hosts"].items():
        print(f"vs {peer_host}:")
        labels = (("missing_here", f"on {peer_host}, missing on {report['host']}"),
                  ("missing_there", f"on {report['host']}, missing on {peer_host}"),
                  ("enabled_there_not_here", f"enabled on {peer_host}, not on {report['host']}"),
                  ("enabled_here_not_there", f"enabled on {report['host']}, not on {peer_host}"))
        for key, label in labels:
            for name in diff[key]:
                print(f"  {label}: {name}")
        if not any(diff[k] for k, _ in labels):
            print("  in step")
    return 0


_EXPORT_PASSPHRASE_ENV = "PORTUNUS_EXPORT_PASSPHRASE"


def _resolve_passphrase(prompt: str, confirm: bool = False) -> str:
    """Never accepted via an inline CLI flag -- matches `portunus drop`'s
    own boundary-only convention for sensitive input. Only
    PORTUNUS_EXPORT_PASSPHRASE (for scripted/automated backup jobs) or an
    interactive getpass prompt; either way it never touches argv."""
    env_val = os.environ.get(_EXPORT_PASSPHRASE_ENV)
    if env_val:
        return env_val
    value = getpass.getpass(prompt)
    if confirm:
        again = getpass.getpass("confirm passphrase: ")
        if value != again:
            raise ValueError("passphrases did not match")
    return value


def cmd_vault_status(args) -> int:
    """Report whether this PORTUNUS_HOME has ever been initialized --
    absence of BOTH registry.json and vault-bindings.json (design-
    discussion.md §5, portunus-vault-trust-and-access). A vault with
    either file present has been used before (even a single `portunus
    drop`/`bindings set` creates one) and must never be treated as
    uninitialized again, regardless of how empty it looks. Drives the
    Standalone UI's first-run setup wizard -- checked here, in Python,
    rather than duplicated as filesystem logic in TypeScript."""
    base = home()
    initialized = (base / "registry.json").exists() or (base / "vault-bindings.json").exists()
    # The health routing check (#246): a reference resolving from a backend
    # that doesn't hold its value is the first thing worth knowing.
    routing = _routing_report()
    if args.json:
        print(json.dumps({"initialized": initialized, "routing": routing}))
        return 0
    print("initialized" if initialized else "not yet initialized (first run)")
    print(f"routing: {'ok' if routing['ok'] else 'DEGRADED'} -- {routing['detail']}")
    return 0


def _refuse_agent_vault_copy(what: str) -> Optional[int]:
    """An archive holds every value and the key to them, and a restore replaces
    the gates themselves, so with a gated item both are for the owner (GH
    #345). The owner's own jobs carry no agent marker and are not affected."""
    from . import approval as approval_mod

    marker = approval_mod.agent_marker()
    if not marker:
        return None
    registry = Registry()
    try:        # a registry that cannot be read may hold gated items
        known = isinstance(json.loads(registry.path.read_text() or "{}"), dict)
    except FileNotFoundError:
        known = not (home() / "vault.enc.json").exists()
    except (OSError, ValueError):
        known = False
    if known and not registry.gated():
        return None
    AuditChain().append(what, "-", f"refused:agent requester:{word(approval_mod.requester_name())} "
                        f"marker:{marker}")
    return _err(f"refused: this is running inside an agent ({marker} is set) and the vault has "
                "gated items. Exporting the vault would give away their values, and importing one "
                "would replace their gates. Ask the owner to run this at their own terminal.")


def cmd_vault_copy(args) -> int:
    from .vault_copy import copy_references

    try:
        result = copy_references(Path(args.source_home), args.source,
                                 getattr(args, "names", ()), sync=args.action == "sync")
    except (ValueError, OSError, BackendError) as exc:
        return _err(str(exc))
    print(json.dumps(result))
    return 0


def cmd_vault_export(args) -> int:
    """Coordinated, passphrase-locked snapshot of the vault's critical-state
    surface (registry.json, master.key, vault.enc.json, vault-bindings.json,
    rotation-bindings.json/gcp-bindings.json if present, audit.log) -- see
    backup.py. CLI-only: no MCP tool, no UI surface (design-discussion.md
    §6) -- an archive containing every secret in the vault should never be
    triggerable by an LLM-facing tool without a human directly initiating
    it."""
    refused = _refuse_agent_vault_copy("vault_export")
    if refused is not None:
        return refused
    try:
        passphrase = _resolve_passphrase("export passphrase: ", confirm=True)
    except ValueError as exc:
        return _err(str(exc))
    out_path = Path(args.out) if args.out else Path.cwd() / "portunus-vault-export.pvault"
    try:
        path = export_archive(out_path, passphrase)
    except ExportError as exc:
        return _err(str(exc))
    # Recorded AFTER the archive is written -- the snapshot inside
    # export_archive() already captured audit.log's prior state, so this
    # entry becomes the vault's next real append, not part of what got
    # archived. Never the passphrase, never a secret value -- only the
    # archive path (informational, matches every other audit entry's
    # metadata-only discipline).
    _, audit, _, _ = _build()
    audit.append("vault_export", "-", f"exported -> {path}")
    print(f"exported vault -> {path}")
    return 0


def cmd_vault_import(args) -> int:
    """Reverse of `vault export` -- see backup.py::import_archive(). Fails
    closed on a wrong passphrase; refuses a target that already has vault
    state present unless --force (full replace, never a merge)."""
    refused = _refuse_agent_vault_copy("vault_import")
    if refused is not None:
        return refused
    try:
        passphrase = _resolve_passphrase("import passphrase: ")
    except ValueError as exc:
        return _err(str(exc))
    try:
        written = import_archive(Path(args.archive), passphrase, force=args.force)
    except ExportError as exc:
        return _err(str(exc))
    # Recorded AFTER the restore, against the now-restored audit.log/.clock
    # -- continues that chain forward as its next real append, the same way
    # `vault_export` continues the source vault's chain rather than being
    # folded into what was archived.
    _, audit, _, _ = _build()
    audit.append("vault_import", "-", f"imported {len(written)} file(s) from {args.archive}")
    print(f"imported {len(written)} file(s): {', '.join(written)}")
    return 0


def _default_inventory_dir() -> Path:
    return Path(os.environ.get("PORTUNUS_INVENTORY_DIR") or (home_path() / "inventory")).expanduser()


def cmd_inventory_export(args) -> int:
    """This instance's metadata-only inventory manifest (PANT-1675): the
    `vault access export` bundle plus host label and keepalive status.
    Copy it to the machine you merge on; it never holds a value."""
    from . import inventory as inventory_mod

    registry, audit, _, _ = _build()
    manifest = inventory_mod.build_manifest(
        registry, load_vault_bindings(), load_rotation_bindings(), host=args.host or "",
    )
    if args.json and not args.out:
        print(json.dumps(manifest, indent=2))
        return 0
    path = Path(args.out).expanduser() if args.out else (
        Path.cwd() / f"portunus-inventory-{manifest['host']}.json")
    path.write_text(json.dumps(manifest, indent=2))
    audit.append("inventory_export", "-",
                 f"exported inventory of {len(manifest['references'])} reference(s) -> {path}")
    print(f"exported inventory for host {manifest['host']}: "
          f"{len(manifest['references'])} reference(s) -> {path}")
    return 0


def cmd_inventory_merge(args) -> int:
    """Credential x instance table over manifests from `inventory export`
    (PANT-1675). Identity is sm_name+provider. --self adds this instance
    live; --dir (default PORTUNUS_INVENTORY_DIR or ~/.portunus/inventory)
    adds every *.json in it. --strict exits 1 when a warning fires."""
    from . import inventory as inventory_mod

    manifests = []
    if args.self_:
        manifests.append(inventory_mod.build_manifest(
            Registry(), load_vault_bindings(), load_rotation_bindings()))
    directory = args.dir if args.dir is not None else (
        str(_default_inventory_dir()) if not args.manifest else None)
    try:
        for path in inventory_mod.manifest_paths(args.manifest or (), directory):
            manifests.append(inventory_mod.load_manifest(path))
        if not manifests:
            return _err("no manifests: pass FILE..., --dir DIR or --self")
        merged = inventory_mod.merge_manifests(manifests)
    except ValueError as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps(merged))
    else:
        print(inventory_mod.render_table(merged))
    return 1 if merged["warnings"] and args.strict else 0


def cmd_vault_access_export(args) -> int:
    """Scoped, plain-JSON, metadata-only bundle of registry+bindings info
    (never a secret value -- see vault_transfer.py) so a second Portunus
    instance can gain working access without a full-vault backup/restore.
    Distinct from `vault export` (backup.py): never passphrase-locked,
    because it structurally cannot contain a secret value."""
    registry, audit, _, _ = _build()
    vault_bindings = load_vault_bindings()
    rotation_bindings = load_rotation_bindings()
    try:
        bundle = build_bundle(
            registry, vault_bindings, rotation_bindings,
            project=args.project, org=args.org, tags=args.tags,
        )
    except ValueError as exc:
        return _err(str(exc))
    path = write_bundle(bundle, args.out)
    audit.append(
        "vault_access_export", "-",
        f"exported {len(bundle['references'])} reference(s) -> {path}",
    )
    print(f"exported {len(bundle['references'])} reference(s) -> {path}")
    return 0


def cmd_vault_access_import(args) -> int:
    """Reverse of `vault access export` -- see vault_transfer.py::import_bundle().
    A per-reference conflict never aborts the batch (matches drop_bulk's own
    precedent); pass --force to overwrite a conflicting entry."""
    try:
        raw = Path(args.bundle).read_text()
    except OSError as exc:
        return _err(f"could not read bundle: {exc}")
    try:
        bundle = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _err(f"invalid bundle JSON: {exc}")

    registry, audit, _, _ = _build()
    vault_bindings = _bindings_to_save(registry)
    rotation_bindings = load_rotation_bindings()
    try:
        report = import_bundle(bundle, registry, vault_bindings, rotation_bindings, force=args.force)
    except ValueError as exc:
        return _err(f"{exc}; nothing was imported")
    save_vault_bindings(vault_bindings)
    # Re-apply only the bundle's providers onto a fresh locked read, so a
    # concurrent writer's binding for any other provider isn't clobbered by
    # the snapshot loaded above. Kept outside import_bundle() so the
    # rotation lock is never held while it takes the registry lock.
    imported = {p: rotation_bindings[p] for p in bundle.get("rotation_bindings", {})}
    update_rotation_bindings(lambda current: current.update(imported))

    audit.append(
        "vault_access_import", "-",
        f"created={len(report['created'])} updated={len(report['updated'])} "
        f"conflicted={len(report['conflicted'])} skipped={len(report['skipped'])} "
        f"from {args.bundle}",
    )
    print(
        f"created {len(report['created'])}, updated {len(report['updated'])}, "
        f"skipped {len(report['skipped'])}, conflicted {len(report['conflicted'])}"
    )
    for conflict in report["conflicted"]:
        print(
            f"  conflict: {conflict['name']} -- "
            f"existing sm_name={conflict['existing_sm_name']!r} backend={conflict['existing_backend']!r} "
            f"vs bundle sm_name={conflict['new_sm_name']!r} backend={conflict['new_backend']!r} "
            f"(use --force to overwrite)"
        )
    for kept in report.get("kept_bindings", []):
        print(f"  binding kept: {kept['project']} -- {kept['error']}")
    return 0


def cmd_vault_access_verify(args) -> int:
    """Real per-reference reachability check -- see vault_transfer.py::
    verify_access(). CLI-only, no MCP tool (design-discussion.md §4):
    triggers real backend API calls across potentially every reference in
    the registry on one invocation, a human-initiated batch operation the
    same way `vault export`/`import` already are."""
    registry, _, _, resolver = _build(project=args.project or "")
    vault_bindings = load_vault_bindings()
    report = verify_access(registry, resolver, vault_bindings, project=args.project)

    print(
        f"reachable {len(report['reachable'])}, "
        f"needs-drop {len(report['needs_drop'])}, "
        f"needs-auth {len(report['needs_auth'])}, "
        f"failed {len(report['failed'])}"
    )
    for entry in report["needs_drop"]:
        print(f"  {entry['name']}: {entry['hint']}")
    for entry in report["needs_auth"]:
        print(f"  {entry['name']}: {entry['hint']}")
    for entry in report["failed"]:
        print(f"  {entry['name']}: {entry['hint']}")
    return 0


# Not 3000: many other dev servers default to it, so `ui open` could land the
# human in the wrong app (GH #251). 127.0.0.1, not localhost, because the UI
# binds 127.0.0.1 and "localhost" may resolve to ::1 first. The UI's npm
# scripts read the same PORTUNUS_UI_PORT, so the two cannot disagree.
_DEFAULT_UI_PORT = 7781


def _default_ui_url() -> str:
    port = os.environ.get("PORTUNUS_UI_PORT", "").strip() or str(_DEFAULT_UI_PORT)
    return f"http://127.0.0.1:{port}"


def _ui_reachable(url: str, timeout: float = 1.5) -> bool:
    """A fast, bounded TCP-connect probe -- never an indefinite hang
    (matches this codebase's own pattern of bounded operations, e.g. the
    registry/audit lock timeouts). Deliberately not an HTTP GET: this only
    needs to know something is listening, not fetch/parse a page."""
    parsed = urlparse(url)
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def cmd_ui_open(args) -> int:
    """Opens the web dashboard for a human -- fire-and-forget, no TTY
    needed, so an agent's own (necessarily non-interactive) tool call can
    actually run this, unlike `portunus drop`'s interactive mode
    (portunus-secure-entry Story 02). Never touches a value: this command
    only ever constructs a URL and calls webbrowser.open() -- the deep
    link (?fulfill=<name>) points at Story 03's own pre-fill wiring in the
    dashboard, which is where a human would actually type the value."""
    if args.fulfill:
        registry, _, _, _ = _build()
        ref = registry.get(args.fulfill)
        if ref is None:
            return _err(f"no reference named {args.fulfill!r}")
        if ref.state != "requested":
            return _err(
                f"{args.fulfill!r} is not a pending request (state={ref.state})"
            )
    result = _open_ui(args.fulfill or "")
    if "error" in result:
        return _err(result["error"])
    print(f"opened {result['url']}")
    return 0


def _open_ui(fulfill: str = "") -> dict:
    """Open the dashboard (optionally at the ?fulfill=<name> deep link).
    Returns {"url"} or {"error"}; shared by `ui open` and `prompt --surface ui`."""
    base_url = os.environ.get("PORTUNUS_UI_URL") or _default_ui_url()
    url = base_url
    if fulfill:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}fulfill={quote(fulfill)}"
    if not _ui_reachable(base_url):
        return {"error": f"no local UI is running at {base_url} -- start one: cd ui && npm run dev"}
    webbrowser.open(url)
    return {"url": url}


def _view_to_dict(view) -> dict:
    return {"name": view.name, "description": view.description, "ref_names": view.ref_names}


def cmd_views_create(args) -> int:
    try:
        view = create_view(args.name, description=args.description or "")
    except ViewError as exc:
        return _err(str(exc))
    print(f"created view {view.name!r}")
    return 0


def cmd_views_add(args) -> int:
    try:
        view = add_to_view(args.name, args.ref_name)
    except ViewError as exc:
        return _err(str(exc))
    print(f"{args.ref_name} -> {view.name} ({len(view.ref_names)} reference(s))")
    return 0


def cmd_views_remove(args) -> int:
    try:
        view = remove_from_view(args.name, args.ref_name)
    except ViewError as exc:
        return _err(str(exc))
    print(f"{args.ref_name} removed from {view.name} ({len(view.ref_names)} reference(s))")
    return 0


def cmd_views_delete(args) -> int:
    print("deleted" if delete_view(args.name) else "no such view")
    return 0


def cmd_views_show(args) -> int:
    views = load_views()
    if args.name:
        view = views.get(args.name)
        if view is None:
            if args.json:
                print(json.dumps({}))
            else:
                print(f"no such view: {args.name}")
            return 0
        views = {args.name: view}
    if args.json:
        print(json.dumps({name: _view_to_dict(v) for name, v in views.items()}))
        return 0
    if not views:
        print("(no views configured)")
        return 0
    for name, v in views.items():
        print(f"  {name}  ({v.description or 'no description'})  -- {len(v.ref_names)} reference(s)")
        for ref_name in v.ref_names:
            print(f"      {{{{secret:{ref_name}}}}}")
    return 0


def _policy_to_dict(p) -> dict:
    return {
        "scope_type": p.scope_type, "scope_value": p.scope_value, "role": p.role,
        "actions": p.actions, "principal": p.principal,
    }


def cmd_roles_set(args) -> int:
    """Writes genuinely persist to roles.json and, as of portunus-petitio-
    rbac Story 02, feed an audit-only evaluation on every resolve -- but
    still never enforced (raised on) until Story 03's opt-in flag. See
    roles.py's own module docstring."""
    actions = [a.strip() for a in args.actions.split(",") if a.strip()] if args.actions else []
    try:
        record = set_policy(args.scope_type, args.scope_value, args.role, actions, principal=args.principal)
    except PolicyError as exc:
        return _err(str(exc))
    _, audit, _, _ = _build()
    audit.append("roles_config_changed", "-", f"set {record.key}")
    print(f"set policy {record.key}: actions={record.actions}")
    return 0


def cmd_roles_delete(args) -> int:
    existed = delete_policy(args.scope_type, args.scope_value, args.role, principal=args.principal)
    if existed:
        _, audit, _, _ = _build()
        audit.append("roles_config_changed", "-", f"deleted {args.scope_type}:{args.scope_value}:{args.role}:{args.principal or '*'}")
    print("deleted" if existed else "no such policy")
    return 0


def cmd_roles_show(args) -> int:
    policies = load_policies()
    if args.scope_type:
        policies = {k: p for k, p in policies.items() if p.scope_type == args.scope_type}
    if args.scope_value:
        policies = {k: p for k, p in policies.items() if p.scope_value == args.scope_value}
    if args.json:
        print(json.dumps({k: _policy_to_dict(p) for k, p in policies.items()}))
        return 0
    if not policies:
        print("(no policies configured -- roles are audit-only, not enforced yet)")
        return 0
    print("NOTE: roles are audit-only -- would-allow/would-deny is logged on every resolve, but never enforced (raised on) yet.")
    for k, p in policies.items():
        principal_note = f" principal={p.principal}" if p.principal else " principal=* (everyone)"
        print(f"  {k}  actions={p.actions}{principal_note}")
    return 0


def cmd_roles_enforce(args) -> int:
    """portunus-petitio-rbac Story 03. Default: off. A scope with zero
    configured policies always allows regardless of this setting --
    enforcement only ever narrows behavior for a scope that has at least
    one policy record (design-discussion.md §5, "permissive-if-
    unconfigured"). Scoped per PORTUNUS_HOME/--home automatically, same as
    roles.json itself."""
    if args.state == "status":
        print(f"enforcement: {'on' if enforcement_is_on() else 'off'}")
        return 0
    set_enforcement(args.state == "on")
    _, audit, _, _ = _build()
    audit.append("roles_config_changed", "-", f"enforce {args.state}")
    print(f"enforcement: {args.state}")
    return 0


def cmd_crawl(args) -> int:
    """Discovery only -- bundles known context for references missing
    metadata, for an LLM/human to read and call `portunus metadata
    confirm`/`portunus_suggest_metadata` against. Never writes a Reference
    field itself, never touches a value."""
    registry, *_ = _build()
    candidates = crawl_candidates(registry, org=args.org, project=args.project)
    if args.json:
        print(json.dumps(candidates))
        return 0
    if not candidates:
        print("(no candidates for metadata or consumer suggestions)")
        return 0
    for c in candidates:
        print(f"  {{{{secret:{c['name']}}}}}  sm_name={c['sm_name']}  group={c['group'] or '-'}")
        for consumer in c.get("suggested", {}).get("consumers", []):
            print(f"    proposed consumer {_consumer_line(consumer)}")
    return 0


def cmd_report(args) -> int:
    """Render current vault state as Markdown -- a real 'deploy docs'
    starting point, independent of whether crawl ever found anything.
    Read-only, metadata-only -- never a value."""
    registry, *_ = _build()
    report = generate_report(registry, org=args.org, project=args.project)
    if args.out:
        Path(args.out).write_text(report)
        print(f"wrote report -> {args.out}")
        return 0
    print(report)
    return 0


def cmd_leak_scan(args) -> int:
    """Scan configured local paths for occurrences of managed secret
    values -- advisory only, never blocks check_injectable/resolve, never
    auto-rotates. Exits non-zero when new findings are found (useful for a
    CI/cron invocation)."""
    registry, audit, broker, resolver = _build()
    result = run_scan(registry, broker, resolver.backend, backend_for=resolver.backend_for)

    if not result.configured_paths and not result.configured_repos:
        if args.json:
            print(json.dumps({"configured": False, "findings": []}))
        else:
            print(
                "(no scan paths or repos configured -- `portunus leak-scan config add-path "
                "<glob>` or `add-repo <path>` first)"
            )
        return 0

    audit.append("leak-scan", "*", f"{len(result.findings)}-new-findings")
    for finding in result.findings:
        audit.append("leak-scan-finding", finding.ref_name, finding.path)

    if args.json:
        print(json.dumps([
            {"ref_name": f.ref_name, "path": f.path, "line_number": f.line_number}
            for f in result.findings
        ]))
    elif not result.findings:
        print("no new findings")
    else:
        for f in result.findings:
            print(f"  LEAK  {{{{secret:{f.ref_name}}}}}  {f.path}:{f.line_number}")
    return 1 if result.findings else 0


def cmd_leak_scan_config_add_path(args) -> int:
    add_scan_path(args.glob)
    print(f"added -> {args.glob}")
    return 0


def cmd_leak_scan_config_remove_path(args) -> int:
    remove_scan_path(args.glob)
    print(f"removed -> {args.glob}")
    return 0


def cmd_leak_scan_config_show(args) -> int:
    paths = load_scan_paths()
    if args.json:
        print(json.dumps(paths))
        return 0
    if not paths:
        print("(no scan paths configured)")
        return 0
    for p in paths:
        print(f"  {p}")
    return 0


def cmd_leak_scan_config_add_repo(args) -> int:
    add_scan_repo(args.repo_path)
    print(f"added repo -> {args.repo_path}")
    return 0


def cmd_leak_scan_config_remove_repo(args) -> int:
    remove_scan_repo(args.repo_path)
    print(f"removed repo -> {args.repo_path}")
    return 0


def cmd_leak_scan_config_show_repos(args) -> int:
    repos = load_scan_repos()
    if args.json:
        print(json.dumps(repos))
        return 0
    if not repos:
        print("(no repos configured)")
        return 0
    for r in repos:
        print(f"  {r}")
    return 0


def cmd_leak_status(args) -> int:
    detail = getattr(args, "detail", False)
    statuses = load_leak_status()
    if args.name:
        status = statuses.get(args.name)
        if status:
            summary = summarize(status, detail=detail)
        else:
            summary = {
                "ref_name": args.name, "severity": None, "finding_count": 0,
                "first_detected_at": None, "last_detected_at": None,
            }
            if detail:
                summary["findings"] = []
                summary["distinct_files"] = 0
        if args.json:
            print(json.dumps(summary))
            return 0
        if summary["severity"] is None:
            print(f"{args.name}: no active findings")
        else:
            print(f"{args.name}: {summary['severity']} ({summary['finding_count']} finding(s))")
        return 0

    active = {name: s for name, s in statuses.items() if s.findings}
    if args.json:
        print(json.dumps([summarize(s, detail=detail) for s in active.values()]))
        return 0
    if not active:
        print("(no references with active leak findings)")
        return 0
    for name in sorted(active):
        summary = summarize(active[name])
        print(f"  {name}: {summary['severity']} ({summary['finding_count']} finding(s))")
    return 0


def cmd_leak_mark_rotated(args) -> int:
    """A human's own assertion that `name` has been rotated at its
    provider -- Portunus cannot verify this independently. Clears active
    findings and resets the escalation clock."""
    _, audit, _, _ = _build()
    mark_rotated(args.name)
    audit.append("leak-mark-rotated", args.name, "ok")
    print(f"marked rotated -> {args.name}")
    return 0


def cmd_metadata_confirm(args) -> int:
    """Apply a pending metadata suggestion after explicit confirmation."""
    registry, audit, _, _ = _build()
    try:
        ref = registry.require(args.name)
    except KeyError:
        return _err(f"unknown reference: {args.name}")
    suggestion = ref.suggested.get(args.field)
    if suggestion is None:
        return _err(f"no pending suggestion for {args.field!r} on {args.name}")
    try:
        if args.field == "consumers":
            suggestion = registry.confirm_consumer_suggestion(args.name)
        else:
            registry.retag(args.name, **{args.field: suggestion["value"]})
            registry.clear_suggestion(args.name, args.field)
    except AmbiguousMatch as exc:
        return _err(f"confirming {args.field!r} would collide with: {', '.join(exc.candidates)}")
    except KeyError:
        return _err(f"no pending suggestion for {args.field!r} on {args.name}")
    audit.append("metadata_confirmed", ref.sm_name, f"{args.field} confirmed (suggested by {suggestion['by']})")
    print(f"confirmed {args.field} for {{{{secret:{args.name}}}}}")
    return 0


def cmd_metadata_reject(args) -> int:
    registry, audit, _, _ = _build()
    try:
        ref = registry.require(args.name)
    except KeyError:
        return _err(f"unknown reference: {args.name}")
    if args.field not in ref.suggested:
        return _err(f"no pending suggestion for {args.field!r} on {args.name}")
    registry.clear_suggestion(args.name, args.field)
    audit.append("metadata_rejected", ref.sm_name, f"{args.field} rejected")
    print(f"rejected {args.field} suggestion for {{{{secret:{args.name}}}}}")
    return 0


def cmd_metadata_pending(args) -> int:
    """List every reference with at least one pending suggestion --
    metadata only, no values (suggestions are never secret values anyway)."""
    registry, *_ = _build()
    result = {}
    for ref in registry:
        if ref.suggested:
            result[ref.name] = {k: v for k, v in ref.suggested.items()}
    if args.json:
        print(json.dumps(result))
        return 0
    if not result:
        print("(no pending suggestions)")
        return 0
    for name, fields in result.items():
        for field_name, info in fields.items():
            print(f"  {{{{secret:{name}}}}}  {field_name}: {info['value']!r} (suggested by {info['by']})")
    return 0


def _build_tree(refs, key_fn=None):
    """refs -> (ungrouped_names, nested_tree_dict, refs_meta_dict).

    `key_fn(ref) -> str` supplies the path to nest under -- defaults to
    `ref.group` (unchanged behavior for every existing caller). A reference
    whose key_fn returns "" lands in `ungrouped` -- never silently dropped
    (Grill H1), same guarantee regardless of which facet is active.
    `related` entries not present in `refs` (the already-filtered result
    set) are marked unresolved, never dropped or erroring -- metadata
    consistency is informational, not fail-closed.
    """
    if key_fn is None:
        key_fn = lambda r: r.group  # noqa: E731
    bindings = load_vault_bindings()
    names = {r.name for r in refs}
    ungrouped = []
    tree: dict = {}
    refs_meta: dict = {}
    for r in refs:
        refs_meta[r.name] = {
            "sm_name": r.sm_name,
            "description": r.description,
            **routing_mod.resolve_backend(r, bindings).metadata(),
            "related": [
                {"name": rel, "unresolved": rel not in names} for rel in r.related
            ],
        }
        path = key_fn(r) or ""
        segments = [s for s in path.split("/") if s] if path else []
        if not segments:
            ungrouped.append(r.name)
            continue
        node = tree
        for seg in segments:
            node = node.setdefault(seg, {})
        node.setdefault("_refs", []).append(r.name)
    return ungrouped, tree, refs_meta


def _related_suffix(name: str, refs_meta: dict) -> str:
    related = refs_meta.get(name, {}).get("related", [])
    if not related:
        return ""
    parts = [
        f"{r['name']}{' (unresolved)' if r['unresolved'] else ''}" for r in related
    ]
    return "  related: " + ", ".join(parts)


def _render_tree_text(ungrouped: list, tree: dict, refs_meta: dict, bucket_label="(ungrouped)") -> str:
    lines: list = []
    def ref_line(name: str) -> str:
        meta = refs_meta[name]
        return (f"{name}{_related_suffix(name, refs_meta)}  "
                f"backend: {meta['resolved_backend']} ({meta['backend_source']})")

    if ungrouped:
        lines.append(bucket_label)
        for name in sorted(ungrouped):
            lines.append(f"  {ref_line(name)}")

    def walk(node: dict, indent: int) -> None:
        for name in sorted(node.get("_refs", [])):
            lines.append(f"{'  ' * indent}{ref_line(name)}")
        for seg in sorted(k for k in node if k != "_refs"):
            lines.append(f"{'  ' * indent}{seg}/")
            walk(node[seg], indent + 1)

    walk(tree, 0)
    return "\n".join(lines)


_TREE_KEY_FNS = {
    "group": (lambda r: r.group, "(ungrouped)"),
    "repo": (lambda r: r.repo, "(no repo set)"),
}


def cmd_tree(args) -> int:
    """LLM-facing relationship/hierarchy query -- metadata only, never a
    value. Every reference with an empty key for the active facet (--by)
    renders under a bucket rather than being silently dropped (Grill H1).
    --by group (the default, unchanged from before this flag existed) nests
    by the free-text group path; --by repo nests by the structured repo
    field instead -- same builder/renderer, different key."""
    registry = Registry()
    refs = list(registry)
    if args.project:
        refs = [r for r in refs if r.project == args.project]
    key_fn, bucket_label = _TREE_KEY_FNS[args.by]
    if not refs:
        if args.json:
            print(json.dumps({"ungrouped": [], "tree": {}, "refs": {}}))
        else:
            print("no references to show")
        return 0
    ungrouped, tree, refs_meta = _build_tree(refs, key_fn=key_fn)
    if args.json:
        print(json.dumps({"ungrouped": sorted(ungrouped), "tree": tree, "refs": refs_meta}))
        return 0
    print(_render_tree_text(ungrouped, tree, refs_meta, bucket_label=bucket_label))
    return 0


def cmd_impact(args) -> int:
    """Blast radius of a reference: every reference reachable through
    `related` (both directions), and every project/repo/file/env/injection
    target those are wired into. Metadata only, never a value, never a
    write -- suggested related links are shown, not applied."""
    registry = Registry()
    if args.depth is not None and args.depth < 1:
        return _err("--depth must be at least 1")
    try:
        result = impact_mod.impact(
            registry, args.name, max_depth=args.depth, suggest=not args.no_suggest,
        )
    except KeyError:
        return _err(f"no reference {args.name!r} in registry")
    if args.json:
        print(json.dumps(result))
        return 0
    print(impact_mod.render_text(result))
    return 0


def cmd_mcp(args) -> int:
    """Start the Portunus MCP stdio server -- a third OSTIARIUS entry point
    (alongside this CLI and the UI's API routes) so other agents/harnesses
    can query and inject secrets directly."""
    from .mcp_server import run_server
    run_server()
    return 0


def cmd_agent_init(args) -> int:
    """Wire the MCP server + usage skills into every detected (or
    explicitly --harness'd) agent CLI on this machine. Idempotent -- safe to
    re-run any time, e.g. after installing a new harness."""
    only = args.harness or None
    result = agent_setup.agent_init(only=only)
    if args.json:
        print(json.dumps(result))
        return 0
    for name, present in result["harnesses"].items():
        if only is not None and name not in only:
            continue
        if not present:
            print(f"{name}: not found on this machine, skipped")
            continue
        registered = result["mcp_registered"].get(name)
        print(f"{name}: MCP server {'registered' if registered else 'FAILED to register'}")
    if result["skills_installed"]:
        print(f"skills installed/updated: {', '.join(result['skills_installed'])}")
    elif "claude" in result["requested"]:
        print("skills: already up to date")
    return 0


def cmd_agent_status(args) -> int:
    """Report which agent CLIs are present, which have the MCP server
    registered, and which usage skills are installed -- never mutates
    anything (use `agent init` for that)."""
    status = agent_setup.agent_status()
    if args.json:
        print(json.dumps(status))
        return 0
    for name, present in status["harnesses"].items():
        if not present:
            print(f"{name}: not found on this machine")
            continue
        registered = status["mcp_registered"].get(name)
        print(f"{name}: present, MCP server {'registered' if registered else 'NOT registered'}")
    installed = [name for name, ok in status["skills"].items() if ok]
    missing = [name for name, ok in status["skills"].items() if not ok]
    print(f"skills installed: {', '.join(installed) if installed else '(none)'}")
    if missing:
        print(f"skills missing: {', '.join(missing)}")
    return 0


def cmd_update_check(args) -> int:
    """Live, read-only check against GitHub releases -- never installs
    anything. Always fresh; ignores any cached result from a background
    check."""
    result = update_mod.check_now()
    if args.json:
        print(json.dumps(result))
        return 0
    if result["error"]:
        print(f"couldn't check for updates: {result['error']}")
        return 1
    if result["update_available"]:
        print(f"portunus {result['latest']} is available (you have {result['current']})")
        print("run `portunus update run` to upgrade")
    else:
        print(f"up to date (v{result['current']})")
    return 0


def cmd_update_run(args) -> int:
    """The one mutating path in this whole feature. Always re-checks live
    first (never trusts a stale cache to decide whether to install
    something), refuses on a dev/editable checkout, and requires either an
    interactive confirmation or --yes before ever calling apply_update --
    never a silent unattended swap, same posture as the desktop app."""
    if update_mod.is_dev_checkout():
        print("this looks like a dev/editable install (inside a git checkout) -- "
              "run `git pull` instead, `update run` refuses to touch it")
        return 1
    result = update_mod.check_now()
    if result["error"]:
        print(f"couldn't check for updates: {result['error']}")
        return 1
    if not result["update_available"]:
        print(f"already up to date (v{result['current']})")
        return 0
    tag = result["latest"]
    if not args.yes:
        if not sys.stdin.isatty():
            print(f"{tag} is available (you have {result['current']}) -- re-run with --yes to install non-interactively")
            return 1
        answer = input(f"{tag} is available (you have {result['current']}). Install now? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("not updating")
            return 0
    ok = update_mod.apply_update(tag)
    if not ok:
        print(f"update to {tag} failed")
        return 1
    print(f"updated to {tag}")
    return 0


# --- parser --------------------------------------------------------------

# --- identity tokens / Anthropic Workload Identity Federation (PANT-1406) ---
def _sleep_until_signal(refresher) -> int:
    """Run `refresher.loop()` in the foreground until SIGTERM/SIGINT."""
    import signal as _signal

    def _stop(_signum, _frame):
        refresher.stop()

    for s in (_signal.SIGTERM, _signal.SIGINT):
        try:
            _signal.signal(s, _stop)
        except (ValueError, OSError):
            pass
    try:
        refresher.loop()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_identity_token_mint(args) -> int:
    """Mint an OIDC identity token into --out (0600) and report its claims --
    never the token. --watch keeps it fresh until interrupted."""
    try:
        minter = IdentityTokenMinter(
            audience=args.audience, source=args.source, service_account=args.service_account,
            account=args.account, wif_audience=args.wif_audience,
            token_source=EnvOIDCTokenSource() if args.source == "wif" else None,
        )
        refresher = TokenRefresher(minter, Path(args.out), margin=args.refresh_margin)
        minted = refresher.run_once()
    except AuthError as exc:
        return _err(str(exc))
    print(f"wrote {refresher.path} {minted.describe()}")
    if not args.watch:
        return 0
    sys.stdout.flush()
    return _sleep_until_signal(refresher)


def _fed_profile_dict(p) -> dict:
    from dataclasses import asdict as _asdict
    d = _asdict(p)
    d["token_file"] = str(p.resolved_token_file())
    return d


def cmd_fed_set(args) -> int:
    try:
        p = anthropic_federation.upsert(
            args.name, organization_id=args.organization_id, federation_rule_id=args.rule_id,
            service_account_id=args.service_account_id, workspace_id=args.workspace_id,
            token_file=args.token_file, audience=args.audience, source=args.source,
            impersonate_service_account=args.impersonate_service_account,
            gcloud_account=args.gcloud_account, wif_audience=args.wif_audience,
            refresh_margin=args.refresh_margin, note=args.note,
        )
    except anthropic_federation.FederationError as exc:
        return _err(str(exc))
    print(f"saved anthropic federation profile {p.name} (rule {p.federation_rule_id}, token file {p.resolved_token_file()})")
    return 0


def cmd_fed_list(args) -> int:
    try:
        profiles = anthropic_federation.load()
    except anthropic_federation.FederationError as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps([_fed_profile_dict(p) for _, p in sorted(profiles.items())], indent=2))
        return 0
    if not profiles:
        print("no anthropic federation profiles (add one: portunus anthropic-federation set NAME ...)")
    for name, p in sorted(profiles.items()):
        sa = p.service_account_id or "-"
        print(f"{name}\torg={p.organization_id}\trule={p.federation_rule_id}\tsvac={sa}\tsource={p.source}"
              + (f"\t{p.note}" if p.note else ""))
    return 0


def cmd_fed_show(args) -> int:
    try:
        p = anthropic_federation.get(args.name)
    except anthropic_federation.FederationError as exc:
        return _err(str(exc))
    d = _fed_profile_dict(p)
    if args.json:
        print(json.dumps(d, indent=2))
    else:
        for k, v in d.items():
            print(f"{k}: {v}")
    return 0


def cmd_fed_remove(args) -> int:
    try:
        anthropic_federation.remove(args.name)
    except anthropic_federation.FederationError as exc:
        return _err(str(exc))
    print(f"removed anthropic federation profile {args.name} (token file left in place)")
    return 0


def cmd_fed_env(args) -> int:
    """Shell lines (or JSON) that point a workload at the profile. IDs and a
    path only -- the env carries no secret."""
    try:
        p = anthropic_federation.get(args.name)
    except anthropic_federation.FederationError as exc:
        return _err(str(exc))
    if args.json:
        print(json.dumps({"set": anthropic_federation.federation_vars(p),
                          "unset": anthropic_federation.unset_vars(p)}, indent=2))
    else:
        print("\n".join(anthropic_federation.shell_lines(p)))
    return 0


def cmd_fed_refresh(args) -> int:
    try:
        p = anthropic_federation.get(args.name)
        minter = p.minter(token_source=EnvOIDCTokenSource() if p.source == "wif" else None)
        refresher = TokenRefresher(minter, p.resolved_token_file(), margin=p.refresh_margin)
        minted = refresher.run_once()
    except (anthropic_federation.FederationError, AuthError) as exc:
        return _err(str(exc))
    print(f"wrote {refresher.path} {minted.describe()}")
    if not args.watch:
        return 0
    sys.stdout.flush()
    return _sleep_until_signal(refresher)


def _token_file_state(p) -> dict:
    path = p.resolved_token_file()
    state = {"profile": p.name, "token_file": str(path), "present": path.exists()}
    if not path.exists():
        return state
    try:
        claims = decode_identity_claims(path.read_text())
    except (OSError, AuthError) as exc:
        state["error"] = str(exc)
        return state
    exp = int(claims.get("exp", 0) or 0)
    state.update(aud=claims.get("aud", ""), email=claims.get("email", ""), expires_at=exp,
                 remaining_seconds=exp - int(time.time()) if exp else None)
    return state


def cmd_fed_status(args) -> int:
    """What would stop a federated run: outranking creds in this env, an
    apiKeyHelper in Claude settings, a missing/expired token file. Names only."""
    try:
        profiles = anthropic_federation.load()
        if args.name:
            profiles = {args.name: anthropic_federation.get(args.name)}
    except anthropic_federation.FederationError as exc:
        return _err(str(exc))
    env_conflicts = anthropic_federation.conflicts()
    settings_conflicts = anthropic_federation.claude_settings_conflicts()
    tokens = [_token_file_state(p) for _, p in sorted(profiles.items())]
    if args.json:
        print(json.dumps({"env_conflicts": env_conflicts, "settings_conflicts": settings_conflicts,
                          "profiles": tokens}, indent=2))
    else:
        if env_conflicts:
            print("outranking credentials in this environment (exec strips them; a bare `claude` would use them): "
                  + ", ".join(env_conflicts))
        for c in settings_conflicts:
            print(f"Claude settings outrank federation: {c}")
        for t in tokens:
            if not t["present"]:
                print(f"{t['profile']}: no token file yet ({t['token_file']}); run `portunus anthropic-federation refresh {shlex.quote(t['profile'])}`")
            elif "error" in t:
                print(f"{t['profile']}: token file unreadable: {t['error']}")
            else:
                rem = t["remaining_seconds"]
                state = "EXPIRED" if rem is not None and rem <= 0 else f"{rem}s left"
                print(f"{t['profile']}: {t['token_file']} aud={t['aud']} email={t['email']} {state}")
    bad = settings_conflicts or any(
        not t["present"] or "error" in t or (t.get("remaining_seconds") or 0) <= 0 for t in tokens)
    return 1 if (args.strict and bad) else 0


def cmd_fed_verify(args) -> int:
    """Mint a fresh JWT in memory and do one live exchange at Anthropic.
    Reports only token_type/expires_in/scope; neither token is shown or kept."""
    try:
        p = anthropic_federation.get(args.name)
        minted = p.minter(token_source=EnvOIDCTokenSource() if p.source == "wif" else None).mint()
        result = anthropic_federation.exchange(p, minted.token)
    except (anthropic_federation.FederationError, AuthError) as exc:
        return _err(str(exc))
    print(f"exchange ok for {p.name}: {minted.describe()} -> "
          + " ".join(f"{k}={v}" for k, v in result.items()))
    return 0


def cmd_fed_exec(args) -> int:
    cmd = list(args.command or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    try:
        p = anthropic_federation.get(args.name)
        minter = p.minter(token_source=EnvOIDCTokenSource() if p.source == "wif" else None)
        return anthropic_federation.run_exec(p, cmd, minter=minter)
    except (anthropic_federation.FederationError, AuthError) as exc:
        return _err(str(exc))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="portunus", description=__doc__.split("\n")[0])
    p.add_argument("--version", action="version", version=f"portunus {__version__}")
    p.add_argument(
        "--home", default="",
        help="explicit vault path for this invocation only, overrides PORTUNUS_HOME "
             "(cross-repo targeting -- not automatic multi-vault search)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("reg", help="manage the reference registry")
    rs = r.add_subparsers(dest="action", required=True)
    rs.add_parser("show", help="list references")
    a = rs.add_parser("add", help="register a reference (name -> SM name)")
    a.add_argument("name")
    a.add_argument("sm_name")
    a.add_argument("--scope", default="")
    a.add_argument("--kind", default="")
    a.add_argument("--org", default="", help="organizational umbrella above project, e.g. firefly-events")
    a.add_argument("--project", default="")
    a.add_argument("--description", default="", help="what this secret is")
    a.add_argument("--account", default=None,
                    help="whose it is: an email, a username or a business name. Shown when access "
                         "is asked for; never a secret")
    a.add_argument("--purpose", default="", help="what this secret is for")
    a.add_argument("--injected-as", default="",
                    help="comma-separated env=target pairs, e.g. prod=env:STRIPE_KEY")
    a.add_argument("--group", default="", help="hierarchical path, e.g. project-y/supabase/auth")
    a.add_argument("--related", default="", help="comma-separated reference names")
    a.add_argument("--repo", default="", help="the git repo that consumes this secret")
    a.add_argument("--provider", default="")
    rm = rs.add_parser("rm", help="remove a reference (registry entry only by default)")
    rm.add_argument("name")
    rm.add_argument("--purge-value", action="store_true",
                    help="also delete the stored value; refused while another reference "
                         "shares the same backend + sm_name")
    reg_missing = rs.add_parser(
        "missing", help="list entries an agent can't find by search (no description, "
                        "purpose or tags) and the command that fixes each")
    reg_missing.add_argument("--json", action="store_true", help="machine-readable output")
    reg_json = rs.add_parser("json", help="dump the registry as JSON")
    reg_json.add_argument("--with-backend", action="store_true", help="include effective routing metadata")
    r.set_defaults(func=cmd_reg)

    consumers = sub.add_parser(
        "consumers", help="list, add or remove consumers of a reference (metadata only)",
        usage="portunus consumers <ref> | consumers add|rm <ref> <consumer> [options]",
    )
    consumers.add_argument("action_or_ref", metavar="ref|add|rm")
    consumers.add_argument("ref", nargs="?")
    consumers.add_argument("consumer", nargs="?")
    consumers.add_argument("--kind", choices=CONSUMER_KINDS)
    consumers.add_argument("--host")
    consumers.add_argument("--via", help="env:VAR, file:path, or exec")
    consumers.add_argument("--note", help="optional metadata for add")
    consumers.add_argument("--json", action="store_true")
    consumers.set_defaults(func=cmd_consumers)

    uses = sub.add_parser("uses", help="find the references used by a consumer")
    uses.add_argument("consumer", help="consumer name or hyphen-delimited family")
    uses.add_argument("--host", help="filter by exact consumer host")
    uses.add_argument("--json", action="store_true")
    uses.set_defaults(func=cmd_uses)

    ls = sub.add_parser(
        "list",
        help="list every reference for a project (metadata only, never a value)",
    )
    ls.add_argument("--project", required=True)
    ls.add_argument("--provider", default="")
    ls.add_argument("--env", default="")
    ls.add_argument("--json", action="store_true", help="machine-readable output")
    ls.set_defaults(func=cmd_list)

    sc = sub.add_parser(
        "search",
        help="free-text search across all secrets by name, description, purpose, tags, group "
             "(metadata only, never a value)",
    )
    sc.add_argument("query", help="text to search for (case-insensitive substring match)")
    sc.add_argument("--project", default="", help="scope to one project")
    sc.add_argument("--provider", default="", help="scope to one provider")
    sc.add_argument("--env", default="", help="scope to one environment")
    sc.add_argument("--state", default="", help="scope to one lifecycle state (e.g. enabled, requested)")
    sc.add_argument("--json", action="store_true", help="machine-readable output")
    sc.set_defaults(func=cmd_search)

    fd = sub.add_parser("find", help="find a reference by tags (metadata only, never a value)")
    fd.add_argument("--tags", required=True,
                     help="comma-separated k=v pairs, e.g. provider=vercel,project=example.com")
    fd.set_defaults(func=cmd_find)

    inj = sub.add_parser("inject", help="resolve by tags and inject at a boundary target")
    inj.add_argument("--tags", required=True,
                      help="comma-separated k=v pairs, e.g. provider=vercel,project=example.com")
    inj.add_argument("--target", required=True, choices=("env", "file"))
    inj.add_argument("--var", default="", help="target env var name (--target env)")
    inj.add_argument("--path", default="", help="target file path (--target file)")
    inj.add_argument("--format", dest="format", default="", choices=("", "env", "json", "yaml"),
                      help="target file format (--target file)")
    inj.add_argument("--key", default="", help="key to template the value under (--target file)")
    inj.add_argument("--mode", default="", choices=("", "0600", "0640", "0660"),
                      help="file mode (--target file; default 0600). 0640/0660 with --group "
                           "lets a caller running as another uid read the file")
    inj.add_argument("--group", default="",
                      help="group name or gid to own the file (--target file); portunus must "
                           "belong to it, or it must be the directory's setgid group")
    inj.add_argument("--replace", action="store_true",
                      help="(--target file) replace an existing regular file at --path. Without it "
                           "inject refuses any existing file, and a symlink is refused either way")
    inj.add_argument("--json", action="store_true",
                      help="print {message, file: {uid, gid, mode, readable_by}} on success")
    inj.set_defaults(func=cmd_inject)

    ask = sub.add_parser("ask", help="semantic front door: natural-language request -> injection")
    ask.add_argument("request", help='e.g. "the vercel secret for example.com"')
    ask.add_argument("--target", choices=("env", "file"), default="",
                      help="required to actually inject; omit to only resolve+report")
    ask.add_argument("--var", default="", help="target env var name (--target env)")
    ask.add_argument("--path", default="", help="target file path (--target file)")
    ask.add_argument("--format", dest="format", default="", choices=("", "env", "json", "yaml"),
                      help="target file format (--target file)")
    ask.add_argument("--key", default="", help="key to template the value under (--target file)")
    ask.add_argument("--mode", default="", choices=("", "0600", "0640", "0660"),
                      help="file mode (--target file; default 0600), as for inject")
    ask.add_argument("--group", default="", help="group name or gid to own the file (--target file), as for inject")
    ask.add_argument("--replace", action="store_true",
                      help="(--target file) replace an existing regular file at --path, as for inject")
    ask.add_argument("--json", action="store_true", help="machine-readable output for resolve-only calls (UI consumer)")
    ask.add_argument("--name", default="", help="required for an 'add' request, e.g. --name vercel-example")
    ask.add_argument("--tags", default="",
                      help="required for an 'add' request: comma-separated k=v pairs, e.g. provider=vercel,project=example.com")
    ask.set_defaults(func=cmd_ask)

    rt = sub.add_parser("retag", help="update a reference's org/provider/project/env/tags/metadata in place")
    rt.add_argument("name")
    rt.add_argument("--org", default="", help="organizational umbrella above project, e.g. firefly-events")
    rt.add_argument("--provider", default="")
    rt.add_argument("--project", default="")
    rt.add_argument("--env", default="")
    rt.add_argument("--tags", default="", help="comma-separated k=v pairs, replaces the open tags dict")
    rt.add_argument("--description", default="", help="what this secret is")
    rt.add_argument("--account", default=None,
                    help="whose it is: an email, a username or a business name. Shown when access "
                         "is asked for; never a secret. An empty value clears it")
    rt.add_argument("--purpose", default="", help="what this secret is for")
    rt.add_argument("--injected-as", default="",
                     help="comma-separated env=target pairs, replaces the injected_as dict")
    rt.add_argument("--group", default="", help="hierarchical path, e.g. project-y/supabase/auth")
    rt.add_argument("--related", default="", help="comma-separated reference names, replaces the related list")
    rt.add_argument("--repo", default="", help="the git repo that consumes this secret")
    rt.add_argument("--source-files", default="",
                     help="comma-separated file paths in that repo, replaces the source_files list")
    rt.add_argument(
        "--backend", default="",
        choices=("", "default", "local", "gcp", "aws", "vault", "infisical", "doppler",
                 "onepassword", "azure", "oauth", "chrome", "bitwarden", "keychain"),
        help="pin which backend this reference resolves from ('default' clears the pin so it "
             "follows the project's VaultBinding). Metadata only: it does not move the value",
    )
    rt.set_defaults(func=cmd_retag)

    rtb = sub.add_parser(
        "retag-bulk",
        help="retag every reference whose group starts with a prefix -- backfilling repo/"
             "source_files across many already-grouped references in one call",
    )
    rtb.add_argument("--group-prefix", required=True,
                      help="plain string prefix matched against each reference's group")
    rtb.add_argument("--org", default="", help="organizational umbrella above project, e.g. firefly-events")
    rtb.add_argument("--repo", default="", help="the git repo that consumes these secrets")
    rtb.add_argument("--source-files", default="",
                      help="comma-separated file paths, replaces the source_files list")
    rtb.add_argument("--dry-run", action="store_true",
                      help="report what WOULD change; makes zero writes")
    rtb.add_argument("--json", action="store_true", help="machine-readable output")
    rtb.set_defaults(func=cmd_retag_bulk)

    ses = sub.add_parser("session", help="browser/login session storage (local-encrypted backend only)")
    ses_sub = ses.add_subparsers(dest="action", required=True)

    ses_store = ses_sub.add_parser("store", help="store a session (value via --stdin or --value-file, never inline)")
    ses_store.add_argument("site")
    ses_store.add_argument("account")
    ses_store.add_argument("--ttl-seconds", type=int, required=True)
    ses_store.add_argument("--rotation-interval-seconds", type=int, default=None)
    ses_store.add_argument(
        "--org", default="", help="scope metadata for the session-access policy gate (optional)",
    )
    ses_store.add_argument("--project", default="")
    ses_store.add_argument("--env", default="")
    ses_store.add_argument("--repo", default="")
    ses_src = ses_store.add_mutually_exclusive_group(required=True)
    ses_src.add_argument("--stdin", action="store_true", help="read the session JSON from stdin")
    ses_src.add_argument("--value-file", help="read the session JSON from this local file")
    ses_store.set_defaults(func=cmd_session_store)

    ses_load = ses_sub.add_parser("load", help="load a session -- writes a 0600 tempfile, prints only the path")
    ses_load.add_argument("site")
    ses_load.add_argument("account")
    ses_load.add_argument("--allow-expired", action="store_true")
    ses_load.set_defaults(func=cmd_session_load)

    ses_inspect = ses_sub.add_parser("inspect", help="show session metadata only (never the payload)")
    ses_inspect.add_argument("site")
    ses_inspect.add_argument("account")
    ses_inspect.add_argument("--json", action="store_true")
    ses_inspect.set_defaults(func=cmd_session_inspect)

    ses_list = ses_sub.add_parser("list", help="list every stored session's metadata (never a payload)")
    ses_list.add_argument("--json", action="store_true")
    ses_list.set_defaults(func=cmd_session_list)

    ses_remove = ses_sub.add_parser("remove", help="remove a stored session")
    ses_remove.add_argument("site")
    ses_remove.add_argument("account")
    ses_remove.set_defaults(func=cmd_session_remove)

    oa = sub.add_parser(
        "oauth", help="OAuth credential storage (local-encrypted backend only) -- see backend=oauth",
    )
    oa_sub = oa.add_subparsers(dest="action", required=True)

    oa_store = oa_sub.add_parser(
        "store", help="store an OAuth credential bundle (value via --stdin or --value-file, never inline)",
    )
    oa_store.add_argument("provider")
    oa_store.add_argument("account")
    oa_src = oa_store.add_mutually_exclusive_group(required=True)
    oa_src.add_argument("--stdin", action="store_true", help="read the credential JSON from stdin")
    oa_src.add_argument("--value-file", help="read the credential JSON from this local file")
    oa_store.set_defaults(func=cmd_oauth_store)

    oa_list = oa_sub.add_parser("list", help="list every stored OAuth credential's metadata (never a payload)")
    oa_list.add_argument("--json", action="store_true")
    oa_list.set_defaults(func=cmd_oauth_list)

    oa_remove = oa_sub.add_parser("remove", help="remove a stored OAuth credential")
    oa_remove.add_argument("provider")
    oa_remove.add_argument("account")
    oa_remove.set_defaults(func=cmd_oauth_remove)

    br = sub.add_parser(
        "browser",
        help="Chrome saved-login discovery (metadata only), and typing a secret into a tab (fill)",
    )
    br_sub = br.add_subparsers(dest="action", required=True)

    br_profiles = br_sub.add_parser(
        "profiles", help="list discovered Chrome profiles and which store protects each",
    )
    br_profiles.add_argument("--json", action="store_true")
    br_profiles.set_defaults(func=cmd_browser_profiles)

    br_list = br_sub.add_parser(
        "list", help="list (origin, username) pairs for one Chrome profile's saved logins",
    )
    br_list.add_argument("--profile", required=True)
    br_list.add_argument("--json", action="store_true")
    br_list.set_defaults(func=cmd_browser_list)

    br_fill = br_sub.add_parser(
        "fill",
        help="type a secret into fields of a browser tab over CDP -- the value never passes through you",
    )
    br_fill.add_argument("name", help="reference name, optionally name#key for a structured secret")
    br_fill.add_argument("--field", action="append", required=True, metavar="KEY=SELECTOR",
                         help="repeatable. KEY of a structured secret (empty: the whole value, or the "
                              "#key of NAME) = CSS selector matching exactly one element across the tab "
                              "and its frames. Append @https://origin to only look in that frame")
    br_fill.add_argument("--tab", default="", help="target id, or a fragment of the tab's URL or title")
    br_fill.add_argument("--cdp", default="",
                         help="DevTools endpoint on loopback (default $PORTUNUS_BROWSER_CDP, "
                              "else http://127.0.0.1:9222)")
    br_fill.add_argument("--json", action="store_true")
    br_fill.set_defaults(func=cmd_browser_fill)

    br_allow = br_sub.add_parser("allow", help="let `browser fill` type a reference into these origins")
    br_allow.add_argument("name")
    br_allow.add_argument("origins", nargs="+", metavar="ORIGIN", help="e.g. https://checkout.stripe.com")
    br_allow.set_defaults(func=cmd_browser_allow)

    br_disallow = br_sub.add_parser("disallow", help="remove origins from a reference's fill allow-list")
    br_disallow.add_argument("name")
    br_disallow.add_argument("origins", nargs="*", metavar="ORIGIN")
    br_disallow.add_argument("--all", action="store_true", help="clear the whole list")
    br_disallow.set_defaults(func=cmd_browser_disallow)

    br_origins = br_sub.add_parser("origins", help="show the origins a reference may be typed into")
    br_origins.add_argument("name")
    br_origins.add_argument("--json", action="store_true")
    br_origins.set_defaults(func=cmd_browser_origins)

    br_update = br_sub.add_parser(
        "update",
        help="set a Chrome saved login's password (Portunus-owned test profiles) to a reference's value, "
             "verified by digest",
    )
    br_update.add_argument("target", metavar="CHROME_REF",
                           help="registered chrome reference, or chrome:<profile>:<origin>:<username>")
    br_update.add_argument("--from", dest="source", required=True, metavar="REF",
                           help="Portunus reference holding the new value (resolved only at the delivery boundary)")
    br_update.add_argument("--user-data-dir", default="",
                           help="Chrome profile root; a Portunus-owned test profile "
                                "(default: Chrome's own, which has no write-back driver)")
    br_update.add_argument("--dry-run", action="store_true",
                           help="print the plan (metadata only) and write nothing")
    br_update.add_argument("--yes", action="store_true",
                           help="consent without the interactive confirm (recorded in the audit entry)")
    br_update.add_argument("--chrome", default="",
                           help="Chrome binary (default $PORTUNUS_CHROME_BINARY, else found on PATH)")
    br_update.add_argument("--json", action="store_true")
    br_update.set_defaults(func=cmd_browser_update)

    inf = sub.add_parser(
        "infisical",
        help="Infisical project/environment mappings for backend=infisical (no values)",
    )
    inf_sub = inf.add_subparsers(dest="action", required=True)
    inf_map = inf_sub.add_parser("map", help="map a Portunus project to an Infisical project/environment")
    inf_map.add_argument("project", help="Portunus project name (the reference's project)")
    inf_map.add_argument("--project-id", default="", help="Infisical project (workspace) id")
    inf_map.add_argument("--env", default="", help="Infisical environment slug, e.g. dev / prod")
    inf_map.add_argument("--path", default="", help="base folder for plain sm_names (default /)")
    inf_map.add_argument("--site-url", default="",
                         help="self-hosted Infisical URL (default $INFISICAL_SITE_URL or app.infisical.com)")
    inf_map.add_argument("--client-id-ref", default="",
                         help=f"local-vault sm_name holding the machine identity client id")
    inf_map.add_argument("--client-secret-ref", default="",
                         help="local-vault sm_name holding the machine identity client secret")
    inf_map.add_argument("--remove", action="store_true", help="delete this project's mapping")
    inf_map.set_defaults(func=cmd_infisical_map)
    inf_status = inf_sub.add_parser("status", help="list mappings and credential sources")
    inf_status.add_argument("--check", action="store_true",
                            help="also perform a universal-auth login per mapping (exit 1 on failure)")
    inf_status.add_argument("--json", action="store_true")
    inf_status.set_defaults(func=cmd_infisical_status)

    bw = sub.add_parser(
        "bitwarden",
        help="Bitwarden vault discovery via the `bw` CLI (metadata only -- see backend=bitwarden for resolving a value)",
    )
    bw_sub = bw.add_subparsers(dest="action", required=True)
    bw_status = bw_sub.add_parser("status", help="is the Bitwarden vault reachable and unlocked?")
    bw_status.add_argument("--json", action="store_true")
    bw_status.set_defaults(func=cmd_bitwarden_status)
    bw_list = bw_sub.add_parser(
        "list", help="list Bitwarden items (id, name, username, URIs -- never a value)",
    )
    bw_list.add_argument("--search", default="", help="filter like `bw list items --search`")
    bw_list.add_argument("--register", action="store_true",
                         help="write login items as state=requested backend=bitwarden references")
    bw_list.add_argument("--json", action="store_true")
    bw_list.set_defaults(func=cmd_bitwarden_list)

    dr = sub.add_parser(
        "drop",
        help="put a secret INTO Arca (local-encrypted); lands state=dropped",
    )
    dr.add_argument("name", help="reference name, e.g. shared-anthropic")
    dr.add_argument("sm_name", help="vault key, e.g. demo-shared-anthropic")
    dr.add_argument("--scope", default="")
    dr.add_argument("--kind", default="")
    dr.add_argument("--org", default="", help="organizational umbrella above project, e.g. firefly-events")
    dr.add_argument("--provider", default="")
    dr.add_argument("--project", default="")
    dr.add_argument("--env", default="")
    dr.add_argument("--tags", default="", help="comma-separated k=v pairs, e.g. team=platform")
    dr.add_argument("--description", default="", help="what this secret is")
    dr.add_argument("--account", default=None,
                    help="whose it is: an email, a username or a business name. Shown when access "
                         "is asked for; never a secret")
    dr.add_argument("--purpose", default="", help="what this secret is for")
    dr.add_argument("--injected-as", default="",
                     help="comma-separated env=target pairs, e.g. prod=env:STRIPE_KEY")
    dr.add_argument("--group", default="", help="hierarchical path, e.g. project-y/supabase/auth")
    dr.add_argument("--related", default="", help="comma-separated reference names")
    dr.add_argument("--repo", default="", help="the git repo that consumes this secret")
    dr.add_argument("--source-files", default="",
                     help="comma-separated file paths in that repo declaring/referencing this secret")
    dr.add_argument(
        "--backend",
        choices=("", "local", "gcp", "aws", "vault", "infisical", "doppler", "onepassword", "azure", "oauth", "chrome", "bitwarden", "keychain"),
        default="",
        help="which backend this reference resolves from (default: local -- where drop "
             "writes the value; a remote backend here means you will push it there "
             "yourself, until then it resolves from the local copy)",
    )
    dr.add_argument(
        "--keep-whitespace", action="store_true",
        help="keep leading/trailing whitespace in the value (only the final newline is "
             "removed); implied by --kind password",
    )
    dr.add_argument(
        "--type", dest="secret_type", choices=tuple(_SECRET_TYPE_ARGS), default="secret",
        help="totp: the value is an otpauth:// URI or base32 setup key -- only `portunus otp` "
             "ever reads it back, as the current code; recovery-code: a one-time 2FA recovery "
             "code, gated, burned (state=used) after one resolve",
    )
    src = dr.add_mutually_exclusive_group(required=False)
    src.add_argument("--qr", metavar="IMAGE",
                     help="import a totp seed from an authenticator-setup QR image (needs zbarimg); "
                          "implies --type totp")
    src.add_argument("--stdin", action="store_true", help="read the value from stdin")
    src.add_argument(
        "--value-file",
        help="read the value from this local file (default, if neither this nor --stdin is "
             "given: prompt interactively, masked, twice)",
    )
    dr.set_defaults(func=cmd_drop)

    pr = sub.add_parser(
        "prompt",
        help="have the HUMAN enter a secret in a dialog/terminal window; the caller only "
             "gets metadata back (for agents)",
    )
    pr.add_argument("name", help="reference name, e.g. sudo-password")
    pr.add_argument("sm_name", help="vault key, e.g. demo-sudo")
    pr.add_argument("--scope", default="")
    pr.add_argument("--kind", default="password",
                    help="default password (leading/trailing whitespace is kept). card asks "
                         "for a payment card's fields, checks them and shows it only as "
                         "brand + last four")
    pr.add_argument("--org", default="")
    pr.add_argument("--provider", default="")
    pr.add_argument("--project", default="")
    pr.add_argument("--env", default="")
    pr.add_argument("--tags", default="", help="comma-separated k=v pairs")
    pr.add_argument("--description", default="", help="shown to the human in the prompt")
    pr.add_argument("--account", default=None,
                    help="whose it is: an email, a username or a business name. Shown when access "
                         "is asked for; never a secret")
    pr.add_argument("--purpose", default="")
    pr.add_argument("--group", default="")
    pr.add_argument("--repo", default="")
    pr.add_argument("--enable", action="store_true",
                    help="set state=enabled after storing (default: lands state=dropped)")
    pr.add_argument("--gate", action="store_true",
                    help="require `portunus approve` before each use")
    pr.add_argument("--confirm", action="store_true",
                    help="ask twice in dialog surfaces (terminal surfaces always ask twice)")
    pr.add_argument("--surface", default="auto", choices=("auto",) + prompt_mod.SURFACES,
                    help="input surface (default auto: the T3 Code card inside a T3 Code "
                         "thread, else the first available desktop dialog, then a terminal "
                         "window; PORTUNUS_PROMPT_SURFACE overrides the pick). ui opens the "
                         "dashboard and returns pending. t3 returns a handoff for the T3 "
                         "Code secret card; finish it with --value-file")
    pr.add_argument("--value-file", action="append", default=[],
                    help="finish a t3 prompt: the absolute path the T3 Code card returned. "
                         "The value is stored and the file is deleted. For --kind card, "
                         "FIELD=PATH once per field (number, expiry, cvc, name, postal)")
    pr.add_argument("--timeout", type=int, default=prompt_mod.DEFAULT_TIMEOUT,
                    help="seconds to wait for the human (default %(default)s)")
    pr.add_argument("--type", dest="secret_type", choices=tuple(_SECRET_TYPE_ARGS), default="secret",
                    help="totp: the human enters an otpauth:// URI or base32 setup key; "
                         "recovery-code: a one-time 2FA recovery code (always gated)")
    pr.set_defaults(func=cmd_prompt)

    otp = sub.add_parser(
        "otp",
        help="print the current code of a totp reference (never the seed); gated + audited",
    )
    otp.add_argument("name", help="totp reference name")
    otp.add_argument("--json", action="store_true",
                     help='print {"code", "seconds_left", "period", "digits"}')
    otp.set_defaults(func=cmd_otp)

    tty = sub.add_parser("_tty-entry")
    tty.add_argument("fifo")
    tty.add_argument("--banner", default="")
    tty.add_argument("--card", action="store_true")
    tty.set_defaults(func=cmd_tty_entry)

    t3 = sub.add_parser(
        "t3",
        help="T3 Code integration: let T3 Code's secret-provider slot read from the vault "
             "through a 1Password-CLI-compatible `op` launcher",
    )
    t3_sub = t3.add_subparsers(dest="action", required=True)

    t3_status = t3_sub.add_parser(
        "status", help="show whether the reader is enabled, which `op` is on PATH and what "
                       "to type into T3 Code -- never mutates anything",
    )
    t3_status.add_argument("--json", action="store_true")
    t3_status.set_defaults(func=cmd_t3_status)

    t3_enable = t3_sub.add_parser(
        "enable", help="allow T3 Code to read from the vault through the `op` launcher",
    )
    t3_enable.set_defaults(func=cmd_t3_enable)

    t3_disable = t3_sub.add_parser("disable", help="refuse every read through the `op` launcher")
    t3_disable.set_defaults(func=cmd_t3_disable)

    t3_install = t3_sub.add_parser(
        "install-shim", help="write the `op` launcher T3 Code's 1Password provider runs",
    )
    t3_install.add_argument(
        "--dir", default="",
        help="directory to write `op` into (default: next to the `portunus` executable, "
             "else ~/.local/bin); it must be on the PATH of the T3 Code server",
    )
    t3_install.add_argument(
        "--force", action="store_true",
        help="install even when an `op` that is not ours (the 1Password CLI) is in the way",
    )
    t3_install.set_defaults(func=cmd_t3_install_shim)

    t3_uninstall = t3_sub.add_parser(
        "uninstall-shim", help="remove the `op` launcher (only one Portunus wrote)",
    )
    t3_uninstall.add_argument("--dir", default="", help="directory to remove `op` from "
                                                        "(default: next to `portunus`, then PATH)")
    t3_uninstall.set_defaults(func=cmd_t3_uninstall_shim)

    t3_ref = t3_sub.add_parser(
        "ref", help="print the op://portunus/<name>/value reference for a reference name",
    )
    t3_ref.add_argument("name")
    t3_ref.set_defaults(func=cmd_t3_ref)

    t3_op = t3_sub.add_parser(
        "op", help="internal: what the `op` launcher runs. Accepts only the two calls T3 "
                   "Code makes (`read`, `inject`) and refuses unless the reader is enabled",
    )
    t3_op.add_argument("argv", nargs=argparse.REMAINDER)
    t3_op.set_defaults(func=cmd_t3_op)

    gcr = sub.add_parser(
        "git-credential",
        help="git credential helper over the vault, for plain git, Gas Town and Gas City "
             "(git calls `git-credential get|store|erase`; humans bind remotes)",
    )
    gcr_sub = gcr.add_subparsers(dest="action", required=True)
    gcr_bind = gcr_sub.add_parser("bind", help="answer git for an https remote with a reference")
    gcr_bind.add_argument("match", help="host or host/path-prefix, e.g. github.com/acme")
    gcr_bind.add_argument("reference", help="the reference whose value is the token")
    gcr_bind.add_argument("--username", default="",
                          help=f"username sent with the token (default {gitcred_mod.DEFAULT_USERNAME})")
    gcr_bind.set_defaults(func=cmd_git_credential_bind)
    gcr_unbind = gcr_sub.add_parser("unbind", help="stop answering git for a remote")
    gcr_unbind.add_argument("match")
    gcr_unbind.set_defaults(func=cmd_git_credential_unbind)
    gcr_list = gcr_sub.add_parser("list", help="bound remotes (metadata only, never a value)")
    gcr_list.add_argument("--json", action="store_true")
    gcr_list.set_defaults(func=cmd_git_credential_list)
    gcr_status = gcr_sub.add_parser("status", help="bound remotes, allowed callers, setup lines")
    gcr_status.add_argument("--json", action="store_true")
    gcr_status.set_defaults(func=cmd_git_credential_status)
    # get / store / erase / token are routed around argparse in main().

    drb = sub.add_parser(
        "drop-bulk",
        help="put many secrets INTO Arca at once from a JSON file (local-encrypted); lands state=dropped",
    )
    drb.add_argument("entries_file", help="JSON file: a list of {name, sm_name, value, ...} entries")
    drb.add_argument("--json", action="store_true", help="machine-readable output")
    drb.set_defaults(func=cmd_drop_bulk)

    rv = sub.add_parser("resolve", help="resolve {{secret:NAME}} at the boundary")
    rv.add_argument("text", nargs="?", help="template text (or use --stdin)")
    rv.add_argument("--stdin", action="store_true", help="read template from stdin")
    rv.add_argument("--redact", action="store_true",
                    help="with --exec: capture the output, replace every resolved value in it "
                         "with [redacted:NAME], and print one JSON object "
                         "{stdout, stderr, returncode, redacted}. For output that goes to a model")
    rv.add_argument("--timeout", type=float, default=30.0,
                    help="with --redact: seconds before the command is killed (default 30)")
    rv.add_argument("--exec", dest="exec_argv", nargs=argparse.REMAINDER,
                    help="resolve in argv and exec: --exec cmd args...")
    rv.set_defaults(func=cmd_resolve)

    g = sub.add_parser("gate", help="require approval before a reference resolves")
    g.add_argument("name")
    g.add_argument("--off", action="store_true",
                   help="clear the gate (needs the authenticator code once one is enrolled)")
    g.add_argument("--code", help="with --off: authenticator code (asked for when omitted)")
    g.set_defaults(func=cmd_gate)

    ap = sub.add_parser("approve", help="grant a time-boxed approval for a gated reference")
    ap.add_argument("name", nargs="?", default="",
                    help="the reference (not needed with --request)")
    ap.add_argument(
        "--ttl", default=None,
        help="a tick count (default 3: audit-clock ticks, roughly accesses) or a wall-clock "
             "duration such as 90s, 30m, 2h, 1d",
    )
    ap.add_argument("--once", action="store_true",
                    help="the approval lets exactly one resolve through")
    ap.add_argument("--request", metavar="ID",
                    help="approve an agent's pending request: one resolve, by that "
                         "requester, within 10 minutes (see --for)")
    ap.add_argument("--for", dest="for_choice", metavar="LENGTH", default="",
                    help="with --request: once (default), session (12 hours), or a number "
                         "of days such as 7d. A request for an exact command stays limited "
                         "to that command")
    ap.add_argument("--shown", default="", metavar="HASH", help=argparse.SUPPRESS)
    ap.add_argument("--code", help="authenticator code (asked for when omitted)")
    ap.set_defaults(func=cmd_approve)

    aps = sub.add_parser(
        "approvals", help="gate status of gated references: live approvals, time boxes, pending",
    )
    aps.add_argument("--name", default="", help="one reference (gated or not)")
    aps.add_argument("--pending", action="store_true", help="only references waiting on approval")
    aps.add_argument("--json", action="store_true", help="machine-readable output")
    aps.set_defaults(func=cmd_approvals)

    apf = sub.add_parser("approval", help="the human's approval factor and pending requests")
    apf_sub = apf.add_subparsers(dest="action", required=True)
    apf_en = apf_sub.add_parser("enroll", help="enroll an authenticator app (TOTP)")
    apf_en.add_argument("--replace", action="store_true")
    apf_en.add_argument("--code", help="current code, with --replace")
    apf_en.add_argument("--passkey", action="store_true",
                        help="when a passkey is already set up: its votum.verify/1 proof on "
                             "stdin, signed for `passkey setup-hash --step approval-enroll`")
    apf_st = apf_sub.add_parser("status", help="factor state and pending requests")
    apf_st.add_argument("--json", action="store_true")
    apf_rm = apf_sub.add_parser("remove", help="remove the enrolled factor")
    apf_rm.add_argument("--code", help="current authenticator code")
    apf.set_defaults(func=cmd_approval)

    rqa = sub.add_parser("request-approval",
                         help="ask the human to allow ONE use of a gated reference")
    rqa.add_argument("name")
    rqa.add_argument("--purpose", help="what the value is for (shown to the human)")
    rqa.add_argument("--action", choices=("read", "rotate"), default="read",
                     help="rotate: change the item, or send its value to its targets")
    rqa.add_argument("--amount", help="amount, e.g. '$12.00' (shown to the human)")
    rqa.add_argument("--merchant", help="who is paid (shown to the human)")
    rqa.add_argument("--surface", default="auto",
                     help="auto, t3, cli, or a dialog (osascript, kdialog, zenity, pinentry)")
    rqa.add_argument("--request", metavar="ID", help="complete a pending t3 request")
    rqa.add_argument("--code-file", help="the file the T3 Code card returned")
    _add_context_args(rqa)
    rqa.add_argument("--exec", dest="exec_argv", nargs=argparse.REMAINDER, default=None,
                     help="ask for this exact command only (last option): --exec cmd args... "
                          "{{secret:NAME}}. Whatever the human allows, once or for days, "
                          "covers only it; run it with `portunus consent exec --exec ...`")
    rqa.set_defaults(func=cmd_request_approval)

    cs = sub.add_parser(
        "consent",
        help="exact-command secret consent: a human approves ONE exact invocation "
             "(caller, executable, argv, directory, runtime, secret refs)",
    )
    cs_sub = cs.add_subparsers(dest="consent_action", required=True)
    cs_req = cs_sub.add_parser(
        "request", help="ask a human to approve one exact command (value-free preview)",
    )
    cs_req.add_argument("--exec", dest="exec_argv", nargs=argparse.REMAINDER, required=True,
                        help="the exact command: --exec cmd args... {{secret:NAME}}")
    cs_req.add_argument("--scope", choices=("once", "task", "persistent"), default="once",
                        help="once: one delivery; task: repeats until the task ends; "
                             "persistent: until revoked or an identity change")
    cs_req.add_argument("--task", default="",
                        help="task id for task scope (default: DOSTAL_TASK)")
    cs_req.add_argument("--ttl", default="",
                        help="use window after approval: 90s, 30m, 2h, 1d (once defaults "
                             "to 10m; task/persistent default to no expiry)")
    cs_req.add_argument("--purpose", default="", help="what the command is for (shown to the human)")
    cs_req.add_argument("--json", action="store_true", help="machine-readable output")
    cs_req.set_defaults(func=cmd_consent)
    cs_ap = cs_sub.add_parser("approve", help="human: approve a pending exact-command grant")
    cs_ap.add_argument("grant_id")
    cs_ap.add_argument("--for", dest="for_choice", metavar="LENGTH", default="",
                       help="how long: once, session (12 hours, the task when there is "
                            "one), or a number of days such as 7d (default: as requested)")
    cs_ap.add_argument("--code", help="authenticator code (asked for when omitted)")
    cs_ap.set_defaults(func=cmd_consent)
    cs_dn = cs_sub.add_parser("deny", help="human: deny a pending exact-command grant")
    cs_dn.add_argument("grant_id")
    cs_dn.set_defaults(func=cmd_consent)
    cs_ex = cs_sub.add_parser(
        "exec", help="run the approved exact command; values enter only the child's argv",
    )
    cs_ex.add_argument("--exec", dest="exec_argv", nargs=argparse.REMAINDER, required=True,
                       help="the exact approved command: --exec cmd args... {{secret:NAME}}")
    cs_ex.set_defaults(func=cmd_consent)
    cs_ls = cs_sub.add_parser("list", help="list consent grants (metadata only, never values)")
    cs_ls.add_argument("--status", default="",
                       choices=("", "pending", "active", "consumed", "revoked", "expired",
                                "invalidated", "denied"),
                       help="only grants in this status")
    cs_ls.add_argument("--json", action="store_true", help="machine-readable output")
    cs_ls.set_defaults(func=cmd_consent)
    cs_sh = cs_sub.add_parser("show", help="one grant's value-free binding and state")
    cs_sh.add_argument("grant_id")
    cs_sh.add_argument("--json", action="store_true", help="machine-readable output")
    cs_sh.set_defaults(func=cmd_consent)
    cs_rv = cs_sub.add_parser("revoke", help="revoke a pending or active grant")
    cs_rv.add_argument("grant_id")
    cs_rv.set_defaults(func=cmd_consent)
    cs_et = cs_sub.add_parser("end-task", help="the task ended: revoke every grant bound to it")
    cs_et.add_argument("task")
    cs_et.set_defaults(func=cmd_consent)

    gr = sub.add_parser(
        "grant", help="record an access widening in the audit log only (makes no IAM change)",
    )
    gr.add_argument("name")
    gr.add_argument("member")
    gr.set_defaults(func=cmd_grant)

    st = sub.add_parser("state", help="set lifecycle state (enabled/locked/dropped/revoked)")
    st.add_argument("name")
    st.add_argument("state", choices=("enabled", "locked", "dropped", "revoked", "used"))
    st.set_defaults(func=cmd_state)

    stat = sub.add_parser("status", help="show a reference's state + gate")
    stat.add_argument("name")
    stat.set_defaults(func=cmd_status)

    rq = sub.add_parser("requests", help="list requested references and fulfill them")
    rqsub = rq.add_subparsers(dest="requests_action", required=True)
    rq_list = rqsub.add_parser("list", help="list state=requested references with ask count and age")
    rq_list.add_argument("--json", action="store_true", help="print JSON")
    rq_list.add_argument("--access", action="store_true",
                         help="list access requests for gated items (who asked, decision)")
    rq_list.add_argument("--open", action="store_true",
                         help="with --access: only waiting or granted requests")
    rq_list.set_defaults(func=cmd_requests)

    rq_show = rqsub.add_parser("show", help="one approval or access request in full: what, why, "
                                             "who, links, earlier requests, audit entries")
    rq_show.add_argument("request_id")
    rq_show.add_argument("--json", action="store_true", help="print JSON")
    rq_show.set_defaults(func=cmd_requests_show)
    rq_ref = rqsub.add_parser("refuse", help="say no to a waiting request (a person; no code needed)")
    rq_ref.add_argument("request_id")
    rq_ref.set_defaults(func=cmd_requests_refuse)

    ac = sub.add_parser("access", help="ask for, decide and use access to gated items "
                                       "(external approver, escalation to the owner)")
    acsub = ac.add_subparsers(dest="access_action", required=True)
    ac_req = acsub.add_parser("request", help="ask for access to a gated item (agents)")
    ac_req.add_argument("name")
    ac_req.add_argument("--request", dest="request_id", default="", help="T3 request ID")
    ac_req.add_argument("--code-file", default="", help="private file from the T3 card")
    ac_req.add_argument("--purpose", default="", help="what the access is for")
    ac_req.add_argument("--amount", default="", help="amount, e.g. '$12.00' (shown to the owner)")
    ac_req.add_argument("--merchant", default="", help="who is paid (shown to the owner)")
    _add_context_args(ac_req)
    ac_req.add_argument("--duration", default="1h", help="how long: 30m, 2h, 1d (max 1d)")
    ac_req.add_argument("--action", choices=access_mod.ACTIONS, default="read")
    ac_req.set_defaults(func=cmd_access_request)
    ac_dec = acsub.add_parser("decide", help="answer an escalated request (the owner)")
    ac_dec.add_argument("request_id")
    ac_dec.add_argument("outcome", choices=("grant", "deny"))
    ac_dec.add_argument("--ttl", default="", help="shorter grant than asked: 30m, 2h")
    ac_dec.add_argument("--shown", default="", metavar="HASH", help=argparse.SUPPRESS)
    ac_dec.add_argument("--code", default=None, help="authenticator code (else asked for)")
    ac_dec.set_defaults(func=cmd_access_decide)
    ac_rot = acsub.add_parser("rotate", help="use a granted rotate request")
    ac_rot.add_argument("request_id")
    ac_rot.set_defaults(func=cmd_access_rotate)
    ac_ls = acsub.add_parser("list", help="list access requests and their outcomes")
    ac_ls.add_argument("--json", action="store_true")
    ac_ls.add_argument("--open", action="store_true", help="only waiting or granted")
    ac_ls.set_defaults(func=cmd_access_list)

    pky = sub.add_parser("passkey", help="passkeys: prove a person approved an exact payload "
                                         "(JSON output)")
    pkysub = pky.add_subparsers(dest="passkey_action", required=True)
    pk_code = pkysub.add_parser("enroll-code", help="mint a one-time enrolment code (humans only)")
    pk_code.add_argument("--person", required=True)
    pk_code.add_argument("--code", help="authenticator code (else asked for)")
    pk_begin = pkysub.add_parser("register-begin",
                                 help='stdin {"person","code"}: creation options for the browser')
    pk_fin = pkysub.add_parser("register-finish",
                               help='stdin {"person","code","registrationId","credential",'
                                    '"label"?}: store the public key')
    pk_ch = pkysub.add_parser("challenge", help="a single-use challenge for one payload")
    pk_ch.add_argument("--payload-hash", required=True, help="64 lowercase hex characters")
    pk_ch.add_argument("--person", required=True)
    pk_ver = pkysub.add_parser("verify", help="check a votum.verify/1 request on stdin")
    pk_ls = pkysub.add_parser("list", help="list registered passkeys")
    pk_ls.add_argument("--person", default=None)
    pk_rm = pkysub.add_parser("remove", help="forget a passkey (humans only)")
    pk_rm.add_argument("--person", required=True)
    pk_rm.add_argument("--credential-id", required=True,
                       help="from `list`; write --credential-id=ID, since an ID can start with -")
    pk_rm.add_argument("--code", help="authenticator code (else asked for)")
    _passkey_flag = ("instead of the authenticator code, a votum.verify/1 proof on stdin from "
                     "a passkey you already have, signed for this step (see setup-hash)")
    pk_code.add_argument("--passkey", action="store_true", help=_passkey_flag)
    pk_rm.add_argument("--passkey", action="store_true", help=_passkey_flag)
    pk_sh = pkysub.add_parser("setup-hash", help="the payloadHash a passkey signs to allow "
                                                 "enroll-code, remove or approval-enroll")
    pk_sh.add_argument("--step", required=True, choices=["enroll-code", "remove",
                                                         "approval-enroll"])
    pk_sh.add_argument("--person", default="", help="who the step is about (not for "
                                                    "approval-enroll)")
    pk_sh.add_argument("--credential-id", default="", help="for remove: the passkey to forget")
    for sp in (pk_code, pk_begin, pk_fin, pk_ch, pk_ver, pk_ls, pk_rm, pk_sh):
        sp.add_argument("--json", action="store_true", help="accepted; output is always JSON")
        sp.set_defaults(func=cmd_passkey)

    rv = sub.add_parser("review", help="approve requests in Human Review with a passkey "
                                       "(off by default; JSON output)")
    rvsub = rv.add_subparsers(dest="review_action", required=True)
    rv_cfg = rvsub.add_parser("config", help="change the settings (a person only: own "
                                             "terminal, or --passkey)")
    onoff = rv_cfg.add_mutually_exclusive_group()
    onoff.add_argument("--enable", action="store_true")
    onoff.add_argument("--disable", action="store_true")
    rv_cfg.add_argument("--url", default=None, help="Human Review's origin, e.g. "
                                                    "https://review.example.com")
    rv_cfg.add_argument("--approver", action="append", help="a person who may approve there")
    rv_cfg.add_argument("--remove-approver", action="append")
    rv_cfg.add_argument("--answer-minutes", type=int, default=None,
                        help="how long a request waits there for an answer (default 60)")
    rv_cfg.add_argument("--terminal-only", action="append", metavar="NAME",
                        help="keep this item terminal-only")
    rv_cfg.add_argument("--not-terminal-only", action="append", metavar="NAME")
    rv_cfg.add_argument("--allow-powerful", action="append", metavar="NAME",
                        help="let Human Review answer for this powerful item")
    rv_cfg.add_argument("--disallow-powerful", action="append", metavar="NAME")
    rv_cfg.add_argument("--hash", action="store_true",
                        help="print what a passkey signs to allow this change; change nothing")
    rv_cfg.add_argument("--passkey", action="store_true",
                        help="prove the person with a passkey proof (votum.verify/1) on stdin")
    rv_cfg.add_argument("--code", help="the approval authenticator code (else asked for)")
    rv_show = rvsub.add_parser("show", help="the current settings")
    rv_ls = rvsub.add_parser("list", help="the requests waiting in Human Review")
    rv_get = rvsub.add_parser("get", help="the exact request document for one hash")
    rv_get.add_argument("request_hash")
    rv_dec = rvsub.add_parser("decide", help="stdin portunus.human-decision/1: a passkey answer")
    for sp in (rv_cfg, rv_show, rv_ls, rv_get, rv_dec):
        sp.add_argument("--json", action="store_true", help="accepted; output is always JSON")
        sp.set_defaults(func=cmd_review)

    _PROOF_METHODS = ["totp", "hardware-code", "key-pair", "master-pass"]
    prf = sub.add_parser("proof", help="approval proofs for chats and calls: totp, hardware "
                                       "code, key pair, master pass (JSON output)")
    prfsub = prf.add_subparsers(dest="proof_action", required=True)
    pr_issue = prfsub.add_parser("issue", help="stdin portunus.proof-issue/1: check what the "
                                               "person entered, get a proof for one payload")
    pr_ver = prfsub.add_parser("verify", help="check a human-review.proof-verify/1 request on stdin")
    pr_meth = prfsub.add_parser("methods", help="which methods exist, how strong, which are on")
    pr_meth.add_argument("--person", default=None, help="also say which this person has set up")
    pr_meth.add_argument("--method", default=None, help="the strength of one method name, such "
                                                        "as key-pair-and-totp")
    pr_en = prfsub.add_parser("enroll", help="set a method up for a person (owner only)")
    pr_en.add_argument("--person", required=True)
    pr_en.add_argument("--method", required=True, choices=_PROOF_METHODS)
    pr_en.add_argument("--kind", default="time", choices=["time", "counter"],
                       help="hardware-code: counter (HOTP) or time (TOTP) token")
    pr_en.add_argument("--digits", type=int, default=6)
    pr_en.add_argument("--period", type=int, default=30)
    pr_en.add_argument("--algorithm", default="SHA1", choices=["SHA1", "SHA256", "SHA512"])
    pr_en.add_argument("--new-seed", action="store_true",
                       help="totp: make a seed and show it on this terminal")
    pr_en.add_argument("--public-key", default=None, help="key-pair: PEM public key file")
    pr_en.add_argument("--ask", type=int, default=3, choices=[2, 3],
                       help="master-pass: ask for every part (3), or for two parts per call (2)")
    pr_rm = prfsub.add_parser("remove", help="forget a person's method (owner only)")
    pr_rm.add_argument("--person", required=True)
    pr_rm.add_argument("--method", required=True, choices=_PROOF_METHODS)
    for sp in (pr_en, pr_rm):
        sp.add_argument("--passkey", action="store_true",
                        help="prove the owner with a passkey proof (votum.verify/1) on stdin "
                             "instead of the terminal; see setup-hash")
        sp.add_argument("--code", help="the approval authenticator code (else asked for)")
    pr_cfg = prfsub.add_parser("config", help="turn methods on or off (owner, own terminal)")
    pr_cfg.add_argument("--enable", action="append", choices=_PROOF_METHODS)
    pr_cfg.add_argument("--disable", action="append", choices=_PROOF_METHODS)
    pr_cfg.add_argument("--together", type=int, default=None,
                        help="how many methods an answer must use together")
    pr_cfg.add_argument("--owner", action="append", help="a person whose passkey may do setup")
    pr_cfg.add_argument("--drop-owner", action="append")
    pr_cfg.add_argument("--code", help="the approval authenticator code (else asked for)")
    pr_cfg.add_argument("--pass-with-code", dest="pass_with_code", action="store_true",
                        default=None, help="a master pass must come with a totp or hardware code")
    pr_cfg.add_argument("--pass-alone", dest="pass_with_code", action="store_false",
                        help="a master pass may be given without a rolling code")
    pr_cfg.add_argument("--notify-command", default=None,
                        help="alert command (shell words) told of lockouts and switch-offs; "
                             "empty string to clear")
    pr_cfg.add_argument("--before-review", action="store_true",
                        help="allow --enable master-pass before its security review (testing)")
    pr_ask = prfsub.add_parser("ask", help="which master pass parts to ask a person for now")
    pr_ask.add_argument("--person", required=True)
    pr_off = prfsub.add_parser("off", help="after a suspected leak: turn a method off and forget "
                                           "it for every person")
    pr_off.add_argument("--method", required=True, choices=_PROOF_METHODS)
    pr_off.add_argument("--reason", default="", help="a short word for the audit log, like "
                                                     "overheard")
    pr_sh = prfsub.add_parser("setup-hash", help="the payloadHash an owner's passkey signs to "
                                                 "allow one enroll or remove")
    pr_sh.add_argument("--action", required=True, choices=["enroll", "remove"])
    pr_sh.add_argument("--person", required=True)
    pr_sh.add_argument("--method", required=True, choices=_PROOF_METHODS)
    pr_sh.add_argument("--public-key", default=None, help="key-pair enroll: PEM public key file")
    for sp in (pr_issue, pr_ver, pr_meth, pr_en, pr_rm, pr_cfg, pr_sh, pr_ask, pr_off):
        sp.add_argument("--json", action="store_true", help="accepted; output is always JSON")
        sp.set_defaults(func=cmd_proof)

    rq_fill = rqsub.add_parser("fill", help="fulfill a requested reference via `portunus prompt`")
    rq_fill.add_argument("name")
    rq_fill.add_argument("--surface", default="auto",
                         help="prompt surface (auto picks; see `portunus prompt --help`)")
    rq_fill.add_argument("--gate", action="store_true",
                         help="require approval before the reference resolves")
    rq_fill.add_argument("--timeout", type=int, default=300)
    rq_fill.set_defaults(func=cmd_requests_fill)

    au = sub.add_parser("audit", help="view the tamper-evident access log")
    au.add_argument("n", nargs="?", default=None,
                    help="show the last n matching entries (default 25; all of them "
                         "inside a --since/--until window), 'reseal' to archive "
                         "and reseal a broken chain, 'keygen' to create (or --rotate) "
                         "the audit signing keys, or 'export' to write a signed bundle "
                         "for offline verification")
    au.add_argument("--reason", default="",
                    help="reason recorded in the reseal entry (with 'audit reseal')")
    au.add_argument("--rotate", action="store_true",
                    help="with 'audit keygen': replace the HMAC and Ed25519 keys "
                         "(retired HMAC keys are kept so old entries still verify)")
    au.add_argument("--out", default="",
                    help="with 'audit export': bundle directory (must be new or empty; "
                         "default <home>/exports/audit-<UTC time>)")
    au.add_argument("--json", action="store_true", help="machine-readable output (UI consumer)")
    au.add_argument("--secret", default="", help="filter to one SM name (metadata only, never a value)")
    au.add_argument("--since", default="",
                    help="only entries at or after this time: 2026-10-15, 2026-10-15T09:30, "
                         "epoch seconds, or an age like 36h / 14d")
    au.add_argument("--until", default="", help="only entries at or before this time (same forms)")
    au.add_argument("--project", default="",
                    help="only entries for references in this project (project, repo or group root)")
    au.add_argument("--changes", action="store_true",
                    help="only events that change a credential (rotate, drop, store, remove, import)")
    au.set_defaults(func=cmd_audit)

    dg = sub.add_parser(
        "diagnose",
        help="'this broke around time X' -- what changed in a window, ranked by proximity to a project",
    )
    dg.add_argument("--since", default="", help="window start (required): 2026-10-10, 14d, ...")
    dg.add_argument("--until", default="", help="window end (default now)")
    dg.add_argument("--project", default="",
                    help="the project that broke -- its references rank first, then related ones")
    dg.add_argument("--check", action="store_true",
                    help="re-run liveness on the nearest candidates (exit 2 if any is dead)")
    dg.add_argument("--all-actions", action="store_true",
                    help="include reads/gates too, not just credential changes")
    dg.add_argument("--json", action="store_true")
    dg.set_defaults(func=cmd_diagnose)

    ve = sub.add_parser("verify", help="verify the audit hash chain and entry signatures")
    ve.add_argument("--chain-only", action="store_true",
                    help="check the hash chain only, not the HMAC entry signatures")
    ve.set_defaults(func=cmd_verify)

    hl = sub.add_parser(
        "health",
        help="read-only deep self-check (home, registry, audit chain, backends) -- "
             "never resolves a value; exits 0 ok / 1 degraded / 2 down",
    )
    hl.add_argument("--json", action="store_true")
    hl.set_defaults(func=cmd_health)

    doc = sub.add_parser(
        "doctor",
        help="diagnose vault health; --fix-routing pins or migrates references that route "
             "to a remote backend while their value is in the local vault (dry run first)",
    )
    doc.add_argument("--fix-routing", action="store_true",
                     help="find references whose routed backend doesn't hold their value")
    doc.add_argument("--apply", action="store_true", help="make the changes (default: dry run)")
    doc.add_argument("--prefer", choices=("local", "remote"), default="",
                     help="when the remote also has (or can't be checked for) the value: pin to "
                          "local, or pin to the remote with the local copy as fallback")
    doc.add_argument("--push", action="store_true",
                     help="gcp: copy each local-only value into GCP (verified), then drop the "
                          "local copy -- instead of pinning local")
    doc.add_argument("--no-probe", action="store_true",
                     help="don't ask the remote whether it has the value (offline)")
    doc.add_argument("--json", action="store_true")
    doc.set_defaults(func=cmd_doctor)

    auth_p = sub.add_parser("auth", help="check keyless cloud credential minting")
    auth_sub = auth_p.add_subparsers(dest="provider", required=True)
    auth_gcp = auth_sub.add_parser("gcp", help="mint a GCP WIF access token without printing it")
    auth_gcp.add_argument("--project", default="")
    auth_gcp.add_argument("--audience", default="")
    auth_gcp.add_argument("--service-account", default="",
                          help="service account to impersonate after the STS exchange "
                               "(default: the binding's impersonate_service_account)")
    auth_gcp.set_defaults(func=cmd_auth_gcp)
    auth_login = auth_sub.add_parser("login", help="wrap `gcloud auth login <email>` -- the one command to remember")
    auth_login.add_argument("email")
    auth_login.set_defaults(func=cmd_auth_login)
    auth_status = auth_sub.add_parser(
        "status", help="per binding: can Portunus get a GCP credential right now (wif/account/ambient)",
    )
    auth_status.add_argument("--json", action="store_true")
    auth_status.add_argument("--strict", action="store_true",
                             help="exit 1 if any binding's credential is missing or expired")
    auth_status.set_defaults(func=cmd_auth_status)

    idt_p = sub.add_parser("identity-token", help="mint OIDC identity tokens for another system into a file (never printed)")
    idt_sub = idt_p.add_subparsers(dest="identity_token_cmd", required=True)
    idt_mint = idt_sub.add_parser("mint", help="mint an identity token for --audience into --out (0600), optionally keep it fresh")
    idt_mint.add_argument("--audience", required=True, help="the token's aud, e.g. https://api.anthropic.com")
    idt_mint.add_argument("--out", required=True, help="file to write the JWT to (atomically, 0600)")
    idt_mint.add_argument("--source", choices=IDENTITY_TOKEN_SOURCES, default="gcloud")
    idt_mint.add_argument("--service-account", default="",
                          help="GCP service account the token is for (gcloud: impersonated; wif: generateIdToken target)")
    idt_mint.add_argument("--account", default="", help="gcloud: which local login does the impersonating")
    idt_mint.add_argument("--wif-audience", default="", help="wif: the GCP workload identity provider audience")
    idt_mint.add_argument("--watch", action="store_true", help="keep refreshing until interrupted")
    idt_mint.add_argument("--refresh-margin", type=int, default=IDENTITY_TOKEN_REFRESH_MARGIN,
                          help="refresh this many seconds before exp (or at half-life, whichever is first)")
    idt_mint.set_defaults(func=cmd_identity_token_mint)

    fed_p = sub.add_parser("anthropic-federation",
                           help="Anthropic Workload Identity Federation: per-org profiles, env, refresh, exec")
    fed_sub = fed_p.add_subparsers(dest="fed_cmd", required=True)
    fed_set = fed_sub.add_parser("set", help="create or update a profile (IDs from the Console; no secret)")
    fed_set.add_argument("name")
    fed_set.add_argument("--organization-id", help="Anthropic organization UUID")
    fed_set.add_argument("--rule-id", help="federation rule ID (fdrl_...)")
    fed_set.add_argument("--service-account-id", help="Anthropic service account ID (svac_...)")
    fed_set.add_argument("--workspace-id", help="workspace ID (wrkspc_...), needed if the rule covers several")
    fed_set.add_argument("--token-file", help="JWT path (default PORTUNUS_HOME/anthropic-federation/NAME.jwt)")
    fed_set.add_argument("--audience", help="identity token audience (default https://api.anthropic.com)")
    fed_set.add_argument("--source", choices=IDENTITY_TOKEN_SOURCES)
    fed_set.add_argument("--impersonate-service-account", help="GCP service account the identity token is minted for")
    fed_set.add_argument("--gcloud-account", help="gcloud source: which local login impersonates")
    fed_set.add_argument("--wif-audience", help="wif source: GCP workload identity provider audience")
    fed_set.add_argument("--refresh-margin", type=int)
    fed_set.add_argument("--note")
    fed_set.set_defaults(func=cmd_fed_set)
    fed_list = fed_sub.add_parser("list", help="list profiles")
    fed_list.add_argument("--json", action="store_true")
    fed_list.set_defaults(func=cmd_fed_list)
    fed_show = fed_sub.add_parser("show", help="show one profile")
    fed_show.add_argument("name")
    fed_show.add_argument("--json", action="store_true")
    fed_show.set_defaults(func=cmd_fed_show)
    fed_rm = fed_sub.add_parser("remove", help="remove a profile")
    fed_rm.add_argument("name")
    fed_rm.set_defaults(func=cmd_fed_remove)
    fed_env = fed_sub.add_parser("env", help="print unset/export lines that point a shell at the profile")
    fed_env.add_argument("name")
    fed_env.add_argument("--json", action="store_true")
    fed_env.set_defaults(func=cmd_fed_env)
    fed_ref = fed_sub.add_parser("refresh", help="mint the profile's identity token into its token file")
    fed_ref.add_argument("name")
    fed_ref.add_argument("--watch", action="store_true", help="keep refreshing until interrupted")
    fed_ref.set_defaults(func=cmd_fed_refresh)
    fed_st = fed_sub.add_parser("status", help="outranking credentials, Claude apiKeyHelper, token file freshness")
    fed_st.add_argument("name", nargs="?", default="")
    fed_st.add_argument("--json", action="store_true")
    fed_st.add_argument("--strict", action="store_true", help="exit 1 on a settings conflict or missing/expired token")
    fed_st.set_defaults(func=cmd_fed_status)
    fed_ver = fed_sub.add_parser("verify", help="one live token exchange at Anthropic; reports expiry/scope only")
    fed_ver.add_argument("name")
    fed_ver.set_defaults(func=cmd_fed_verify)
    fed_exec = fed_sub.add_parser("exec", help="run a command federated: fresh token kept refreshed, conflicting creds stripped")
    fed_exec.add_argument("name")
    fed_exec.add_argument("command", nargs=argparse.REMAINDER, help="-- cmd args...")
    fed_exec.set_defaults(func=cmd_fed_exec)

    prof_p = sub.add_parser("profile", help="several logins per provider (gcloud, posthog), one active, swapped with `use`")
    prof_sub = prof_p.add_subparsers(dest="profile_cmd", required=True)
    prof_add = prof_sub.add_parser("add", help="add or replace a profile (the first one for a provider becomes active)")
    prof_add.add_argument("provider", choices=PROFILE_PROVIDERS)
    prof_add.add_argument("name")
    prof_add.add_argument("--account", default="", help="gcloud: the logged-in account email")
    prof_add.add_argument("--ref", default="", help="posthog: the vault reference holding a PostHog personal API key")
    prof_add.add_argument("--note", default="")
    prof_add.set_defaults(func=cmd_profile_add)
    prof_use = prof_sub.add_parser("use", help="make a profile active (gcloud: also `gcloud config set account`)")
    prof_use.add_argument("provider", choices=PROFILE_PROVIDERS)
    prof_use.add_argument("name")
    prof_use.set_defaults(func=cmd_profile_use)
    prof_list = prof_sub.add_parser("list", help="list profiles and which is active (names only)")
    prof_list.add_argument("provider", nargs="?", choices=PROFILE_PROVIDERS)
    prof_list.add_argument("--json", action="store_true")
    prof_list.set_defaults(func=cmd_profile_list)
    prof_rm = prof_sub.add_parser("remove", help="remove a profile")
    prof_rm.add_argument("provider", choices=PROFILE_PROVIDERS)
    prof_rm.add_argument("name")
    prof_rm.set_defaults(func=cmd_profile_remove)

    mh_p = sub.add_parser(
        "mcp-headers",
        help="Claude Code MCP headersHelper: print the active profile's headers as JSON (only into Claude Code's pipe)",
    )
    mh_p.add_argument("provider", choices=PROFILE_PROVIDERS)
    mh_p.set_defaults(func=cmd_mcp_headers)

    gcp_p = sub.add_parser("gcp", help="write to GCP Secret Manager through a project's binding")
    gcp_sub = gcp_p.add_subparsers(dest="action", required=True)
    gcp_add = gcp_sub.add_parser(
        "add-version",
        help="add a new version of an existing secret (value from stdin/file, never argv)",
    )
    gcp_add.add_argument("project")
    gcp_add.add_argument("secret", help="Secret Manager secret id")
    gcp_src = gcp_add.add_mutually_exclusive_group(required=True)
    gcp_src.add_argument("--stdin", action="store_true", help="read the value from stdin")
    gcp_src.add_argument("--value-file", default="", help="read the value from this file")
    gcp_add.add_argument("--keep-whitespace", action="store_true",
                         help="only drop the trailing line terminator, not all surrounding whitespace")
    gcp_add.add_argument("--skip-preflight", action="store_true",
                         help="don't check the binding's credential before writing")
    gcp_add.set_defaults(func=cmd_gcp_add_version)

    disc = sub.add_parser(
        "discover",
        help="read-only: list what already exists in a live provider project (never a value)",
    )
    disc.add_argument("--provider", required=True, choices=("gcp",))
    disc.add_argument("--project", required=True)
    disc.add_argument("--register", action="store_true",
                       help="write not-yet-registered secrets as state=requested placeholders")
    disc.add_argument("--json", action="store_true", help="machine-readable output (UI consumer)")
    disc.set_defaults(func=cmd_discover)

    bnd = sub.add_parser("bindings", help="configure per-project vault bindings (backend/sync/account/WIF audience)")
    bnd_sub = bnd.add_subparsers(dest="action", required=True)
    bnd_set = bnd_sub.add_parser("set", help="upsert a project's binding -- only passed fields change")
    bnd_set.add_argument("project")
    bnd_set.add_argument(
        "--backend",
        choices=("local", "gcp", "aws", "vault", "infisical", "doppler", "onepassword", "azure", "oauth"),
        default="",
        help="which vault backend serves this project's secrets (default: gcp; "
             "vault/infisical/doppler/onepassword/azure are stubs, not yet implemented)",
    )
    bnd_set.add_argument("--sync-mode", choices=("direct", "cached"), default="",
                          help="direct = live-fetch every access (default); cached = recency-aware pull-only sync-down")
    bnd_set.add_argument("--account", default="",
                          help="local gcloud CLI identity to use for this project, e.g. user@example.com")
    bnd_set.add_argument("--wif-audience", default="", help="WIF provider resource name")
    bnd_set.add_argument("--impersonate-service-account", default="",
                          help="service account email to act as: via the IAM Credentials API "
                               "after a WIF mint, or gcloud --impersonate-service-account with --account")
    bnd_set.add_argument("--credential-file", default="",
                          help="service account key or external_account (WIF) config JSON gcloud loads "
                               "for this project -- non-interactive, never hits a reauth prompt; "
                               "only the path is stored ('none' clears it)")
    strand = bnd_set.add_mutually_exclusive_group()
    strand.add_argument("--pin-local", action="store_true",
                        help="if references in this project have local-only values, pin them "
                             "to backend=local before rebinding")
    strand.add_argument("--push", action="store_true",
                        help="gcp only: copy local-only values into GCP (verified) before rebinding")
    strand.add_argument("--force", action="store_true",
                        help="rebind even though local-only values would be rerouted")
    bnd_set.set_defaults(func=cmd_bindings_set)
    bnd_show = bnd_sub.add_parser("show", help="show one or all bindings (real values, not presence-only)")
    bnd_show.add_argument("project", nargs="?", default="")
    bnd_show.add_argument("--json", action="store_true")
    bnd_show.set_defaults(func=cmd_bindings_show)

    rot_run = sub.add_parser(
        "rotation",
        help="rotation operations -- run a real rotation or audit what is stored vs. what can be rotated",
    )
    rot_sub = rot_run.add_subparsers(dest="rotation_action", required=True)
    rot_run_cmd = rot_sub.add_parser(
        "run",
        help="rotate a reference's credential (create→verify→store; retire old with --retire-old)",
    )
    rot_run_cmd.add_argument("ref_name", help="reference name in the registry (e.g. example-project-sa-key)")
    rot_run_cmd.add_argument(
        "--retire-old",
        action="store_true",
        default=False,
        help="retire the superseded credential after storing the new one (GCP: disable, never delete; Resend, YouTrack, Vercel: delete -- they have no disable)",
    )
    rot_run_cmd.add_argument(
        "--yes",
        action="store_true",
        default=False,
        help="skip the confirm prompt shown when the rotation touches other references "
             "(see `portunus impact`); required when stdin is not a terminal",
    )
    _add_chrome_sink_args(rot_run_cmd)
    rot_run_cmd.set_defaults(func=cmd_rotation_run)
    rot_roll = rot_sub.add_parser(
        "roll",
        help="rotate and push the new value to every target in the ref's rotation_targets tag, "
             "verify, delete the old key; roll back on failure",
    )
    rot_roll.add_argument("ref_name", help="reference name in the registry (e.g. flayr-resend-api-key)")
    rot_roll.add_argument("--dry-run", action="store_true", help="print the plan; change nothing")
    rot_roll.add_argument("--keep-old", action="store_true",
                          help="don't delete the old key after a verified roll")
    rot_roll.add_argument("--skip-target", action="append", metavar="SPEC",
                          help="leave this rotation_targets entry out (repeatable)")
    rot_roll.add_argument("--yes", action="store_true",
                          help="skip the confirm prompt; required when stdin is not a terminal")
    _add_chrome_sink_args(rot_roll)
    rot_roll.set_defaults(func=cmd_rotation_roll)
    rot_audit = rot_sub.add_parser(
        "audit",
        help="group registry refs by provider, join to rotation capability, report superseded keys",
    )
    rot_audit.add_argument("--json", action="store_true")
    rot_audit.set_defaults(func=cmd_rotation_audit)

    rot = sub.add_parser(
        "rotate",
        help="roll a provider credential and push it to every target it is injected into",
    )
    rot_providers = rot.add_subparsers(dest="rotate_provider", required=True)
    rz = rot_providers.add_parser(
        "zernio",
        help="Zernio webhook signing secret or API key: rotate -> push (Vercel/Convex env) -> "
             "verify -> retire, in order; see docs/zernio-rotation.md",
    )
    rz_what = rz.add_mutually_exclusive_group()
    rz_what.add_argument("--webhook", metavar="ID", default="",
                         help="the webhook-secret reference tagged zernio_webhook_id=ID")
    rz_what.add_argument("--webhook-secret", action="store_true", help="a webhook-secret reference")
    rz_what.add_argument("--api-key", action="store_true", help="an api-key reference")
    rz.add_argument("--ref", default="", help="the reference by name (overrides the selectors)")
    rz.add_argument("--env", default="", help="narrow the selection by reference env (prod, dev, ...)")
    rz.add_argument("--target", action="append", default=[], metavar="SPEC",
                    help="target spec (repeatable; overrides the zernio_targets tag): "
                         "convex:<deploy-key-ref>:<VAR> or "
                         "vercel:<token-ref>:<project>[@<team>]:<VAR>[:<target>+...]")
    rz_mode = rz.add_mutually_exclusive_group()
    rz_mode.add_argument("--push-only", action="store_true",
                         help="push the local vault's current value to the targets; mint nothing")
    rz_mode.add_argument("--rollback", action="store_true",
                         help="webhook secret: put the stashed previous secret back everywhere")
    rz.add_argument("--dry-run", action="store_true", help="preflight and print the plan; change nothing")
    rz.add_argument("--retire-old", action="store_true",
                    help="after a verified rotation, DELETE the old API key / drop the stashed old secret")
    rz.add_argument("--no-redeploy", action="store_true",
                    help="don't redeploy Vercel production; ask the operator to confirm a manual redeploy")
    rz.add_argument("--yes", action="store_true", help="skip the confirm prompt (required without a terminal)")
    rz.add_argument("--json", action="store_true")
    rz.set_defaults(func=cmd_rotate_zernio)

    rs = sub.add_parser(
        "reset",
        help="reset a web account's password through the account's own inbox (GitHub); "
             "see docs/inbox-reset.md",
    )
    rs.add_argument("name", help="the reference holding the account's password, tagged "
                                 "reset_email / reset_inbox_ref (reset_provider defaults to its provider)")
    rs.add_argument("--dry-run", action="store_true",
                    help="check the inbox and the reset page and print the plan; change nothing")
    rs.add_argument("--yes", action="store_true", help="skip the confirm prompt (required without a terminal)")
    rs.add_argument("--force", action="store_true",
                    help="start even though an earlier reset of this reference did not finish")
    rs.add_argument("--json", action="store_true")
    rs.set_defaults(func=cmd_reset)

    lv = sub.add_parser(
        "liveness",
        help="probe stored credentials against their provider's own API (live/dead/unknown)",
    )
    lv_sub = lv.add_subparsers(dest="liveness_action", required=True)
    lv_check = lv_sub.add_parser(
        "check", help="probe references now; exit 0 all live, 2 any dead, 1 any unknown",
    )
    lv_check.add_argument("names", nargs="*", help="reference names to probe")
    lv_check.add_argument("--all", action="store_true",
                          help="probe every reference whose provider has a liveness adapter")
    lv_check.add_argument("--json", action="store_true")
    lv_check.set_defaults(func=cmd_liveness_check)
    lv_status = lv_sub.add_parser("status", help="show the last recorded verdict per reference")
    lv_status.add_argument("--failing", action="store_true",
                           help="only references whose last check was not live, oldest failure first")
    lv_status.add_argument("--json", action="store_true")
    lv_status.set_defaults(func=cmd_liveness_status)

    par = sub.add_parser(
        "parity",
        help="compare a reference's value across GCP / the vault / Convex (hash-only)",
    )
    par_sub = par.add_subparsers(dest="parity_action", required=True)
    par_check = par_sub.add_parser(
        "check", help="exit 0 all in sync, 2 any drift, 1 any target unreadable",
    )
    par_check.add_argument("names", nargs="*", help="reference names to compare")
    par_check.add_argument("--all", action="store_true",
                           help="every reference with a parity_targets tag")
    par_check.add_argument(
        "--target", action="append", default=[],
        help="target spec, repeatable; replaces the parity_targets tag: ref | gcp[:<project>] "
             "| local | convex:<deploy-key-ref>[:<VAR>]",
    )
    par_check.add_argument("--json", action="store_true")
    par_check.set_defaults(func=cmd_parity_check)

    rbnd = sub.add_parser(
        "rotation-bindings",
        help="configure per-provider rotation provenance (status/account)",
    )
    rbnd_sub = rbnd.add_subparsers(dest="action", required=True)
    rbnd_set = rbnd_sub.add_parser("set", help="upsert a provider's rotation binding -- only passed fields change")
    rbnd_set.add_argument("provider", help="e.g. gcp, vercel, github, stripe")
    rbnd_set.add_argument("--status", choices=("", "real", "stub", "manual"), default="",
                           help="rotation capability: 'real'=auto adapter, 'stub'=not built yet, "
                                "'manual'=no programmatic path exists (human re-issue required)")
    rbnd_set.add_argument("--account", default="",
                           help="free-text rotation context, e.g. a service account email or GitHub org")
    rbnd_set.set_defaults(func=cmd_rotation_bindings_set)
    rbnd_show = rbnd_sub.add_parser("show", help="show one or all rotation bindings")
    rbnd_show.add_argument("provider", nargs="?", default="")
    rbnd_show.add_argument("--json", action="store_true")
    rbnd_show.set_defaults(func=cmd_rotation_bindings_show)

    sy = sub.add_parser(
        "sync", help="force a recency check (and re-fetch if stale) for every cached-mode reference in a project",
    )
    sy.add_argument("project")
    sy.add_argument("--json", action="store_true")
    sy.set_defaults(func=cmd_sync)

    ka = sub.add_parser(
        "keepalive",
        help="keep GCP-backed references live: promote readable requested ones, refresh, alert on expired sign-ins",
    )
    ka_sub = ka.add_subparsers(dest="action", required=True)
    ka_run = ka_sub.add_parser(
        "run", help="one pass (or --every N seconds): promote, refresh, alert once per expired sign-in",
    )
    ka_run.add_argument("--project", action="append", help="limit to this project (repeatable)")
    ka_run.add_argument("--dry-run", action="store_true",
                        help="report requested entries that are readable upstream without promoting them")
    ka_run.add_argument("--no-refresh", action="store_true",
                        help="skip re-checking enabled references (only handle requested ones)")
    ka_run.add_argument("--every", type=int, default=0, metavar="SECONDS",
                        help="repeat forever every SECONDS (minimum 60)")
    ka_run.add_argument("--json", action="store_true")
    ka_run.set_defaults(func=cmd_keepalive_run)
    ka_rep = ka_sub.add_parser(
        "report", help="per-host report of requested/stale references and open alerts (metadata only)",
    )
    ka_rep.add_argument("--peer", action="append", metavar="FILE",
                        help="another host's `portunus keepalive report --json` output to compare with (repeatable)")
    ka_rep.add_argument("--json", action="store_true")
    ka_rep.set_defaults(func=cmd_keepalive_report)

    inv = sub.add_parser(
        "inventory", help="cross-instance inventory: which vault holds what, and who uses it (metadata only)",
    )
    inv_sub = inv.add_subparsers(dest="action", required=True)
    inv_exp = inv_sub.add_parser("export", help="write this instance's inventory manifest")
    inv_exp.add_argument("--out", help="file to write (default ./portunus-inventory-<host>.json)")
    inv_exp.add_argument("--host", help="host label (default PORTUNUS_HOST_NAME or the short hostname)")
    inv_exp.add_argument("--json", action="store_true", help="print the manifest to stdout instead of writing a file")
    inv_exp.set_defaults(func=cmd_inventory_export)
    inv_mrg = inv_sub.add_parser("merge", help="merge manifests into a credential x instance table")
    inv_mrg.add_argument("manifest", nargs="*", help="manifest files from `portunus inventory export`")
    inv_mrg.add_argument("--dir", default=None,
                         help="also read every *.json here (default when no FILE is given: "
                              "PORTUNUS_INVENTORY_DIR or ~/.portunus/inventory)")
    inv_mrg.add_argument("--self", dest="self_", action="store_true",
                         help="include this instance live, without exporting it first")
    inv_mrg.add_argument("--strict", action="store_true", help="exit 1 when a warning fires")
    inv_mrg.add_argument("--json", action="store_true")
    inv_mrg.set_defaults(func=cmd_inventory_merge)

    vault = sub.add_parser(
        "vault", help="portable, passphrase-locked vault backup (export/import)",
    )
    vault_sub = vault.add_subparsers(dest="action", required=True)

    vault_status = vault_sub.add_parser(
        "status", help="has this PORTUNUS_HOME ever been initialized -- drives the UI's first-run wizard",
    )
    vault_status.add_argument("--json", action="store_true")
    vault_status.set_defaults(func=cmd_vault_status)

    for action in ("copy", "sync"):
        selective = vault_sub.add_parser(
            action, help="owner-only named local-reference copy" if action == "copy"
            else "refresh local values tagged with this source vault",
        )
        selective.add_argument("--source", required=True, help="vault label recorded as source=vault:<label>")
        selective.add_argument("--source-home", required=True, help="locally accessible source PORTUNUS_HOME")
        if action == "copy":
            selective.add_argument("names", nargs="+", help="exact reference names to copy")
        selective.set_defaults(func=cmd_vault_copy)

    vault_export = vault_sub.add_parser(
        "export",
        help="export a coordinated, passphrase-locked snapshot of the vault's critical state",
    )
    vault_export.add_argument(
        "--out", help="output archive path (default: ./portunus-vault-export.pvault)",
    )
    vault_export.set_defaults(func=cmd_vault_export)

    vault_import = vault_sub.add_parser("import", help="restore a vault export archive")
    vault_import.add_argument("archive")
    vault_import.add_argument(
        "--force", action="store_true",
        help="replace existing vault state in PORTUNUS_HOME (full replace, not merge)",
    )
    vault_import.set_defaults(func=cmd_vault_import)

    vault_access = vault_sub.add_parser(
        "access",
        help="scoped, plain-JSON access-info transfer between Portunus instances (no secret values)",
    )
    vault_access_sub = vault_access.add_subparsers(dest="access_action", required=True)

    vault_access_export = vault_access_sub.add_parser(
        "export",
        help="export a scoped, plain-JSON bundle of registry+bindings metadata (never a value)",
    )
    vault_access_export.add_argument("--project", default="", help="filter to one project")
    vault_access_export.add_argument("--org", default="", help="filter to one org")
    vault_access_export.add_argument(
        "--tags", default="", help="filter by tag(s), e.g. --tags repo=my-repo,env=prod",
    )
    vault_access_export.add_argument(
        "--out", help="output bundle path (default: ./portunus-vault-access.json)",
    )
    vault_access_export.set_defaults(func=cmd_vault_access_export)

    vault_access_import = vault_access_sub.add_parser(
        "import",
        help="import a scoped access-info bundle -- reconstructs registry entries + bindings",
    )
    vault_access_import.add_argument("bundle", help="path to a bundle written by `vault access export`")
    vault_access_import.add_argument(
        "--force", action="store_true",
        help="overwrite a conflicting entry (different sm_name/backend) instead of refusing it",
    )
    vault_access_import.set_defaults(func=cmd_vault_access_import)

    vault_access_verify = vault_access_sub.add_parser(
        "verify",
        help="real per-reference reachability check -- boundary-safe, never prints a value",
    )
    vault_access_verify.add_argument("--project", default="", help="filter to one project")
    vault_access_verify.set_defaults(func=cmd_vault_access_verify)

    vw = sub.add_parser(
        "views", help="named, human-curated reference collections for ad-hoc task clustering",
    )
    vw_sub = vw.add_subparsers(dest="action", required=True)

    vw_create = vw_sub.add_parser("create", help="create a new, empty view")
    vw_create.add_argument("name")
    vw_create.add_argument("--description", default="")
    vw_create.set_defaults(func=cmd_views_create)

    vw_add = vw_sub.add_parser("add", help="add a reference to a view (idempotent)")
    vw_add.add_argument("name")
    vw_add.add_argument("ref_name")
    vw_add.set_defaults(func=cmd_views_add)

    vw_remove = vw_sub.add_parser("remove", help="remove a reference from a view (idempotent)")
    vw_remove.add_argument("name")
    vw_remove.add_argument("ref_name")
    vw_remove.set_defaults(func=cmd_views_remove)

    vw_delete = vw_sub.add_parser("delete", help="delete a view entirely")
    vw_delete.add_argument("name")
    vw_delete.set_defaults(func=cmd_views_delete)

    vw_show = vw_sub.add_parser("show", help="show one or all views")
    vw_show.add_argument("name", nargs="?", default="")
    vw_show.add_argument("--json", action="store_true")
    vw_show.set_defaults(func=cmd_views_show)

    rl = sub.add_parser(
        "roles",
        help="STUB ONLY -- role/policy config surface, not enforced by check_injectable/retag "
             "yet (Petitio's future access-level engine, portunus-vault-trust-and-access)",
    )
    rl_sub = rl.add_subparsers(dest="action", required=True)

    rl_set = rl_sub.add_parser("set", help="create/update a policy record (writes persist; not enforced)")
    rl_set.add_argument("--scope-type", required=True, choices=VALID_SCOPE_TYPES)
    rl_set.add_argument("--scope-value", required=True)
    rl_set.add_argument("--role", required=True)
    rl_set.add_argument("--actions", default="", help="comma-separated, e.g. read,test,prod-release")
    rl_set.add_argument("--principal", default="", help="which agent/identity this applies to (default: everyone)")
    rl_set.set_defaults(func=cmd_roles_set)

    rl_delete = rl_sub.add_parser("delete", help="delete a policy record")
    rl_delete.add_argument("--scope-type", required=True, choices=VALID_SCOPE_TYPES)
    rl_delete.add_argument("--scope-value", required=True)
    rl_delete.add_argument("--role", required=True)
    rl_delete.add_argument("--principal", default="", help="must match what --principal was set to (default: everyone)")
    rl_delete.set_defaults(func=cmd_roles_delete)

    rl_show = rl_sub.add_parser("show", help="show policy records (optionally filtered)")
    rl_show.add_argument("--scope-type", choices=VALID_SCOPE_TYPES, default="")
    rl_show.add_argument("--scope-value", default="")
    rl_show.add_argument("--json", action="store_true")
    rl_show.set_defaults(func=cmd_roles_show)

    rl_enforce = rl_sub.add_parser(
        "enforce",
        help="opt-in enforcement -- when on, check_injectable() raises NotAuthorized on a "
             "would-deny decision (default: off; a scope with no configured policy always "
             "still allows regardless of this setting)",
    )
    rl_enforce.add_argument("state", choices=("on", "off", "status"))
    rl_enforce.set_defaults(func=cmd_roles_enforce)

    cr = sub.add_parser(
        "crawl",
        help="discovery only -- bundle known context for references missing metadata, for an "
             "LLM/human to review and call `metadata confirm`/portunus_suggest_metadata against",
    )
    cr.add_argument("--org", default="")
    cr.add_argument("--project", default="")
    cr.add_argument("--json", action="store_true")
    cr.set_defaults(func=cmd_crawl)

    rp = sub.add_parser(
        "report", help="render current vault state as Markdown -- a real 'deploy docs' starting point",
    )
    rp.add_argument("--org", default="")
    rp.add_argument("--project", default="")
    rp.add_argument("--out", default="")
    rp.set_defaults(func=cmd_report)

    ls = sub.add_parser(
        "leak-scan",
        help="scan configured local paths for occurrences of managed secret values -- "
             "advisory only, never automatic, never blocks check_injectable/resolve",
    )
    ls.add_argument("--json", action="store_true")
    ls.set_defaults(func=cmd_leak_scan)
    ls_sub = ls.add_subparsers(dest="leak_scan_action")

    ls_config = ls_sub.add_parser("config", help="manage configured scan paths")
    ls_config_sub = ls_config.add_subparsers(dest="config_action", required=True)

    ls_config_add = ls_config_sub.add_parser("add-path", help="add a scan-path glob")
    ls_config_add.add_argument("glob")
    ls_config_add.set_defaults(func=cmd_leak_scan_config_add_path)

    ls_config_remove = ls_config_sub.add_parser("remove-path", help="remove a scan-path glob")
    ls_config_remove.add_argument("glob")
    ls_config_remove.set_defaults(func=cmd_leak_scan_config_remove_path)

    ls_config_show = ls_config_sub.add_parser("show", help="show configured scan paths")
    ls_config_show.add_argument("--json", action="store_true")
    ls_config_show.set_defaults(func=cmd_leak_scan_config_show)

    ls_config_add_repo = ls_config_sub.add_parser(
        "add-repo", help="add a git repo to scan its full history (all branches, all commits)",
    )
    ls_config_add_repo.add_argument("repo_path")
    ls_config_add_repo.set_defaults(func=cmd_leak_scan_config_add_repo)

    ls_config_remove_repo = ls_config_sub.add_parser("remove-repo", help="remove a configured git repo")
    ls_config_remove_repo.add_argument("repo_path")
    ls_config_remove_repo.set_defaults(func=cmd_leak_scan_config_remove_repo)

    ls_config_show_repos = ls_config_sub.add_parser("show-repos", help="show configured git repos")
    ls_config_show_repos.add_argument("--json", action="store_true")
    ls_config_show_repos.set_defaults(func=cmd_leak_scan_config_show_repos)

    lk = sub.add_parser("leak", help="query/manage leak-scan findings for a reference")
    lk_sub = lk.add_subparsers(dest="action", required=True)

    lk_status = lk_sub.add_parser("status", help="show current leak severity + finding counts")
    lk_status.add_argument("name", nargs="?", default="")
    lk_status.add_argument("--json", action="store_true")
    lk_status.add_argument(
        "--detail", action="store_true",
        help="include the raw per-finding path/line list and a distinct-files count",
    )
    lk_status.set_defaults(func=cmd_leak_status)

    lk_rotated = lk_sub.add_parser(
        "mark-rotated",
        help="mark a reference's leak findings as resolved -- a human assertion, not verified",
    )
    lk_rotated.add_argument("name")
    lk_rotated.set_defaults(func=cmd_leak_mark_rotated)

    md = sub.add_parser(
        "metadata",
        help="confirm/reject agent-suggested description/purpose/tags/group "
             "(portunus_suggest_metadata MCP tool's human-review counterpart)",
    )
    md_sub = md.add_subparsers(dest="action", required=True)

    md_confirm = md_sub.add_parser("confirm", help="accept a pending suggestion -- applies it via retag()")
    md_confirm.add_argument("name")
    md_confirm.add_argument("field", choices=SUGGESTIBLE_FIELDS)
    md_confirm.set_defaults(func=cmd_metadata_confirm)

    md_reject = md_sub.add_parser("reject", help="discard a pending suggestion -- live field untouched")
    md_reject.add_argument("name")
    md_reject.add_argument("field", choices=SUGGESTIBLE_FIELDS)
    md_reject.set_defaults(func=cmd_metadata_reject)

    md_pending = md_sub.add_parser("pending", help="list every reference with a pending suggestion")
    md_pending.add_argument("--json", action="store_true")
    md_pending.set_defaults(func=cmd_metadata_pending)

    tr = sub.add_parser(
        "tree",
        help="render secrets by group hierarchy + related links (metadata only, never a value)",
    )
    tr.add_argument("--project", default="")
    tr.add_argument("--by", choices=("group", "repo"), default="group",
                     help="which field to nest by (default: group, unchanged from before this flag existed)")
    tr.add_argument("--json", action="store_true", help="machine-readable output (UI/LLM consumer)")
    tr.set_defaults(func=cmd_tree)

    im = sub.add_parser(
        "impact",
        help="what a reference touches -- related refs (transitively), projects, repos, files, "
             "envs -- i.e. what breaks if it rotates (metadata only, never a value)",
    )
    im.add_argument("name")
    im.add_argument("--depth", type=int, default=None,
                    help="stop after this many related hops (default: walk everything reachable)")
    im.add_argument("--no-suggest", action="store_true",
                    help="omit auto-suggested related references (shared repo/file/group)")
    im.add_argument("--json", action="store_true", help="machine-readable output (UI/LLM consumer)")
    im.set_defaults(func=cmd_impact)

    mcp_p = sub.add_parser(
        "mcp", help="start the Portunus MCP stdio server (for other agents/harnesses)",
    )
    mcp_p.set_defaults(func=cmd_mcp)

    ag = sub.add_parser(
        "agent",
        help="wire the MCP server + usage skills into agent CLIs already on this machine "
             "(Claude Code, Codex CLI today) -- the single-command onboarding path",
    )
    ag_sub = ag.add_subparsers(dest="action", required=True)

    ag_init = ag_sub.add_parser(
        "init", help="register the MCP server and install usage skills -- idempotent, safe to re-run",
    )
    ag_init.add_argument(
        "--harness", action="append", choices=("claude", "codex"), default=None,
        help="limit to this harness (repeatable); default: every harness detected on this machine",
    )
    ag_init.add_argument("--json", action="store_true")
    ag_init.set_defaults(func=cmd_agent_init)

    ag_status = ag_sub.add_parser("status", help="show what's currently wired -- never mutates anything")
    ag_status.add_argument("--json", action="store_true")
    ag_status.set_defaults(func=cmd_agent_status)

    up = sub.add_parser(
        "update",
        help="self-update the CLI -- checks GitHub releases via `gh`, never a silent unattended install",
    )
    up_sub = up.add_subparsers(dest="action", required=True)

    up_check = up_sub.add_parser("check", help="live, read-only check -- never installs anything")
    up_check.add_argument("--json", action="store_true")
    up_check.set_defaults(func=cmd_update_check)

    up_run = up_sub.add_parser(
        "run", help="check, then install if newer -- requires an interactive confirm or --yes",
    )
    up_run.add_argument("--yes", action="store_true", help="install without prompting (for scripts/cron)")
    up_run.set_defaults(func=cmd_update_run)

    ui_p = sub.add_parser(
        "ui", help="open the web dashboard for a human -- fire-and-forget, safe for an agent's own tool call",
    )
    ui_sub = ui_p.add_subparsers(dest="action", required=True)

    ui_open = ui_sub.add_parser(
        "open",
        help="open the vault UI in a browser (PORTUNUS_UI_URL, else http://127.0.0.1:$PORTUNUS_UI_PORT, default port 7781)",
    )
    ui_open.add_argument(
        "--fulfill", default="",
        help="a state=requested reference name -- deep-links straight into its pre-filled Fulfill form",
    )
    ui_open.set_defaults(func=cmd_ui_open)

    return p


def _t3_op_argv(argv: List[str]) -> Optional[tuple]:
    """(home, op argv) when `argv` is `[--home X] t3 op ...`, else None.
    That call is routed around argparse: its arguments are 1Password CLI
    flags (`--cache=false`, `--account=...`), and a mistake must produce one
    short line on stderr, not a usage screen."""
    rest = list(argv)
    home_override = ""
    if rest[:1] == ["--home"] and len(rest) >= 2:
        home_override, rest = rest[1], rest[2:]
    elif rest and rest[0].startswith("--home="):
        home_override, rest = rest[0].split("=", 1)[1], rest[1:]
    if rest[:2] == ["t3", "op"]:
        return home_override, rest[2:]
    return None


def _git_credential_argv(argv: List[str]) -> Optional[tuple]:
    """(home, verb, rest) when `argv` is `[--home X] git-credential <op> ...`
    for a git operation or `token`, else None. Those calls are routed around
    argparse: git may send an operation Portunus does not know, which the
    protocol says to ignore, and stdout must carry nothing but the answer."""
    rest = list(argv)
    home_override = ""
    if rest[:1] == ["--home"] and len(rest) >= 2:
        home_override, rest = rest[1], rest[2:]
    elif rest and rest[0].startswith("--home="):
        home_override, rest = rest[0].split("=", 1)[1], rest[1:]
    if rest[:1] != ["git-credential"] or len(rest) < 2:
        return None
    verb = rest[1]
    if verb in gitcred_mod.MANAGE_VERBS or verb.startswith("-"):
        return None
    return home_override, verb, rest[2:]


def _with_home(home_override: str, fn):
    if not home_override:
        return fn()
    prior = os.environ.get("PORTUNUS_HOME")
    os.environ["PORTUNUS_HOME"] = home_override
    try:
        return fn()
    finally:
        if prior is None:
            os.environ.pop("PORTUNUS_HOME", None)
        else:
            os.environ["PORTUNUS_HOME"] = prior


def _passkey_usage_error(argv: List[str]) -> Optional[dict]:
    """What `[--home X] passkey ...` prints on stdout after a usage error, or
    None for another command. Its callers parse stdout. The arguments are not
    repeated, since one of them may be a code."""
    rest = list(argv)
    if rest[:1] == ["--home"]:
        rest = rest[2:]
    elif rest and rest[0].startswith("--home="):
        rest = rest[1:]
    if rest[:1] != ["passkey"]:
        return None
    message = "wrong arguments; stderr has the details"
    if rest[1:2] == ["verify"]:
        return {"verified": False, "reason": "bad_usage", "message": message}
    return {"error": "bad_usage", "message": message}


def _audit_locked(exc: IdentityLocked) -> None:
    from .approval import requester_name

    AuditChain().append("identity_change", exc.sm_name or exc.name,
                        f"refused:agent requester:{word(requester_name())}")


def _run_command(args) -> int:
    try:
        return args.func(args)
    except IdentityLocked as exc:   # an agent, and a gated reference
        _audit_locked(exc)
        return _err(str(exc))
    except MasterKeyError as exc:   # most commands open the local vault first
        return _err(str(exc))


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    t3_op = _t3_op_argv(raw_argv)
    if t3_op is not None:
        # No update notice and no background update check on this path.
        home_override, op_argv = t3_op
        if not home_override:
            return t3_mod.op_main(op_argv, _build)
        prior = os.environ.get("PORTUNUS_HOME")
        os.environ["PORTUNUS_HOME"] = home_override
        try:
            return t3_mod.op_main(op_argv, _build)
        finally:
            if prior is None:
                os.environ.pop("PORTUNUS_HOME", None)
            else:
                os.environ["PORTUNUS_HOME"] = prior
    git_cred = _git_credential_argv(raw_argv)
    if git_cred is not None:
        home_override, verb, rest = git_cred
        if verb == gitcred_mod.TOKEN_VERB:
            return _with_home(home_override, lambda: gitcred_mod.token_main(rest, _build))
        return _with_home(home_override, lambda: gitcred_mod.helper_main(verb, _build))
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        usage = _passkey_usage_error(raw_argv) if exc.code else None
        if usage is None:
            raise
        print(json.dumps(usage))
        return 1
    # `mcp` is a long-running stdio server (a passive-check subprocess/stderr
    # write would be pointless at best, protocol-adjacent noise at worst);
    # `update` already does its own live check -- a stale passive notice on
    # top of it would be confusing, not helpful.
    skip_notify = args.cmd in ("mcp", "update", "health", "prompt", "_tty-entry", "identity-token", "anthropic-federation", "passkey")
    if not args.home:
        rc = _run_command(args)
        if not skip_notify:
            update_mod.maybe_notify()
        return rc

    # --home overrides PORTUNUS_HOME for this invocation only. paths.home()
    # reads the env fresh on every call, so setting it here (and restoring
    # it afterward) is sufficient to route every Registry()/AuditChain()
    # construction site -- including any that don't go through _build() --
    # without threading an override parameter through each one by hand.
    prior = os.environ.get("PORTUNUS_HOME")
    os.environ["PORTUNUS_HOME"] = args.home
    try:
        rc = _run_command(args)
        if not skip_notify:
            update_mod.maybe_notify()
        return rc
    finally:
        if prior is None:
            os.environ.pop("PORTUNUS_HOME", None)
        else:
            os.environ["PORTUNUS_HOME"] = prior


if __name__ == "__main__":
    raise SystemExit(main())
