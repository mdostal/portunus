"""Rotation provenance -- which provider a reference came from, what
account/context a rotation would run against, and whether Portunus has a
real adapter for it yet.

Mirrors ARCA's own real/stub posture (backend.py) applied to a genuinely
different kind of provider integration: not "where does the value live"
but "who would rotate it, and how." `RotationBinding` is the direct analog
of `VaultBinding` -- keyed by provider (not per-reference, same per-project
reasoning), persisted as PORTUNUS_HOME/rotation-bindings.json, 0600,
atomic-replace.

Real adapters:
- `OAuthRefreshRotationAdapter` delegates to the existing
  `OAuthBackend`/`OAuthRefreshTokenAuth` path -- a single interface drives
  every stored OAuth refresh credential without a per-provider job.
- `GCPServiceAccountKeyRotationAdapter` mints a new GCP SA key, verifies it,
  stores it to the local backend, and (with --retire-old) disables the
  superseded key. All gcloud calls go through the injected `runner` seam.
  Deletion of the old key is never performed in the same call as disable --
  that is left to a future grace-period sweep.
- `GrafanaCloudRotationAdapter` rotates a Grafana Cloud org-level access
  policy token: creates a sibling token under the same policy, verifies it
  read-only, stores it, and (with --retire-old) DELETES the old token. All
  HTTP goes through the injected `transport` seam.
- `ResendRotationAdapter` creates a new Resend API key with an admin key,
  verifies it read-only, stores it, and (with --retire-old) DELETES the old
  key -- Resend has no disable. All HTTP goes through the injected
  `transport` seam.
- `GoogleCloudAPIKeyRotationAdapter` (provider `google-api-key`) rotates a
  Google Cloud API key (`AIza...`, apikeys.googleapis.com) -- a different
  credential type from the GCP SA key above. Copies the old key's
  restrictions, verifies via keys:lookupKey, stores, and (with --retire-old)
  deletes the old key, which Google can undelete for 30 days.
- `YouTrackRotationAdapter` rotates a JetBrains Hub permanent token (the
  YouTrack REST API credential): the current token creates its replacement,
  which is verified, stored, and (with --retire-old) the old one DELETED --
  Hub has no disable. Same `transport` seam.

- `GitHubRotationAdapter` resets OAuth App tokens the operator's own OAuth
  App issued; every other GitHub credential type is manual or not
  applicable, decided per reference (see the GitHub table below).

- `VercelRotationAdapter` creates a new Vercel access token, verifies it
  read-only (`GET /v5/user/tokens/current` must return the new id), stores
  it, and (with --retire-old) DELETES the old token -- Vercel has no
  disable. All HTTP goes through the injected `transport` seam.

- `MulticaRotationAdapter` (PANT-1428) rotates a stored Multica workspace
  PAT: the stored token mints its own successor (`POST /api/tokens`),
  which is verified (`GET /api/me`), stored, and (with --retire-old)
  revoked (`DELETE /api/tokens/{old_id}`, the old id found by matching
  `token_prefix` in `GET /api/tokens`). A `keep-alive` tag mode renews the
  stored token in place instead (`POST /api/tokens/current/renew`).

- `ZernioRotationAdapter` (zernio.py, PANT-1146) rotates a Zernio webhook
  signing secret or API key AND pushes it to every env-var target it is
  injected into (Vercel, Convex -- envtargets.py), in one ordered flow.

- `NeonRotationAdapter` resets a Neon Postgres role password through the
  Neon API, stores the connection string with the new password, waits for
  Neon to apply it, and verifies it with a real connect + `SELECT 1`. A
  reset is destructive by design, so it requires --retire-old.

- `MongoDBAtlasRotationAdapter` (mongo_atlas.py, PANT-1131) rotates the
  database user inside a stored MongoDB Atlas connection URI through the
  Atlas Admin API: by default it creates a sibling user, verifies it with a
  real connection, stores it, and (with --retire-old) deletes the old user.

- `UpstashRotationAdapter` resets an Upstash Redis database's password
  through the Developer API, which also regenerates its standard and
  read-only REST tokens; stores the new REST token (and, when tagged, the
  read-only one) and verifies it with a REST `PING`. Destructive by design
  (the old tokens are revoked at once), so it requires --retire-old.

- `StripeRotationAdapter` (stripe_rotation.py, PANT-1409) rotates a Stripe
  secret/restricted or publishable API key through Stripe's v2 IAM API
  (preview): rotate with a grace window, decrypt the JWE-wrapped secret
  in-process, verify, store, and (with --retire-old) expire the old key.

- `InboxResetRotationAdapter` (inbox_reset.py, PANT-1402) resets a web
  account's password (provider `github-password`) through the account's own
  inbox: request the provider's reset email, read the link with the inbox's
  API key, store a new password, then submit it headless.

No stub adapters remain. A new real adapter authenticates using its OWN
admin credential resolved through `Resolver.resolve_call()` -- see
docs/architecture.md for the worked example.

Manual adapters (`SentryRotationAdapter`) report capability "manual" and
raise with the human re-issue path: the provider has no programmatic
rotation API at all.

See also: docs/rotation.md for the provider capability matrix and the
non-destructive-default rationale.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

from .atomicio import atomic_write
from .filelock import flock_path
from .paths import home

_ADAPTER_REQUEST_URL = "https://github.com/mdostal/portunus/issues/new?template=adapter-request.yaml"


class RotationAdapterError(RuntimeError):
    """Raised when a rotation adapter cannot rotate a credential."""


@dataclass(frozen=True)
class RotationBinding:
    """Which provider, what account/context, and whether a real adapter
    exists for it yet.

    `status` values:
      "real"   -- a working RotationAdapter exists (capability: auto)
      "stub"   -- adapter registered but unimplemented (capability: unknown)
      "manual" -- no programmatic path exists; human re-issue required (permanent)
    `account` is a free-text, provider-specific context hint (e.g. a Vercel
    team slug, a GitHub org) -- never a credential.
    `superseded_key_ids` carries old key identifiers not yet retired after a
    rotation (populated by the GCP SA adapter when --retire-old is not passed).
    """

    provider: str
    status: str = "stub"
    account: str = ""
    superseded_key_ids: Tuple[str, ...] = field(default_factory=tuple)


def capability_for_status(status: str) -> str:
    """Map RotationBinding.status to audit capability vocabulary.
    "real" -> "auto", "manual" -> "manual", anything else -> "unknown"."""
    if status == "real":
        return "auto"
    if status == "manual":
        return "manual"
    return "unknown"


@dataclass(frozen=True)
class RotationResult:
    """Returned by a successful adapter `.rotate()`. Structurally incapable
    of carrying credential material -- key identifiers and phase metadata
    only, never a secret value."""

    provider: str
    ref_name: str
    # Identifier of the newly-created credential version -- never the value,
    # only an ID the provider assigns (e.g. a GCP key ID, an API key ID).
    key_id: str = ""
    # Phase reached: "refreshed" for OAuth (access token minted, any rotated
    # refresh token persisted back). Future adapters may use "created" /
    # "verified" / "retired".
    phase: str = ""
    retired_old: bool = False
    timestamp: int = field(default_factory=lambda: int(time.time()))


def _rotation_bindings_path(path: Optional[Path] = None) -> Path:
    return path or (home() / "rotation-bindings.json")


def load_rotation_bindings(path: Optional[Path] = None) -> Dict[str, RotationBinding]:
    """Load PORTUNUS_HOME/rotation-bindings.json (provider -> RotationBinding).
    Missing file means no bindings configured yet -- returns {}, matching
    load_vault_bindings' empty-state handling."""
    bindings_path = _rotation_bindings_path(path)
    if not bindings_path.exists():
        return {}
    raw = json.loads(bindings_path.read_text() or "{}")
    return {
        provider: RotationBinding(
            provider=provider,
            status=cfg.get("status", "stub"),
            account=cfg.get("account", ""),
            superseded_key_ids=tuple(cfg.get("superseded_key_ids", [])),
        )
        for provider, cfg in raw.items()
    }


def _rotation_bindings_lock_path(path: Optional[Path] = None) -> Path:
    return _rotation_bindings_path(path).with_suffix(".lock")


def _save_unlocked(bindings: Dict[str, RotationBinding], path: Optional[Path] = None) -> None:
    raw = {
        provider: {
            "status": b.status,
            "account": b.account,
            "superseded_key_ids": list(b.superseded_key_ids),
        }
        for provider, b in bindings.items()
    }
    atomic_write(_rotation_bindings_path(path), json.dumps(raw, indent=2))


def save_rotation_bindings(
    bindings: Dict[str, RotationBinding], path: Optional[Path] = None
) -> None:
    """Persist provider rotation bindings wholesale, 0600 on disk, atomic
    replace under rotation-bindings.lock. Overwrites whatever is on disk --
    a caller doing load/modify/save must use update_rotation_bindings()
    instead, or a concurrent CLI/MCP/UI writer's update can be lost."""
    with flock_path(_rotation_bindings_lock_path(path)):
        _save_unlocked(bindings, path)


def update_rotation_bindings(
    mutate: Callable[[Dict[str, RotationBinding]], None], path: Optional[Path] = None
) -> Dict[str, RotationBinding]:
    """Locked read-modify-write: reload the freshest on-disk bindings under
    rotation-bindings.lock, apply `mutate` (in place), persist, release.
    Same shape as views.py's create/add/remove helpers. Returns the saved
    bindings. `mutate` must not take another Portunus lock (keeps lock
    ordering trivial against backup.snapshot())."""
    with flock_path(_rotation_bindings_lock_path(path)):
        bindings = load_rotation_bindings(path)
        mutate(bindings)
        _save_unlocked(bindings, path)
        return bindings


def rotation_audit_data(registry, rotation_bindings, local_backend=None):
    """Compute rotation audit report: group registry refs and OAuth
    credentials by provider, join each to its rotation capability, and
    collect un-retired superseded key IDs.

    Never includes a credential value. `local_backend` is a
    LocalEncryptedBackend instance (or compatible object exposing
    list_oauth_credentials()). Passing None skips OAuth enumeration.

    Returns a dict with:
      providers: {provider_name: {capability, refs, oauth_accounts,
                                  superseded_key_ids}}
      totals:    {auto, manual, unknown}
      unreadable_oauth_count: int
    """
    # Collect registry refs by provider
    refs_by_provider: Dict[str, List[str]] = {}
    for ref in registry:
        prov = ref.provider or ""
        refs_by_provider.setdefault(prov, []).append(ref.name)

    # Collect OAuth credentials by provider (graceful degradation)
    oauth_by_provider: Dict[str, List[str]] = {}
    unreadable = 0
    if local_backend is not None:
        try:
            for cred in local_backend.list_oauth_credentials():
                ns = cred.get("namespace", {})
                prov = ns.get("provider", "")
                acct = ns.get("account", "")
                oauth_by_provider.setdefault(prov, []).append(acct)
        except Exception:
            unreadable += 1

    # Build the union of all known providers
    all_providers = set(refs_by_provider) | set(oauth_by_provider) | set(rotation_bindings)
    providers_out = {}
    for prov in sorted(all_providers):
        binding = rotation_bindings.get(prov)
        cap = capability_for_status(binding.status) if binding else "unknown"
        superseded = list(binding.superseded_key_ids) if binding else []
        providers_out[prov] = {
            "capability": cap,
            "refs": sorted(refs_by_provider.get(prov, [])),
            "oauth_accounts": sorted(oauth_by_provider.get(prov, [])),
            "superseded_key_ids": superseded,
        }

    totals = {"auto": 0, "manual": 0, "unknown": 0}
    for entry in providers_out.values():
        cap = entry["capability"]
        if cap in totals:
            totals[cap] += len(entry["refs"]) + len(entry["oauth_accounts"])

    return {
        "providers": providers_out,
        "totals": totals,
        "unreadable_oauth_count": unreadable,
    }


class OAuthRefreshRotationAdapter:
    """Real OAuth refresh token rotation -- wraps the existing
    `OAuthBackend`/`OAuthRefreshTokenAuth` path rather than implementing a
    second refresh grant.

    Semantic distinction from static-key adapters (Vercel, GitHub, Stripe):
    OAuth refresh "rotation" replaces a short-lived access token the
    *provider itself* rotates on every use. There is no old key to retire,
    so `retire_old=True` is semantically invalid and is rejected rather than
    silently ignored.

    The real work -- the RFC 6749 refresh_token grant, and persisting a
    provider-rotated refresh_token back to the vault immediately -- lives
    in `OAuthBackend.access()`. One call drives all three: mint, detect,
    persist. Any additional stored OAuth credential is served through the
    same adapter instance with no new per-provider job.
    """

    def capability(self) -> str:
        return "auto"

    def __init__(self, local_backend=None, audit=None, transport=None):
        self._local_backend = local_backend
        self._audit = audit
        self._transport = transport

    def _make_backend(self):
        from .backend import OAuthBackend
        return OAuthBackend(
            local_backend=self._local_backend,
            audit=self._audit,
            transport=self._transport,
        )

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        if retire_old:
            raise RotationAdapterError(
                "OAuth refresh rotation has no superseded credential to retire -- "
                "the provider replaces the spent refresh token as part of the grant "
                "itself; --retire-old is not applicable here."
            )
        # `ref` is either a Reference-like object with a .sm_name attribute
        # (provider:account) or a plain "provider:account" string, for
        # direct/test callers.
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
        else:
            sm_name = str(ref)
            ref_name = sm_name

        if ":" not in sm_name:
            raise RotationAdapterError(
                f"OAuthRefreshRotationAdapter: sm_name must be 'provider:account', got {sm_name!r}"
            )
        provider = sm_name.split(":", 1)[0]

        backend = self._make_backend()
        try:
            # access() mints a fresh access token via OAuthRefreshTokenAuth
            # and, if the provider returned a rotated refresh_token, persists
            # it back via store_oauth_credential -- no second implementation
            # of the refresh flow lives here.
            backend.access(sm_name)
        except Exception as exc:
            raise RotationAdapterError(
                f"OAuth refresh rotation failed for {sm_name}: {exc}"
            ) from exc

        return RotationResult(
            provider=provider,
            ref_name=ref_name,
            phase="refreshed",
            retired_old=False,
        )


class GCPServiceAccountKeyRotationAdapter:
    """Real GCP service-account key rotation.

    Phases (in order):
    1. create  -- mint a new key via ``gcloud iam service-accounts keys create``
    2. verify  -- confirm the new key works before touching stored state
    3. store   -- write the new key material to the local backend
    4. retire  -- OPT-IN ONLY via ``retire_old=True``: DISABLE the superseded
                  key. Deletion is NEVER performed in the same call -- a
                  disabled key can be re-enabled, a deleted one cannot be
                  recovered. Deletion is deferred to a future grace-period sweep.

    Verify-before-store is non-negotiable: if verify fails, nothing is stored
    and nothing is retired; the audit log records ``warn:verify-failed`` and
    ``RotationAdapterError`` is raised, leaving the pre-rotation state intact.

    All gcloud calls go through the injected ``runner`` seam (same pattern as
    ``GcloudBackend``), so tests never contact a real GCP API.

    The ref must expose:
    - ``sm_name`` -- the secret name in the local backend
    - ``tags["iam_account"]`` -- the service account email
      (e.g. ``sa@project.iam.gserviceaccount.com``)
    - ``project`` -- the GCP project (optional; passed to gcloud if set)
    - ``tags["gcp_key_format"]`` -- optional; how the stored value is shaped.
      The new key is always minted and verified as a full JSON key file; only
      what gets written to ``sm_name`` changes:

      - ``json`` (default) -- the whole key file, as gcloud writes it
      - ``base64`` -- base64 of the whole key file (e.g. a
        ``*-service-account-base64`` reference)
      - ``private_key`` -- only the ``private_key`` PEM, for a key stored as
        split fields (a ``*-private-key`` ref next to a ``*-client-email``
        ref). Only the private-key ref is rotated: the client email belongs
        to the service account, not the key, so it never changes. A bare PEM
        carries no key id, so ``tags["gcp_key_id"]`` holds the stored key's
        ``private_key_id`` -- required for ``--retire-old``, and rewritten
        after each store when a registry is available.

    If a resolver is supplied, the adapter resolves its own admin credential
    via ``Resolver.resolve_call()`` through the normal boundary-only path
    before each gcloud invocation. Without a resolver the runner is called
    directly (tests supply a fake runner that needs no real credential).
    """

    KEY_FORMATS = ("json", "base64", "private_key")

    def __init__(
        self, runner=None, local_backend=None, audit=None, admin_credential_ref=None, registry=None
    ):
        self._runner = runner or subprocess.run
        self._local_backend = local_backend
        self._audit = audit
        # Only used by the private_key format, to record the new key id in
        # tags["gcp_key_id"]. Falls back to resolver.registry when not injected.
        self._registry = registry
        # When set, the adapter resolves its own admin GCP credential via
        # Resolver.resolve_call() before each gcloud invocation, passing the
        # minted token as --access-token-file. Leave None in tests (the fake
        # runner needs no real credential); set to a "{{secret:...}}" placeholder
        # in production so the normal boundary-only path applies.
        self._admin_credential_ref = admin_credential_ref

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        # --- unpack ref -------------------------------------------------------
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
            iam_account = tags.get("iam_account", "")
            project = getattr(ref, "project", "") or ""
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}
            iam_account = ""
            project = ""
        key_format = tags.get("gcp_key_format", "") or "json"

        if not iam_account:
            raise RotationAdapterError(
                f"GCPServiceAccountKeyRotationAdapter: ref {ref_name!r} has no "
                "iam_account -- set tags['iam_account'] to the service account email"
            )
        if key_format not in self.KEY_FORMATS:
            raise RotationAdapterError(
                f"GCPServiceAccountKeyRotationAdapter: ref {ref_name!r} has unknown "
                f"gcp_key_format {key_format!r} -- expected one of {', '.join(self.KEY_FORMATS)}"
            )
        if key_format == "private_key" and retire_old and not tags.get("gcp_key_id"):
            raise RotationAdapterError(
                f"GCPServiceAccountKeyRotationAdapter: --retire-old on ref {ref_name!r} "
                "needs tags['gcp_key_id'] -- a stored private_key PEM carries no key id"
            )

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        # --- capture old key id before anything changes -----------------------
        old_key_id: Optional[str] = None
        if retire_old:
            if key_format == "private_key":
                old_key_id = tags["gcp_key_id"]
            else:
                old_key_id = self._current_key_id(local_backend, sm_name, project, key_format)

        # --- 1. CREATE --------------------------------------------------------
        fd, key_path = tempfile.mkstemp(prefix="portunus-sa-key-", suffix=".json")
        os.fchmod(fd, 0o600)
        os.close(fd)
        new_key_id: Optional[str] = None
        new_key_content: Optional[str] = None
        try:
            self._gcloud_create_key(iam_account, project, key_path, resolver)
            raw = Path(key_path).read_text()
            try:
                key_json = json.loads(raw)
                new_key_id = key_json.get("private_key_id", "")
            except (json.JSONDecodeError, AttributeError):
                key_json = {}
                new_key_id = ""
            new_key_content = self._encode(raw, key_json, key_format, ref_name)

            # --- 2. VERIFY ----------------------------------------------------
            verify_ok = self._gcloud_verify_key(key_path, project, resolver)
            if not verify_ok:
                if self._audit:
                    self._audit.append("rotate:gcp-sa-key", sm_name, "warn:verify-failed")
                raise RotationAdapterError(
                    f"GCP SA key verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 3. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_key_content)
            if key_format == "private_key" and new_key_id:
                self._record_key_id(resolver, ref_name, tags, new_key_id)

        finally:
            # Key material must not linger on disk longer than necessary.
            try:
                os.unlink(key_path)
            except OSError:
                pass

        # --- 4. RETIRE (opt-in): DISABLE only, never delete -------------------
        if retire_old and old_key_id:
            self._gcloud_disable_key(iam_account, project, old_key_id, resolver)

        if self._audit:
            result_tag = f"ok:new={new_key_id}" if new_key_id else "ok"
            self._audit.append("rotate:gcp-sa-key", sm_name, result_tag)

        return RotationResult(
            provider="gcp",
            ref_name=ref_name,
            phase="stored",
            retired_old=bool(retire_old and old_key_id),
        )

    # --- gcloud helpers (all calls go through self._runner) ------------------

    def _gcloud_create_key(self, iam_account: str, project: str, output_path: str, resolver) -> None:
        cmd = [
            "gcloud", "iam", "service-accounts", "keys", "create",
            output_path,
            f"--iam-account={iam_account}",
            "--format=json",
        ]
        if project:
            cmd.append(f"--project={project}")
        self._run(cmd, resolver, context=f"create key for {iam_account}")

    def _gcloud_verify_key(self, key_path: str, project: str, resolver) -> bool:
        activate_cmd = [
            "gcloud", "auth", "activate-service-account",
            f"--key-file={key_path}",
        ]
        try:
            self._run(activate_cmd, resolver, context="activate new key")
        except RotationAdapterError:
            return False

        token_cmd = ["gcloud", "auth", "print-access-token"]
        if project:
            token_cmd.append(f"--project={project}")
        try:
            self._run(token_cmd, resolver, context="print-access-token")
        except RotationAdapterError:
            return False
        return True

    def _gcloud_disable_key(self, iam_account: str, project: str, key_id: str, resolver) -> None:
        cmd = [
            "gcloud", "iam", "service-accounts", "keys", "disable",
            key_id,
            f"--iam-account={iam_account}",
        ]
        if project:
            cmd.append(f"--project={project}")
        self._run(cmd, resolver, context=f"disable key {key_id}")

    def _run(self, cmd: list, resolver, context: str) -> None:
        """Execute a gcloud command through the injected runner.

        When an admin_credential_ref was configured AND a resolver is available,
        resolves the adapter's own GCP admin credential and passes it via
        --access-token-file (same boundary-only pattern as GcloudBackend).
        Otherwise the command runs as-is -- tests inject a fake runner that
        needs no real credential and set admin_credential_ref=None.
        """
        if self._admin_credential_ref and resolver is not None:
            import os as _os
            import tempfile as _tmp

            def _run_with_token(token: str) -> None:
                fd, tf = _tmp.mkstemp(prefix="portunus-rotation-token-")
                _os.fchmod(fd, 0o600)
                try:
                    with _os.fdopen(fd, "w") as fh:
                        fh.write(token)
                    augmented = [cmd[0], f"--access-token-file={tf}"] + cmd[1:]
                    proc = self._runner(augmented, capture_output=True, text=True, timeout=60)
                    if proc.returncode != 0:
                        raise RotationAdapterError(
                            f"gcloud {context} failed: {proc.stderr.strip()[:200]}"
                        )
                finally:
                    try:
                        _os.unlink(tf)
                    except OSError:
                        pass

            resolver.resolve_call(self._admin_credential_ref, _run_with_token)
        else:
            proc = self._runner(cmd, capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                raise RotationAdapterError(
                    f"gcloud {context} failed: {proc.stderr.strip()[:200]}"
                )

    def _current_key_id(
        self, local_backend, sm_name: str, project: str, key_format: str = "json"
    ) -> Optional[str]:
        """Read the currently stored SA key JSON and extract private_key_id."""
        try:
            current = local_backend.access(sm_name, project=project)
            if key_format == "base64":
                current = base64.b64decode(current.strip(), validate=True).decode()
            return json.loads(current).get("private_key_id") or None
        except Exception:
            return None

    @staticmethod
    def _encode(raw: str, key_json: dict, key_format: str, ref_name: str) -> str:
        """Shape the minted key file into what the reference stores."""
        if key_format == "base64":
            return base64.b64encode(raw.encode()).decode()
        if key_format == "private_key":
            private_key = key_json.get("private_key", "") if isinstance(key_json, dict) else ""
            if not private_key:
                raise RotationAdapterError(
                    f"GCP SA key for {ref_name!r} has no private_key field -- "
                    "rotation aborted before store"
                )
            return private_key
        return raw

    def _record_key_id(self, resolver, ref_name: str, tags: dict, new_key_id: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        registry.retag(ref_name, tags={**tags, "gcp_key_id": new_key_id})


_GRAFANA_CLOUD_API = "https://www.grafana.com/api/v1"
# The org/stack endpoints (/api/orgs, /api/instances) live on grafana.com,
# not www -- only used for a tags["grafana_verify_path"] override.
_GRAFANA_COM = "https://grafana.com"
_GRAFANA_TOKEN_NAME_MAX = 100

# (method, url, headers, json_body_or_None, timeout) -> (status, parsed_json_or_{})
GrafanaCloudTransport = Callable[[str, str, Dict[str, str], Optional[dict], float], Tuple[int, dict]]


def _default_grafana_cloud_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    import urllib.error
    import urllib.request

    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=dict(headers), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    except urllib.error.URLError as exc:
        raise RotationAdapterError(f"Grafana Cloud API unreachable: {exc.reason}") from exc
    try:
        parsed = json.loads(raw.decode() or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        parsed = {}
    return status, parsed if isinstance(parsed, dict) else {}


class GrafanaCloudRotationAdapter:
    """Real rotation of a Grafana Cloud **organization-level access policy
    token** (``glc_...``), via the Cloud Access Policies API
    (https://grafana.com/docs/grafana-cloud/developer-resources/api-reference/cloud-api/).

    Scope is deliberately narrow -- this is NOT for:
    - a self-hosted Grafana instance admin password (``manual``: changing it
      needs the current password; no adapter will ever exist), or
    - stack-scoped data-source credentials (Prometheus remote-write / Loki
      push creds) -- ``unknown``, a different API surface, needs its own
      research pass.

    Phases (in order):
    1. create  -- ``POST /api/v1/tokens?region=R`` with the admin token, body
                  ``{accessPolicyId, name, displayName[, expiresAt]}``; the
                  response carries ``{id, token}``. The new token lives under
                  the SAME access policy, so it has exactly the old scopes.
    2. verify  -- a read-only GET with the NEW token: by default
                  ``GET /api/v1/accesspolicies/{policyId}?region=R`` (needs
                  ``accesspolicies:read`` on the policy). Only 200 passes.
                  ``tags["grafana_verify_path"]`` overrides it for policies
                  without that scope (e.g. ``/api/orgs/<slug>``).
    3. store   -- write the new token to the local backend, then record the
                  new token id in ``tags["grafana_token_id"]``
    4. retire  -- OPT-IN ONLY via ``retire_old=True``: ``DELETE
                  /api/v1/tokens/{old_id}?region=R``. The API has no disable,
                  so this is irreversible -- only pass --retire-old once every
                  consumer has the new token.

    Verify-before-store, same as the GCP adapter: a failed verify stores
    nothing, retires nothing, records ``warn:verify-failed``, and makes a
    best-effort delete of the just-created (never-stored) token. Without
    --retire-old the old token id is appended to the ``grafana-cloud``
    RotationBinding's ``superseded_key_ids`` so ``portunus rotation audit``
    shows it as un-retired.

    The ref's tags drive the adapter:
    - ``grafana_access_policy_id`` -- required; the policy the token belongs to
    - ``grafana_region`` -- required; the policy's region (e.g. ``us``,
      ``prod-us-east-0``) -- every token endpoint needs it
    - ``grafana_token_id`` -- id of the currently stored token; required for
      --retire-old (a ``glc_`` token does not expose its id to us)
    - ``grafana_admin_ref`` -- name of another reference holding a token with
      ``accesspolicies:write``/``:delete``, used for create/delete. Defaults
      to the ref itself, which only works if the rotated token's own policy
      grants those scopes.
    - ``grafana_token_ttl_days`` -- optional; sets ``expiresAt`` on the new
      token. Without it the new token never expires.
    - ``grafana_verify_path`` -- optional verify override, see phase 2.

    The admin token is only ever handled inside a ``Resolver.resolve_call()``
    boundary; every HTTP call goes through the injected ``transport`` seam,
    so tests never contact the real API. Neither token is ever returned,
    logged, or put in an error message.
    """

    def __init__(
        self,
        transport: Optional[GrafanaCloudTransport] = None,
        local_backend=None,
        audit=None,
        registry=None,
        admin_credential_ref: Optional[str] = None,
        timeout: float = 30.0,
    ):
        self._transport = transport or _default_grafana_cloud_transport
        self._local_backend = local_backend
        self._audit = audit
        # Falls back to resolver.registry when not injected.
        self._registry = registry
        # A "{{secret:NAME}}" template; overrides tags["grafana_admin_ref"].
        self._admin_credential_ref = admin_credential_ref
        self._timeout = timeout

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        from urllib.parse import quote

        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}

        if resolver is None:
            raise RotationAdapterError(
                f"GrafanaCloudRotationAdapter: rotating {ref_name!r} needs a resolver to "
                "resolve the Grafana Cloud admin token"
            )
        policy_id = tags.get("grafana_access_policy_id", "")
        region = tags.get("grafana_region", "")
        if not policy_id or not region:
            raise RotationAdapterError(
                f"GrafanaCloudRotationAdapter: ref {ref_name!r} needs "
                "tags['grafana_access_policy_id'] and tags['grafana_region']"
            )
        expires_at = None
        if tags.get("grafana_token_ttl_days"):
            try:
                ttl_days = int(tags["grafana_token_ttl_days"])
            except ValueError:
                ttl_days = 0
            if ttl_days <= 0:
                raise RotationAdapterError(
                    "GrafanaCloudRotationAdapter: tags['grafana_token_ttl_days'] must be a "
                    f"positive integer, got {tags['grafana_token_ttl_days']!r}"
                )
            expires_at = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + ttl_days * 86400)
            )
        verify_path = tags.get("grafana_verify_path", "")
        if verify_path and not verify_path.startswith("/api/"):
            raise RotationAdapterError(
                "GrafanaCloudRotationAdapter: tags['grafana_verify_path'] must start "
                f"with '/api/', got {verify_path!r}"
            )
        old_token_id = tags.get("grafana_token_id", "")
        if retire_old and not old_token_id:
            # Checked before anything is created: refusing up front beats
            # minting a token and then not knowing which one to delete.
            raise RotationAdapterError(
                f"GrafanaCloudRotationAdapter: --retire-old needs tags['grafana_token_id'] "
                f"on {ref_name!r} -- the id of the token currently stored"
            )
        admin_template = (
            self._admin_credential_ref
            or "{{secret:%s}}" % tags.get("grafana_admin_ref", ref_name)
        )
        q_region = quote(region, safe="")

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        # --- 1. CREATE --------------------------------------------------------
        name = self._token_name(ref_name)
        body = {"accessPolicyId": policy_id, "name": name, "displayName": name}
        if expires_at:
            body["expiresAt"] = expires_at
        status, created = self._admin_call(
            resolver, admin_template, "POST", f"/tokens?region={q_region}", body
        )
        ok = status in (200, 201)
        new_token_id = str(created.get("id", "")) if ok else ""
        new_token = created.get("token", "") if ok else ""
        if not new_token_id or not new_token:
            raise RotationAdapterError(
                f"Grafana Cloud create token failed for {ref_name!r}: "
                f"{self._describe(status, created)}"
            )
        delete_new = f"/tokens/{quote(new_token_id, safe='')}?region={q_region}"

        try:
            # --- 2. VERIFY ----------------------------------------------------
            if verify_path:
                verify_url = _GRAFANA_COM + verify_path
            else:
                verify_url = (
                    f"{_GRAFANA_CLOUD_API}/accesspolicies/{quote(policy_id, safe='')}"
                    f"?region={q_region}"
                )
            if not self._verify(new_token, verify_url):
                if self._audit:
                    self._audit.append("rotate:grafana-cloud-token", sm_name, "warn:verify-failed")
                try:
                    self._admin_call(resolver, admin_template, "DELETE", delete_new, None)
                except Exception:
                    pass  # best-effort cleanup; the failure below is what matters
                raise RotationAdapterError(
                    f"Grafana Cloud token verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 3. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_token)
        finally:
            del new_token

        self._record_token_id(resolver, ref_name, tags, new_token_id)
        if old_token_id:
            update_rotation_bindings(lambda b: self._mark_superseded(b, old_token_id, add=True))

        # --- 4. RETIRE (opt-in): DELETE -- the API has no disable --------------
        retired = False
        if retire_old:
            status, deleted = self._admin_call(
                resolver, admin_template, "DELETE",
                f"/tokens/{quote(old_token_id, safe='')}?region={q_region}", None,
            )
            if status not in (200, 204, 404):
                if self._audit:
                    self._audit.append(
                        "rotate:grafana-cloud-token", sm_name,
                        f"warn:retire-failed:new={new_token_id}",
                    )
                raise RotationAdapterError(
                    f"Grafana Cloud delete of old token {old_token_id} failed for "
                    f"{ref_name!r} ({self._describe(status, deleted)}) -- the new token IS "
                    "stored; the old one stays listed as superseded"
                )
            # 404: already gone -- the goal state, so treat it as retired.
            update_rotation_bindings(lambda b: self._mark_superseded(b, old_token_id, add=False))
            retired = True

        if self._audit:
            self._audit.append("rotate:grafana-cloud-token", sm_name, f"ok:new={new_token_id}")

        return RotationResult(
            provider="grafana-cloud",
            ref_name=ref_name,
            key_id=new_token_id,
            phase="stored",
            retired_old=retired,
        )

    # --- HTTP helpers (all calls go through self._transport) -----------------

    def _admin_call(self, resolver, admin_template, method, path, body):
        def _boundary(admin_token: str):
            return self._transport(
                method, _GRAFANA_CLOUD_API + path, self._headers(admin_token), body,
                self._timeout,
            )

        return resolver.resolve_call(admin_template, _boundary)

    def _verify(self, token: str, url: str) -> bool:
        try:
            status, _ = self._transport("GET", url, self._headers(token), None, self._timeout)
        except RotationAdapterError:
            return False
        return status == 200

    @staticmethod
    def _token_name(ref_name: str) -> str:
        # Grafana doesn't document token-name rules; lowercase alnum + dashes
        # is the shape its own UI produces, so stay inside it.
        slug = "".join(c if c.isascii() and c.isalnum() else "-" for c in ref_name.lower())
        slug = "-".join(part for part in slug.split("-") if part) or "token"
        suffix = f"-{int(time.time())}"
        return ("portunus-" + slug)[: _GRAFANA_TOKEN_NAME_MAX - len(suffix)] + suffix

    @staticmethod
    def _headers(token: str) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "portunus-rotation",
        }

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only Grafana's error code/message -- never the response body, which
        # on success carries the new token.
        code = str(resp.get("code", ""))[:60]
        message = str(resp.get("message", ""))[:200]
        return f"HTTP {status}" + (f" {code}: {message}" if code or message else "")

    def _record_token_id(self, resolver, ref_name: str, tags: dict, new_token_id: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        registry.retag(ref_name, tags={**tags, "grafana_token_id": new_token_id})

    @staticmethod
    def _mark_superseded(bindings: Dict[str, RotationBinding], token_id: str, add: bool) -> None:
        if not add and "grafana-cloud" not in bindings:
            return
        b = bindings.get("grafana-cloud") or RotationBinding(provider="grafana-cloud", status="real")
        ids = tuple(k for k in b.superseded_key_ids if k != token_id)
        if add:
            ids += (token_id,)
        bindings["grafana-cloud"] = RotationBinding(
            provider=b.provider, status=b.status, account=b.account, superseded_key_ids=ids,
        )


_RESEND_API = "https://api.resend.com"
# Resend caps API key names at 50 characters.
_RESEND_KEY_NAME_MAX = 50
_RESEND_PERMISSIONS = ("full_access", "sending_access")

# (method, url, headers, json_body_or_None, timeout) -> (status, parsed_json_or_{})
ResendTransport = Callable[[str, str, Dict[str, str], Optional[dict], float], Tuple[int, dict]]


def _json_http(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float,
    service: str,
) -> Tuple[int, dict]:
    """JSON-over-HTTP for the REST rotation adapters. Returns (status,
    parsed-json-or-{}); an HTTP error status is returned, not raised, so the
    adapter can phrase the failure itself."""
    import urllib.error
    import urllib.request

    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=dict(headers), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    except urllib.error.URLError as exc:
        raise RotationAdapterError(f"{service} unreachable: {exc.reason}") from exc
    try:
        parsed = json.loads(raw.decode() or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError):
        parsed = {}
    return status, parsed if isinstance(parsed, dict) else {}


def _default_resend_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Resend API")


class ResendRotationAdapter:
    """Real Resend API key rotation (https://resend.com/docs/api-reference/api-keys).

    Phases (in order):
    1. create  -- ``POST /api-keys`` with the admin key; returns ``{id, token}``
    2. verify  -- ``GET /api-keys?limit=1`` with the NEW key, read-only, sends
                  no email. 200 (full_access key) or 401 ``restricted_api_key``
                  ("restricted to only send emails", i.e. a valid
                  sending_access key) both prove the key is live; anything
                  else (invalid / not active / suspended) fails.
    3. store   -- write the new token to the local backend, then record the
                  new key id in the reference's ``tags["resend_api_key_id"]``
    4. retire  -- OPT-IN ONLY via ``retire_old=True``: ``DELETE
                  /api-keys/{old_id}``. Resend has no disable, so this is a
                  real, irreversible delete -- only pass --retire-old once
                  every consumer has picked up the new key.

    Verify-before-store, same as the GCP adapter: a failed verify stores
    nothing, retires nothing, records ``warn:verify-failed``, and makes a
    best-effort delete of the just-created (never-stored) key so it doesn't
    linger orphaned in the Resend account. Without --retire-old the old key
    id is appended to the ``resend`` RotationBinding's ``superseded_key_ids``
    so ``portunus rotation audit`` shows it as un-retired.

    The ref's tags drive the adapter:
    - ``resend_api_key_id`` -- id of the currently stored key; required for
      --retire-old (Resend tokens don't encode their id)
    - ``resend_admin_ref`` -- name of another reference holding a
      full_access key used for create/delete. Defaults to the ref itself,
      which only works if the rotated key is full_access.
    - ``resend_permission`` -- ``full_access`` (default, matches what the
      existing keys were issued as) or ``sending_access``
    - ``resend_domain_id`` -- optional, restricts a sending_access key

    The admin key is only ever handled inside a ``Resolver.resolve_call()``
    boundary; every HTTP call goes through the injected ``transport`` seam,
    so tests never contact the real API. Neither token is ever returned,
    logged, or put in an error message.
    """

    def __init__(
        self,
        transport: Optional[ResendTransport] = None,
        local_backend=None,
        audit=None,
        registry=None,
        admin_credential_ref: Optional[str] = None,
        timeout: float = 30.0,
    ):
        self._transport = transport or _default_resend_transport
        self._local_backend = local_backend
        self._audit = audit
        # Falls back to resolver.registry when not injected.
        self._registry = registry
        # A "{{secret:NAME}}" template; overrides tags["resend_admin_ref"].
        self._admin_credential_ref = admin_credential_ref
        self._timeout = timeout

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}

        if resolver is None:
            raise RotationAdapterError(
                f"ResendRotationAdapter: rotating {ref_name!r} needs a resolver to "
                "resolve the Resend admin key"
            )
        permission = tags.get("resend_permission", "full_access")
        if permission not in _RESEND_PERMISSIONS:
            raise RotationAdapterError(
                f"ResendRotationAdapter: tags['resend_permission'] must be one of "
                f"{_RESEND_PERMISSIONS}, got {permission!r}"
            )
        old_key_id = tags.get("resend_api_key_id", "")
        if retire_old and not old_key_id:
            # Checked before anything is created: refusing up front beats
            # minting a key and then not knowing which one to delete.
            raise RotationAdapterError(
                f"ResendRotationAdapter: --retire-old needs tags['resend_api_key_id'] "
                f"on {ref_name!r} -- the id of the key currently stored"
            )
        admin_template = (
            self._admin_credential_ref
            or "{{secret:%s}}" % tags.get("resend_admin_ref", ref_name)
        )

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        # --- 1. CREATE --------------------------------------------------------
        body = {"name": f"portunus-{ref_name}-{int(time.time())}"[:_RESEND_KEY_NAME_MAX],
                "permission": permission}
        if tags.get("resend_domain_id") and permission == "sending_access":
            body["domain_id"] = tags["resend_domain_id"]
        status, created = self._admin_call(resolver, admin_template, "POST", "/api-keys", body)
        new_key_id = created.get("id", "") if status in (200, 201) else ""
        new_token = created.get("token", "") if status in (200, 201) else ""
        if not new_key_id or not new_token:
            raise RotationAdapterError(
                f"Resend create key failed for {ref_name!r}: {self._describe(status, created)}"
            )

        try:
            # --- 2. VERIFY ----------------------------------------------------
            if not self._verify(new_token):
                if self._audit:
                    self._audit.append("rotate:resend-api-key", sm_name, "warn:verify-failed")
                try:
                    self._admin_call(
                        resolver, admin_template, "DELETE", f"/api-keys/{new_key_id}", None
                    )
                except Exception:
                    pass  # best-effort cleanup; the failure below is what matters
                raise RotationAdapterError(
                    f"Resend key verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 3. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_token)
        finally:
            del new_token

        self._record_key_id(resolver, ref_name, tags, new_key_id)
        if old_key_id:
            update_rotation_bindings(lambda b: _add_superseded(b, "resend", old_key_id))

        # --- 4. RETIRE (opt-in): DELETE -- Resend has no disable ---------------
        retired = False
        if retire_old:
            status, deleted = self._admin_call(
                resolver, admin_template, "DELETE", f"/api-keys/{old_key_id}", None
            )
            if status not in (200, 204) and status != 404:
                if self._audit:
                    self._audit.append(
                        "rotate:resend-api-key", sm_name, f"warn:retire-failed:new={new_key_id}"
                    )
                raise RotationAdapterError(
                    f"Resend delete of old key {old_key_id} failed for {ref_name!r} "
                    f"({self._describe(status, deleted)}) -- the new key IS stored; "
                    "the old one stays listed as superseded"
                )
            # 404: already gone -- the goal state, so treat it as retired.
            update_rotation_bindings(lambda b: _drop_superseded(b, "resend", old_key_id))
            retired = True

        if self._audit:
            self._audit.append("rotate:resend-api-key", sm_name, f"ok:new={new_key_id}")

        return RotationResult(
            provider="resend",
            ref_name=ref_name,
            key_id=new_key_id,
            phase="stored",
            retired_old=retired,
        )

    # --- hooks for `portunus rotation roll` (rollout.py) ----------------------

    def old_key_id(self, ref) -> str:
        return dict(getattr(ref, "tags", None) or {}).get("resend_api_key_id", "")

    def delete_key(self, ref, resolver, key_id: str) -> bool:
        """``DELETE /api-keys/{key_id}`` with the admin key. True when the key
        is gone (404 counts: already the goal state)."""
        tags = dict(getattr(ref, "tags", None) or {})
        ref_name = getattr(ref, "name", str(ref))
        admin_template = (
            self._admin_credential_ref
            or "{{secret:%s}}" % tags.get("resend_admin_ref", ref_name)
        )
        status, _ = self._admin_call(resolver, admin_template, "DELETE", f"/api-keys/{key_id}", None)
        return status in (200, 204, 404)

    def restore_key_id(self, ref, resolver) -> None:
        """Undo the metadata half of rotate(): `ref` is the reference as it
        was BEFORE the rotation, so its tags go back verbatim and its old key
        id is no longer listed as superseded."""
        tags = dict(getattr(ref, "tags", None) or {})
        ref_name = getattr(ref, "name", str(ref))
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is not None and hasattr(registry, "retag") and ref_name in registry:
            registry.retag(ref_name, tags=tags)
        key_id = tags.get("resend_api_key_id", "")
        if key_id:
            update_rotation_bindings(lambda b: _drop_superseded(b, "resend", key_id))

    def mark_retired(self, key_id: str) -> None:
        update_rotation_bindings(lambda b: _drop_superseded(b, "resend", key_id))

    # --- HTTP helpers (all calls go through self._transport) -----------------

    def _admin_call(self, resolver, admin_template, method, path, body):
        def _boundary(admin_key: str):
            return self._transport(
                method, _RESEND_API + path, self._headers(admin_key), body, self._timeout
            )

        return resolver.resolve_call(admin_template, _boundary)

    def _verify(self, token: str) -> bool:
        try:
            status, resp = self._transport(
                "GET", _RESEND_API + "/api-keys?limit=1", self._headers(token), None,
                self._timeout,
            )
        except RotationAdapterError:
            return False
        if status == 200:
            return True
        # A sending_access key can't read /api-keys, and Resend says so with
        # 401 restricted_api_key -- which it only returns for a valid key.
        # A key that is "not active" is also restricted_api_key, but 403.
        return status == 401 and resp.get("name") == "restricted_api_key"

    @staticmethod
    def _headers(token: str) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "portunus-rotation",
        }

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only Resend's error name/message -- never the response body, which
        # on success carries the new token.
        name = str(resp.get("name", ""))[:60]
        message = str(resp.get("message", ""))[:200]
        return f"HTTP {status}" + (f" {name}: {message}" if name or message else "")

    def _record_key_id(self, resolver, ref_name: str, tags: dict, new_key_id: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        registry.retag(ref_name, tags={**tags, "resend_api_key_id": new_key_id})


_GOOGLE_APIKEYS_API = "https://apikeys.googleapis.com/v2"
# displayName on a Google Cloud API key is capped at 63 characters.
_GOOGLE_KEY_DISPLAY_NAME_MAX = 63
_GOOGLE_API_KEY_PREFIX = "AIza"
_GOOGLE_API_KEY_LEN = 39


def classify_google_credential(value: str) -> str:
    """Tell a Google Cloud API key from a service-account JSON key by its
    format, never by the reference's name (PANT-1136: `flayr-vertex-ai-*-key`
    could be either).

    Returns "api-key" for an ``AIza...`` key string (39 chars), "service-account"
    for a JSON object with ``type == "service_account"``, else "unknown".
    """
    value = (value or "").strip()
    if value.startswith(_GOOGLE_API_KEY_PREFIX) and len(value) == _GOOGLE_API_KEY_LEN:
        return "api-key"
    if value.startswith("{"):
        try:
            if json.loads(value).get("type") == "service_account":
                return "service-account"
        except (json.JSONDecodeError, AttributeError):
            pass
    return "unknown"


def _default_google_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Google API Keys API")


class GoogleCloudAPIKeyRotationAdapter:
    """Real Google Cloud API key rotation (``apikeys.googleapis.com`` v2,
    https://cloud.google.com/api-keys/docs/reference/rest).

    A different credential type from ``GCPServiceAccountKeyRotationAdapter``:
    an API key (``AIza...``) has no private key and does not impersonate a
    service account, so it gets its own provider name, ``google-api-key``.

    Phases (in order):
    1. find old -- the old key's resource name comes from
                  ``tags["google_api_key_name"]`` or, failing that, from
                  ``keys:lookupKey`` on the stored key string. Its
                  restrictions (API targets, referrer/IP/app limits) and
                  ``serviceAccountEmail`` are copied to the new key, so a
                  rotation never widens what the key can call.
    2. create  -- ``POST projects/{p}/locations/global/keys``, a long-running
                  operation polled to completion, then ``GET .../keyString``
    3. verify  -- ``keys:lookupKey`` on the NEW string must resolve to the new
                  key's name. If ``tags["google_api_key_verify_url"]`` is set,
                  a ``GET`` of that URL with the new key in ``x-goog-api-key``
                  must also return 200 (retried while the key propagates).
    4. store   -- write the new key string to the local backend, then record
                  the new resource name in ``tags["google_api_key_name"]``
    5. retire  -- OPT-IN ONLY via ``retire_old=True``: ``DELETE`` the old key.
                  Google keeps a deleted key for 30 days, during which
                  ``keys.undelete`` restores it.

    Verify-before-store, same as the other real adapters: a failed verify
    stores nothing, retires nothing, records ``warn:verify-failed``, and makes
    a best-effort delete of the just-created key. Without --retire-old the old
    key name is appended to the ``google-api-key`` RotationBinding's
    ``superseded_key_ids``.

    Refuses up front, before any API call, if the stored value is a
    service-account JSON key (rotate that as provider ``gcp``) or anything
    else that is not an ``AIza...`` key string.

    Admin auth is a Google OAuth2 access token (``cloud-platform`` scope) for
    an identity holding ``apikeys.keys.{create,get,getKeyString,lookup,delete}``
    and ``serviceusage.operations.get`` on the project (all in
    ``roles/serviceusage.apiKeysAdmin``), with ``apikeys.googleapis.com`` enabled. It comes from
    ``admin_credential_ref`` / ``tags["google_api_key_admin_ref"]`` (a
    reference resolved through ``Resolver.resolve_call()``), or, if neither is
    set, from ``gcloud auth print-access-token`` through the ``runner`` seam.
    Every HTTP call goes through the injected ``transport`` seam; no key
    string or token is ever returned, logged, or put in an error message.
    """

    def __init__(
        self,
        transport: Optional[ResendTransport] = None,
        runner=None,
        local_backend=None,
        audit=None,
        registry=None,
        admin_credential_ref: Optional[str] = None,
        timeout: float = 30.0,
        sleep: Callable[[float], None] = time.sleep,
        poll_attempts: int = 30,
        poll_interval: float = 2.0,
        verify_attempts: int = 6,
        verify_interval: float = 10.0,
    ):
        self._transport = transport or _default_google_transport
        self._runner = runner or subprocess.run
        self._local_backend = local_backend
        self._audit = audit
        self._registry = registry
        self._admin_credential_ref = admin_credential_ref
        self._timeout = timeout
        self._sleep = sleep
        self._poll_attempts = poll_attempts
        self._poll_interval = poll_interval
        self._verify_attempts = verify_attempts
        self._verify_interval = verify_interval

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
            project = getattr(ref, "project", "") or ""
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}
            project = ""

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        try:
            current = local_backend.access(sm_name, project=project)
        except Exception:
            current = None
        old_name = tags.get("google_api_key_name", "")
        if current is not None:
            kind = classify_google_credential(current)
            if kind != "api-key":
                hint = (
                    "it holds a service-account JSON key -- rotate it as provider 'gcp'"
                    if kind == "service-account"
                    else "it does not look like a Google Cloud API key (AIza...)"
                )
                raise RotationAdapterError(
                    f"GoogleCloudAPIKeyRotationAdapter: refusing to rotate {ref_name!r}: {hint}"
                )
        elif not old_name:
            raise RotationAdapterError(
                f"GoogleCloudAPIKeyRotationAdapter: {ref_name!r} has no stored value and no "
                "tags['google_api_key_name'] -- cannot tell which key to replace"
            )

        admin_template = self._admin_credential_ref or (
            "{{secret:%s}}" % tags["google_api_key_admin_ref"]
            if tags.get("google_api_key_admin_ref") else None
        )
        if admin_template and resolver is None:
            raise RotationAdapterError(
                f"GoogleCloudAPIKeyRotationAdapter: rotating {ref_name!r} needs a resolver "
                "to resolve the admin credential"
            )

        def call(method, url, body=None):
            return self._admin_call(resolver, admin_template, method, url, body)

        # --- 1. FIND OLD ------------------------------------------------------
        if not old_name:
            status, found = call("GET", self._lookup_url(current))
            old_name = found.get("name", "") if status == 200 else ""
            if not old_name:
                raise RotationAdapterError(
                    f"Google API key lookup failed for {ref_name!r}: "
                    f"{self._describe(status, found)} -- set tags['google_api_key_name']"
                )
        del current
        status, old_key = call("GET", f"{_GOOGLE_APIKEYS_API}/{old_name}")
        if status != 200:
            raise RotationAdapterError(
                f"Google API key get {old_name} failed for {ref_name!r}: "
                f"{self._describe(status, old_key)}"
            )
        parent = old_name.split("/locations/")[0]

        # --- 2. CREATE --------------------------------------------------------
        body = {"displayName": f"portunus-{ref_name}-{int(time.time())}"[:_GOOGLE_KEY_DISPLAY_NAME_MAX]}
        if old_key.get("restrictions"):
            body["restrictions"] = old_key["restrictions"]
        if old_key.get("serviceAccountEmail"):
            body["serviceAccountEmail"] = old_key["serviceAccountEmail"]
        status, op = call("POST", f"{_GOOGLE_APIKEYS_API}/{parent}/locations/global/keys", body)
        if status != 200:
            raise RotationAdapterError(
                f"Google API key create failed for {ref_name!r}: {self._describe(status, op)}"
            )
        new_name = self._wait_operation(call, op, f"create for {ref_name!r}").get("name", "")
        if not new_name:
            raise RotationAdapterError(
                f"Google API key create for {ref_name!r} returned no key name"
            )
        new_key_id = new_name.rsplit("/", 1)[-1]

        new_key: Optional[str] = None
        try:
            status, ks = call("GET", f"{_GOOGLE_APIKEYS_API}/{new_name}/keyString")
            new_key = ks.get("keyString", "") if status == 200 else ""

            # --- 3. VERIFY ----------------------------------------------------
            if not new_key or not self._verify(call, new_key, new_name, tags):
                if self._audit:
                    self._audit.append("rotate:google-api-key", sm_name, "warn:verify-failed")
                try:
                    call("DELETE", f"{_GOOGLE_APIKEYS_API}/{new_name}")
                except Exception:
                    pass  # best-effort cleanup; the failure below is what matters
                raise RotationAdapterError(
                    f"Google API key verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 4. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_key)
        finally:
            del new_key

        self._record_key_name(resolver, ref_name, tags, new_name)
        update_rotation_bindings(lambda b: _add_superseded(b, "google-api-key", old_name))

        # --- 5. RETIRE (opt-in): DELETE, undeletable for 30 days ---------------
        retired = False
        if retire_old:
            status, op = call("DELETE", f"{_GOOGLE_APIKEYS_API}/{old_name}")
            if status not in (200, 404):
                if self._audit:
                    self._audit.append(
                        "rotate:google-api-key", sm_name, f"warn:retire-failed:new={new_key_id}"
                    )
                raise RotationAdapterError(
                    f"Google API key delete of {old_name} failed for {ref_name!r} "
                    f"({self._describe(status, op)}) -- the new key IS stored; "
                    "the old one stays listed as superseded"
                )
            update_rotation_bindings(lambda b: _drop_superseded(b, "google-api-key", old_name))
            retired = True

        if self._audit:
            self._audit.append("rotate:google-api-key", sm_name, f"ok:new={new_key_id}")

        return RotationResult(
            provider="google-api-key",
            ref_name=ref_name,
            key_id=new_key_id,
            phase="stored",
            retired_old=retired,
        )

    # --- HTTP helpers (all calls go through self._transport) -----------------

    @staticmethod
    def _lookup_url(key_string: str) -> str:
        from urllib.parse import quote
        return f"{_GOOGLE_APIKEYS_API}/keys:lookupKey?keyString={quote(key_string, safe='')}"

    def _admin_call(self, resolver, admin_template, method, url, body):
        def _boundary(token: str):
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": "portunus-rotation",
            }
            return self._transport(method, url, headers, body, self._timeout)

        if admin_template:
            return resolver.resolve_call(admin_template, _boundary)
        proc = self._runner(
            ["gcloud", "auth", "print-access-token"], capture_output=True, text=True, timeout=60
        )
        if proc.returncode != 0:
            raise RotationAdapterError(
                f"gcloud auth print-access-token failed: {proc.stderr.strip()[:200]}"
            )
        return _boundary(proc.stdout.strip())

    def _wait_operation(self, call, op: dict, context: str) -> dict:
        for _ in range(self._poll_attempts):
            if op.get("error"):
                err = op["error"]
                raise RotationAdapterError(
                    f"Google API key {context} failed: "
                    f"{str(err.get('message', ''))[:200] if isinstance(err, dict) else ''}"
                )
            if op.get("done"):
                return op.get("response") or {}
            self._sleep(self._poll_interval)
            status, op = call("GET", f"{_GOOGLE_APIKEYS_API}/{op.get('name', '')}")
            if status != 200:
                raise RotationAdapterError(
                    f"Google API key {context}: operation poll failed: {self._describe(status, op)}"
                )
        raise RotationAdapterError(f"Google API key {context}: operation did not finish in time")

    def _verify(self, call, new_key: str, new_name: str, tags: dict) -> bool:
        try:
            status, found = call("GET", self._lookup_url(new_key))
        except RotationAdapterError:
            return False
        if status != 200 or found.get("name") != new_name:
            return False
        probe_url = tags.get("google_api_key_verify_url", "")
        if not probe_url:
            return True
        # A new key can take a few minutes to start working -- retry.
        for attempt in range(self._verify_attempts):
            if attempt:
                self._sleep(self._verify_interval)
            try:
                status, _ = self._transport(
                    "GET", probe_url,
                    {"x-goog-api-key": new_key, "User-Agent": "portunus-rotation"},
                    None, self._timeout,
                )
            except RotationAdapterError:
                continue
            if status == 200:
                return True
        return False

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only Google's error status/message -- never a success body, which
        # for getKeyString carries the key.
        err = resp.get("error") if isinstance(resp, dict) else None
        if not isinstance(err, dict):
            return f"HTTP {status}"
        return f"HTTP {status} {str(err.get('status', ''))[:60]}: {str(err.get('message', ''))[:200]}"

    def _record_key_name(self, resolver, ref_name: str, tags: dict, new_name: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        registry.retag(ref_name, tags={**tags, "google_api_key_name": new_name})


def _add_superseded(bindings: Dict[str, RotationBinding], provider: str, key_id: str) -> None:
    b = bindings.get(provider) or RotationBinding(provider=provider, status="real")
    if key_id not in b.superseded_key_ids:
        b = RotationBinding(
            provider=b.provider, status=b.status, account=b.account,
            superseded_key_ids=b.superseded_key_ids + (key_id,),
        )
    bindings[provider] = b


def _drop_superseded(bindings: Dict[str, RotationBinding], provider: str, key_id: str) -> None:
    b = bindings.get(provider)
    if b is None:
        return
    bindings[provider] = RotationBinding(
        provider=b.provider, status=b.status, account=b.account,
        superseded_key_ids=tuple(k for k in b.superseded_key_ids if k != key_id),
    )


def _default_hub_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Hub REST API")


class YouTrackRotationAdapter:
    """Real JetBrains Hub permanent-token rotation (the ``perm:...`` tokens
    that authenticate the YouTrack REST API).

    Phases (in order):
    1. create  -- ``POST <hub>/api/rest/users/{id}/permanenttokens`` with
                  the same scope as the token being replaced, authenticated
                  by the CURRENT token (a Hub token manages its own user's
                  tokens -- no separate admin credential).
    2. verify  -- ``GET <hub>/api/rest/users/me`` with the NEW token must
                  return the same user id.
    3. store   -- write the new token to the local backend, then record the
                  new token id in the reference's ``tags["hub_token_id"]``
    4. retire  -- OPT-IN ONLY via ``retire_old=True``: DELETE the old token.
                  Hub has no disable for permanent tokens, so this is
                  irreversible -- which is why it stays opt-in.

    Verify-before-store, same as the GCP and Resend adapters: a failed
    verify stores nothing, retires nothing, records ``warn:verify-failed``,
    and makes a best-effort delete of the unverified new token. Without
    --retire-old the old token id is appended to the ``youtrack``
    RotationBinding's ``superseded_key_ids``.

    The Hub base URL is a per-install value, never hardcoded. In order:
    - ``tags["hub_url"]`` -- the Hub service URL (e.g. ``https://yt.example.com/hub``)
    - ``tags["youtrack_url"]`` -- the YouTrack URL; Hub is derived as the
      built-in ``/hub`` (``.../youtrack`` -> ``.../hub`` for older
      ``*.myjetbrains.com/youtrack`` Cloud instances)
    - ``tags["youtrack_url_ref"]`` -- name of a reference that STORES the
      YouTrack URL (e.g. ``work-orchestration-dev-youtrack-base-url``),
      resolved through ``Resolver.resolve_call()``; derived as above.

    Other tags:
    - ``hub_token_id`` -- Hub id of the token currently stored; required for
      --retire-old and used to copy that token's scope
    - ``hub_scope`` -- comma-separated Hub service ids, used only when
      ``hub_token_id`` is not set
    """

    def __init__(
        self,
        transport=None,
        local_backend=None,
        audit=None,
        registry=None,
        timeout: float = 30.0,
    ):
        self._transport = transport or _default_hub_transport
        self._local_backend = local_backend
        self._audit = audit
        # Falls back to resolver.registry when not injected.
        self._registry = registry
        self._timeout = timeout

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}

        old_token_id = tags.get("hub_token_id", "")
        if retire_old and not old_token_id:
            # Checked before anything is created, same as Resend.
            raise RotationAdapterError(
                f"YouTrackRotationAdapter: --retire-old needs tags['hub_token_id'] on "
                f"{ref_name!r} -- the Hub id of the token currently stored (list them "
                "with GET <hub>/api/rest/users/{userId}/permanenttokens?fields=id,name)"
            )
        api = self._hub_base_url(ref_name, tags, resolver).rstrip("/") + "/api/rest"

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()
        old_token = local_backend.access(sm_name)

        user_id = self._whoami(api, old_token)
        if not user_id:
            raise RotationAdapterError(
                f"YouTrack rotation for {ref_name!r}: Hub rejected the stored token -- "
                "nothing was changed"
            )
        tokens_url = f"{api}/users/{user_id}/permanenttokens"
        scope = self._scope(tokens_url, old_token, old_token_id, tags, ref_name)

        # --- 1. CREATE --------------------------------------------------------
        status, created = self._call(
            "POST", f"{tokens_url}?fields=id,token", old_token,
            {"name": f"portunus-{ref_name}-{int(time.time())}", "scope": scope},
        )
        new_token_id = created.get("id", "") if status == 200 else ""
        new_token = created.get("token", "") if status == 200 else ""
        if not new_token_id or not new_token:
            raise RotationAdapterError(
                f"YouTrack token create failed for {ref_name!r} (HTTP {status}) -- "
                "old credential left intact"
            )

        try:
            # --- 2. VERIFY ----------------------------------------------------
            if self._whoami(api, new_token) != user_id:
                if self._audit:
                    self._audit.append("rotate:youtrack", sm_name, "warn:verify-failed")
                try:
                    self._call("DELETE", f"{tokens_url}/{new_token_id}", old_token)
                except Exception:
                    pass  # best-effort cleanup; the failure below is what matters
                raise RotationAdapterError(
                    f"YouTrack token verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 3. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_token)

            self._record_token_id(resolver, ref_name, tags, new_token_id)
            if old_token_id:
                update_rotation_bindings(lambda b: _add_superseded(b, "youtrack", old_token_id))

            # --- 4. RETIRE (opt-in): DELETE -- Hub has no disable -------------
            retired = False
            if retire_old:
                status, _ = self._call("DELETE", f"{tokens_url}/{old_token_id}", new_token)
                if status not in (200, 204, 404):
                    if self._audit:
                        self._audit.append(
                            "rotate:youtrack", sm_name, f"warn:retire-failed:new={new_token_id}"
                        )
                    raise RotationAdapterError(
                        f"YouTrack delete of old token {old_token_id} failed for {ref_name!r} "
                        f"(HTTP {status}) -- the new token IS stored; the old one stays "
                        "listed as superseded"
                    )
                # 404: already gone -- the goal state, so treat it as retired.
                update_rotation_bindings(lambda b: _drop_superseded(b, "youtrack", old_token_id))
                retired = True
        finally:
            del old_token, new_token

        if self._audit:
            self._audit.append("rotate:youtrack", sm_name, f"ok:new={new_token_id}")

        return RotationResult(
            provider="youtrack",
            ref_name=ref_name,
            key_id=new_token_id,
            phase="stored",
            retired_old=retired,
        )

    # --- helpers (all HTTP goes through self._transport) ---------------------

    def _hub_base_url(self, ref_name: str, tags: dict, resolver) -> str:
        if tags.get("hub_url"):
            return tags["hub_url"]
        youtrack_url = tags.get("youtrack_url", "")
        if not youtrack_url and tags.get("youtrack_url_ref") and resolver is not None:
            # A URL is configuration, not a credential -- it may leave the
            # boundary.
            youtrack_url = resolver.resolve_call(
                "{{secret:%s}}" % tags["youtrack_url_ref"], lambda v: v.strip()
            )
        if not youtrack_url:
            raise RotationAdapterError(
                f"YouTrackRotationAdapter: ref {ref_name!r} has no Hub URL -- set "
                "tags['hub_url'], tags['youtrack_url'], or tags['youtrack_url_ref'] "
                "(a reference storing the YouTrack URL)"
            )
        youtrack_url = youtrack_url.rstrip("/")
        if youtrack_url.endswith("/youtrack"):
            return youtrack_url[: -len("/youtrack")] + "/hub"
        return youtrack_url + "/hub"

    def _scope(self, tokens_url, token, old_token_id, tags, ref_name) -> List[dict]:
        if old_token_id:
            status, current = self._call(
                "GET", f"{tokens_url}/{old_token_id}?fields=scope(id)", token
            )
            scope = [{"id": s["id"]} for s in current.get("scope", []) if s.get("id")]
            if status == 200 and scope:
                return scope
            raise RotationAdapterError(
                f"YouTrack rotation for {ref_name!r}: could not read the scope of token "
                f"{old_token_id} (HTTP {status}) -- check tags['hub_token_id']; "
                "nothing was changed"
            )
        ids = [s.strip() for s in tags.get("hub_scope", "").split(",") if s.strip()]
        if not ids:
            raise RotationAdapterError(
                f"YouTrackRotationAdapter: ref {ref_name!r} needs tags['hub_token_id'] "
                "(scope is copied from the current token) or tags['hub_scope'] "
                "(comma-separated Hub service ids)"
            )
        return [{"id": i} for i in ids]

    def _whoami(self, api: str, token: str) -> str:
        try:
            status, me = self._call("GET", f"{api}/users/me?fields=id", token)
        except RotationAdapterError:
            return ""
        return me.get("id", "") if status == 200 else ""

    def _call(self, method, url, token, body=None) -> Tuple[int, dict]:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "portunus-rotation",
        }
        return self._transport(method, url, headers, body, self._timeout)

    def _record_token_id(self, resolver, ref_name: str, tags: dict, token_id: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        registry.retag(ref_name, tags={**tags, "hub_token_id": token_id})


_VERCEL_API = "https://api.vercel.com"
# Vercel documents no limit on token names; keep them comfortably short.
_VERCEL_TOKEN_NAME_MAX = 100

# (method, url, headers, json_body_or_None, timeout) -> (status, parsed_json_or_{})
VercelTransport = Callable[[str, str, Dict[str, str], Optional[dict], float], Tuple[int, dict]]


def _default_vercel_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Vercel API")


class VercelRotationAdapter:
    """Real Vercel access token rotation (https://vercel.com/docs/rest-api,
    "Authentication" endpoints).

    Phases (in order):
    1. create  -- ``POST /v3/user/tokens`` with the admin token; returns
                  ``{token: {id, ...}, bearerToken}``. ``bearerToken`` is only
                  ever returned this once.
    2. verify  -- ``GET /v5/user/tokens/current`` with the NEW token,
                  read-only. Must answer 200 with ``token.id`` equal to the id
                  create returned; anything else fails.
    3. store   -- write the new token to the local backend, then record the
                  new token id in the reference's ``tags["vercel_token_id"]``
    4. retire  -- OPT-IN ONLY via ``retire_old=True``: ``DELETE
                  /v3/user/tokens/{old_id}``. Vercel has no disable, so this
                  is a real, irreversible delete -- only pass --retire-old
                  once every consumer has picked up the new token.

    Same verify-before-store contract as the Resend adapter: a failed verify
    stores nothing, retires nothing, records ``warn:verify-failed``, and
    makes a best-effort delete of the just-created (never-stored) token.
    Without --retire-old the old token id is appended to the ``vercel``
    RotationBinding's ``superseded_key_ids``.

    This is proactive rotation of a still-valid token. Recovering a token
    that is already dead (GH #144, liveness) is a different problem: a dead
    token can't authenticate the create call, so it needs a separate valid
    ``vercel_admin_ref`` or a human re-issue.

    The ref's tags drive the adapter:
    - ``vercel_token_id`` -- id of the currently stored token. When absent,
      the adapter looks it up with ``GET /v5/user/tokens/current`` using
      the stored token itself, before creating anything.
    - ``vercel_admin_ref`` -- name of another reference holding a token
      allowed to create/delete tokens. Defaults to the ref itself.
    - ``vercel_team_id`` / ``vercel_team_slug`` -- optional; create the new
      token on behalf of that team (``?teamId=`` wins over ``?slug=``)
    - ``vercel_project_id`` -- optional; scopes the new token to a project
    - ``vercel_token_ttl_days`` -- optional; sets ``expiresAt`` on the new
      token. Without it the new token never expires.

    The admin token is only ever handled inside a ``Resolver.resolve_call()``
    boundary; every HTTP call goes through the injected ``transport`` seam,
    so tests never contact the real API. No token is ever returned, logged,
    or put in an error message.
    """

    def __init__(
        self,
        transport: Optional[VercelTransport] = None,
        local_backend=None,
        audit=None,
        registry=None,
        admin_credential_ref: Optional[str] = None,
        timeout: float = 30.0,
    ):
        self._transport = transport or _default_vercel_transport
        self._local_backend = local_backend
        self._audit = audit
        # Falls back to resolver.registry when not injected.
        self._registry = registry
        # A "{{secret:NAME}}" template; overrides tags["vercel_admin_ref"].
        self._admin_credential_ref = admin_credential_ref
        self._timeout = timeout

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}

        if resolver is None:
            raise RotationAdapterError(
                f"VercelRotationAdapter: rotating {ref_name!r} needs a resolver to "
                "resolve the Vercel admin token"
            )
        expires_at = None
        if tags.get("vercel_token_ttl_days"):
            try:
                ttl_days = int(tags["vercel_token_ttl_days"])
            except ValueError:
                ttl_days = 0
            if ttl_days <= 0:
                raise RotationAdapterError(
                    "VercelRotationAdapter: tags['vercel_token_ttl_days'] must be a "
                    f"positive integer, got {tags['vercel_token_ttl_days']!r}"
                )
            # Vercel takes expiresAt in epoch milliseconds.
            expires_at = int((time.time() + ttl_days * 86400) * 1000)
        admin_template = (
            self._admin_credential_ref
            or "{{secret:%s}}" % tags.get("vercel_admin_ref", ref_name)
        )

        old_token_id = tags.get("vercel_token_id", "")
        if not old_token_id:
            old_token_id = self._lookup_current_id(resolver, "{{secret:%s}}" % ref_name)
        if retire_old and not old_token_id:
            # Checked before anything is created: refusing up front beats
            # minting a token and then not knowing which one to delete.
            raise RotationAdapterError(
                f"VercelRotationAdapter: --retire-old needs the id of the token stored in "
                f"{ref_name!r} -- set tags['vercel_token_id'] (the stored token could not "
                "be looked up, it may already be invalid)"
            )

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        # --- 1. CREATE --------------------------------------------------------
        body = {"name": f"portunus-{ref_name}-{int(time.time())}"[:_VERCEL_TOKEN_NAME_MAX]}
        if expires_at:
            body["expiresAt"] = expires_at
        if tags.get("vercel_project_id"):
            body["projectId"] = tags["vercel_project_id"]
        create_path = "/v3/user/tokens"
        if tags.get("vercel_team_id"):
            create_path += "?teamId=" + quote(tags["vercel_team_id"], safe="")
        elif tags.get("vercel_team_slug"):
            create_path += "?slug=" + quote(tags["vercel_team_slug"], safe="")
        status, created = self._admin_call(resolver, admin_template, "POST", create_path, body)
        ok = status in (200, 201)
        token_meta = created.get("token") if ok else None
        new_token_id = token_meta.get("id", "") if isinstance(token_meta, dict) else ""
        new_token = created.get("bearerToken", "") if ok else ""
        if not new_token_id or not new_token:
            raise RotationAdapterError(
                f"Vercel create token failed for {ref_name!r}: {self._describe(status, created)}"
            )

        try:
            # --- 2. VERIFY ----------------------------------------------------
            if self._current_id(new_token) != new_token_id:
                if self._audit:
                    self._audit.append("rotate:vercel-token", sm_name, "warn:verify-failed")
                try:
                    self._admin_call(
                        resolver, admin_template, "DELETE",
                        f"/v3/user/tokens/{new_token_id}", None,
                    )
                except Exception:
                    pass  # best-effort cleanup; the failure below is what matters
                raise RotationAdapterError(
                    f"Vercel token verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 3. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_token)
        finally:
            del new_token

        self._record_token_id(resolver, ref_name, tags, new_token_id)
        if old_token_id:
            update_rotation_bindings(lambda b: _add_superseded(b, "vercel", old_token_id))

        # --- 4. RETIRE (opt-in): DELETE -- Vercel has no disable ---------------
        retired = False
        if retire_old:
            status, deleted = self._admin_call(
                resolver, admin_template, "DELETE", f"/v3/user/tokens/{old_token_id}", None
            )
            if status not in (200, 204) and status != 404:
                if self._audit:
                    self._audit.append(
                        "rotate:vercel-token", sm_name, f"warn:retire-failed:new={new_token_id}"
                    )
                raise RotationAdapterError(
                    f"Vercel delete of old token {old_token_id} failed for {ref_name!r} "
                    f"({self._describe(status, deleted)}) -- the new token IS stored; "
                    "the old one stays listed as superseded"
                )
            # 404: already gone -- the goal state, so treat it as retired.
            update_rotation_bindings(lambda b: _drop_superseded(b, "vercel", old_token_id))
            retired = True

        if self._audit:
            self._audit.append("rotate:vercel-token", sm_name, f"ok:new={new_token_id}")

        return RotationResult(
            provider="vercel",
            ref_name=ref_name,
            key_id=new_token_id,
            phase="stored",
            retired_old=retired,
        )

    # --- HTTP helpers (all calls go through self._transport) -----------------

    def _admin_call(self, resolver, admin_template, method, path, body):
        def _boundary(admin_token: str):
            return self._transport(
                method, _VERCEL_API + path, self._headers(admin_token), body, self._timeout
            )

        return resolver.resolve_call(admin_template, _boundary)

    def _current_id(self, token: str) -> str:
        """Id of the token authenticating the request, or "" if Vercel
        doesn't accept it. Read-only."""
        try:
            status, resp = self._transport(
                "GET", _VERCEL_API + "/v5/user/tokens/current", self._headers(token), None,
                self._timeout,
            )
        except RotationAdapterError:
            return ""
        meta = resp.get("token") if status == 200 else None
        return str(meta.get("id", "")) if isinstance(meta, dict) else ""

    def _lookup_current_id(self, resolver, template: str) -> str:
        try:
            return resolver.resolve_call(template, self._current_id) or ""
        except Exception:
            # Unresolvable or dead stored token: the caller decides whether
            # an unknown old id is fatal (only for --retire-old).
            return ""

    @staticmethod
    def _headers(token: str) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "portunus-rotation",
        }

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only Vercel's error code/message -- never the response body, which
        # on success carries the new token.
        err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
        code = str(err.get("code", ""))[:60]
        message = str(err.get("message", ""))[:200]
        return f"HTTP {status}" + (f" {code}: {message}" if code or message else "")

    def _record_token_id(self, resolver, ref_name: str, tags: dict, new_token_id: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        registry.retag(ref_name, tags={**tags, "vercel_token_id": new_token_id})


# --- Multica ---------------------------------------------------------------
#
# A Multica workspace personal access token (PAT, `mul_...`) can manage its
# own kind: Multica's server (server/internal/handler/personal_access_token.go
# in multica-ai/multica, re-checked 2026-12-09) exposes
#   POST   /api/tokens                   {"name", "expires_in_days"} -> 201
#                                    {id, token_prefix, expires_at, token}
#   GET    /api/tokens                   -> [{id, token_prefix, expires_at, ...}]
#   DELETE /api/tokens/{id}               -> 204, idempotent
#   POST   /api/tokens/current/renew      -> {expires_at, renewed} (renews in
#                                    place, only inside the last 7 days)
# The stored PAT itself authenticates every call: a `mul_` PAT counts as a
# human actor even where upstream's MUL-8154 guard refuses `mat_` machine
# tokens on /api/tokens.

_MULTICA_DEFAULT_URL = "https://api.multica.ai"
# Reference tag: the API base for a self-hosted instance (the same tag the
# liveness probe reads).
MULTICA_URL_TAG = "multica_url"
# Reference tags the adapter reads/writes:
MULTICA_TOKEN_ID_TAG = "multica_token_id"      # id of the stored PAT
MULTICA_EXPIRES_IN_DAYS_TAG = "multica_expires_in_days"  # new PAT's lifetime
MULTICA_MODE_TAG = "multica_rotation_mode"     # "keep-alive" selects renew
# The server preselects 90 days in the web UI and renews to 90 days, so the
# adapter defaults to the same lifetime -- a rotated PAT converges on the
# same shape as a renewed one.
_MULTICA_DEFAULT_EXPIRES_IN_DAYS = 90
# The server stores (and returns in GET /api/tokens) the first 12 chars of
# the raw token as token_prefix -- the only way to tell PATs apart.
_MULTICA_TOKEN_PREFIX_LEN = 12
_MULTICA_TOKEN_NAME_MAX = 100

# (method, url, headers, json_body_or_None, timeout) -> (status, parsed_json_or_{})
MulticaTransport = Callable[[str, str, Dict[str, str], Optional[dict], float], Tuple[int, dict]]


def _default_multica_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Multica API")


class MulticaRotationAdapter:
    """Real Multica PAT rotation (PANT-1428, follow-up to PANT-1128).

    Phases (in order):
    1. create  -- ``POST /api/tokens`` with the STORED token (a ``mul_`` PAT
                  counts as a human actor, so it may mint its own successor
                  even behind upstream's MUL-8154 machine-credential guard;
                  the self-hosted backend predates the guard entirely). The
                  response carries the full new token once, plus its id and
                  ``expires_at``.
    2. verify  -- ``GET /api/me`` with the NEW token, the same read-only
                  call the liveness probe uses. Anything but 200 fails.
    3. store   -- write the new token to the local backend, then record the
                  new id in ``tags["multica_token_id"]`` and the new expiry
                  in ``tags["expires_at"]`` (the liveness probe warns from
                  that tag the same way the Vercel probe does).
    4. retire  -- OPT-IN ONLY via ``retire_old=True``: ``DELETE
                  /api/tokens/{old_id}`` (204, idempotent). The old id
                  comes from ``tags["multica_token_id"]`` or, when absent,
                  from ``GET /api/tokens`` by matching the old token's
                  12-char ``token_prefix``. Without --retire-old the old id
                  is appended to the ``multica`` RotationBinding's
                  ``superseded_key_ids``.

    Same verify-before-store contract as the Vercel adapter: a failed verify
    stores nothing, retires nothing, records ``warn:verify-failed`` and
    makes a best-effort delete of the just-created (never-stored) token.

    Keep-alive mode (cheap alternative, no new token): set
    ``tags["multica_rotation_mode"]`` to ``keep-alive`` and ``rotate()``
    renews the STORED token in place instead -- ``POST
    /api/tokens/current/renew`` extends it to 90 days once fewer than 7
    days remain (earlier calls are a no-op, ``renewed: false``). Nothing is
    created, stored or retired; only the ``expires_at`` tag is refreshed.
    ``--retire-old`` is refused in this mode (there is nothing to retire).

    The ref's tags drive the adapter:
    - ``multica_url`` -- API base for a self-hosted instance, else
      ``https://api.multica.ai``. A tag that isn't an http(s) URL refuses
      before any request.
    - ``multica_token_id`` -- id of the currently stored token. When
      absent, it is looked up by matching ``token_prefix`` in
      ``GET /api/tokens`` using the stored token itself.
    - ``multica_expires_in_days`` -- the new PAT's lifetime; default 90,
      matching the server's own issuance/renewal window. "Never" is not
      offered by the adapter (treat a PAT like a password).

    The token is only ever handled inside a ``Resolver.resolve_call()``
    boundary; every HTTP call goes through the injected ``transport`` seam,
    so tests never contact the real API. No token is ever returned, logged,
    or put in an error message.
    """

    KEEP_ALIVE = "keep-alive"

    def __init__(
        self,
        transport: Optional[MulticaTransport] = None,
        local_backend=None,
        audit=None,
        registry=None,
        timeout: float = 30.0,
    ):
        self._transport = transport or _default_multica_transport
        self._local_backend = local_backend
        self._audit = audit
        self._registry = registry
        self._timeout = timeout

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}

        if resolver is None:
            raise RotationAdapterError(
                f"MulticaRotationAdapter: rotating {ref_name!r} needs a resolver to "
                "resolve the stored PAT"
            )

        if (tags.get(MULTICA_MODE_TAG, "") or "").strip().lower().replace("_", "-") == self.KEEP_ALIVE:
            if retire_old:
                raise RotationAdapterError(
                    "MulticaRotationAdapter: keep-alive mode renews the stored token in "
                    "place -- --retire-old does not apply (nothing is replaced)"
                )
            return self.keepalive(sm_name, ref_name, tags, resolver)

        base = self._base_url(tags, ref_name)
        expires_in_days = self._expires_in_days(tags)

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        # The old token's id, looked up BEFORE anything is created: with
        # --retire-old, refusing up front beats minting a token and then not
        # knowing which one to delete.
        old_token_id = tags.get(MULTICA_TOKEN_ID_TAG, "") or ""
        if not old_token_id:
            old_token_id = self._lookup_current_id(resolver, ref_name, base)
        if retire_old and not old_token_id:
            raise RotationAdapterError(
                f"MulticaRotationAdapter: --retire-old needs the id of the token stored in "
                f"{ref_name!r} -- set tags['multica_token_id'] (the stored token could not "
                "be looked up, it may already be invalid)"
            )

        # --- 1. CREATE --------------------------------------------------------
        create_body = {
            "name": f"portunus-{ref_name}-{int(time.time())}"[:_MULTICA_TOKEN_NAME_MAX],
            "expires_in_days": expires_in_days,
        }
        status, created = self._token_call(
            resolver, ref_name, base, "POST", "/api/tokens", create_body
        )
        ok = status in (200, 201)
        new_token = created.get("token", "") if ok else ""
        new_token_id = created.get("id", "") if ok else ""
        new_expires_at = created.get("expires_at") or "" if ok else ""
        if not new_token or not new_token_id:
            raise RotationAdapterError(
                f"Multica create token failed for {ref_name!r}: {self._describe(status, created)}"
            )

        try:
            # --- 2. VERIFY ----------------------------------------------------
            status, _ = self._transport(
                "GET", base + "/api/me", self._headers(new_token), None, self._timeout
            )
            if status != 200:
                if self._audit:
                    self._audit.append("rotate:multica-pat", sm_name, "warn:verify-failed")
                try:
                    self._transport(
                        "DELETE", base + f"/api/tokens/{new_token_id}",
                        self._headers(new_token), None, self._timeout,
                    )
                except Exception:
                    pass  # best-effort cleanup; the failure below is what matters
                raise RotationAdapterError(
                    f"Multica token verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 3. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_token)
        finally:
            del new_token

        self._record_tags(resolver, ref_name, tags, new_token_id, new_expires_at)
        if old_token_id:
            update_rotation_bindings(lambda b: _add_superseded(b, "multica", old_token_id))

        # --- 4. RETIRE (opt-in): DELETE -- idempotent 204 ---------------------
        retired = False
        if retire_old:
            # Authenticated by the token now stored in the reference (the new
            # one; the old id only names what to delete).
            status, deleted = self._token_call(
                resolver, ref_name, base, "DELETE", f"/api/tokens/{old_token_id}", None
            )
            if status not in (200, 204, 404):
                if self._audit:
                    self._audit.append(
                        "rotate:multica-pat", sm_name,
                        f"warn:retire-failed:new={new_token_id}"
                    )
                raise RotationAdapterError(
                    f"Multica delete of old token {old_token_id} failed for {ref_name!r} "
                    f"({self._describe(status, deleted)}) -- the new token IS stored; "
                    "the old one stays listed as superseded"
                )
            # 404: already gone -- the goal state, so treat it as retired.
            update_rotation_bindings(lambda b: _drop_superseded(b, "multica", old_token_id))
            retired = True

        if self._audit:
            self._audit.append("rotate:multica-pat", sm_name, f"ok:new={new_token_id}")

        return RotationResult(
            provider="multica",
            ref_name=ref_name,
            key_id=new_token_id,
            phase="stored",
            retired_old=retired,
        )

    def keepalive(self, sm_name: str, ref_name: str, tags: dict, resolver) -> RotationResult:
        """Renew the STORED token in place: `POST /api/tokens/current/renew`
        extends it to 90 days once fewer than 7 days remain. No new token,
        no store, nothing retired -- only the `expires_at` tag is refreshed
        from the response. ``renewed: false`` is a no-op (the token is not
        inside the renewal window yet), not an error."""
        base = self._base_url(tags, ref_name)
        status, renewed = self._token_call(
            resolver, ref_name, base, "POST", "/api/tokens/current/renew", None
        )
        if status != 200:
            raise RotationAdapterError(
                f"Multica renew failed for {ref_name!r}: {self._describe(status, renewed)}"
            )
        was_renewed = bool(renewed.get("renewed"))
        expires_at = renewed.get("expires_at") or ""
        if expires_at:
            self._record_tags(resolver, ref_name, tags, "", expires_at)
        if self._audit:
            self._audit.append(
                "rotate:multica-pat", sm_name,
                "ok:renewed" if was_renewed else "ok:renew-noop",
            )
        return RotationResult(
            provider="multica",
            ref_name=ref_name,
            key_id=tags.get(MULTICA_TOKEN_ID_TAG, "") or "",
            phase="renewed" if was_renewed else "renew-noop",
            retired_old=False,
        )

    # --- helpers ---------------------------------------------------------------

    def _base_url(self, tags: dict, ref_name: str) -> str:
        # Same tag, same validation, same default as the liveness probe.
        from .liveness import multica_base_url
        base = multica_base_url(tags.get(MULTICA_URL_TAG, ""))
        if not base:
            raise RotationAdapterError(
                f"MulticaRotationAdapter: {ref_name!r} has a {MULTICA_URL_TAG!r} tag that is "
                "not an http(s) URL -- refusing before any request"
            )
        return base

    @staticmethod
    def _expires_in_days(tags: dict) -> int:
        raw = tags.get(MULTICA_EXPIRES_IN_DAYS_TAG, "")
        if not raw:
            return _MULTICA_DEFAULT_EXPIRES_IN_DAYS
        try:
            days = int(raw)
        except (TypeError, ValueError):
            days = 0
        if days <= 0:
            raise RotationAdapterError(
                "MulticaRotationAdapter: tags['multica_expires_in_days'] must be a "
                f"positive integer, got {raw!r}"
            )
        return days

    def _token_call(self, resolver, ref_name: str, base: str, method: str, path: str, body):
        """One HTTP call authenticated by the STORED token, resolved through
        the boundary so the value never escapes."""
        def _boundary(token: str):
            return self._transport(method, base + path, self._headers(token), body,
                                   self._timeout)

        return resolver.resolve_call("{{secret:%s}}" % ref_name, _boundary)

    def _lookup_current_id(self, resolver, ref_name: str, base: str) -> str:
        """Id of the token stored in `ref_name`, found by matching its
        12-char prefix in `GET /api/tokens`. "" when the list call fails or
        nothing matches -- the caller decides whether an unknown old id is
        fatal (only for --retire-old)."""
        def _find(token: str) -> str:
            status, listed = self._transport(
                "GET", base + "/api/tokens", self._headers(token), None, self._timeout
            )
            if status != 200 or not isinstance(listed, list):
                return ""
            prefix = token.strip()[:_MULTICA_TOKEN_PREFIX_LEN]
            for entry in listed:
                if (entry or {}).get("token_prefix") == prefix and entry.get("id"):
                    return str(entry["id"])
            return ""

        try:
            return resolver.resolve_call("{{secret:%s}}" % ref_name, _find) or ""
        except Exception:
            # Unresolvable or dead stored token: not fatal without
            # --retire-old, which checks for an empty id itself.
            return ""

    def _record_tags(self, resolver, ref_name: str, tags: dict, new_token_id: str,
                    expires_at: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        new_tags = {**tags}
        if new_token_id:
            new_tags[MULTICA_TOKEN_ID_TAG] = new_token_id
        if expires_at:
            # The liveness probe warns ahead of this date the same way the
            # Vercel probe does.
            new_tags["expires_at"] = expires_at
        registry.retag(ref_name, tags=new_tags)

    @staticmethod
    def _headers(token: str) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "portunus-rotation",
        }

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only the server's own error text -- never the response body, which
        # on create carries the new token.
        err = resp.get("error")
        if isinstance(err, dict):
            err = err.get("message") or err.get("error") or ""
        message = str(err or "")[:200]
        return f"HTTP {status}" + (f": {message}" if message else "")


# --- GitHub ---------------------------------------------------------------
#
# GitHub has no single rotation story -- it depends entirely on which kind of
# token is stored (researched 2026-10-16 against docs.github.com/en/rest,
# PANT-1141 / portunus#188; see docs/rotation.md's GitHub section):
#
#   classic PAT (ghp_)            manual -- no create/reissue API; UI only
#   fine-grained PAT (github_pat_) manual -- the org API can only *revoke*
#                                  access, never create or reissue
#   OAuth App token (gho_)        auto, ONLY when the operator owns the OAuth
#                                  App (holds its client_secret): PATCH
#                                  /applications/{client_id}/token resets it
#                                  without user involvement. A `gh auth login`
#                                  token is gho_ too, but belongs to GitHub
#                                  CLI's OAuth App -- nobody but GitHub holds
#                                  that client_secret, so it is manual.
#   GitHub App user token (ghu_)  not applicable here -- expiring user tokens
#                                  come with a ghr_ refresh token; store the
#                                  bundle via `portunus oauth store` and the
#                                  OAuth refresh adapter rotates it.
#   installation token (ghs_)     not applicable -- GitHub expires it after
#                                  1 hour; re-mint from the App's private key.
#   GitHub App private key (PEM)  manual -- generate/delete is UI-only.

GITHUB_API = "https://api.github.com"
_GITHUB_API_VERSION = "2022-11-28"

# token-prefix -> subtype. Order matters: "github_pat_" before "gh?_" checks.
_GITHUB_PREFIXES = (
    ("github_pat_", "fine_grained_pat"),
    ("ghp_", "classic_pat"),
    ("gho_", "oauth_app"),
    ("ghu_", "app_user"),
    ("ghs_", "app_installation"),
    ("ghr_", "app_refresh"),
    ("-----BEGIN", "app_private_key"),
)

GITHUB_SUBTYPE_CAPABILITY = {
    "classic_pat": "manual",
    "fine_grained_pat": "manual",
    "oauth_app": "auto",
    "app_user": "not_applicable",
    "app_refresh": "not_applicable",
    "app_installation": "not_applicable",
    "app_private_key": "manual",
}

_GITHUB_SUBTYPE_REASON = {
    "classic_pat": (
        "classic personal access tokens (ghp_) have no create/reissue API -- GitHub "
        "only issues them through its web UI. Generate a new token in Settings -> "
        "Developer settings, re-store it, then revoke the old one."
    ),
    "fine_grained_pat": (
        "fine-grained personal access tokens (github_pat_) have no create/reissue "
        "API -- the org endpoints can only revoke access. Generate a new token in "
        "Settings -> Developer settings, re-store it, then revoke the old one."
    ),
    "app_user": (
        "GitHub App user tokens (ghu_) expire and are refreshed with their ghr_ "
        "refresh token -- store the bundle via `portunus oauth store` and the "
        "OAuth refresh adapter rotates it; there is nothing for this adapter to do."
    ),
    "app_refresh": (
        "a GitHub App refresh token (ghr_) is rotated by the OAuth refresh grant "
        "itself -- store it via `portunus oauth store`, not as a plain reference."
    ),
    "app_installation": (
        "GitHub App installation tokens (ghs_) expire after 1 hour and are "
        "re-minted from the App's private key -- there is nothing to rotate."
    ),
    "app_private_key": (
        "GitHub App private keys can only be generated/deleted in the App's "
        "settings page -- no API exists. Generate a new key, re-store it, then "
        "delete the old one."
    ),
}


def github_token_subtype(value: str = "", tags: Optional[dict] = None) -> str:
    """Classify a GitHub credential. An explicit `github_token_type` tag wins
    (it is metadata, readable without touching the value); otherwise the
    token's own documented prefix decides. Returns "" when neither says."""
    tagged = (tags or {}).get("github_token_type", "")
    if tagged:
        return tagged
    stripped = (value or "").strip()
    for prefix, subtype in _GITHUB_PREFIXES:
        if stripped.startswith(prefix):
            return subtype
    return ""


def _github_http(method: str, url: str, headers: dict, body: Optional[dict], timeout: float):
    """Default HTTP seam: returns (status, parsed_json_or_{}). Never raises on
    an HTTP error status -- the caller decides what a 401/404 means. Tests
    inject a fake with the same signature."""
    import urllib.error
    import urllib.request

    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        parsed = json.loads(raw.decode() or "{}")
    except (ValueError, UnicodeDecodeError):
        parsed = {}
    return status, parsed if isinstance(parsed, dict) else {}


def _github_headers(extra: Optional[dict] = None) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": _GITHUB_API_VERSION,
        "User-Agent": "portunus",
    }
    headers.update(extra or {})
    return headers


class GitHubRotationAdapter:
    """GitHub -- REAL for OAuth App tokens the operator's own OAuth App
    issued; MANUAL / not-applicable for every other GitHub credential type
    (see the table above and docs/rotation.md).

    OAuth App token reset (`PATCH /applications/{client_id}/token`) is
    inherently destructive: GitHub replaces the token in place and the old
    one stops working the moment the call returns ("changes take effect
    immediately"). There is no add-new-then-retire path, so Portunus's
    non-destructive default cannot hold here -- the adapter refuses unless
    the caller passes `retire_old=True` (`--retire-old`) to acknowledge it.
    Because the old token is already dead once the reset returns, the new
    token is STORED FIRST and verified second (the reverse of the GCP
    adapter's verify-before-store, which only works when the old key is
    still valid).

    The ref must carry:
    - `tags["github_client_id"]` -- the OAuth App's client ID (not secret)
    - `tags["github_client_secret_ref"]` -- name of the registry reference
      holding that App's client secret. Resolved through
      `Resolver.resolve_call()` like every other value; never stored here.
    and must live in the local backend (`backend` "" or "local") -- the
    adapter refuses BEFORE resetting anything if it couldn't store the
    result, since a reset with nowhere to put the new token is a lockout.
    """

    def __init__(self, http=None, local_backend=None, audit=None, timeout: float = 30.0):
        self._http = http or _github_http
        self._local_backend = local_backend
        self._audit = audit
        self._timeout = timeout

    def capability(self) -> str:
        # Provider-level: a real path exists for (some) GitHub references.
        # Per-reference truth is capability_for(ref).
        return "auto"

    def capability_for(self, ref) -> str:
        """Per-reference capability from metadata only (never the value):
        "auto" / "manual" / "not_applicable", or "unknown" when the ref has
        no `github_token_type` tag to go on."""
        tags = getattr(ref, "tags", None) or {}
        subtype = github_token_subtype(tags=tags)
        cap = GITHUB_SUBTYPE_CAPABILITY.get(subtype, "unknown")
        if cap == "auto" and not tags.get("github_client_secret_ref"):
            # gho_ without the owning App's secret (e.g. a `gh auth login`
            # token) -- reset is impossible.
            return "manual"
        return cap

    def rotate(self, ref, resolver=None, retire_old: bool = False) -> RotationResult:
        if ref is None or not hasattr(ref, "sm_name"):
            raise RotationAdapterError(
                "GitHub rotation needs a registry reference (with tags), not a bare name"
            )
        if resolver is None:
            raise RotationAdapterError("GitHub rotation needs a resolver to read the stored token")
        ref_name = getattr(ref, "name", ref.sm_name)
        tags = getattr(ref, "tags", None) or {}

        template = "{{secret:" + ref_name + "}}"
        subtype = github_token_subtype(tags=tags) or resolver.resolve_call(
            template, lambda value: github_token_subtype(value=value)
        )
        if subtype != "oauth_app":
            reason = _GITHUB_SUBTYPE_REASON.get(subtype) or (
                "unrecognized GitHub credential -- set tags['github_token_type'] "
                "(classic_pat, fine_grained_pat, oauth_app, app_user, "
                "app_installation, app_private_key)"
            )
            raise RotationAdapterError(f"GitHub rotation not possible for {ref_name!r}: {reason}")

        client_id = tags.get("github_client_id", "")
        secret_ref = tags.get("github_client_secret_ref", "")
        if not client_id or not secret_ref:
            raise RotationAdapterError(
                f"GitHub rotation not possible for {ref_name!r}: an OAuth App token can only "
                "be reset by the App that issued it -- set tags['github_client_id'] and "
                "tags['github_client_secret_ref'] (a reference holding that App's client "
                "secret). A `gh auth login` token belongs to GitHub CLI's own OAuth App, "
                "so it is manual: re-run `gh auth login` and re-store it."
            )
        if not retire_old:
            raise RotationAdapterError(
                f"GitHub OAuth App token reset for {ref_name!r} invalidates the current token "
                "immediately (GitHub has no add-then-retire path) -- re-run with --retire-old "
                "to acknowledge."
            )
        if getattr(ref, "backend", "") not in ("", "local"):
            raise RotationAdapterError(
                f"GitHub rotation for {ref_name!r}: reference lives in backend "
                f"{ref.backend!r}, but this adapter can only store to the local vault -- "
                "refusing before reset, which would otherwise leave no valid token stored."
            )

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        secret_template = "{{secret:" + secret_ref + "}}"
        auth_id = resolver.resolve_call(
            secret_template,
            lambda client_secret: resolver.resolve_call(
                template,
                lambda old_token: self._reset_store_verify(
                    ref, ref_name, client_id, client_secret, old_token, local_backend
                ),
            ),
        )
        return RotationResult(
            provider="github",
            ref_name=ref_name,
            key_id=auth_id,
            phase="verified",
            retired_old=True,
        )

    def _app_call(self, method: str, client_id: str, client_secret: str, token: str):
        import base64

        basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        return self._http(
            method,
            f"{GITHUB_API}/applications/{client_id}/token",
            _github_headers({"Authorization": f"Basic {basic}", "Content-Type": "application/json"}),
            {"access_token": token},
            self._timeout,
        )

    def _audit_append(self, sm_name: str, result: str) -> None:
        if self._audit:
            self._audit.append("rotate:github-oauth-app", sm_name, result)

    def _reset_store_verify(self, ref, ref_name, client_id, client_secret, old_token, local_backend) -> str:
        old_token = old_token.strip()
        # Reset only works on a still-valid token -- check first so a dead
        # token gets a clear "re-authorize" answer instead of a bare 422.
        status, _ = self._app_call("POST", client_id, client_secret, old_token)
        if status == 404:
            self._audit_append(ref.sm_name, "err:old-token-invalid")
            raise RotationAdapterError(
                f"GitHub rotation for {ref_name!r}: the stored token is already invalid "
                "(GitHub's check-token returned 404) -- reset needs a valid token; the "
                "user must re-authorize the OAuth App."
            )
        if status != 200:
            self._audit_append(ref.sm_name, f"err:check-{status}")
            raise RotationAdapterError(
                f"GitHub rotation for {ref_name!r}: check-token returned HTTP {status} -- "
                "verify github_client_id / the client secret reference."
            )

        status, body = self._app_call("PATCH", client_id, client_secret, old_token)
        new_token = str(body.get("token") or "")
        if status != 200 or not new_token:
            self._audit_append(ref.sm_name, f"err:reset-{status}")
            raise RotationAdapterError(
                f"GitHub rotation for {ref_name!r}: reset returned HTTP {status}; nothing "
                "was changed on Portunus's side."
            )
        auth_id = str(body.get("id") or "")

        # The old token is dead from here on -- store before anything else.
        try:
            local_backend.store(ref.sm_name, new_token)
        except Exception as exc:
            self._audit_append(ref.sm_name, "err:store-failed-after-reset")
            raise RotationAdapterError(
                f"GitHub rotation for {ref_name!r}: GitHub reset the token but storing the "
                f"new one failed ({type(exc).__name__}) -- the old token is invalid; the "
                "user must re-authorize the OAuth App."
            ) from exc

        status, _ = self._app_call("POST", client_id, client_secret, new_token)
        if status != 200:
            self._audit_append(ref.sm_name, f"warn:verify-{status}")
            raise RotationAdapterError(
                f"GitHub rotation for {ref_name!r}: new token stored, but check-token "
                f"returned HTTP {status} for it -- investigate before relying on it."
            )
        self._audit_append(ref.sm_name, f"ok:auth={auth_id}" if auth_id else "ok")
        return auth_id


# --- Neon Postgres ----------------------------------------------------------
#
# The stored credential is a whole connection string; only its password part
# rotates. Neon's role password reset (researched 2026-10-17 against
# api-docs.neon.tech, PANT-1120 / portunus#209):
#   POST /projects/{project_id}/branches/{branch_id}/roles/{role_name}/reset_password
#   -> {role: {name, password, ...}, operations: [{id, status, ...}]}
# "The old password remains valid until last operation finishes"; the new one
# is "ready to use when the last operation finishes" -- poll
# GET /projects/{project_id}/operations/{operation_id}. The reset also drops
# open connections to the branch's compute.

NEON_API = "https://console.neon.tech/api/v2"
_NEON_OP_DONE = ("finished", "skipped")
_NEON_OP_FAILED = ("failed", "error", "cancelling", "cancelled")
# Neon documents 423 Locked (another operation in progress) and 503 as
# always safe to retry, even for a non-idempotent POST.
_NEON_RETRYABLE = (423, 503)

# (method, url, headers, json_body_or_None, timeout) -> (status, parsed_json_or_{})
NeonTransport = Callable[[str, str, Dict[str, str], Optional[dict], float], Tuple[int, dict]]


def _default_neon_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Neon API")


def _neon_connect(info, timeout: float) -> None:
    from . import pgwire
    pgwire.probe(info, timeout=timeout)


class NeonRotationAdapter:
    """Real Neon Postgres role-password rotation.

    A reset replaces the role's password in place: the old one stops working
    once Neon's operations finish, so there is no add-new-then-retire path.
    Same posture as the GitHub OAuth App reset -- the adapter refuses unless
    the caller passes ``retire_old=True`` (``--retire-old``) to acknowledge
    it, and the new connection string is STORED FIRST and verified second.

    Phases (in order):
    1. reset   -- ``POST .../roles/{role}/reset_password`` with the Neon API
                  key; the response carries the new password, once.
    2. store   -- the stored connection string with only its password
                  replaced (host, pooler suffix, database and query string
                  kept), written to the local backend immediately.
    3. wait    -- poll every returned operation until ``finished``.
    4. verify  -- a real connect + ``SELECT 1`` with the new string
                  (portunus.pgwire), retried briefly while the password
                  propagates.

    The ref's tags drive the adapter:
    - ``neon_project_id`` / ``neon_branch_id`` -- required; the branch whose
      role is reset (Console: Branches -> the branch -> its id ``br-...``).
    - ``neon_api_key_ref`` -- required; name of another reference holding a
      Neon API key with access to that project. The connection string itself
      cannot authenticate to the Neon API.
    - ``neon_role_name`` -- optional; defaults to the connection string's
      user, and must match it when set (a reset for another role would store
      a password that does not belong to the string's user).

    The ref must live in the local backend, checked before the reset: a
    reset with nowhere to put the result is a lockout. Neither the API key,
    the password nor the connection string is ever returned, logged, or put
    in an error message.
    """

    def __init__(
        self,
        transport: Optional[NeonTransport] = None,
        connector: Optional[Callable[[object, float], None]] = None,
        local_backend=None,
        audit=None,
        sleep: Callable[[float], None] = time.sleep,
        timeout: float = 30.0,
        operation_timeout: float = 120.0,
        verify_attempts: int = 5,
    ):
        self._transport = transport or _default_neon_transport
        self._connector = connector or _neon_connect
        self._local_backend = local_backend
        self._audit = audit
        self._sleep = sleep
        self._timeout = timeout
        self._operation_timeout = operation_timeout
        self._verify_attempts = max(1, verify_attempts)

    def capability(self) -> str:
        return "auto"

    def rotate(self, ref, resolver=None, retire_old: bool = False) -> RotationResult:
        if ref is None or not hasattr(ref, "sm_name"):
            raise RotationAdapterError(
                "Neon rotation needs a registry reference (with tags), not a bare name"
            )
        if resolver is None:
            raise RotationAdapterError(
                "Neon rotation needs a resolver to read the stored connection string"
            )
        ref_name = getattr(ref, "name", ref.sm_name)
        tags = getattr(ref, "tags", None) or {}

        project_id = tags.get("neon_project_id", "")
        branch_id = tags.get("neon_branch_id", "")
        api_key_ref = tags.get("neon_api_key_ref", "")
        missing = [t for t, v in (("neon_project_id", project_id), ("neon_branch_id", branch_id),
                                  ("neon_api_key_ref", api_key_ref)) if not v]
        if missing:
            raise RotationAdapterError(
                f"Neon rotation for {ref_name!r} needs tags {', '.join(missing)} -- see "
                "docs/rotation.md (Neon Postgres connection strings)"
            )
        if not retire_old:
            raise RotationAdapterError(
                f"Neon password reset for {ref_name!r} invalidates the current password as "
                "soon as Neon applies it (there is no add-then-retire path) -- re-run with "
                "--retire-old to acknowledge."
            )
        if getattr(ref, "backend", "") not in ("", "local"):
            raise RotationAdapterError(
                f"Neon rotation for {ref_name!r}: reference lives in backend {ref.backend!r}, "
                "but this adapter can only store to the local vault -- refusing before reset, "
                "which would otherwise leave no valid connection string stored."
            )

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        role = resolver.resolve_call(
            "{{secret:%s}}" % api_key_ref,
            lambda api_key: resolver.resolve_call(
                "{{secret:%s}}" % ref_name,
                lambda old_url: self._reset_store_verify(
                    ref, ref_name, tags, project_id, branch_id, api_key, old_url, local_backend
                ),
            ),
        )
        return RotationResult(
            provider="neon",
            ref_name=ref_name,
            key_id=f"{branch_id}/{role}",
            phase="verified",
            retired_old=True,
        )

    # --- phases ---------------------------------------------------------------

    def _reset_store_verify(self, ref, ref_name, tags, project_id, branch_id, api_key,
                            old_url, local_backend) -> str:
        from . import pgwire

        try:
            role = pgwire.parse_url(old_url).user
        except ValueError as exc:
            raise RotationAdapterError(
                f"Neon rotation for {ref_name!r}: the stored value is not usable ({exc}) -- "
                "nothing was reset"
            ) from None
        tagged_role = tags.get("neon_role_name", "")
        if tagged_role and tagged_role != role:
            raise RotationAdapterError(
                f"Neon rotation for {ref_name!r}: tags['neon_role_name'] is {tagged_role!r} but "
                "the stored connection string authenticates as a different role -- nothing "
                "was reset"
            )

        # --- 1. RESET -----------------------------------------------------------
        path = (f"/projects/{quote(project_id, safe='')}/branches/{quote(branch_id, safe='')}"
                f"/roles/{quote(role, safe='')}/reset_password")
        for attempt in range(3):
            if attempt:
                self._sleep(2.0)
            status, body = self._api(api_key, "POST", path)
            if status not in _NEON_RETRYABLE:
                break
        role_meta = body.get("role") if status == 200 else None
        password = str(role_meta.get("password") or "") if isinstance(role_meta, dict) else ""
        if not password:
            self._audit_append(ref.sm_name, f"err:reset-{status}")
            raise RotationAdapterError(
                f"Neon reset_password failed for {ref_name!r}: {self._describe(status, body)} -- "
                "nothing was changed on Portunus's side"
            )
        operations = [str(op.get("id")) for op in body.get("operations") or []
                      if isinstance(op, dict) and op.get("id")]

        # --- 2. STORE: the old password is going away -- store first ---------
        try:
            new_url = pgwire.replace_password(old_url, password)
            local_backend.store(ref.sm_name, new_url)
        except Exception as exc:
            self._audit_append(ref.sm_name, "err:store-failed-after-reset")
            raise RotationAdapterError(
                f"Neon rotation for {ref_name!r}: Neon reset the password but storing the new "
                f"connection string failed ({type(exc).__name__}) -- the old password stops "
                "working once Neon applies the reset; reset it again from the Neon Console "
                "(Roles -> Reset password) and re-store it."
            ) from None
        finally:
            del password

        # --- 3. WAIT for Neon to apply it --------------------------------------
        try:
            self._wait_operations(api_key, project_id, operations)
        except RotationAdapterError as exc:
            self._audit_append(ref.sm_name, "warn:operation-failed")
            raise RotationAdapterError(
                f"Neon rotation for {ref_name!r}: new connection string stored, but {exc} -- "
                "check the branch's operations in the Neon Console before relying on it."
            ) from None

        # --- 4. VERIFY with a real connect --------------------------------------
        sqlstate = self._verify(pgwire.parse_url(new_url))
        del new_url
        if sqlstate is not None:
            self._audit_append(ref.sm_name, "warn:verify-failed")
            raise RotationAdapterError(
                f"Neon rotation for {ref_name!r}: new connection string stored, but connecting "
                f"with it failed ({sqlstate}) -- investigate before relying on it."
            )
        self._audit_append(ref.sm_name, f"ok:role={role}")
        return role

    def _wait_operations(self, api_key, project_id, operations) -> None:
        deadline = time.monotonic() + self._operation_timeout
        pending = list(operations)
        while pending:
            op_id = pending[0]
            status, body = self._api(
                api_key, "GET",
                f"/projects/{quote(project_id, safe='')}/operations/{quote(op_id, safe='')}",
            )
            op = body.get("operation") if status == 200 else None
            op_status = str(op.get("status", "")) if isinstance(op, dict) else ""
            if op_status in _NEON_OP_DONE:
                pending.pop(0)
                continue
            if op_status in _NEON_OP_FAILED:
                raise RotationAdapterError(f"Neon operation {op_id} ended {op_status!r}")
            if status not in (200, 423, 429) and status < 500:
                raise RotationAdapterError(
                    f"polling Neon operation {op_id} failed: {self._describe(status, body)}"
                )
            if time.monotonic() >= deadline:
                raise RotationAdapterError(
                    f"Neon operation {op_id} still {op_status or 'pending'!r} after "
                    f"{int(self._operation_timeout)}s"
                )
            self._sleep(1.0)

    def _verify(self, info) -> Optional[str]:
        """None when the new string connects, else a short reason (SQLSTATE
        or error class) -- never server text."""
        from . import pgwire

        reason = ""
        for attempt in range(self._verify_attempts):
            if attempt:
                self._sleep(2.0)
            try:
                self._connector(info, self._timeout)
                return None
            except pgwire.PgError as exc:
                reason = f"SQLSTATE {exc.sqlstate}" if exc.sqlstate else str(exc)
        return reason

    # --- helpers --------------------------------------------------------------

    def _api(self, api_key: str, method: str, path: str) -> Tuple[int, dict]:
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": "portunus-rotation",
        }
        return self._transport(method, NEON_API + path, headers, None, self._timeout)

    def _audit_append(self, sm_name: str, result: str) -> None:
        if self._audit:
            self._audit.append("rotate:neon-role-password", sm_name, result)

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only Neon's GeneralError code/message -- never the body, which on
        # success carries the new password.
        code = str(resp.get("code", ""))[:60]
        message = str(resp.get("message", ""))[:200]
        return f"HTTP {status}" + (f" {code}: {message}" if code or message else "")


# --- Upstash Redis REST token (PANT-1129) ------------------------------------
# Developer API (https://upstash.com/docs/devops/developer-api), HTTP Basic
# auth with EMAIL:API_KEY:
#   GET  /v2/redis/database/{id}        -> Database {endpoint, rest_token, ...}
#   POST /v2/redis/reset-password/{id}  -> Database with the NEW password,
#                                          rest_token and read_only_rest_token
# Upstash: "You can revoke both Standard and Read Only tokens by resetting
# password of your database." The reset restarts the database (briefly
# unavailable), closes every TCP connection, and leaves ACL users' passwords
# and REST tokens unchanged. `rest_token` is "omitted when credential
# protection is on ... or when the API key or your team role is read-only".

UPSTASH_API = "https://api.upstash.com/v2"

UpstashTransport = Callable[[str, str, Dict[str, str], Optional[dict], float], Tuple[int, dict]]


def _default_upstash_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Upstash API")


def _upstash_rest_url(endpoint: str) -> str:
    """REST base URL from the Database `endpoint` field, which Upstash
    documents as either a slug (``beloved-stallion-58500``) or a full host."""
    host = endpoint.strip().strip("/")
    if host.startswith("https://"):
        host = host[len("https://"):]
    if not host or "/" in host or "@" in host or host.startswith("http://"):
        return ""
    return "https://" + (host if "." in host else f"{host}.upstash.io")


class UpstashRotationAdapter:
    """Real Upstash Redis REST token rotation, via the Developer API's
    reset-password endpoint.

    A reset replaces the database's password AND both REST tokens (standard
    and read-only) in place -- the old ones stop working immediately, so
    there is no add-new-then-retire path. Same posture as the Neon role
    reset and the GitHub OAuth App reset: an exception to Portunus's
    non-destructive default, so the adapter refuses unless the caller passes
    ``retire_old=True`` (``--retire-old``), and the new token is STORED FIRST
    and verified second.

    Phases (in order):
    1. check   -- ``GET /redis/database/{id}``; refuses (nothing reset) when
                  the response carries no ``rest_token`` (credential
                  protection on, or a read-only API key) or when it is not
                  the stored token (wrong database id, an ACL-user token the
                  reset would not touch, or a token already rotated
                  elsewhere).
    2. reset   -- ``POST /redis/reset-password/{id}``; the response carries
                  the new tokens.
    3. store   -- the new standard REST token to the ref, and, when
                  ``upstash_read_only_token_ref`` is tagged, the new
                  read-only token to that ref.
    4. verify  -- ``GET {rest_url}/ping`` with the new token must return
                  ``{"result": "PONG"}``, retried while the database restarts.

    Tags:
    - ``upstash_database_id`` -- required; the database's id (Console:
      the database's Details page, or ``GET /v2/redis/databases``).
    - ``upstash_api_key_ref`` -- required; name of another reference holding
      a Read/Write Developer API key (Console: Account -> Management API).
    - ``upstash_email_ref`` or ``upstash_email`` -- one is required; the
      account email the API key belongs to (basic-auth username). A ref name
      or the literal address.
    - ``upstash_rest_url_ref`` -- optional; reference holding the REST URL
      used to verify. Defaults to the URL derived from ``endpoint``.
    - ``upstash_read_only_token_ref`` -- optional; reference holding the
      read-only token, which the reset also revokes.

    Every ref written must live in the local backend, checked before the
    reset. No token, password or API key is ever returned, logged, or put in
    an error message.
    """

    def __init__(
        self,
        transport: Optional[UpstashTransport] = None,
        local_backend=None,
        audit=None,
        sleep: Callable[[float], None] = time.sleep,
        timeout: float = 30.0,
        verify_attempts: int = 10,
    ):
        self._transport = transport or _default_upstash_transport
        self._local_backend = local_backend
        self._audit = audit
        self._sleep = sleep
        self._timeout = timeout
        self._verify_attempts = max(1, verify_attempts)

    def capability(self) -> str:
        return "auto"

    def rotate(self, ref, resolver=None, retire_old: bool = False) -> RotationResult:
        if ref is None or not hasattr(ref, "sm_name"):
            raise RotationAdapterError(
                "Upstash rotation needs a registry reference (with tags), not a bare name"
            )
        if resolver is None:
            raise RotationAdapterError(
                "Upstash rotation needs a resolver to read the stored REST token"
            )
        ref_name = getattr(ref, "name", ref.sm_name)
        tags = getattr(ref, "tags", None) or {}

        database_id = tags.get("upstash_database_id", "")
        api_key_ref = tags.get("upstash_api_key_ref", "")
        email_ref = tags.get("upstash_email_ref", "")
        email = tags.get("upstash_email", "")
        missing = [t for t, v in (("upstash_database_id", database_id),
                                  ("upstash_api_key_ref", api_key_ref),
                                  ("upstash_email_ref or upstash_email", email_ref or email))
                   if not v]
        if missing:
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r} needs tags {', '.join(missing)} -- see "
                "docs/rotation.md (Upstash Redis REST tokens)"
            )
        if not retire_old:
            raise RotationAdapterError(
                f"Upstash password reset for {ref_name!r} revokes the current standard AND "
                "read-only REST tokens immediately and restarts the database (there is no "
                "add-then-retire path) -- re-run with --retire-old to acknowledge."
            )
        if getattr(ref, "backend", "") not in ("", "local"):
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r}: reference lives in backend {ref.backend!r}, "
                "but this adapter can only store to the local vault -- refusing before reset, "
                "which would otherwise leave no valid token stored."
            )
        ro_ref = tags.get("upstash_read_only_token_ref", "")

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        templates = ["{{secret:%s}}" % api_key_ref,
                     "{{secret:%s}}" % email_ref if email_ref else None,
                     "{{secret:%s}}" % ref_name]
        rest_url_ref = tags.get("upstash_rest_url_ref", "")

        def _with_secrets(api_key, email_value, old_token):
            if rest_url_ref:
                return resolver.resolve_call(
                    "{{secret:%s}}" % rest_url_ref,
                    lambda url: self._check_reset_store_verify(
                        ref, ref_name, database_id, api_key, email_value, old_token,
                        url.strip(), ro_ref, local_backend),
                )
            return self._check_reset_store_verify(
                ref, ref_name, database_id, api_key, email_value, old_token, "", ro_ref,
                local_backend)

        def _chain(i, values):
            if i == len(templates):
                api_key, email_value, old_token = values
                return _with_secrets(api_key, email_value or email, old_token)
            if templates[i] is None:
                return _chain(i + 1, values + [""])
            return resolver.resolve_call(templates[i], lambda v: _chain(i + 1, values + [v]))

        _chain(0, [])
        return RotationResult(
            provider="upstash",
            ref_name=ref_name,
            key_id=database_id,
            phase="verified",
            retired_old=True,
        )

    # --- phases ---------------------------------------------------------------

    def _check_reset_store_verify(self, ref, ref_name, database_id, api_key, email, old_token,
                                  rest_url, ro_ref, local_backend) -> None:
        import hmac

        auth = "Basic " + base64.b64encode(f"{email.strip()}:{api_key.strip()}".encode()).decode()
        db_path = quote(database_id, safe="")

        # --- 1. CHECK: right database, and the API will hand back tokens -------
        status, body = self._api(auth, "GET", f"/redis/database/{db_path}")
        if status != 200:
            self._audit_append(ref.sm_name, f"err:get-database-{status}")
            raise RotationAdapterError(
                f"Upstash get-database failed for {ref_name!r}: {self._describe(status, body)} "
                "-- nothing was reset"
            )
        current = str(body.get("rest_token") or "")
        if not current:
            self._audit_append(ref.sm_name, "err:no-rest-token-in-api")
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r}: the Developer API returned no rest_token "
                "for this database -- credential protection is on, or the API key / team role "
                "is read-only. A reset would revoke the token without handing Portunus the new "
                "one, so nothing was reset."
            )
        matches = hmac.compare_digest(current.encode(), old_token.strip().encode())
        del current
        if not matches:
            self._audit_append(ref.sm_name, "err:token-mismatch")
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r}: the stored value is not the current REST "
                f"token of database {database_id!r} (wrong upstash_database_id, an ACL-user "
                "token the reset would not change, or already rotated elsewhere) -- nothing "
                "was reset."
            )
        endpoint = str(body.get("endpoint") or "")

        # --- 2. RESET (not retried: a second reset would revoke the first) ------
        status, body = self._api(auth, "POST", f"/redis/reset-password/{db_path}")
        new_token = str(body.get("rest_token") or "") if status == 200 else ""
        if not new_token:
            self._audit_append(ref.sm_name, f"err:reset-{status}")
            if status == 200:
                raise RotationAdapterError(
                    f"Upstash rotation for {ref_name!r}: reset-password succeeded but returned "
                    "no rest_token -- the old token is revoked; copy the new one from the "
                    "Upstash Console (database -> REST API) and re-store it."
                )
            raise RotationAdapterError(
                f"Upstash reset-password failed for {ref_name!r}: "
                f"{self._describe(status, body)} -- nothing was changed on Portunus's side"
            )
        new_ro = str(body.get("read_only_rest_token") or "")
        endpoint = str(body.get("endpoint") or "") or endpoint
        if hmac.compare_digest(new_token.encode(), old_token.strip().encode()):
            del new_token, new_ro
            self._audit_append(ref.sm_name, "err:token-unchanged")
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r}: reset-password returned the same REST "
                "token -- nothing was stored; check the database in the Upstash Console."
            )

        # --- 3. STORE: the old token is already revoked -- store first --------
        try:
            local_backend.store(ref.sm_name, new_token)
        except Exception as exc:
            del new_token, new_ro
            self._audit_append(ref.sm_name, "err:store-failed-after-reset")
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r}: Upstash reset the password but storing the "
                f"new REST token failed ({type(exc).__name__}) -- the old token is already "
                "revoked; copy the new one from the Upstash Console (database -> REST API) and "
                "re-store it."
            ) from None
        ro_problem = ""
        if ro_ref:
            if not new_ro:
                ro_problem = "the reset returned no read_only_rest_token"
            else:
                try:
                    local_backend.store(ro_ref, new_ro)
                except Exception as exc:
                    ro_problem = f"storing it failed ({type(exc).__name__})"
        del new_ro

        # --- 4. VERIFY: PING with the new token ---------------------------------
        url = rest_url or _upstash_rest_url(endpoint)
        ok, reason = (self._verify(url, new_token) if url.startswith("https://")
                      else (False, "no usable REST URL"))
        del new_token
        if not ok:
            self._audit_append(ref.sm_name, "warn:verify-failed")
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r}: new REST token stored, but PING with it "
                f"failed ({reason}) -- investigate before relying on it."
                + (f" Also: read-only token ref {ro_ref!r} was NOT updated: {ro_problem}."
                   if ro_problem else "")
            )
        if ro_problem:
            self._audit_append(ref.sm_name, "warn:read-only-token-not-stored")
            raise RotationAdapterError(
                f"Upstash rotation for {ref_name!r}: new REST token stored and verified, but "
                f"read-only token ref {ro_ref!r} was NOT updated ({ro_problem}) -- the old "
                "read-only token is revoked; copy the new one from the Upstash Console."
            )
        self._audit_append(ref.sm_name, f"ok:database={database_id}")

    def _verify(self, rest_url: str, token: str) -> Tuple[bool, str]:
        """(True, "") when PING answers PONG, else (False, short reason) --
        never response text."""
        reason = ""
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json",
                   "User-Agent": "portunus-rotation"}
        for attempt in range(self._verify_attempts):
            if attempt:
                self._sleep(2.0)
            try:
                status, body = self._transport(
                    "GET", rest_url.rstrip("/") + "/ping", headers, None, self._timeout)
            except RotationAdapterError:
                reason = "REST endpoint unreachable"
                continue
            if status == 200 and body.get("result") == "PONG":
                return True, ""
            reason = f"HTTP {status}"
        return False, reason

    # --- helpers --------------------------------------------------------------

    def _api(self, auth: str, method: str, path: str) -> Tuple[int, dict]:
        headers = {"Authorization": auth, "Accept": "application/json",
                   "User-Agent": "portunus-rotation"}
        return self._transport(method, UPSTASH_API + path, headers, None, self._timeout)

    def _audit_append(self, sm_name: str, result: str) -> None:
        if self._audit:
            self._audit.append("rotate:upstash-rest-token", sm_name, result)

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only an error string -- never the body, which on success carries
        # the database's password and tokens.
        err = resp.get("error") if isinstance(resp, dict) else ""
        err = str(err)[:200] if isinstance(err, str) else ""
        return f"HTTP {status}" + (f": {err}" if err else "")


class SentryRotationAdapter:
    """Sentry -- MANUAL. No real calls, and none are possible.

    Every Sentry token-management endpoint -- user auth tokens
    (``/api/0/api-tokens/``), organization auth tokens
    (``/api/0/organizations/{org}/org-auth-tokens/``) and internal-integration
    tokens (``/api/0/sentry-apps/{slug}/api-tokens/``) -- uses
    ``SessionNoAuthTokenAuthentication``, which rejects any request carrying
    an ``Authorization`` header, and is marked ``ApiPublishStatus.PRIVATE``.
    A bearer admin token, whatever its scopes, cannot mint or revoke another
    token, so there is no create -> verify -> retire path to drive. Session-
    cookie scripting of the web UI is deliberately not attempted (SSO/2FA,
    undocumented, breaks silently). See docs/provider-rotation-matrix.md.

    Registered so `rotation run` explains the human re-issue path instead of
    reporting "no adapter registered".
    """

    def capability(self) -> str:
        return "manual"

    def rotate(self, ref, resolver=None, retire_old: bool = False) -> None:
        raise RotationAdapterError(
            "Sentry tokens cannot be rotated programmatically -- Sentry's token "
            "endpoints accept session auth only and reject bearer tokens. Re-issue by "
            "hand (Settings > Auth Tokens), store the new value, then revoke the old one "
            "in the same page; see docs/provider-rotation-matrix.md (Sentry auth tokens)."
        )


_CONVEX_MANAGEMENT_API = "https://api.convex.dev/v1"
_CONVEX_DEPLOYMENT_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")

# ConvexTransport: (method, url, headers, body_or_none, timeout) -> (status, parsed_json_dict)
ConvexTransport = Callable[
    [str, str, Dict[str, str], Optional[dict], float], Tuple[int, dict]
]


def _default_convex_transport(
    method: str, url: str, headers: Dict[str, str], body: Optional[dict], timeout: float
) -> Tuple[int, dict]:
    return _json_http(method, url, headers, body, timeout, "Convex Management API")


def _convex_deployment_from_url(url: str) -> str:
    """Extract deployment name from ``https://<name>.convex.cloud`` (or ``""``)."""
    url = (url or "").strip().rstrip("/")
    for prefix in ("https://", "http://"):
        if url.startswith(prefix):
            host = url[len(prefix):].split("/", 1)[0]
            if host.endswith(".convex.cloud"):
                name = host[:-len(".convex.cloud")]
                if name and set(name) <= _CONVEX_DEPLOYMENT_NAME_CHARS:
                    return name
    return ""


def _convex_deployment_from_key(value: str) -> Tuple[str, bool]:
    """Inspect only the public prefix before ``|`` of a Convex key.

    Returns ``(deployment_name, is_admin_key)``:
    - ``prod:<name>|...`` or ``dev:<name>|...`` -> ``(name, False)``
    - ``<name>|...`` (irrevocable admin key) -> ``(name, True)``
    - anything else (preview/project/malformed) -> ``("", False)``
    """
    head, sep, _ = (value or "").strip().partition("|")
    if not sep:
        return "", False
    parts = head.split(":")
    if len(parts) == 1:
        name = parts[0]
        if name and set(name) <= _CONVEX_DEPLOYMENT_NAME_CHARS:
            return name, True
        return "", False
    if len(parts) == 2 and parts[0] in ("prod", "dev"):
        name = parts[1]
        if name and set(name) <= _CONVEX_DEPLOYMENT_NAME_CHARS:
            return name, False
    return "", False


class ConvexRotationAdapter:
    """Real Convex deploy-key rotation via the Management API
    (https://docs.convex.dev/management-api/create-deploy-key,
    https://docs.convex.dev/management-api/delete-deploy-key).

    Convex has no regenerate endpoint, and admin keys are irrevocable.
    Rotation creates a new deploy key, verifies it with the PANT-1151
    liveness probe (``GET <deployment>/api/check_admin_key``), stores it,
    and optionally deletes the old key.

    Phases (in order):
    1. create  -- ``POST /v1/deployments/{deployment}/create_deploy_key``
                  with the team/personal access token; returns ``{deployKey}``
    2. verify  -- ``GET <deployment>/api/check_admin_key`` with
                  ``Authorization: Convex <new_key>``; must return 200
    3. store   -- write the new deploy key to the local backend, then record
                  the new key's non-secret name in
                  ``tags["convex_deploy_key_name"]``
    4. retire  -- OPT-IN ONLY via ``retire_old=True``:
                  ``POST /v1/deployments/{deployment}/delete_deploy_key``
                  with ``{"id": old_key_name}``. Convex has no disable, so
                  this is an irreversible delete.

    The ref's tags drive the adapter:
    - ``convex_token_ref`` -- name of a separate reference holding a Convex
      Team Access Token or Personal Access Token (required unless
      ``token_credential_ref`` is passed to the constructor; deploy keys
      cannot mint other deploy keys).
    - ``convex_deployment`` -- deployment name (e.g. ``happy-otter-123``).
      If omitted, derived from ``tags["convex_url"]`` or the stored deploy
      key's public ``prod:<name>|`` / ``dev:<name>|`` prefix.
    - ``convex_url`` -- optional override for the deployment's base URL
      used by the verify probe (defaults to
      ``https://<deployment>.convex.cloud``).
    - ``convex_deploy_key_name`` -- non-secret name of the currently stored
      deploy key; required for ``--retire-old``.

    Neither the team token nor the deploy key is ever returned, logged, or
    put in an error message.
    """

    def __init__(
        self,
        transport: Optional[ConvexTransport] = None,
        local_backend=None,
        audit=None,
        registry=None,
        token_credential_ref: Optional[str] = None,
        timeout: float = 30.0,
    ):
        self._transport = transport or _default_convex_transport
        self._local_backend = local_backend
        self._audit = audit
        self._registry = registry
        self._token_credential_ref = token_credential_ref
        self._timeout = timeout

    def capability(self) -> str:
        return "auto"

    def rotate(
        self,
        ref,
        resolver=None,
        retire_old: bool = False,
    ) -> RotationResult:
        if hasattr(ref, "sm_name"):
            sm_name = ref.sm_name
            ref_name = getattr(ref, "name", sm_name)
            tags = dict(getattr(ref, "tags", None) or {})
        else:
            sm_name = str(ref)
            ref_name = sm_name
            tags = {}

        if resolver is None:
            raise RotationAdapterError(
                f"ConvexRotationAdapter: rotating {ref_name!r} needs a resolver to "
                "resolve the Convex team/personal access token"
            )

        token_template = self._token_template(ref_name, tags)
        deployment = self._resolve_deployment(ref_name, tags, resolver)

        old_key_name = tags.get("convex_deploy_key_name", "")
        if retire_old and not old_key_name:
            raise RotationAdapterError(
                f"ConvexRotationAdapter: --retire-old needs tags['convex_deploy_key_name'] "
                f"on {ref_name!r} -- the name of the deploy key currently stored"
            )

        local_backend = self._local_backend
        if local_backend is None:
            from .localvault import LocalEncryptedBackend
            local_backend = LocalEncryptedBackend()

        # --- 1. CREATE --------------------------------------------------------
        new_key_name = f"portunus-{ref_name}-{int(time.time())}"
        status, created = self._mgmt_call(
            resolver,
            token_template,
            "POST",
            f"/deployments/{deployment}/create_deploy_key",
            {"name": new_key_name},
        )
        new_key = created.get("deployKey", "") if status in (200, 201) else ""
        if not new_key:
            raise RotationAdapterError(
                f"Convex create_deploy_key failed for {ref_name!r}: "
                f"{self._describe(status, created)}"
            )

        try:
            # --- 2. VERIFY ----------------------------------------------------
            if not self._verify(new_key, deployment, tags.get("convex_url", "")):
                if self._audit:
                    self._audit.append("rotate:convex-deploy-key", sm_name, "warn:verify-failed")
                try:
                    self._mgmt_call(
                        resolver,
                        token_template,
                        "POST",
                        f"/deployments/{deployment}/delete_deploy_key",
                        {"id": new_key_name},
                    )
                except Exception:
                    pass  # best-effort cleanup of never-stored key
                raise RotationAdapterError(
                    f"Convex deploy key verification failed for {ref_name!r} -- "
                    "rotation aborted; old credential left intact"
                )

            # --- 3. STORE -----------------------------------------------------
            local_backend.store(sm_name, new_key)
        finally:
            del new_key

        self._record_key_name(resolver, ref_name, tags, new_key_name)
        if old_key_name:
            update_rotation_bindings(lambda b: _add_superseded(b, "convex", old_key_name))

        # --- 4. RETIRE (opt-in): DELETE -- Convex has no disable --------------
        retired = False
        if retire_old:
            status, deleted = self._mgmt_call(
                resolver,
                token_template,
                "POST",
                f"/deployments/{deployment}/delete_deploy_key",
                {"id": old_key_name},
            )
            if status not in (200, 204, 404):
                if self._audit:
                    self._audit.append(
                        "rotate:convex-deploy-key", sm_name, f"warn:retire-failed:new={new_key_name}"
                    )
                raise RotationAdapterError(
                    f"Convex delete_deploy_key of old key {old_key_name!r} failed for "
                    f"{ref_name!r} ({self._describe(status, deleted)}) -- the new key IS "
                    "stored; the old one stays listed as superseded"
                )
            update_rotation_bindings(lambda b: _drop_superseded(b, "convex", old_key_name))
            retired = True

        if self._audit:
            self._audit.append("rotate:convex-deploy-key", sm_name, f"ok:new={new_key_name}")

        return RotationResult(
            provider="convex",
            ref_name=ref_name,
            key_id=new_key_name,
            phase="stored",
            retired_old=retired,
        )

    # --- hooks for `portunus rotation roll` (rollout.py) ----------------------

    def old_key_id(self, ref) -> str:
        return dict(getattr(ref, "tags", None) or {}).get("convex_deploy_key_name", "")

    def delete_key(self, ref, resolver, key_id: str) -> bool:
        """``POST /v1/deployments/{deployment}/delete_deploy_key`` with the team
        token. True when the key is gone (404 counts: already the goal state)."""
        tags = dict(getattr(ref, "tags", None) or {})
        ref_name = getattr(ref, "name", str(ref))
        token_template = self._token_template(ref_name, tags)
        deployment = self._resolve_deployment(ref_name, tags, resolver)
        status, _ = self._mgmt_call(
            resolver,
            token_template,
            "POST",
            f"/deployments/{deployment}/delete_deploy_key",
            {"id": key_id},
        )
        return status in (200, 204, 404)

    def restore_key_id(self, ref, resolver) -> None:
        tags = dict(getattr(ref, "tags", None) or {})
        ref_name = getattr(ref, "name", str(ref))
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is not None and hasattr(registry, "retag") and ref_name in registry:
            registry.retag(ref_name, tags=tags)
        key_id = tags.get("convex_deploy_key_name", "")
        if key_id:
            update_rotation_bindings(lambda b: _drop_superseded(b, "convex", key_id))

    def mark_retired(self, key_id: str) -> None:
        update_rotation_bindings(lambda b: _drop_superseded(b, "convex", key_id))

    # --- helpers --------------------------------------------------------------

    def _token_template(self, ref_name: str, tags: dict) -> str:
        if self._token_credential_ref:
            return self._token_credential_ref
        token_ref = tags.get("convex_token_ref", "")
        if not token_ref:
            raise RotationAdapterError(
                f"ConvexRotationAdapter: rotating {ref_name!r} needs tags['convex_token_ref'] "
                "(a separate reference holding a Convex Team Access Token or PAT)"
            )
        return "{{secret:%s}}" % token_ref

    def _resolve_deployment(self, ref_name: str, tags: dict, resolver) -> str:
        explicit = (tags.get("convex_deployment") or "").strip()
        if explicit:
            if not set(explicit) <= _CONVEX_DEPLOYMENT_NAME_CHARS:
                raise RotationAdapterError(
                    f"ConvexRotationAdapter: invalid tags['convex_deployment'] {explicit!r}"
                )
            return explicit
        from_url = _convex_deployment_from_url(tags.get("convex_url", ""))
        if from_url:
            return from_url

        def _inspect(current_key: str) -> Tuple[str, bool]:
            return _convex_deployment_from_key(current_key)

        try:
            name, is_admin = resolver.resolve_call("{{secret:%s}}" % ref_name, _inspect)
        except Exception:
            name, is_admin = "", False
        if is_admin:
            raise RotationAdapterError(
                f"ConvexRotationAdapter: {ref_name!r} is a Convex admin key, which is "
                "irrevocable and cannot be rotated via the Management API"
            )
        if not name:
            raise RotationAdapterError(
                f"ConvexRotationAdapter: cannot determine Convex deployment name for "
                f"{ref_name!r} -- set tags['convex_deployment'] or tags['convex_url']"
            )
        return name

    def _mgmt_call(self, resolver, token_template: str, method: str, path: str, body: dict):
        def _boundary(token: str):
            return self._transport(
                method,
                _CONVEX_MANAGEMENT_API + path,
                {
                    "Authorization": f"Bearer {token.strip()}",
                    "Content-Type": "application/json",
                    "User-Agent": "portunus-rotation",
                },
                body,
                self._timeout,
            )

        return resolver.resolve_call(token_template, _boundary)

    def _verify(self, deploy_key: str, deployment: str, url_override: str = "") -> bool:
        from .liveness import convex_deployment_url

        base = convex_deployment_url(deploy_key, url_override) or f"https://{deployment}.convex.cloud"
        try:
            status, _ = self._transport(
                "GET",
                base + "/api/check_admin_key",
                {"Authorization": f"Convex {deploy_key.strip()}", "User-Agent": "portunus-rotation"},
                None,
                self._timeout,
            )
        except RotationAdapterError:
            return False
        return status == 200

    @staticmethod
    def _describe(status: int, resp: dict) -> str:
        # Only Convex's error code/message -- never the full response body,
        # which on success carries the new deployKey.
        code = str(resp.get("code", ""))[:60]
        message = str(resp.get("message", ""))[:200]
        return f"HTTP {status}" + (f" {code}: {message}" if code or message else "")

    def _record_key_name(self, resolver, ref_name: str, tags: dict, new_key_name: str) -> None:
        registry = self._registry or getattr(resolver, "registry", None)
        if registry is None or not hasattr(registry, "retag") or ref_name not in registry:
            return
        registry.retag(ref_name, tags={**tags, "convex_deploy_key_name": new_key_name})


def _stripe_adapter():
    # Lazy: stripe_rotation.py builds on this module.
    from .stripe_rotation import StripeRotationAdapter
    return StripeRotationAdapter()


def _mongodb_atlas_adapter():
    # Lazy: mongo_atlas.py builds on this module.
    from .mongo_atlas import MongoDBAtlasRotationAdapter
    return MongoDBAtlasRotationAdapter()


def _zernio_adapter():
    # Lazy: zernio.py builds on this module (and envtargets.py).
    from .zernio import ZernioRotationAdapter
    return ZernioRotationAdapter()


def _github_password_adapter():
    # Lazy: inbox_reset.py builds on this module.
    from .inbox_reset import InboxResetRotationAdapter
    return InboxResetRotationAdapter()


def _sanity_adapter():
    from .sanity_rotation import SanityRotationAdapter
    return SanityRotationAdapter()


_ADAPTERS = {
    "sanity": _sanity_adapter,
    "oauth": OAuthRefreshRotationAdapter,
    "gcp": GCPServiceAccountKeyRotationAdapter,
    "google-api-key": GoogleCloudAPIKeyRotationAdapter,
    "grafana-cloud": GrafanaCloudRotationAdapter,
    "resend": ResendRotationAdapter,
    "youtrack": YouTrackRotationAdapter,
    "vercel": VercelRotationAdapter,
    "github": GitHubRotationAdapter,
    "neon": NeonRotationAdapter,
    "mongodb-atlas": _mongodb_atlas_adapter,
    "upstash": UpstashRotationAdapter,
    "stripe": _stripe_adapter,
    "sentry": SentryRotationAdapter,
    "convex": ConvexRotationAdapter,
    "zernio": _zernio_adapter,
    "github-password": _github_password_adapter,
    "multica": MulticaRotationAdapter,
}


def rotation_adapter_for(provider: str):
    """Resolve a provider name to its RotationAdapter instance, or None if
    no adapter (real or stub) is registered for it yet."""
    adapter_cls = _ADAPTERS.get(provider)
    return adapter_cls() if adapter_cls else None


def audit_rotate(audit, ref_name: str, result: str) -> dict:
    """Append a 'rotate' audit entry.

    result encodes the phase reached: ``ok:created`` / ``ok:verified`` /
    ``ok:retired`` / ``warn:verify-failed`` / ``err:<reason>``. Always call
    this even for failures -- a half-rotated credential is exactly the state
    a human needs the trail for. ``AuditChain.verify()`` is unaffected: the
    action field is free-form and the hash chain covers it byte-for-byte.
    """
    return audit.append("rotate", ref_name, result)


def run_periodic_oauth_refresh(
    local_backend=None,
    audit=None,
    transport=None,
) -> List[RotationResult]:
    """Drive every stored OAuth credential through OAuthRefreshRotationAdapter.

    One job, one adapter, all credentials -- adding a new refresh-token
    credential requires no new per-provider job. Failures are collected and
    re-raised after all credentials are attempted so a single bad entry
    doesn't stop the rest.
    """
    if local_backend is None:
        from .localvault import LocalEncryptedBackend
        local_backend = LocalEncryptedBackend()

    credentials = local_backend.list_oauth_credentials()
    adapter = OAuthRefreshRotationAdapter(
        local_backend=local_backend, audit=audit, transport=transport
    )

    results: List[RotationResult] = []
    errors: List[str] = []
    for cred in credentials:
        ns = cred.get("namespace", {})
        provider = ns.get("provider", "")
        account = ns.get("account", "")
        sm_name = f"{provider}:{account}"
        try:
            result = adapter.rotate(sm_name)
            results.append(result)
        except RotationAdapterError as exc:
            errors.append(str(exc))

    if errors:
        raise RotationAdapterError(
            f"periodic OAuth refresh failed for {len(errors)} credential(s): "
            + "; ".join(errors)
        )
    return results
