"""ARCA local-encrypted tier (DOS-726 Stage 1).

The Stage 1 MVP backend: secrets are encrypted at rest with a harness-local
master key, so agents can use them with zero plaintext ever entering an LLM
context, ``.env``, or a cloud provider. We deliberately reuse a vetted, high-
level crypto recipe (``cryptography``'s Fernet: AES-128-CBC + HMAC-SHA256)
instead of hand-rolling anything — Portunus decides *policy*, never *cipher*.

The master key lives in its own 0600 file, separate from the encrypted vault
file, and is never written to the registry, the audit log, or returned by any
method here except the plaintext secret itself (which only the resolver's
boundary sinks may touch).
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken

from .atomicio import atomic_write
from .backend import BackendError
from .filelock import flock_path
from .paths import home

SESSION_SCHEMA = "portunus.session.v1"
OAUTH_CREDENTIAL_SCHEMA = "portunus.oauth-credential.v1"


class SessionExpired(BackendError):
    """The stored session's TTL has elapsed. Subclasses BackendError so
    existing `except BackendError` call sites stay correct without change."""


def written_backend_kind(store_backend, explicit: str = "") -> str:
    """The ``Reference.backend`` value to record for a ref whose value was
    just written through ``store_backend`` (portunus#242 / PANT-1218).

    A reference resolves from the backend it was actually written to until
    it is explicitly synced or migrated. Without this pin, a value dropped or
    prompted into the local vault for a project whose VaultBinding points at
    GCP resolved through gcloud instead and failed -- silently, since the
    store itself reported success. An explicit caller-supplied ``explicit``
    kind still wins (that IS the explicit "route it elsewhere" step); a
    non-local store backend (MockBackend in dry runs) records nothing so its
    own routing is unchanged."""
    if explicit:
        return explicit
    return "local" if isinstance(store_backend, LocalEncryptedBackend) else ""


class MasterKeyError(BackendError):
    """master.key is there but is not a key (cut short, overwritten)."""

    def __init__(self, key_path: Path):
        super().__init__(
            f"{key_path} is damaged (not a valid key), so nothing in the local vault can be read, "
            "the authenticator secret included. This is for the owner to fix, never an agent: "
            "restore master.key from a backup and delete nothing. Without a backup the stored "
            "values are lost. Then move master.key, vault.enc.json, approval-factor.json and "
            "approval-factor.enc.json out of the way and run `portunus approval enroll`.")


class LocalEncryptedBackend:
    """ARCA local-encrypted tier: an encrypted-at-rest ``SecretBackend``.

    Values are stored (encrypted) in ``vault_path``; the master key lives in
    ``key_path``. Both default to files under the shared Portunus state home
    and are created 0600. This is the harness-side "drop" target: the CLI's
    ``drop`` command calls ``store()`` directly so a value can be handed to
    Arca without a round-trip through the resolver or an LLM turn.
    """

    def __init__(self, vault_path: Optional[Path] = None, key_path: Optional[Path] = None):
        base = home()
        self.vault_path = Path(vault_path) if vault_path else base / "vault.enc.json"
        self.key_path = Path(key_path) if key_path else base / "master.key"
        self.lock_path = self.vault_path.with_suffix(".lock")
        key = self._load_or_create_key()
        try:
            self._fernet = Fernet(key)
        except ValueError:
            raise MasterKeyError(self.key_path) from None

    @contextmanager
    def _locked(self):
        """Serializes store()/remove() across processes sharing this vault
        file -- reproduced directly (20 concurrent store() calls, only 6
        of 20 keys survived, plus real crashes from a shared, non-unique
        `.tmp` filename two writers both tried to os.replace()) before this
        existed. A read-modify-write across a whole-file JSON blob is not
        safe to run unlocked when more than one process/session can be
        resolving/syncing secrets against the same vault at once -- which
        is the normal case here, not an edge case. Same shared
        filelock.flock_path primitive Registry._locked()/AuditChain._locked()
        use."""
        with flock_path(self.lock_path):
            yield

    # --- master key --------------------------------------------------------
    def _load_or_create_key(self) -> bytes:
        """The master key, created on first use.

        Creation runs under the vault lock (the one backup restore already
        holds for master.key) and re-checks for a key once it holds it. Before
        PANT-1612, processes starting together on a fresh home each wrote their
        own key, and values encrypted under a key that was then overwritten
        could never be decrypted again. atomic_write means an unlocked reader
        sees either no key or the whole key, never a partial file."""
        if self.key_path.exists():
            return self.key_path.read_bytes().strip()
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        with self._locked():
            if self.key_path.exists():
                return self.key_path.read_bytes().strip()
            key = Fernet.generate_key()
            atomic_write(self.key_path, key, mode=0o600)
            return key

    # --- vault persistence ---------------------------------------------------
    def _load(self) -> Dict[str, str]:
        if not self.vault_path.exists():
            return {}
        try:
            return json.loads(self.vault_path.read_text() or "{}")
        except (OSError, json.JSONDecodeError):
            return {}

    def _flush(self, data: Dict[str, str]) -> None:
        atomic_write(self.vault_path, json.dumps(data))

    # --- SecretBackend + drop/remove ---------------------------------------
    def store(self, sm_name: str, value: str) -> None:
        """Encrypt and persist `value` under `sm_name`. The harness-side DROP path."""
        with self._locked():
            data = self._load()
            data[sm_name] = self._fernet.encrypt(value.encode()).decode()
            self._flush(data)

    def access(self, sm_name: str, project: str = "") -> str:
        data = self._load()
        token = data.get(sm_name)
        if token is None:
            raise BackendError(f"unknown secret: {sm_name}")
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken as exc:
            raise BackendError(
                f"local vault: cannot decrypt {sm_name} (wrong master key or corrupt data)"
            ) from exc

    def has(self, sm_name: str) -> bool:
        """Key presence only -- nothing is decrypted."""
        return sm_name in self._load()

    def remove(self, sm_name: str) -> bool:
        with self._locked():
            data = self._load()
            existed = data.pop(sm_name, None) is not None
            if existed:
                self._flush(data)
        return existed

    # --- browser/login session storage -------------------------------------
    @staticmethod
    def session_key(site: str, account: str) -> str:
        """Return the stable Arca namespace for a site/account session."""
        site = _namespace_part(site, "site")
        account = _namespace_part(account, "account")
        return f"session:{quote(site, safe='')}:{quote(account, safe='')}"

    def store_session(
        self,
        site: str,
        account: str,
        session: Any,
        *,
        ttl_seconds: int,
        rotation_interval_seconds: Optional[int] = None,
        rotation_generation: int = 1,
        org: str = "",
        project: str = "",
        env: str = "",
        repo: str = "",
    ) -> Dict[str, Any]:
        """Encrypt and persist a browser/login session with TTL metadata.

        ``session`` may be a Playwright-style storageState dict or another
        JSON-serializable session object. The returned inspection view contains
        only namespace and lifecycle metadata, never cookies or token payloads.

        ``org``/``project``/``env``/``repo`` (portunus-session-access-gate) are
        optional scope metadata -- non-secret, matched against configured
        policies by Broker.check_session_access() before `session load` may
        proceed. Additive: an older record with no "scope" key is treated as
        all-empty scope (never a crash, never a schema version bump).
        """
        ttl_seconds = _positive_int(ttl_seconds, "ttl_seconds")
        rotation_generation = _positive_int(rotation_generation, "rotation_generation")
        if rotation_interval_seconds is not None:
            rotation_interval_seconds = _positive_int(
                rotation_interval_seconds, "rotation_interval_seconds"
            )

        site = _namespace_part(site, "site")
        account = _namespace_part(account, "account")
        created_at = _utc_now()
        expires_at = created_at + timedelta(seconds=ttl_seconds)
        rotate_after = (
            created_at + timedelta(seconds=rotation_interval_seconds)
            if rotation_interval_seconds is not None
            else None
        )
        record = {
            "schema": SESSION_SCHEMA,
            "namespace": {"site": site, "account": account},
            "ttl": {"seconds": ttl_seconds, "expires_at": _format_time(expires_at)},
            "rotation": {
                "generation": rotation_generation,
                "last_rotated_at": _format_time(created_at),
                "interval_seconds": rotation_interval_seconds,
                "rotate_after": _format_time(rotate_after) if rotate_after else None,
            },
            "scope": {"org": org, "project": project, "env": env, "repo": repo},
            "session": session,
        }
        try:
            payload = json.dumps(record, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError):
            raise ValueError("session must be JSON-serializable") from None
        self.store(self.session_key(site, account), payload)
        return self.inspect_session(site, account)

    def load_session(
        self, site: str, account: str, *, allow_expired: bool = False,
    ) -> Dict[str, Any]:
        """Decrypt and return a complete stored session record.

        Fails closed on an expired session by default (SessionExpired) --
        pass allow_expired=True for metadata-only callers (inspect_session)
        that need to report expiry status rather than refuse outright.
        """
        key = self.session_key(site, account)
        try:
            record = json.loads(self.access(key))
        except json.JSONDecodeError as exc:
            raise BackendError(f"local vault: invalid session record for {key}") from exc
        if not isinstance(record, dict) or record.get("schema") != SESSION_SCHEMA:
            raise BackendError(f"local vault: invalid session record for {key}")
        if not allow_expired and _is_expired(record):
            expires_at = record.get("ttl", {}).get("expires_at", "unknown")
            raise SessionExpired(f"session for {key} expired at {expires_at}")
        return record

    def inspect_session(self, site: str, account: str) -> Dict[str, Any]:
        """Return non-secret namespace, TTL, rotation, and expired-status
        metadata. Never raises on an expired session -- reporting expiry is
        the whole point of this view."""
        record = self.load_session(site, account, allow_expired=True)
        return _session_view(record)

    def list_sessions(self) -> List[Dict[str, Any]]:
        """Enumerate every stored session's metadata view (same shape as
        inspect_session -- never a session payload), including expired
        ones. A corrupt/undecryptable entry is skipped, not fatal, mirroring
        _load()'s existing graceful-degradation posture."""
        results = []
        for sm_name in self._load():
            if not sm_name.startswith("session:"):
                continue
            try:
                record = json.loads(self.access(sm_name))
            except (BackendError, json.JSONDecodeError):
                continue
            if not isinstance(record, dict) or record.get("schema") != SESSION_SCHEMA:
                continue
            results.append(_session_view(record))
        return results

    def remove_session(self, site: str, account: str) -> bool:
        """Remove a stored browser/login session."""
        return self.remove(self.session_key(site, account))

    # --- OAuth credential storage (portunus-oauth-token-broker) -----------
    # A distinct `oauth:` namespace from `session:` above -- a human
    # scanning `portunus session list` shouldn't have to guess whether an
    # entry is a Playwright storageState or an OAuth credential bundle.
    # Deliberately TTL-free, unlike sessions: a stored refresh token's real
    # expiry authority is the provider itself (a failed refresh grant IS
    # the expiry signal), not a client-side guess -- inventing one here
    # would be exactly the kind of lie an arbitrary state=enabled would
    # have been in portunus-vault-transfer's own local-only-reference
    # handling.
    @staticmethod
    def oauth_key(provider: str, account: str) -> str:
        """Return the stable Arca namespace for a provider/account OAuth
        credential."""
        provider = _namespace_part(provider, "provider")
        account = _namespace_part(account, "account")
        return f"oauth:{quote(provider, safe='')}:{quote(account, safe='')}"

    def store_oauth_credential(
        self, provider: str, account: str, credential: Any,
    ) -> Dict[str, Any]:
        """Encrypt and persist an OAuth credential bundle (typically
        client_id/client_secret/refresh_token/token_endpoint -- any
        JSON-serializable object, same latitude store_session() already
        gives sessions)."""
        provider = _namespace_part(provider, "provider")
        account = _namespace_part(account, "account")
        record = {
            "schema": OAUTH_CREDENTIAL_SCHEMA,
            "namespace": {"provider": provider, "account": account},
            "credential": credential,
        }
        try:
            payload = json.dumps(record, sort_keys=True, separators=(",", ":"))
        except (TypeError, ValueError):
            raise ValueError("credential must be JSON-serializable") from None
        self.store(self.oauth_key(provider, account), payload)
        return self.inspect_oauth_credential(provider, account)

    def load_oauth_credential(self, provider: str, account: str) -> Dict[str, Any]:
        """Decrypt and return a complete stored OAuth credential record --
        exactly as sensitive as a secret value (mirrors load_session's own
        discipline)."""
        key = self.oauth_key(provider, account)
        try:
            record = json.loads(self.access(key))
        except json.JSONDecodeError as exc:
            raise BackendError(f"local vault: invalid oauth credential record for {key}") from exc
        if not isinstance(record, dict) or record.get("schema") != OAUTH_CREDENTIAL_SCHEMA:
            raise BackendError(f"local vault: invalid oauth credential record for {key}")
        return record

    def inspect_oauth_credential(self, provider: str, account: str) -> Dict[str, Any]:
        """Non-secret namespace-only metadata -- never the credential
        fields."""
        record = self.load_oauth_credential(provider, account)
        return _oauth_credential_view(record)

    def list_oauth_credentials(self) -> List[Dict[str, Any]]:
        """Enumerate every stored OAuth credential's metadata view --
        never a credential field. A corrupt/undecryptable entry is
        skipped, not fatal, mirroring list_sessions' own graceful-
        degradation posture."""
        results = []
        for sm_name in self._load():
            if not sm_name.startswith("oauth:"):
                continue
            try:
                record = json.loads(self.access(sm_name))
            except (BackendError, json.JSONDecodeError):
                continue
            if not isinstance(record, dict) or record.get("schema") != OAUTH_CREDENTIAL_SCHEMA:
                continue
            results.append(_oauth_credential_view(record))
        return results

    def remove_oauth_credential(self, provider: str, account: str) -> bool:
        """Remove a stored OAuth credential."""
        return self.remove(self.oauth_key(provider, account))


def _is_expired(record: Dict[str, Any]) -> bool:
    expires_at = record.get("ttl", {}).get("expires_at")
    if not expires_at:
        return False
    return _parse_time(expires_at) <= _utc_now()


def _session_view(record: Dict[str, Any]) -> Dict[str, Any]:
    """Non-secret namespace/TTL/rotation/expired metadata view -- never the
    session payload. Shared by inspect_session() and list_sessions() so
    there is one shape, not two."""
    return {
        "schema": record["schema"],
        "namespace": dict(record["namespace"]),
        "ttl": dict(record["ttl"]),
        "rotation": dict(record["rotation"]),
        "scope": dict(record.get("scope") or {"org": "", "project": "", "env": "", "repo": ""}),
        "expired": _is_expired(record),
    }


def _oauth_credential_view(record: Dict[str, Any]) -> Dict[str, Any]:
    """Non-secret namespace-only metadata view -- never the credential
    payload. Shared by inspect_oauth_credential() and
    list_oauth_credentials() so there is one shape, not two."""
    return {
        "schema": record["schema"],
        "namespace": dict(record["namespace"]),
    }


def _namespace_part(value: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def _positive_int(value: int, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{field} must be a positive integer")
    return value


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _format_time(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _parse_time(value: str) -> datetime:
    """Inverse of _format_time(). datetime.fromisoformat() doesn't accept a
    bare "Z" suffix before Python 3.11 (this project supports >=3.10), so
    normalize it to "+00:00" first."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))
