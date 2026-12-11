"""Rotate Sanity project robot tokens using a separate management credential."""

import re
from urllib.parse import quote
from uuid import uuid4

from .rotation import RotationAdapterError, RotationResult, _json_http


_API = "https://api.sanity.io/v2021-06-07"
_KEY_ID = "sanity_token_id"


class SanityRotationAdapter:
    def __init__(self, local_backend=None, audit=None, transport=_json_http):
        self._backend = local_backend
        self._audit = audit
        self._transport = transport

    def capability(self):
        return "auto"

    def _project_url(self, ref):
        project = ref.tags.get("sanity_project_id", "")
        if not re.fullmatch(r"[a-z0-9]+", project):
            raise RotationAdapterError("set sanity_project_id to the Sanity project ID")
        return f"{_API}/projects/{project}"

    def _request(self, method, url, token, body=None):
        try:
            return self._transport(method, url, {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }, body, 30, "Sanity API")
        except Exception:
            raise RotationAdapterError("Sanity API request failed") from None

    def _management(self, ref, resolver, method, url, body=None):
        admin_ref = ref.tags.get("sanity_management_ref", "")
        if not admin_ref or admin_ref == ref.name:
            raise RotationAdapterError("set sanity_management_ref to a separate management reference")
        return resolver.resolve_call(
            "{{secret:%s}}" % admin_ref,
            lambda token: self._request(method, url, token, body),
        )

    def old_key_id(self, ref):
        return ref.tags.get(_KEY_ID, "")

    def delete_key(self, ref, resolver, key_id):
        if not key_id or key_id in (".", ".."):
            raise RotationAdapterError("invalid Sanity token ID")
        status, result = self._management(
            ref, resolver, "DELETE", self._project_url(ref) + "/tokens/" + quote(key_id, safe="")
        )
        return status in (204, 404) or (status == 200 and result.get("deleted") is True)

    def restore_key_id(self, ref, resolver):
        resolver.registry.retag(ref.name, tags=dict(ref.tags))

    def mark_retired(self, key_id):
        """Sanity retirement is complete once the provider confirms deletion."""

    def rotate(self, ref, resolver=None, retire_old=False):
        if resolver is None:
            raise RotationAdapterError("Sanity rotation requires a resolver")
        url = self._project_url(ref)
        tags = dict(ref.tags)
        role = tags.get("sanity_role", "viewer")
        if role not in ("viewer", "editor"):
            raise RotationAdapterError("sanity_role must be viewer or editor")
        old_id = self.old_key_id(ref)
        if retire_old and not old_id:
            raise RotationAdapterError("--retire-old requires the current sanity_token_id")

        backend = self._backend
        if backend is None:
            from .localvault import LocalEncryptedBackend
            backend = LocalEncryptedBackend()

        label = f"portunus-{uuid4().hex}"
        status, created = self._management(
            ref, resolver, "POST", url + "/tokens", {"label": label, "roleName": role}
        )
        if status not in (200, 201):
            raise RotationAdapterError(f"Sanity token creation failed (HTTP {status})")
        key_id = created.get("id")
        if not isinstance(key_id, str) or not key_id:
            raise RotationAdapterError(f"Sanity returned no token ID for {label}; inspect the project")

        tagged = False
        try:
            key = created.get("key")
            roles = created.get("roles")
            if (not isinstance(key, str) or not key or not isinstance(roles, list)
                    or len(roles) != 1 or not isinstance(roles[0], dict)
                    or roles[0].get("name") != role):
                raise RotationAdapterError("Sanity returned an invalid key or unexpected role")
            verified, _ = self._request("GET", url + "/permissions", key)
            if verified != 200:
                raise RotationAdapterError(f"Sanity token verification failed (HTTP {verified})")
            resolver.registry.retag(ref.name, tags={**tags, _KEY_ID: key_id})
            tagged = True
            backend.store(ref.sm_name, key)
        except Exception as exc:
            problems = []
            if tagged:
                try:
                    resolver.registry.retag(ref.name, tags=tags)
                except Exception:
                    problems.append("restore registry tags")
            try:
                if not self.delete_key(ref, resolver, key_id):
                    problems.append("delete replacement token")
            except Exception:
                problems.append("delete replacement token")
            reason = str(exc) if isinstance(exc, RotationAdapterError) else type(exc).__name__
            if problems:
                reason += f". Follow up for Sanity token {key_id}: " + ", ".join(problems)
            raise RotationAdapterError(reason) from None

        retired = False
        if retire_old:
            retired = self.delete_key(ref, resolver, old_id)
            if not retired:
                raise RotationAdapterError(f"New Sanity token {key_id} stored; delete of {old_id} refused")
        if self._audit:
            self._audit.append("rotate:sanity", ref.sm_name, f"ok:new={key_id}")
        return RotationResult("sanity", ref.name, key_id, "stored", retired)
