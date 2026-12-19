"""ConvexRotationAdapter tests (PANT-1184).

Every HTTP call goes through an injected fake transport -- the real Convex
Management API and deployment endpoints are never contacted. Tokens below
are obviously fake.
"""
import json

import pytest

from portunus.audit import AuditChain
from portunus.registry import Registry
from portunus.rotation import (
    ConvexRotationAdapter,
    RotationAdapterError,
    RotationResult,
    load_rotation_bindings,
    rotation_adapter_for,
)

TEAM_TOKEN = "convex_team_FAKE_TOKEN_0xCAFE"
DEPLOYMENT = "happy-otter-123"
OLD_SECRET = "eyJ2-old-deploy-key-secret-0xDEAD"
NEW_SECRET = "eyJ2-new-deploy-key-secret-0xBEEF"
OLD_DEPLOY_KEY = f"prod:{DEPLOYMENT}|{OLD_SECRET}"
NEW_DEPLOY_KEY = f"prod:{DEPLOYMENT}|{NEW_SECRET}"
OLD_KEY_NAME = "portunus-convex-deploy-key-1000"


class _FakeResolver:
    """Stands in for Resolver: hands fake secrets to boundaries only."""

    def __init__(self, secrets=None, registry=None):
        self.secrets = dict(secrets or {
            "convex-team-token": TEAM_TOKEN,
            "social-engine-prod-convex-deploy-key": OLD_DEPLOY_KEY,
        })
        self.registry = registry
        self.templates = []

    def resolve_call(self, template, boundary):
        self.templates.append(template)
        name = template.removeprefix("{{secret:").removesuffix("}}")
        if name not in self.secrets:
            raise KeyError(name)
        return boundary(self.secrets[name])


def _make_transport(*, create_status=200, verify_status=200, delete_status=200,
                    create_body=None):
    calls = []

    def transport(method, url, headers, body, timeout):
        calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        if method == "POST" and url.endswith("/create_deploy_key"):
            if create_status != 200:
                return create_status, {"code": "Unauthorized", "message": "Invalid team token"}
            return 200, (create_body if create_body is not None else {"deployKey": NEW_DEPLOY_KEY})
        if method == "GET" and url.endswith("/api/check_admin_key"):
            return verify_status, {}
        if method == "POST" and url.endswith("/delete_deploy_key"):
            if delete_status not in (200, 204):
                return delete_status, {"code": "InternalError", "message": "delete failed"}
            return delete_status, {}
        raise AssertionError(f"unexpected call {method} {url}")

    return transport, calls


class _FakeRef:
    def __init__(self, name="social-engine-prod-convex-deploy-key", tags=None):
        self.name = name
        self.sm_name = name
        self.project = ""
        self.tags = {
            "convex_token_ref": "convex-team-token",
            "convex_deployment": DEPLOYMENT,
            "convex_deploy_key_name": OLD_KEY_NAME,
        } if tags is None else tags


@pytest.fixture
def local(home):
    from portunus.localvault import LocalEncryptedBackend
    backend = LocalEncryptedBackend()
    backend.store("social-engine-prod-convex-deploy-key", OLD_DEPLOY_KEY)
    return backend


def _adapter(local, transport, **kw):
    return ConvexRotationAdapter(transport=transport, local_backend=local, **kw)


def _no_leak(text: str):
    for secret in (TEAM_TOKEN, OLD_SECRET, NEW_SECRET, OLD_DEPLOY_KEY, NEW_DEPLOY_KEY):
        assert secret not in text


# --- registry / capability --------------------------------------------------

def test_capability_is_auto():
    assert ConvexRotationAdapter().capability() == "auto"


def test_registered_under_convex():
    assert isinstance(rotation_adapter_for("convex"), ConvexRotationAdapter)


# --- happy path, non-destructive default ------------------------------------

def test_default_creates_verifies_stores_and_does_not_delete(local):
    transport, calls = _make_transport()
    result = _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver())

    assert local.access("social-engine-prod-convex-deploy-key") == NEW_DEPLOY_KEY
    assert [(c["method"], c["url"]) for c in calls] == [
        ("POST", f"https://api.convex.dev/v1/deployments/{DEPLOYMENT}/create_deploy_key"),
        ("GET", f"https://{DEPLOYMENT}.convex.cloud/api/check_admin_key"),
    ]
    assert calls[0]["headers"]["Authorization"] == f"Bearer {TEAM_TOKEN}"
    assert calls[1]["headers"]["Authorization"] == f"Convex {NEW_DEPLOY_KEY}"
    assert isinstance(result, RotationResult)
    assert result.provider == "convex"
    assert result.ref_name == "social-engine-prod-convex-deploy-key"
    assert result.key_id.startswith("portunus-social-engine-prod-convex-deploy-key-")
    assert result.phase == "stored"
    assert result.retired_old is False

    bindings = load_rotation_bindings()
    assert OLD_KEY_NAME in bindings["convex"].superseded_key_ids
    _no_leak(json.dumps(result.__dict__))


def test_retire_old_deletes_old_key_and_clears_superseded(local):
    transport, calls = _make_transport()
    result = _adapter(local, transport).rotate(
        _FakeRef(), resolver=_FakeResolver(), retire_old=True
    )

    assert result.retired_old is True
    assert calls[2]["method"] == "POST"
    assert calls[2]["url"] == f"https://api.convex.dev/v1/deployments/{DEPLOYMENT}/delete_deploy_key"
    assert calls[2]["headers"]["Authorization"] == f"Bearer {TEAM_TOKEN}"
    assert calls[2]["body"] == {"id": OLD_KEY_NAME}

    bindings = load_rotation_bindings()
    assert OLD_KEY_NAME not in bindings["convex"].superseded_key_ids


def test_retire_old_treats_404_as_already_retired(local):
    transport, _ = _make_transport(delete_status=404)
    result = _adapter(local, transport).rotate(
        _FakeRef(), resolver=_FakeResolver(), retire_old=True
    )
    assert result.retired_old is True


def test_records_new_key_name_in_registry_tags(local, home):
    reg = Registry()
    reg.add(
        "social-engine-prod-convex-deploy-key",
        "social-engine-prod-convex-deploy-key",
        provider="convex",
        tags={
            "convex_token_ref": "convex-team-token",
            "convex_deployment": DEPLOYMENT,
            "convex_deploy_key_name": OLD_KEY_NAME,
        },
    )
    transport, _ = _make_transport()
    result = _adapter(local, transport, registry=reg).rotate(
        reg.get("social-engine-prod-convex-deploy-key"),
        resolver=_FakeResolver(registry=reg),
    )
    updated = reg.get("social-engine-prod-convex-deploy-key")
    assert updated.tags["convex_deploy_key_name"] == result.key_id
    _no_leak(json.dumps(updated.tags))


# --- deployment resolution & pre-flight validation --------------------------

def test_deployment_derived_from_convex_url_tag(local):
    transport, calls = _make_transport()
    ref = _FakeRef(tags={
        "convex_token_ref": "convex-team-token",
        "convex_url": f"https://{DEPLOYMENT}.convex.cloud",
    })
    _adapter(local, transport).rotate(ref, resolver=_FakeResolver())
    assert calls[0]["url"] == f"https://api.convex.dev/v1/deployments/{DEPLOYMENT}/create_deploy_key"


def test_deployment_derived_from_stored_deploy_key(local):
    transport, calls = _make_transport()
    ref = _FakeRef(tags={"convex_token_ref": "convex-team-token"})
    _adapter(local, transport).rotate(ref, resolver=_FakeResolver())
    assert calls[0]["url"] == f"https://api.convex.dev/v1/deployments/{DEPLOYMENT}/create_deploy_key"


def test_refuses_irrevocable_admin_key(local):
    transport, calls = _make_transport()
    ref = _FakeRef(tags={"convex_token_ref": "convex-team-token"})
    resolver = _FakeResolver(secrets={
        "convex-team-token": TEAM_TOKEN,
        "social-engine-prod-convex-deploy-key": f"{DEPLOYMENT}|01c2adminsecret",
    })
    with pytest.raises(RotationAdapterError, match="irrevocable"):
        _adapter(local, transport).rotate(ref, resolver=resolver)
    assert calls == []


def test_missing_resolver_raises(local):
    transport, calls = _make_transport()
    with pytest.raises(RotationAdapterError, match="resolver"):
        _adapter(local, transport).rotate(_FakeRef(), resolver=None)
    assert calls == []


def test_missing_token_ref_raises_before_any_call(local):
    transport, calls = _make_transport()
    ref = _FakeRef(tags={"convex_deployment": DEPLOYMENT})
    with pytest.raises(RotationAdapterError, match="convex_token_ref"):
        _adapter(local, transport).rotate(ref, resolver=_FakeResolver())
    assert calls == []


def test_retire_old_without_old_key_name_raises_before_any_call(local):
    transport, calls = _make_transport()
    ref = _FakeRef(tags={
        "convex_token_ref": "convex-team-token",
        "convex_deployment": DEPLOYMENT,
    })
    with pytest.raises(RotationAdapterError, match="convex_deploy_key_name"):
        _adapter(local, transport).rotate(ref, resolver=_FakeResolver(), retire_old=True)
    assert calls == []


def test_invalid_deployment_tag_raises_before_any_call(local):
    transport, calls = _make_transport()
    ref = _FakeRef(tags={
        "convex_token_ref": "convex-team-token",
        "convex_deployment": "../evil/path",
    })
    with pytest.raises(RotationAdapterError, match="convex_deployment"):
        _adapter(local, transport).rotate(ref, resolver=_FakeResolver())
    assert calls == []


# --- verify-before-store & failure handling ---------------------------------

def test_create_failure_leaves_old_key_intact_and_does_not_leak(local):
    transport, _ = _make_transport(create_status=401)
    with pytest.raises(RotationAdapterError) as exc_info:
        _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver())
    assert local.access("social-engine-prod-convex-deploy-key") == OLD_DEPLOY_KEY
    _no_leak(str(exc_info.value))


def test_verify_failure_aborts_cleans_up_new_key_and_audits(local, home):
    audit = AuditChain()
    transport, calls = _make_transport(verify_status=403)
    with pytest.raises(RotationAdapterError, match="verification failed") as exc_info:
        _adapter(local, transport, audit=audit).rotate(_FakeRef(), resolver=_FakeResolver())

    assert local.access("social-engine-prod-convex-deploy-key") == OLD_DEPLOY_KEY
    assert calls[2]["url"].endswith("/delete_deploy_key")
    assert calls[2]["body"]["id"].startswith("portunus-social-engine-prod-convex-deploy-key-")
    entries = audit.entries()
    assert any(e["result"] == "warn:verify-failed" for e in entries)
    _no_leak(str(exc_info.value))
    _no_leak(json.dumps(entries))


def test_retire_failure_keeps_new_key_stored_and_old_superseded(local, home):
    audit = AuditChain()
    transport, _ = _make_transport(delete_status=500)
    with pytest.raises(RotationAdapterError, match="delete_deploy_key") as exc_info:
        _adapter(local, transport, audit=audit).rotate(
            _FakeRef(), resolver=_FakeResolver(), retire_old=True
        )

    assert local.access("social-engine-prod-convex-deploy-key") == NEW_DEPLOY_KEY
    bindings = load_rotation_bindings()
    assert OLD_KEY_NAME in bindings["convex"].superseded_key_ids
    entries = audit.entries()
    assert any(e["result"].startswith("warn:retire-failed:new=") for e in entries)
    _no_leak(str(exc_info.value))
    _no_leak(json.dumps(entries))


# --- rollout hooks ----------------------------------------------------------

def test_rollout_hooks(local, home):
    reg = Registry()
    reg.add(
        "social-engine-prod-convex-deploy-key",
        "social-engine-prod-convex-deploy-key",
        provider="convex",
        tags={
            "convex_token_ref": "convex-team-token",
            "convex_deployment": DEPLOYMENT,
            "convex_deploy_key_name": OLD_KEY_NAME,
        },
    )
    ref = reg.get("social-engine-prod-convex-deploy-key")
    transport, calls = _make_transport()
    adapter = _adapter(local, transport, registry=reg)
    resolver = _FakeResolver(registry=reg)

    assert adapter.old_key_id(ref) == OLD_KEY_NAME
    assert adapter.delete_key(ref, resolver, OLD_KEY_NAME) is True
    assert calls[-1]["url"] == f"https://api.convex.dev/v1/deployments/{DEPLOYMENT}/delete_deploy_key"
    assert calls[-1]["body"] == {"id": OLD_KEY_NAME}

    adapter.restore_key_id(ref, resolver)
    assert reg.get("social-engine-prod-convex-deploy-key").tags["convex_deploy_key_name"] == OLD_KEY_NAME
