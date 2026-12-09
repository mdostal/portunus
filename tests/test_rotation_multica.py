"""MulticaRotationAdapter tests (PANT-1428, follow-up to PANT-1128).

Every HTTP call goes through an injected fake transport -- the real Multica
API is never contacted. Tokens below are obviously fake. Response shapes
mirror multica-ai/multica's personal_access_token.go, re-checked 2026-12-09.
"""
import json
import time

import pytest

from portunus.audit import AuditChain
from portunus.registry import Registry
from portunus.rotation import (
    RotationAdapterError,
    RotationResult,
    MulticaRotationAdapter,
    load_rotation_bindings,
    rotation_adapter_for,
)

REF = "dostal-tech-multica-pat-token"
OLD_TOKEN = "mul_FAKE_OLD_TOKEN"
NEW_TOKEN = "mul_FAKE_NEW_TOKEN"
OLD_ID = "old-pat-id-1111"
NEW_ID = "new-pat-id-2222"
# The server keeps (and returns) the first 12 chars of the raw token.
PREFIX = OLD_TOKEN[:12]
EXPIRES_AT = "2027-03-09T00:00:00Z"


class _FakeResolver:
    """Stands in for Resolver: hands OLD_TOKEN to the boundary for the
    rotated ref -- unless `values` overrides it (tests model a backend whose
    stored value changed mid-rotation that way)."""

    def __init__(self, registry=None, values=None):
        self.registry = registry
        self.templates = []
        self.values = values or {}

    def resolve_call(self, template, boundary):
        self.templates.append(template)
        return boundary(self.values.get(template, OLD_TOKEN))


def _make_transport(*, create_status=201, verify_status=200, delete_status=204,
                    list_status=200, renew_status=200, renew_renewed=True):
    calls = []

    def transport(method, url, headers, body, timeout):
        calls.append({"method": method, "url": url, "headers": dict(headers), "body": body})
        token = headers["Authorization"].removeprefix("Bearer ")
        if method == "POST" and url.endswith("/api/tokens"):
            if create_status != 201:
                return create_status, {"error": "not authorized"}
            return 201, {"id": NEW_ID, "name": body["name"], "token_prefix": NEW_TOKEN[:12],
                         "expires_at": EXPIRES_AT, "token": NEW_TOKEN}
        if method == "POST" and url.endswith("/api/tokens/current/renew"):
            if renew_status != 200:
                return renew_status, {"error": "failed to renew token"}
            return 200, {"expires_at": EXPIRES_AT, "renewed": renew_renewed}
        if method == "GET" and url.endswith("/api/me"):
            return verify_status, {}
        if method == "GET" and url.endswith("/api/tokens"):
            if list_status != 200:
                return list_status, {"error": "failed to list tokens"}
            return 200, [{"id": OLD_ID, "token_prefix": PREFIX, "expires_at": EXPIRES_AT},
                         {"id": "other-id", "token_prefix": "mul_XXXXXXXX", "expires_at": None}]
        if method == "DELETE":
            if delete_status not in (200, 204, 404):
                return delete_status, {"error": "failed to revoke"}
            return delete_status, {}
        raise AssertionError(f"unexpected call {method} {url}")

    return transport, calls


class _FakeRef:
    def __init__(self, name=REF, tags=None):
        self.name = name
        self.sm_name = name
        self.project = ""
        self.tags = {"multica_token_id": OLD_ID} if tags is None else tags


@pytest.fixture
def local(home):
    from portunus.localvault import LocalEncryptedBackend
    backend = LocalEncryptedBackend()
    backend.store(REF, OLD_TOKEN)
    return backend


def _adapter(local, transport, **kw):
    return MulticaRotationAdapter(transport=transport, local_backend=local, **kw)


def _methods(calls):
    return [(c["method"], c["url"].replace("https://api.multica.ai", "")) for c in calls]


# --- registry / capability --------------------------------------------------

def test_capability_is_auto():
    assert MulticaRotationAdapter().capability() == "auto"


def test_registered_under_multica():
    assert isinstance(rotation_adapter_for("multica"), MulticaRotationAdapter)


# --- happy path, non-destructive default --------------------------------------

def test_default_creates_verifies_stores_and_does_not_delete(local):
    transport, calls = _make_transport()
    result = _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver())

    assert local.access(REF) == NEW_TOKEN
    assert _methods(calls) == [("POST", "/api/tokens"), ("GET", "/api/me")]
    assert isinstance(result, RotationResult)
    assert (result.provider, result.key_id, result.phase, result.retired_old) == (
        "multica", NEW_ID, "stored", False)


def test_create_uses_stored_token_and_verify_uses_new_token(local):
    transport, calls = _make_transport()
    _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver())
    assert calls[0]["headers"]["Authorization"] == f"Bearer {OLD_TOKEN}"
    assert calls[1]["headers"]["Authorization"] == f"Bearer {NEW_TOKEN}"


def test_create_body_defaults_to_90_days(local):
    transport, calls = _make_transport()
    ref = _FakeRef(name="x" * 150)
    _adapter(local, transport).rotate(ref, resolver=_FakeResolver())
    body = calls[0]["body"]
    assert len(body["name"]) <= 100
    assert body["name"].startswith("portunus-")
    assert body["expires_in_days"] == 90


def test_expires_in_days_tag_overrides(local):
    transport, calls = _make_transport()
    _adapter(local, transport).rotate(
        _FakeRef(tags={"multica_token_id": OLD_ID, "multica_expires_in_days": "30"}),
        resolver=_FakeResolver())
    assert calls[0]["body"]["expires_in_days"] == 30


@pytest.mark.parametrize("days", ["0", "-3", "soon"])
def test_bad_expires_in_days_raises_before_any_call(local, days):
    transport, calls = _make_transport()
    with pytest.raises(RotationAdapterError, match="multica_expires_in_days"):
        _adapter(local, transport).rotate(
            _FakeRef(tags={"multica_expires_in_days": days}), resolver=_FakeResolver())
    assert calls == []


def test_no_resolver_raises(local):
    transport, calls = _make_transport()
    with pytest.raises(RotationAdapterError, match="resolver"):
        _adapter(local, transport).rotate(_FakeRef())
    assert calls == []


def test_self_hosted_url_from_tag(local):
    transport, calls = _make_transport()
    _adapter(local, transport).rotate(
        _FakeRef(tags={"multica_token_id": OLD_ID, "multica_url": "http://multica-backend-1:8080/"}),
        resolver=_FakeResolver())
    assert calls[0]["url"].startswith("http://multica-backend-1:8080/api/tokens")


@pytest.mark.parametrize("url", ["ftp://multica.example", "multica.example", "https://u:p@m.example"])
def test_bad_url_tag_refuses_before_any_call(local, url):
    transport, calls = _make_transport()
    with pytest.raises(RotationAdapterError, match="multica_url"):
        _adapter(local, transport).rotate(
            _FakeRef(tags={"multica_url": url}), resolver=_FakeResolver())
    assert calls == []


def test_default_records_old_token_as_superseded(local):
    transport, _ = _make_transport()
    _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver())
    assert load_rotation_bindings()["multica"].superseded_key_ids == (OLD_ID,)


def test_new_token_id_and_expiry_written_back_to_registry_tags(home, local):
    reg = Registry()
    reg.add(REF, REF)
    reg.retag(REF, provider="multica", tags={"multica_token_id": OLD_ID})
    transport, _ = _make_transport()
    _adapter(local, transport, registry=reg).rotate(
        reg.get(REF), resolver=_FakeResolver(registry=reg))
    tags = Registry().get(REF).tags
    assert tags["multica_token_id"] == NEW_ID
    assert tags["expires_at"] == EXPIRES_AT


# --- old token id discovery ---------------------------------------------------

def test_missing_token_id_is_looked_up_by_prefix(local):
    transport, calls = _make_transport()
    r = _FakeResolver()
    result = _adapter(local, transport).rotate(_FakeRef(tags={}), resolver=r, retire_old=True)
    assert _methods(calls)[0] == ("GET", "/api/tokens")
    assert calls[0]["headers"]["Authorization"] == f"Bearer {OLD_TOKEN}"
    assert _methods(calls)[-1] == ("DELETE", f"/api/tokens/{OLD_ID}")
    assert result.retired_old is True


def test_retire_old_with_unresolvable_token_id_refuses_before_creating(local):
    transport, calls = _make_transport(list_status=500)
    with pytest.raises(RotationAdapterError, match="multica_token_id"):
        _adapter(local, transport).rotate(_FakeRef(tags={}), resolver=_FakeResolver(),
                                          retire_old=True)
    assert all(c["method"] == "GET" for c in calls)


def test_unknown_old_id_without_retire_still_rotates(local):
    transport, calls = _make_transport(list_status=500)
    _adapter(local, transport).rotate(_FakeRef(tags={}), resolver=_FakeResolver())
    assert local.access(REF) == NEW_TOKEN
    assert "multica" not in load_rotation_bindings()


# --- failures -----------------------------------------------------------------

def test_create_failure_stores_nothing(local):
    transport, calls = _make_transport(create_status=403)
    with pytest.raises(RotationAdapterError, match="HTTP 403: not authorized"):
        _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver())
    assert local.access(REF) == OLD_TOKEN
    assert _methods(calls) == [("POST", "/api/tokens")]


@pytest.mark.parametrize("verify_status", [401, 500])
def test_verify_failure_stores_nothing_and_cleans_up_new_token(local, verify_status):
    audit = AuditChain()
    transport, calls = _make_transport(verify_status=verify_status)
    with pytest.raises(RotationAdapterError, match="verification failed"):
        _adapter(local, transport, audit=audit).rotate(
            _FakeRef(), resolver=_FakeResolver(), retire_old=True)
    assert local.access(REF) == OLD_TOKEN
    # Only the never-stored NEW token is deleted; the old one is untouched.
    assert _methods(calls)[-1] == ("DELETE", f"/api/tokens/{NEW_ID}")
    assert ("DELETE", f"/api/tokens/{OLD_ID}") not in _methods(calls)
    assert any(e["result"] == "warn:verify-failed" for e in audit.entries())
    assert "multica" not in load_rotation_bindings()


def test_create_response_without_token_fails(local):
    transport, calls = _make_transport()

    def no_token(method, url, headers, body, timeout):
        status, resp = transport(method, url, headers, body, timeout)
        if method == "POST":
            resp = {k: v for k, v in resp.items() if k != "token"}
        return status, resp

    with pytest.raises(RotationAdapterError, match="create token failed"):
        _adapter(local, no_token).rotate(_FakeRef(), resolver=_FakeResolver())
    assert local.access(REF) == OLD_TOKEN


# --- retire_old ---------------------------------------------------------------

def test_retire_old_deletes_old_token_after_store(local):
    stored_at_delete = []
    transport, calls = _make_transport()

    def spying(method, url, headers, body, timeout):
        if method == "DELETE":
            stored_at_delete.append(local.access(REF))
        return transport(method, url, headers, body, timeout)

    result = _adapter(local, spying).rotate(_FakeRef(), resolver=_FakeResolver(),
                                            retire_old=True)
    assert _methods(calls)[-1] == ("DELETE", f"/api/tokens/{OLD_ID}")
    assert stored_at_delete == [NEW_TOKEN]
    assert result.retired_old is True
    assert load_rotation_bindings()["multica"].superseded_key_ids == ()


@pytest.mark.parametrize("delete_status", [204, 200, 404])
def test_retire_old_idempotent_statuses_count_as_retired(local, delete_status):
    transport, _ = _make_transport(delete_status=delete_status)
    result = _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver(),
                                               retire_old=True)
    assert result.retired_old is True


def test_retire_old_delete_failure_keeps_new_token_and_superseded_record(local):
    transport, _ = _make_transport(delete_status=500)
    with pytest.raises(RotationAdapterError, match="new token IS stored"):
        _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver(),
                                          retire_old=True)
    assert local.access(REF) == NEW_TOKEN
    assert load_rotation_bindings()["multica"].superseded_key_ids == (OLD_ID,)


# --- keep-alive mode ------------------------------------------------------------

def test_keep_alive_mode_renews_in_place_without_creating(local):
    transport, calls = _make_transport()
    result = _adapter(local, transport).rotate(
        _FakeRef(tags={"multica_rotation_mode": "keep-alive", "multica_token_id": OLD_ID}),
        resolver=_FakeResolver())

    assert local.access(REF) == OLD_TOKEN  # nothing stored
    assert _methods(calls) == [("POST", "/api/tokens/current/renew")]
    assert calls[0]["headers"]["Authorization"] == f"Bearer {OLD_TOKEN}"
    assert (result.phase, result.key_id, result.retired_old) == ("renewed", OLD_ID, False)


def test_keep_alive_noop_when_outside_renewal_window(local):
    transport, _ = _make_transport(renew_renewed=False)
    result = _adapter(local, transport).rotate(
        _FakeRef(tags={"multica_rotation_mode": "keep-alive"}), resolver=_FakeResolver())
    assert result.phase == "renew-noop"


def test_keep_alive_renew_failure_raises(local):
    transport, _ = _make_transport(renew_status=500)
    with pytest.raises(RotationAdapterError, match="renew failed"):
        _adapter(local, transport).rotate(
            _FakeRef(tags={"multica_rotation_mode": "keep-alive"}),
            resolver=_FakeResolver())


def test_keep_alive_refuses_retire_old(local):
    transport, calls = _make_transport()
    with pytest.raises(RotationAdapterError, match="retire-old"):
        _adapter(local, transport).rotate(
            _FakeRef(tags={"multica_rotation_mode": "keep-alive"}),
            resolver=_FakeResolver(), retire_old=True)
    assert calls == []


def test_keep_alive_refreshes_expiry_tag(home, local):
    reg = Registry()
    reg.add(REF, REF)
    reg.retag(REF, provider="multica",
              tags={"multica_rotation_mode": "keep-alive", "multica_token_id": OLD_ID})
    transport, _ = _make_transport()
    _adapter(local, transport, registry=reg).rotate(
        reg.get(REF), resolver=_FakeResolver(registry=reg))
    tags = Registry().get(REF).tags
    assert tags["expires_at"] == EXPIRES_AT
    assert tags["multica_token_id"] == OLD_ID


# --- secret boundary -----------------------------------------------------------

def test_no_token_in_result_audit_or_errors(home, local):
    audit = AuditChain()
    transport, _ = _make_transport()
    result = _adapter(local, transport, audit=audit).rotate(
        _FakeRef(), resolver=_FakeResolver())
    blob = json.dumps(result.__dict__) + json.dumps(list(audit.entries()))
    blob += (home / "rotation-bindings.json").read_text()
    for token in (OLD_TOKEN, NEW_TOKEN):
        assert token not in blob

    for kw in ({"delete_status": 500}, {"verify_status": 401}, {"create_status": 401}):
        transport, _ = _make_transport(**kw)
        with pytest.raises(RotationAdapterError) as exc:
            _adapter(local, transport).rotate(_FakeRef(), resolver=_FakeResolver(),
                                              retire_old=True)
        for token in (OLD_TOKEN, NEW_TOKEN):
            assert token not in str(exc.value)
