"""Keyless WIF/OIDC auth: short-lived token exchange and token-free audit.

Scope note: this module tests auth.py in isolation (story 02). GcloudBackend's
integration with a credential_provider (mint-token-to-tempfile) is story 03's
scope -- see tests/test_backend_gcp_wif.py.
"""
import pytest

from portunus import (
    AWSWebIdentityAuth,
    AuditChain,
    AuthError,
    EnvOIDCTokenSource,
    GCPWorkloadIdentityAuth,
    OAuthRefreshTokenAuth,
    OIDCToken,
    assert_no_long_lived_cloud_keys,
)


class StaticOIDC:
    def __init__(self, token="OIDC.JWT.TEST"):
        self.token = OIDCToken(
            token=token,
            issuer="https://issuer.example",
            subject="agent:demo-dev",
            audience="portunus",
            expires_at=0,
        )

    def get(self):
        return self.token


def test_env_oidc_source_redacts_token_from_repr(home, monkeypatch):
    monkeypatch.setenv("PORTUNUS_OIDC_TOKEN", "OIDC.SECRET.VALUE")
    monkeypatch.setenv("PORTUNUS_OIDC_ISSUER", "https://issuer.example")
    monkeypatch.setenv("PORTUNUS_OIDC_SUBJECT", "agent:demo-dev")
    monkeypatch.setenv("PORTUNUS_OIDC_AUDIENCE", "portunus")
    token = EnvOIDCTokenSource().get()
    assert token.token == "OIDC.SECRET.VALUE"
    assert "OIDC.SECRET.VALUE" not in repr(token)


def test_gcp_wif_exchange_is_scoped_and_audited_without_token(home):
    seen = {}

    def transport(url, data, headers, timeout):
        seen["url"] = url
        seen["data"] = dict(data)
        return {"access_token": "GCP.ACCESS.TOKEN", "expires_in": 900}

    auth = GCPWorkloadIdentityAuth(
        audience="//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/p",
        token_source=StaticOIDC(),
        audit=AuditChain(),
        transport=transport,
    )
    minted = auth.mint()
    assert minted.access_token == "GCP.ACCESS.TOKEN"
    assert seen["data"]["subject_token"] == "OIDC.JWT.TEST"
    assert seen["data"]["requested_token_type"].endswith("access_token")
    audit_text = (home / "audit.log").read_text()
    assert "OIDC.JWT.TEST" not in audit_text
    assert "GCP.ACCESS.TOKEN" not in audit_text
    assert "ok:gcp-wif" in audit_text


def test_gcp_wif_impersonates_service_account_after_sts(home):
    calls = []

    def transport(url, data, headers, timeout):
        calls.append((url, dict(data), dict(headers)))
        if url == GCPWorkloadIdentityAuth.token_url:
            return {"access_token": "FEDERATED.TOKEN", "expires_in": 3600}
        return {"accessToken": "SA.ACCESS.TOKEN", "expireTime": "2030-01-01T00:00:00.123456789Z"}

    auth = GCPWorkloadIdentityAuth(
        audience="//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/p",
        token_source=StaticOIDC(),
        audit=AuditChain(),
        transport=transport,
        service_account="portunus@example-project.iam.gserviceaccount.com",
        lifetime_seconds=900,
    )
    minted = auth.mint()

    assert minted.access_token == "SA.ACCESS.TOKEN"
    assert minted.service_account == "portunus@example-project.iam.gserviceaccount.com"
    assert minted.expires_at == 1893456000
    assert len(calls) == 2
    url, body, headers = calls[1]
    assert url == (
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
        "portunus@example-project.iam.gserviceaccount.com:generateAccessToken"
    )
    assert headers["Authorization"] == "Bearer FEDERATED.TOKEN"
    assert headers["Content-Type"] == "application/json"
    assert body == {"scope": ["https://www.googleapis.com/auth/cloud-platform"], "lifetime": "900s"}
    assert "SA.ACCESS.TOKEN" not in repr(minted)

    audit_text = (home / "audit.log").read_text()
    for secret in ("OIDC.JWT.TEST", "FEDERATED.TOKEN", "SA.ACCESS.TOKEN"):
        assert secret not in audit_text
    assert "ok:gcp-wif-impersonate:portunus@example-project.iam.gserviceaccount.com" in audit_text


def test_gcp_wif_without_service_account_makes_one_call(home):
    calls = []

    def transport(url, data, headers, timeout):
        calls.append(url)
        return {"access_token": "FEDERATED.TOKEN", "expires_in": 60}

    minted = GCPWorkloadIdentityAuth(
        audience="aud", token_source=StaticOIDC(), audit=AuditChain(), transport=transport,
    ).mint()
    assert calls == [GCPWorkloadIdentityAuth.token_url]
    assert minted.access_token == "FEDERATED.TOKEN"
    assert minted.service_account == ""


def test_gcp_wif_impersonation_failure_names_sa_never_tokens(home):
    def transport(url, data, headers, timeout):
        if url == GCPWorkloadIdentityAuth.token_url:
            return {"access_token": "FEDERATED.TOKEN", "expires_in": 60}
        raise AuthError("GCP token exchange failed")

    auth = GCPWorkloadIdentityAuth(
        audience="aud", token_source=StaticOIDC(), audit=AuditChain(), transport=transport,
        service_account="portunus@example-project.iam.gserviceaccount.com",
    )
    with pytest.raises(AuthError) as excinfo:
        auth.mint()
    msg = str(excinfo.value)
    assert "portunus@example-project.iam.gserviceaccount.com" in msg
    assert "FEDERATED.TOKEN" not in msg and "OIDC.JWT.TEST" not in msg


def test_gcp_wif_impersonation_empty_response_fails_closed(home):
    def transport(url, data, headers, timeout):
        if url == GCPWorkloadIdentityAuth.token_url:
            return {"access_token": "FEDERATED.TOKEN", "expires_in": 60}
        return {}

    auth = GCPWorkloadIdentityAuth(
        audience="aud", token_source=StaticOIDC(), audit=AuditChain(), transport=transport,
        service_account="sa@p.iam.gserviceaccount.com",
    )
    with pytest.raises(AuthError):
        auth.mint()


@pytest.mark.parametrize("value,expected", [
    ("2030-01-01T00:00:00Z", 1893456000),
    ("2030-01-01T00:00:00.5Z", 1893456000),
    ("2030-01-01T00:00:00.123456789Z", 1893456000),
    ("2030-01-01T01:00:00+01:00", 1893456000),
    ("", 0),
    ("not-a-time", 0),
])
def test_parse_rfc3339_epoch(value, expected):
    from portunus.auth import _parse_rfc3339_epoch
    assert _parse_rfc3339_epoch(value) == expected


def test_aws_web_identity_exchange_is_audited_without_token(home):
    def transport(url, data, timeout):
        assert data["WebIdentityToken"] == "OIDC.JWT.TEST"
        return """<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
          <AssumeRoleWithWebIdentityResult><Credentials>
            <AccessKeyId>ASIA_TEST</AccessKeyId>
            <SecretAccessKey>AWS_SECRET</SecretAccessKey>
            <SessionToken>AWS_SESSION</SessionToken>
          </Credentials></AssumeRoleWithWebIdentityResult>
        </AssumeRoleWithWebIdentityResponse>"""

    auth = AWSWebIdentityAuth(
        role_arn="arn:aws:iam::123456789012:role/portunus-agent",
        token_source=StaticOIDC(),
        audit=AuditChain(),
        transport=transport,
    )
    creds = auth.mint()
    assert creds.access_key_id == "ASIA_TEST"
    audit_text = (home / "audit.log").read_text()
    assert "OIDC.JWT.TEST" not in audit_text
    assert "AWS_SECRET" not in audit_text
    assert "AWS_SESSION" not in audit_text
    assert "ok:aws-web-identity" in audit_text


# --- portunus-oauth-token-broker Story 01: OAuthRefreshTokenAuth ------------
# Generic across providers -- Google, GitHub, Microsoft, etc. all implement
# the same RFC 6749 §6 refresh_token grant at their own token_endpoint, so
# one class covers all of them (mirrors GCPWorkloadIdentityAuth.mint()'s
# exact shape above).

def _oauth_auth(transport, **kwargs):
    defaults = dict(
        token_endpoint="https://oauth2.example.com/token",
        client_id="client-123",
        client_secret="CLIENT-SECRET-do-not-leak",
        refresh_token="REFRESH-TOKEN-do-not-leak",
        identity="user@example.com",
        audit=AuditChain(),
        transport=transport,
    )
    defaults.update(kwargs)
    return OAuthRefreshTokenAuth(**defaults)


def test_oauth_refresh_mint_returns_access_token_and_computed_expiry():
    def transport(url, data, headers, timeout):
        return {"access_token": "ACCESS.TOKEN.VALUE", "expires_in": 3600, "scope": "read write"}

    auth = _oauth_auth(transport)
    minted = auth.mint()
    assert minted.access_token == "ACCESS.TOKEN.VALUE"
    assert minted.expires_at > 0
    assert minted.scope == "read write"
    assert minted.identity == "user@example.com"


def test_oauth_refresh_missing_access_token_raises_auth_error():
    def transport(url, data, headers, timeout):
        return {"error": "invalid_grant"}

    auth = _oauth_auth(transport)
    with pytest.raises(AuthError):
        auth.mint()


def test_oauth_refresh_mint_is_audited_without_any_credential_material(home):
    def transport(url, data, headers, timeout):
        return {"access_token": "ACCESS.TOKEN.VALUE", "expires_in": 3600}

    auth = _oauth_auth(transport)
    auth.mint()
    audit_text = (home / "audit.log").read_text()
    assert "CLIENT-SECRET-do-not-leak" not in audit_text
    assert "REFRESH-TOKEN-do-not-leak" not in audit_text
    assert "ACCESS.TOKEN.VALUE" not in audit_text
    assert "ok:oauth-refresh" in audit_text
    assert "user@example.com" in audit_text


def test_oauth_refresh_post_body_has_exactly_the_expected_fields():
    seen = {}

    def transport(url, data, headers, timeout):
        seen["url"] = url
        seen["data"] = dict(data)
        return {"access_token": "X", "expires_in": 60}

    auth = _oauth_auth(transport)
    auth.mint()
    assert seen["url"] == "https://oauth2.example.com/token"
    assert seen["data"] == {
        "grant_type": "refresh_token",
        "refresh_token": "REFRESH-TOKEN-do-not-leak",
        "client_id": "client-123",
        "client_secret": "CLIENT-SECRET-do-not-leak",
    }


def test_oauth_refresh_no_expires_in_means_unknown_expiry_not_a_crash():
    def transport(url, data, headers, timeout):
        return {"access_token": "X"}

    auth = _oauth_auth(transport)
    minted = auth.mint()
    assert minted.access_token == "X"
    assert minted.expires_at == 0


def test_oauth_refresh_captures_a_rotated_refresh_token_when_present():
    def transport(url, data, headers, timeout):
        return {"access_token": "X", "expires_in": 60, "refresh_token": "NEW-REFRESH-TOKEN"}

    auth = _oauth_auth(transport)
    minted = auth.mint()
    assert minted.rotated_refresh_token == "NEW-REFRESH-TOKEN"


def test_oauth_refresh_no_rotation_leaves_rotated_refresh_token_none():
    def transport(url, data, headers, timeout):
        return {"access_token": "X", "expires_in": 60}

    auth = _oauth_auth(transport)
    minted = auth.mint()
    assert minted.rotated_refresh_token is None


def test_oauth_refresh_omits_client_secret_entirely_for_a_public_client():
    # Confirmed live 2026-09-14 against codex-rs's own source: Codex CLI's
    # refresh grant (auth.openai.com/oauth/token) sends no client_secret
    # field at all -- it's a public/PKCE client, not a confidential one.
    # None here must mean "omit the key", not "send an empty string" --
    # some token endpoints reject the latter on a client that was never
    # registered as confidential.
    seen = {}

    def transport(url, data, headers, timeout):
        seen["data"] = dict(data)
        seen["headers"] = dict(headers)
        return {"access_token": "X", "expires_in": 60}

    auth = _oauth_auth(transport, client_secret=None)
    auth.mint()
    assert "client_secret" not in seen["data"]
    assert seen["data"] == {
        "grant_type": "refresh_token",
        "refresh_token": "REFRESH-TOKEN-do-not-leak",
        "client_id": "client-123",
    }


def test_oauth_refresh_request_format_json_sets_json_content_type():
    seen = {}

    def transport(url, data, headers, timeout):
        seen["headers"] = dict(headers)
        return {"access_token": "X", "expires_in": 60}

    auth = _oauth_auth(transport, request_format="json")
    auth.mint()
    assert seen["headers"]["Content-Type"] == "application/json"


def test_oauth_refresh_request_format_defaults_to_form_encoded():
    seen = {}

    def transport(url, data, headers, timeout):
        seen["headers"] = dict(headers)
        return {"access_token": "X", "expires_in": 60}

    auth = _oauth_auth(transport)
    auth.mint()
    assert seen["headers"]["Content-Type"] == "application/x-www-form-urlencoded"


def test_oauth_refresh_asks_for_a_json_response():
    # GitHub's token endpoint returns form-urlencoded unless Accept says JSON
    # -- without this, a GitHub App user-token (ghr_) refresh can't be parsed.
    seen = {}

    def transport(url, data, headers, timeout):
        seen["headers"] = dict(headers)
        return {"access_token": "X", "expires_in": 60}

    _oauth_auth(transport).mint()
    assert seen["headers"]["Accept"] == "application/json"


def test_default_gcp_transport_sends_a_real_json_body_when_asked():
    # _default_gcp_transport is the shared wire-serialization point for
    # every Auth class in this module -- confirm it actually respects the
    # Content-Type it's given instead of always form-encoding regardless
    # of it (the bug this fixes: the header said JSON but the body was
    # form-urlencoded either way).
    import json as _json
    from unittest.mock import patch, MagicMock

    from portunus.auth import _default_gcp_transport

    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"access_token": "X"}'

    def fake_urlopen(req, timeout):
        captured["body"] = req.data
        return FakeResponse()

    with patch("portunus.auth.urllib.request.urlopen", side_effect=fake_urlopen):
        _default_gcp_transport(
            "https://example.com/token",
            {"client_id": "abc", "grant_type": "refresh_token"},
            {"Content-Type": "application/json"},
            30.0,
        )
    assert _json.loads(captured["body"]) == {"client_id": "abc", "grant_type": "refresh_token"}


def test_long_lived_cloud_key_conformance_rejects_static_inputs(tmp_path):
    with pytest.raises(AuthError):
        assert_no_long_lived_cloud_keys(env={"AWS_ACCESS_KEY_ID": "AKIA..."})
    key_file = tmp_path / "sa.json"
    key_file.write_text('{"type": "service_account", "private_key": "SECRET"}')
    with pytest.raises(AuthError):
        assert_no_long_lived_cloud_keys(env={}, paths={"sa": key_file})
