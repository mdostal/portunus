"""Credential liveness + cross-system parity -- the shared primitives every
provider adapter (Vercel, Autumn, Clerk, Convex; GH #141) builds on.

Rotation (rotation.py) answers "can Portunus mint a new one?". Liveness
answers the question that actually went unanswered for months in the
2026-09-13 incident: "does the stored copy still work at all?" -- a dead
Vercel deploy token and an invalid Autumn key sat in GCP Secret Manager
undetected because nothing ever exercised them.

Liveness:
- A `LivenessAdapter` makes one cheap, authenticated, read-only call
  against the provider's own API and classifies the HTTP status as
  live / dead / unknown. `HTTPLivenessAdapter` covers every provider whose
  check is "send the key as a bearer token, look at the status code";
  a provider only has to supply an `HTTPProbe`.
- The value is resolved through `Resolver.resolve_call()`, so it only ever
  reaches the outbound request header (the boundary) -- same
  boundary-only invariant as every other sink. The default transport
  returns the status code ONLY; the response body is never read into a
  result, a log line, or the audit log.
- Results persist to PORTUNUS_HOME/liveness-status.json (0600, locked,
  atomic-replace). A failing reference keeps its `first_failed_at` until a
  live check clears it, so a dead key is a standing, ageing finding -- the
  same escalation-clock idea as leak-status.json -- not a log line that
  scrolls away.

Parity:
- `parity_check()` compares one reference's value across several targets
  (GCP Secret Manager, the local vault, a Convex deployment, ...). Each
  target is a zero-arg fetcher. Values are compared via HMAC under a fresh
  random per-call key and dropped immediately, so the result carries only
  target names grouped by equality -- never a value, and never a
  fingerprint that could be compared across runs. A `digesting` fetcher
  digests inside a resolver boundary instead, so the value never comes back
  up the stack; `parity_fetchers()` builds them from target specs
  (`ref`, `gcp`, `convex:<deploy-key-ref>:<VAR>`, ...) for `portunus parity`.

Built-in provider probes are registered at the bottom of this module by the
provider sub-issues (GitHub, PANT-1141, is the first; Neon, PANT-1120, probes a
Postgres connection string instead of an HTTP API; the event-api sources
Eventbrite, Ticketmaster, SeatGeek and Meetup, PANT-1126, probe only the
credential kinds that can be sent on their own; PANT-1125 adds the
long-tail single-API-key SaaS providers; Vercel, PANT-1149, reads only the
`invalidToken` flag and the token's expiry from its response; Convex, PANT-1151,
probes a deploy key and reads deployment env vars for parity; PANT-1127 adds
APNs auth keys, probed with an undeliverable HTTP/2 push; Zernio, PANT-1146,
probes API keys only; Clerk, PANT-1148, probes the instance secret key
against the JWKS endpoint; PostHog, PANT-1130, picks its probe from the
key's prefix because a project token and a personal API key authenticate
different routes; Anthropic, PANT-1132, probes LLM API keys via the free Models
API and only date-checks Claude Code OAuth setup-tokens; Autumn, PANT-1150,
reads only the error `code` because every Autumn auth failure is a 401).
See docs/liveness.md.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import shlex
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .atomicio import atomic_write
from .backend import BackendError
from .broker import ApprovalRequired, NotAuthorized, NotInjectable
from .filelock import flock_path
from .paths import home
from .resolver import UnknownReference

LIVE, DEAD, UNKNOWN = "live", "dead", "unknown"

# Reference tag that overrides `ref.provider` for picking a liveness adapter
# (e.g. a key stored under provider "gcp" that is really an Autumn key).
PROVIDER_TAG = "liveness_provider"

# Reference tag naming which credential of a multi-credential provider a
# reference holds (e.g. `private-token` vs `oauth-client-secret`). Without
# it the kind is read from the reference name's suffix.
KIND_TAG = "liveness_kind"

_DEFAULT_TIMEOUT = 10.0


class LivenessError(RuntimeError):
    """A liveness probe could not reach a verdict (network failure, no
    adapter, ...). Never carries a credential value or a response body."""


# transport(method, url, headers, timeout) -> HTTP status code
Transport = Callable[[str, str, Mapping[str, str], float], int]


def _default_transport(method: str, url: str, headers: Mapping[str, str], timeout: float) -> int:
    """urllib transport that returns the status code only. The body is never
    read: a provider error body can echo the key back (Autumn's
    `invalid_secret_key` response does), so it must not reach a result.

    Sends its own User-Agent: Pexels and Pixabay answer urllib's default
    `Python-urllib/x.y` with 403 before looking at the key."""
    headers = {"User-Agent": "portunus-liveness", **headers}
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        return code
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise LivenessError(f"request failed: {type(reason).__name__}") from None


@dataclass(frozen=True)
class LivenessResult:
    """Outcome of one probe. Structurally incapable of carrying a value."""

    ref_name: str
    provider: str
    status: str                       # live | dead | unknown
    http_status: Optional[int] = None
    detail: str = ""
    checked_at: int = field(default_factory=lambda: int(time.time()))

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class HTTPProbe:
    """One cheap, read-only authenticated request and how to read its status.

    `dead_statuses` mean the provider rejected the credential itself. Any
    2xx is live. Anything else (429, 5xx, an unexpected 404) is unknown --
    never reported as dead, so a provider outage can't masquerade as a
    revoked key."""

    url: str
    method: str = "GET"
    header: str = "Authorization"
    scheme: str = "Bearer"           # "" sends the raw value in `header`
    dead_statuses: Tuple[int, ...] = (401, 403)
    query_param: str = ""            # set: send the value as this query parameter, no header

    def headers_for(self, value: str) -> Dict[str, str]:
        if self.query_param:
            return {}
        return {self.header: f"{self.scheme} {value}" if self.scheme else value}

    def url_for(self, value: str) -> str:
        """The request URL. Only called inside the resolver boundary: with
        `query_param` set it carries the value, so it must never reach a
        result's detail -- that uses `url`."""
        if not self.query_param:
            return self.url
        sep = "&" if "?" in self.url else "?"
        return f"{self.url}{sep}{urllib.parse.urlencode({self.query_param: value})}"

    def classify(self, code: int) -> str:
        if 200 <= code < 300:
            return LIVE
        if code in self.dead_statuses:
            return DEAD
        return UNKNOWN


class HTTPLivenessAdapter:
    """Generic adapter: resolve the reference at the boundary, send it as a
    header on `probe`, classify the status code."""

    def __init__(self, provider: str, probe: HTTPProbe, transport: Optional[Transport] = None,
                 timeout: float = _DEFAULT_TIMEOUT):
        self.provider = provider
        self.probe = probe
        self._transport = transport or _default_transport
        self._timeout = timeout

    def check(self, ref, resolver) -> LivenessResult:
        def boundary(value: str) -> int:
            return self._transport(
                self.probe.method, self.probe.url_for(value), self.probe.headers_for(value), self._timeout
            )

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        status = self.probe.classify(code)
        return LivenessResult(
            ref_name=ref.name,
            provider=self.provider,
            status=status,
            http_status=code,
            detail=f"{self.probe.method} {self.probe.url} -> {code}",
        )


# provider -> zero-arg factory returning a liveness adapter. Provider
# sub-issues register their probes here (or via register_liveness_adapter).
_ADAPTERS: Dict[str, Callable[[], object]] = {}


def register_liveness_adapter(provider: str, factory: Callable[[], object]) -> None:
    """Register (or replace) the liveness adapter factory for `provider`."""
    _ADAPTERS[provider] = factory


def liveness_providers() -> List[str]:
    return sorted(_ADAPTERS)


def provider_for(ref) -> str:
    return (getattr(ref, "tags", None) or {}).get(PROVIDER_TAG) or getattr(ref, "provider", "") or ""


def liveness_adapter_for(provider: str):
    factory = _ADAPTERS.get(provider)
    return factory() if factory else None


def check_reference(ref, resolver, adapter=None) -> LivenessResult:
    """Probe one reference. Never raises for an expected failure -- policy
    refusals, missing adapters and network errors become `unknown` results
    with a reason, so an unattended sweep keeps going."""
    provider = provider_for(ref)
    if adapter is None:
        adapter = liveness_adapter_for(provider)
    if adapter is None:
        return LivenessResult(ref.name, provider, UNKNOWN,
                              detail=f"no liveness adapter for provider {provider or '(none)'!r}")
    try:
        return adapter.check(ref, resolver)
    except (NotInjectable, ApprovalRequired, NotAuthorized) as exc:
        return LivenessResult(ref.name, provider, UNKNOWN, detail=f"not resolvable: {type(exc).__name__}")
    except (BackendError, UnknownReference) as exc:
        return LivenessResult(ref.name, provider, UNKNOWN, detail=f"backend: {type(exc).__name__}")
    except LivenessError as exc:
        return LivenessResult(ref.name, provider, UNKNOWN, detail=str(exc))


def checkable_references(registry) -> List:
    """References a sweep should probe: a liveness adapter exists for their
    provider, it can probe this credential kind, and they are not
    dropped/revoked."""
    refs = []
    for ref in registry:
        if ref.state in ("dropped", "revoked"):
            continue
        adapter = liveness_adapter_for(provider_for(ref))
        if adapter is None:
            continue
        # A provider's non-probeable credentials (OAuth client secrets, ...)
        # would only ever read unknown, so a sweep leaves them out; an
        # explicit `check <name>` still explains why.
        can_probe = getattr(adapter, "can_probe", None)
        if can_probe is not None and not can_probe(ref):
            continue
        refs.append(ref)
    return refs


def audit_liveness(audit, ref, result: LivenessResult) -> None:
    tag = result.status if result.http_status is None else f"{result.status}:{result.http_status}"
    audit.append("liveness", ref.sm_name, tag)


# ---------------------------------------------------------------------------
# Persisted status -- the escalation clock.
# ---------------------------------------------------------------------------


@dataclass
class LivenessStatus:
    ref_name: str
    provider: str = ""
    status: str = UNKNOWN
    http_status: Optional[int] = None
    detail: str = ""
    last_checked_at: Optional[int] = None
    last_live_at: Optional[int] = None
    first_failed_at: Optional[int] = None   # set on the first non-live result, cleared by a live one
    consecutive_failures: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


def _status_path(path: Optional[Path] = None) -> Path:
    return path or (home() / "liveness-status.json")


def _lock_path(path: Optional[Path] = None) -> Path:
    return _status_path(path).with_suffix(".lock")


def load_liveness_status(path: Optional[Path] = None) -> Dict[str, LivenessStatus]:
    status_path = _status_path(path)
    if not status_path.exists():
        return {}
    raw = json.loads(status_path.read_text() or "{}")
    return {name: LivenessStatus(ref_name=name, **{k: v for k, v in cfg.items() if k != "ref_name"})
            for name, cfg in raw.items()}


def _apply(statuses: Dict[str, LivenessStatus], result: LivenessResult) -> None:
    st = statuses.get(result.ref_name) or LivenessStatus(ref_name=result.ref_name)
    st.provider = result.provider
    st.status = result.status
    st.http_status = result.http_status
    st.detail = result.detail
    st.last_checked_at = result.checked_at
    if result.status == LIVE:
        st.last_live_at = result.checked_at
        st.first_failed_at = None
        st.consecutive_failures = 0
    else:
        if st.first_failed_at is None:
            st.first_failed_at = result.checked_at
        st.consecutive_failures += 1
    statuses[result.ref_name] = st


def record_results(results: Iterable[LivenessResult], path: Optional[Path] = None) -> Dict[str, LivenessStatus]:
    """Locked read-modify-write of liveness-status.json."""
    with flock_path(_lock_path(path)):
        statuses = load_liveness_status(path)
        for result in results:
            _apply(statuses, result)
        atomic_write(_status_path(path), json.dumps(
            {name: st.to_dict() for name, st in statuses.items()}, indent=2))
        return statuses


def failing(statuses: Mapping[str, LivenessStatus]) -> List[LivenessStatus]:
    """Every reference whose last check was not live, oldest failure first."""
    bad = [st for st in statuses.values() if st.status != LIVE]
    return sorted(bad, key=lambda st: (st.first_failed_at or 0, st.ref_name))


# ---------------------------------------------------------------------------
# Cross-system parity.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParityResult:
    """Which targets agree. `groups` lists target names partitioned by
    equal value (largest group first); `errors` maps an unreadable target to
    the exception type name. Never a value or a reusable fingerprint."""

    ref_name: str
    groups: Tuple[Tuple[str, ...], ...]
    errors: Dict[str, str] = field(default_factory=dict)

    @property
    def in_sync(self) -> bool:
        return len(self.groups) == 1 and not self.errors

    def to_dict(self) -> dict:
        return {"ref_name": self.ref_name, "in_sync": self.in_sync,
                "groups": [list(g) for g in self.groups], "errors": dict(self.errors)}


def digesting(fetch: Callable[[Callable[[str], bytes]], bytes]) -> Callable:
    """Mark `fetch` as a digesting fetcher: `parity_check` calls it with the
    per-call `digest(value) -> bytes` function and it returns the digest
    itself. That lets the value be digested inside a resolver boundary, so
    the plaintext never comes back up the stack at all."""
    fetch.parity_digest = True
    return fetch


def parity_check(ref_name: str, fetchers: Mapping[str, Callable]) -> ParityResult:
    """Fetch `ref_name` from every target and group targets by equality.

    A plain fetcher returns the target's live value; it is HMAC'd under a
    key generated for this call alone and the plaintext reference is dropped
    before the next fetch. A `digesting` fetcher is handed that HMAC and
    returns the digest instead of the value."""
    key = secrets.token_bytes(32)

    def digest(value: str) -> bytes:
        return hmac.new(key, value.encode(), hashlib.sha256).digest()

    digests: Dict[str, bytes] = {}
    errors: Dict[str, str] = {}
    for target, fetch in fetchers.items():
        try:
            if getattr(fetch, "parity_digest", False):
                got = fetch(digest)
                if not isinstance(got, bytes) or len(got) != hashlib.sha256().digest_size:
                    raise TypeError("digesting fetcher did not return a digest")
                digests[target] = got
            else:
                value = fetch()
                digests[target] = digest(value)
                del value
        except Exception as exc:  # any target failure is reported, never fatal
            errors[target] = type(exc).__name__
            continue

    groups: List[List[str]] = []
    group_digests: List[bytes] = []
    for target, digest in digests.items():
        for i, gd in enumerate(group_digests):
            if hmac.compare_digest(gd, digest):
                groups[i].append(target)
                break
        else:
            group_digests.append(digest)
            groups.append([target])
    groups.sort(key=lambda g: (-len(g), g))
    return ParityResult(ref_name, tuple(tuple(g) for g in groups), errors)


def backend_fetcher(backend, sm_name: str, project: str = "") -> Callable[[], str]:
    """Fetcher for any Portunus SecretBackend (local vault, GCP, ...)."""
    return lambda: backend.access(sm_name, project=project)


def reference_fetcher(resolver, ref_name: str) -> Callable:
    """Digesting fetcher for a reference's own value, through the resolver:
    broker policy runs first (a gated or dropped reference is an error, not
    a read) and the value is digested inside the boundary."""
    return digesting(lambda digest: resolver.resolve_call("{{secret:%s}}" % ref_name, digest))


def policy_backend_fetcher(broker, backend, ref, project: str = "", kind: str = "") -> Callable:
    """Digesting fetcher for `ref`'s copy in one specific backend (say GCP
    Secret Manager when the reference normally resolves from the local
    vault). The broker's policy check runs first, as it does for a resolve,
    so parity can't be used to read around a gate."""
    from .broker import Identity

    def fetch(digest):
        read_as = replace(ref, backend=kind, project=project or ref.project) if kind else None
        checked = broker.check_injectable(ref.name, requester=Identity.from_env(), read_as=read_as)
        value = backend.access(checked.sm_name, project=project or checked.project)
        try:
            return digest(value)
        finally:
            del value

    return digesting(fetch)


# ---------------------------------------------------------------------------
# Built-in provider probes.
# ---------------------------------------------------------------------------


class GitHubLivenessAdapter(HTTPLivenessAdapter):
    """GitHub (PANT-1141): `GET /rate_limit` with the stored token. It doesn't
    count against the REST rate limit and accepts every bearer-token type
    (classic/fine-grained PAT, OAuth App, App user, installation), so one
    probe covers them all. Only 401 ("Bad credentials") is dead -- GitHub's
    403 also means rate-limited or forbidden, so it stays unknown. A stored
    `ghs_` installation token reads dead after its 1-hour expiry, which is
    the truth about that stored copy.

    A GitHub App private key is not a bearer token (it signs a JWT), so
    sending it would read as a false "dead" -- it is reported unknown
    without any request, whether identified by the `github_token_type` tag
    or by its PEM header inside the resolver boundary."""

    PRIVATE_KEY = -1  # boundary sentinel: never a real HTTP status

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "github",
            HTTPProbe(url="https://api.github.com/rate_limit", dead_statuses=(401,)),
            transport=transport,
            timeout=timeout,
        )

    def check(self, ref, resolver) -> LivenessResult:
        not_bearer = LivenessResult(ref.name, self.provider, UNKNOWN,
                                    detail="GitHub App private key -- not a bearer token, not probed")
        if (getattr(ref, "tags", None) or {}).get("github_token_type") == "app_private_key":
            return not_bearer

        def boundary(value: str) -> int:
            value = value.strip()
            if value.startswith("-----BEGIN"):
                return self.PRIVATE_KEY
            return self._transport(
                self.probe.method, self.probe.url, self.probe.headers_for(value), self._timeout
            )

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.PRIVATE_KEY:
            return not_bearer
        return LivenessResult(
            ref_name=ref.name,
            provider=self.provider,
            status=self.probe.classify(code),
            http_status=code,
            detail=f"{self.probe.method} {self.probe.url} -> {code}",
        )


register_liveness_adapter("github", GitHubLivenessAdapter)


def credential_kind(ref, kinds: Iterable[str]) -> str:
    """Which of a provider's credential `kinds` this reference holds: the
    `liveness_kind` tag if set, else the longest kind the reference name ends
    with (`event-api-prod-eventbrite-private-token` -> `private-token`).
    Empty when neither says."""
    tagged = (getattr(ref, "tags", None) or {}).get(KIND_TAG)
    if tagged:
        return tagged
    for kind in sorted(kinds, key=len, reverse=True):
        if ref.name == kind or ref.name.endswith("-" + kind):
            return kind
    return ""


class CredentialKindLivenessAdapter(HTTPLivenessAdapter):
    """For providers that issue several credentials of which only some can be
    sent on their own (PANT-1126). Only references whose `credential_kind`
    is in `probe_kinds` are probed. The rest -- OAuth client secrets, client
    ids that only work inside an OAuth exchange, retired key types -- read
    `unknown` with the reason from `not_probed` and no request, because
    sending them on the probe would be rejected and read as a false "dead".
    An unrecognised kind is never guessed at: it is not probed either."""

    def __init__(self, provider: str, probe: Optional[HTTPProbe], probe_kinds: Tuple[str, ...],
                 not_probed: Mapping[str, str], transport: Optional[Transport] = None,
                 timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(provider, probe, transport=transport, timeout=timeout)
        self.probe_kinds = probe_kinds
        self.not_probed = dict(not_probed)

    def kind(self, ref) -> str:
        return credential_kind(ref, tuple(self.probe_kinds) + tuple(self.not_probed))

    def can_probe(self, ref) -> bool:
        return self.probe is not None and self.kind(ref) in self.probe_kinds

    def check(self, ref, resolver) -> LivenessResult:
        if not self.can_probe(ref):
            kind = self.kind(ref)
            reason = self.not_probed.get(kind) or (
                f"credential kind {kind or '(unrecognised)'!r} has no probe; set the "
                f"{KIND_TAG!r} tag to one of: {', '.join(self.probe_kinds) or '(none)'}"
            )
            return LivenessResult(ref.name, self.provider, UNKNOWN, detail=f"not probed: {reason}")
        return super().check(ref, resolver)


class EventbriteLivenessAdapter(CredentialKindLivenessAdapter):
    """Eventbrite: `GET /v3/users/me/` with the private token as a bearer
    token. 401 (`INVALID_AUTH`) is dead; a 403 can be a scope problem on a
    working token, so it stays unknown. The app's API key and OAuth client
    credentials are not bearer tokens."""

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "eventbrite",
            HTTPProbe(url="https://www.eventbriteapi.com/v3/users/me/", dead_statuses=(401,)),
            probe_kinds=("private-token",),
            not_probed={
                "api-key": "the Eventbrite API key is the app's client key, not a bearer token "
                           "(tag liveness_kind=private-token if this one is a personal token)",
                "oauth-client-id": "OAuth client id -- only usable inside an OAuth code exchange",
                "oauth-client-secret": "OAuth client secret -- only usable inside an OAuth code exchange",
            },
            transport=transport, timeout=timeout,
        )


class TicketmasterLivenessAdapter(CredentialKindLivenessAdapter):
    """Ticketmaster: the consumer key is the Discovery API `apikey` query
    parameter. `classifications.json?size=1` is a small authenticated read;
    an invalid key gets 401 (`oauth.v2.InvalidApiKey`). A 403 can mean the
    key works but lacks this API product, so it stays unknown. The consumer
    secret is never sent on Discovery requests."""

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "ticketmaster",
            HTTPProbe(url="https://app.ticketmaster.com/discovery/v2/classifications.json?size=1",
                      dead_statuses=(401,), query_param="apikey"),
            probe_kinds=("consumer-key",),
            not_probed={
                "consumer-secret": "the consumer secret is not accepted on its own by any read-only endpoint",
            },
            transport=transport, timeout=timeout,
        )


class SeatGeekLivenessAdapter(CredentialKindLivenessAdapter):
    """SeatGeek: the client id is the `client_id` query parameter on the
    public Platform API. An invalid one gets 403 `Invalid client credentials`
    (code 40302). The client secret is optional on reads and only valid next
    to its id, so a single reference can't be probed for it."""

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "seatgeek",
            HTTPProbe(url="https://api.seatgeek.com/2/taxonomies", dead_statuses=(401, 403),
                      query_param="client_id"),
            probe_kinds=("client-id",),
            not_probed={
                "client-secret": "the client secret is only checked alongside its client id -- "
                                 "no single-reference probe",
            },
            transport=transport, timeout=timeout,
        )


class MeetupLivenessAdapter(CredentialKindLivenessAdapter):
    """Meetup: nothing event-api stores can be probed on its own. Meetup
    retired API-key auth on 2019-08-15 (the key endpoints now 404), and its
    GraphQL API answers an invalid OAuth access token with HTTP 200 and an
    `access_token_invalid` error in the body, which this module never reads.
    Registered so `check` explains this instead of "no adapter"; a sweep
    skips Meetup references."""

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "meetup",
            None,
            probe_kinds=(),
            not_probed={
                "key": "Meetup retired API-key auth on 2019-08-15 -- a stored key cannot work; "
                       "see docs/rotation.md (Meetup)",
                "client-id": "OAuth client id -- only usable inside an OAuth exchange",
                "client-secret": "OAuth client secret -- only usable inside an OAuth exchange",
            },
            transport=transport, timeout=timeout,
        )


register_liveness_adapter("eventbrite", EventbriteLivenessAdapter)
register_liveness_adapter("ticketmaster", TicketmasterLivenessAdapter)
register_liveness_adapter("seatgeek", SeatGeekLivenessAdapter)
register_liveness_adapter("meetup", MeetupLivenessAdapter)


# connector(conninfo, timeout) -> None on success; raises pgwire.PgError.
PgConnector = Callable[[object, float], None]


class NeonLivenessAdapter:
    """Neon Postgres (PANT-1120): the stored value is a connection string, so
    the probe is a real connect + `SELECT 1` against it (portunus.pgwire, no
    driver dependency) rather than an HTTP call. It is the only check that
    catches the 2026-10-16 incident shape: Neon rotated a branch role's
    password server-side and the stored string sat broken until someone
    next used it.

    SQLSTATE class 28 (`28P01` password authentication failed, `28000`) is
    dead. Anything else -- network, TLS, a suspended or deleted endpoint, a
    missing database, a value that is not a connection string -- is unknown.
    Only the host and the SQLSTATE reach the result: never the user, the
    password, the query string or server message text. `http_status` stays
    None; this is not an HTTP probe.

    Works for any Postgres connection string, not only Neon's."""

    provider = "neon"

    def __init__(self, connector: Optional[PgConnector] = None, timeout: float = _DEFAULT_TIMEOUT):
        from . import pgwire
        self._connector = connector or pgwire.probe
        self._timeout = timeout

    def check(self, ref, resolver) -> LivenessResult:
        from . import pgwire

        def boundary(value: str) -> Tuple[str, str]:
            try:
                info = pgwire.parse_url(value)
            except ValueError as exc:
                return UNKNOWN, f"stored value is not usable: {exc}"
            target = f"{info.host}/{info.database}"
            try:
                self._connector(info, self._timeout)
            except pgwire.PgError as exc:
                status = DEAD if exc.auth_failed else UNKNOWN
                code = f"SQLSTATE {exc.sqlstate}" if exc.sqlstate else str(exc)
                return status, f"SELECT 1 @ {target} -> {code}"
            return LIVE, f"SELECT 1 @ {target} -> ok"

        status, detail = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        return LivenessResult(ref.name, self.provider, status, detail=detail)


register_liveness_adapter("neon", NeonLivenessAdapter)


# ---------------------------------------------------------------------------
# Long-tail single-API-key SaaS providers (PANT-1125, GH #204). Each is one
# cheap authenticated read; every endpoint returned 401 (Pixabay: 400) for a
# bogus key when this was written. None of them returns 401 for a rate
# limit, so 429/5xx stay unknown as usual.
# ---------------------------------------------------------------------------

LONG_TAIL_PROBES: Dict[str, HTTPProbe] = {
    # Lists the account's projects. `browserbase-project-id` is config, not a key.
    "browserbase": HTTPProbe(url="https://api.browserbase.com/v1/projects",
                             header="X-BB-API-Key", scheme="", dead_statuses=(401,)),
    # Remaining credits for the key's team; scrapes nothing.
    "firecrawl": HTTPProbe(url="https://api.firecrawl.dev/v2/team/credit-usage", dead_statuses=(401,)),
    # Lists checks; works with read-only keys too. healthchecks.io only: a
    # self-hosted instance needs its own probe. Ping keys/URLs are not
    # probed -- a request to them records a ping.
    "healthchecks": HTTPProbe(url="https://healthchecks.io/api/v3/checks/",
                              header="X-Api-Key", scheme="", dead_statuses=(401,)),
    # One curated photo. Counts against the 200/hour request limit.
    "pexels": HTTPProbe(url="https://api.pexels.com/v1/curated?per_page=1", scheme="",
                       dead_statuses=(401,)),
    # Key only accepted as `?key=`. An invalid key is a plain 400 (the
    # request is otherwise fixed and valid), so 400 is dead here.
    "pixabay": HTTPProbe(url="https://pixabay.com/api/?per_page=3",
                         query_param="key", dead_statuses=(400,)),
    # Account API: free, not counted toward the search quota. Key only
    # accepted as `?api_key=`.
    "serpapi": HTTPProbe(url="https://serpapi.com/account.json",
                         query_param="api_key", dead_statuses=(401,)),
    # One address. Test and live tokens share the same host.
    "shippo": HTTPProbe(url="https://api.goshippo.com/addresses?results=1",
                        scheme="ShippoToken", dead_statuses=(401,)),
    # Vercel AI Gateway API key (not the Vercel deploy token): the team's
    # credit balance.
    "vercel-ai": HTTPProbe(url="https://ai-gateway.vercel.sh/v1/credits", dead_statuses=(401,)),
}


def _register_long_tail(provider: str, probe: HTTPProbe) -> None:
    register_liveness_adapter(provider, lambda: HTTPLivenessAdapter(provider, probe))


for _provider, _probe in LONG_TAIL_PROBES.items():
    _register_long_tail(_provider, _probe)


class TremendousLivenessAdapter(HTTPLivenessAdapter):
    """Tremendous: `GET /api/v2/funding_sources`. Sandbox and production
    keys live on different hosts, and a key sent to the wrong one reads
    401, a false dead. The host is picked from the key prefix (`TEST_` ->
    testflight, `PROD_` -> api) inside the boundary, or from the
    `tremendous_env` tag (`sandbox` / `production`) for an older key
    without a prefix. With neither, the key is reported unknown without a
    request."""

    HOSTS = {"sandbox": "https://testflight.tremendous.com",
             "production": "https://api.tremendous.com"}
    PATH = "/api/v2/funding_sources"
    NO_ENV = -1  # boundary sentinel: never a real HTTP status

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__("tremendous",
                         HTTPProbe(url=self.HOSTS["production"] + self.PATH, dead_statuses=(401,)),
                         transport=transport, timeout=timeout)

    def check(self, ref, resolver) -> LivenessResult:
        tagged = (getattr(ref, "tags", None) or {}).get("tremendous_env", "")
        used = {}

        def boundary(value: str) -> int:
            value = value.strip()
            env = ("sandbox" if value.startswith("TEST_")
                   else "production" if value.startswith("PROD_") else tagged)
            if env not in self.HOSTS:
                return self.NO_ENV
            used["url"] = self.HOSTS[env] + self.PATH
            return self._transport("GET", used["url"], self.probe.headers_for(value), self._timeout)

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.NO_ENV:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="no TEST_/PROD_ prefix and no tremendous_env tag -- not probed")
        return LivenessResult(ref.name, self.provider, self.probe.classify(code), http_status=code,
                              detail=f"GET {used['url']} -> {code}")


register_liveness_adapter("tremendous", TremendousLivenessAdapter)


# ---------------------------------------------------------------------------
# Apple Push Notification service auth keys (PANT-1127, GH #202).
# ---------------------------------------------------------------------------

# apns_transport(host, path, headers, body, timeout) -> (HTTP status, APNs reason)
ApnsTransport = Callable[[str, str, Mapping[str, str], bytes, float], Tuple[int, str]]

# Every `reason` in Apple's "Handling notification responses from APNs" table
# (checked 2026-10-18), plus `BadEnvironmentKeyInToken`, the spelling seen in
# Apple developer-forum reports. Only these ever reach a result: anything
# else in the response body is dropped as "(unrecognised)".
APNS_REASONS = frozenset({
    "BadCollapseId", "BadDeviceToken", "BadExpirationDate", "BadMessageId", "BadPriority",
    "BadTopic", "DeviceTokenNotForTopic", "DuplicateHeaders", "IdleTimeout", "InvalidPushType",
    "MissingDeviceToken", "MissingTopic", "PayloadEmpty", "TopicDisallowed", "BadCertificate",
    "BadCertificateEnvironment", "ExpiredProviderToken", "Forbidden", "InvalidProviderToken",
    "MissingProviderToken", "UnrelatedKeyIdInToken", "BadEnvironmentKeyIdInToken", "BadPath",
    "BadEnvironmentKeyInToken", "MethodNotAllowed", "ExpiredToken", "Unregistered", "PayloadTooLarge",
    "TooManyProviderTokenUpdates", "TooManyRequests", "InternalServerError",
    "ServiceUnavailable", "Shutdown",
})


def _apns_reason(body: bytes) -> str:
    try:
        reason = json.loads(body.decode("utf-8")).get("reason", "")
    except (ValueError, AttributeError, UnicodeDecodeError):
        return ""
    return reason if reason in APNS_REASONS else "(unrecognised)"


def _apns_default_transport(host: str, path: str, headers: Mapping[str, str], body: bytes,
                            timeout: float) -> Tuple[int, str]:
    """One HTTP/2 POST (APNs speaks nothing else) using the optional `h2`
    package. Returns the status and the allowlisted APNs `reason` -- never
    the raw body. TLS verifies Apple's certificate and hostname."""
    try:
        import h2.config
        import h2.connection
        import h2.events
        import h2.exceptions
    except ImportError:
        raise LivenessError("the APNs probe needs the h2 package: "
                            "pip install 'pantheon-portunus[apns]'") from None
    import socket
    import ssl

    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2"])
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw, \
                ctx.wrap_socket(raw, server_hostname=host) as sock:
            if sock.selected_alpn_protocol() != "h2":
                raise LivenessError(f"{host} did not negotiate HTTP/2")
            conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
            conn.initiate_connection()
            conn.send_headers(1, [(":method", "POST"), (":scheme", "https"), (":authority", host),
                                  (":path", path), *headers.items()])
            conn.send_data(1, body, end_stream=True)
            sock.sendall(conn.data_to_send())
            status, data = 0, b""
            while True:
                chunk = sock.recv(65535)
                if not chunk:
                    break
                ended = False
                for event in conn.receive_data(chunk):
                    if isinstance(event, h2.events.ResponseReceived):
                        status = int(dict(event.headers).get(b":status", b"0"))
                    elif isinstance(event, h2.events.DataReceived):
                        data = (data + event.data)[:4096]
                        conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                    elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset,
                                            h2.events.ConnectionTerminated)):
                        ended = True
                sock.sendall(conn.data_to_send())
                if ended:
                    break
    except (OSError, h2.exceptions.ProtocolError) as exc:
        raise LivenessError(f"request failed: {type(exc).__name__}") from None
    if not status:
        raise LivenessError(f"{host} closed the connection without a response")
    return status, _apns_reason(data)


def _b64url(raw: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _load_p8(value: str):
    """The EC P-256 private key in a stored `.p8` value (PEM, or PEM that was
    base64-encoded for transport), or None."""
    import base64
    import binascii

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = value.strip()
    if not pem.startswith("-----BEGIN"):
        try:
            pem = base64.b64decode(pem, validate=False).decode("ascii").strip()
        except (binascii.Error, ValueError):
            return None
        if not pem.startswith("-----BEGIN"):
            return None
    try:
        key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    except (ValueError, TypeError):
        return None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        return None
    return key


def apns_provider_token(value: str, key_id: str, team_id: str, issued_at: int) -> Optional[str]:
    """The ES256 provider-authentication JWT APNs expects, signed with the
    stored `.p8` key, or None if the value is not one. Only ever called
    inside the resolver boundary: the token is itself a credential for an
    hour and goes nowhere but the `authorization` header."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    key = _load_p8(value)
    if key is None:
        return None
    header = _b64url(json.dumps({"alg": "ES256", "kid": key_id}, separators=(",", ":")).encode())
    claims = _b64url(json.dumps({"iss": team_id, "iat": issued_at}, separators=(",", ":")).encode())
    signing_input = f"{header}.{claims}".encode("ascii")
    r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    return f"{header}.{claims}.{_b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class ApnsLivenessAdapter:
    """APNs token auth keys (`.p8`). APNs has no read-only endpoint, so the
    probe is a push that cannot be delivered: a provider token signed with
    the stored key, sent to a made-up device token (64 zeros) as a silent
    background push with `apns-expiration: 0`, so nothing is stored or
    retried either.

    APNs checks the provider token before the device token. A key it doesn't
    accept gets 403 `InvalidProviderToken` (observed 2026-10-18 on both hosts
    with a freshly generated key). A key it accepts gets past
    authentication and the request is then refused for the device token
    (400 `BadDeviceToken`), which reads live.

    Like the Vercel probe, this one reads the response body, because APNs
    puts the reason there and the status alone can't tell a revoked key
    (`InvalidProviderToken`) from a key that only works in the other
    environment (`BadEnvironmentKeyIdInToken`) or for another app
    (`UnrelatedKeyIdInToken`). Only a reason on the `APNS_REASONS` allowlist
    reaches the result. The body is a fixed JSON object that never echoes
    the token.

    Needs the key id and team id, which the `.p8` doesn't contain: the
    `apns_key_id` tag (else a 10-character key id at the end of the
    reference name, `apns-authkey-B9FVCQ4GB4`) and the `apns_team_id` tag.
    Without both the key reads unknown with no request, and sweeps skip it.
    Optional tags: `apns_topic` (the app's bundle id) and `apns_env`
    (`sandbox`, the default, or `production`). Needs the optional `h2`
    package (`pantheon-portunus[apns]`); without it every check is unknown."""

    provider = "apns"
    HOSTS = {"sandbox": "api.sandbox.push.apple.com", "production": "api.push.apple.com"}
    PATH = "/3/device/" + "0" * 64
    BODY = b'{"aps":{"content-available":1}}'
    LIVE_REASONS = frozenset({"BadDeviceToken", "DeviceTokenNotForTopic", "Unregistered",
                              "MissingTopic", "BadTopic", "TopicDisallowed"})
    DEAD_REASONS = frozenset({"InvalidProviderToken"})
    NOT_A_KEY = (-1, "")  # boundary sentinel: never a real HTTP status

    def __init__(self, transport: Optional[ApnsTransport] = None, timeout: float = _DEFAULT_TIMEOUT,
                 clock: Callable[[], float] = time.time):
        self._transport = transport or _apns_default_transport
        self._timeout = timeout
        self._clock = clock

    @staticmethod
    def _tags(ref) -> Mapping[str, str]:
        return getattr(ref, "tags", None) or {}

    def key_id(self, ref) -> str:
        tagged = self._tags(ref).get("apns_key_id", "")
        if tagged:
            return tagged
        suffix = ref.name.rsplit("-", 1)[-1]
        return suffix if re.fullmatch(r"[A-Z0-9]{10}", suffix) else ""

    def missing(self, ref) -> List[str]:
        missing = []
        if not self.key_id(ref):
            missing.append("apns_key_id")
        if not self._tags(ref).get("apns_team_id"):
            missing.append("apns_team_id")
        env = self._tags(ref).get("apns_env", "sandbox")
        if env not in self.HOSTS:
            missing.append("apns_env (sandbox or production)")
        return missing

    def can_probe(self, ref) -> bool:
        return not self.missing(ref)

    def check(self, ref, resolver) -> LivenessResult:
        missing = self.missing(ref)
        if missing:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=f"not probed: set the {', '.join(missing)} tag(s)")
        tags = self._tags(ref)
        host = self.HOSTS[tags.get("apns_env", "sandbox")]
        key_id, team_id, topic = self.key_id(ref), tags["apns_team_id"], tags.get("apns_topic", "")

        def boundary(value: str) -> Tuple[int, str]:
            token = apns_provider_token(value, key_id, team_id, int(self._clock()))
            if token is None:
                return self.NOT_A_KEY
            headers = {"authorization": f"bearer {token}", "apns-push-type": "background",
                       "apns-priority": "5", "apns-expiration": "0"}
            if topic:
                headers["apns-topic"] = topic
            return self._transport(host, self.PATH, headers, self.BODY, self._timeout)

        code, reason = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if (code, reason) == self.NOT_A_KEY:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="stored value is not an EC P-256 .p8 key -- not probed")
        if 200 <= code < 300 or reason in self.LIVE_REASONS:
            status = LIVE
        elif code == 403 and reason in self.DEAD_REASONS:
            status = DEAD
        else:
            status = UNKNOWN
        return LivenessResult(ref.name, self.provider, status, http_status=code,
                              detail=f"POST https://{host}/3/device/<none> (key {key_id}) -> "
                                     f"{code} {reason or '(no reason)'}")


register_liveness_adapter("apns", ApnsLivenessAdapter)


# ---------------------------------------------------------------------------
# Vercel deploy/access tokens (PANT-1149, GH #144).
# ---------------------------------------------------------------------------

# transport(method, url, headers, timeout) -> (HTTP status, facts). `facts`
# holds only the two non-secret fields the Vercel adapter reads from the
# body -- {"invalid_token": bool, "expires_at": epoch-ms or None} -- never
# the body itself.
VercelTransport = Callable[[str, str, Mapping[str, str], float], Tuple[int, Dict[str, object]]]

_VERCEL_BODY_LIMIT = 64 * 1024


def _vercel_facts(raw: bytes) -> Dict[str, object]:
    """The only two things the Vercel adapter needs from a response body.
    The parsed body is dropped here; nothing else leaves this function."""
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {}
    err = data.get("error") if isinstance(data.get("error"), dict) else {}
    token = data.get("token") if isinstance(data.get("token"), dict) else {}
    expires_at = token.get("expiresAt")
    return {
        "invalid_token": err.get("invalidToken") is True,
        "expires_at": expires_at if isinstance(expires_at, int) and not isinstance(expires_at, bool) else None,
    }


def _default_vercel_transport(method: str, url: str, headers: Mapping[str, str],
                              timeout: float) -> Tuple[int, Dict[str, object]]:
    """Like `_default_transport`, but reads the (bounded) body for the two
    facts `_vercel_facts` extracts. Vercel's error body is a fixed
    `{"error": {"code", "message", "invalidToken"}}` and its token metadata
    has no secret in it, but only a bool and an int come out regardless."""
    headers = {"User-Agent": "portunus-liveness", **headers}
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, _vercel_facts(resp.read(_VERCEL_BODY_LIMIT))
    except urllib.error.HTTPError as exc:
        try:
            facts = _vercel_facts(exc.read(_VERCEL_BODY_LIMIT))
        except OSError:
            facts = _vercel_facts(b"")
        finally:
            exc.close()
        return exc.code, facts
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise LivenessError(f"request failed: {type(reason).__name__}") from None


class VercelLivenessAdapter(HTTPLivenessAdapter):
    """Vercel (PANT-1149, GH #144): `GET /v5/user/tokens/current`, the
    metadata of the token sending the request -- read-only, no project or
    deployment data, the same call the rotation adapter verifies with.

    Vercel answers every auth failure with 403, including a request with no
    token at all (`missingToken`), so a bare 403 is not proof the token is
    dead. Dead is 401, or 403 with `error.invalidToken: true` -- what the
    dead `vercel-deploy-token` returned on 2026-09-13. Any other 403 is
    unknown.

    A live token's `expiresAt` goes into the result's detail, with a
    warning once it is within `EXPIRY_WARN_DAYS`: a Vercel token can only
    be rotated (`portunus rotation run`, VercelRotationAdapter) while it still
    works, so expiry has to be acted on before it happens."""

    URL = "https://api.vercel.com/v5/user/tokens/current"
    EXPIRY_WARN_DAYS = 14

    def __init__(self, transport: Optional[VercelTransport] = None, timeout: float = _DEFAULT_TIMEOUT,
                 now: Callable[[], float] = time.time):
        super().__init__("vercel", HTTPProbe(url=self.URL, dead_statuses=(401,)), timeout=timeout)
        self._transport = transport or _default_vercel_transport
        self._now = now

    def check(self, ref, resolver) -> LivenessResult:
        def boundary(value: str) -> Tuple[int, Dict[str, object]]:
            return self._transport(
                self.probe.method, self.probe.url, self.probe.headers_for(value.strip()), self._timeout
            )

        code, facts = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        detail = f"{self.probe.method} {self.probe.url} -> {code}"
        status = self.probe.classify(code)
        if code == 403:
            if facts.get("invalid_token"):
                status = DEAD
                detail += " (invalidToken)"
            else:
                detail += " (no invalidToken flag; not proof the token is dead)"
        elif status == LIVE and facts.get("expires_at"):
            detail += "; " + self._expiry(int(facts["expires_at"]), ref.name)
        return LivenessResult(ref.name, self.provider, status, http_status=code, detail=detail)

    def _expiry(self, expires_at_ms: int, ref_name: str) -> str:
        expires = expires_at_ms / 1000
        day = time.strftime("%Y-%m-%d", time.gmtime(expires))
        days = int((expires - self._now()) // 86400)
        if days >= self.EXPIRY_WARN_DAYS:
            return f"expires {day} (in {days}d)"
        return (f"EXPIRES {day} (in {max(days, 0)}d) -- rotate before then: "
                f"portunus rotation run {shlex.quote(ref_name)}")


register_liveness_adapter("vercel", VercelLivenessAdapter)


# ---------------------------------------------------------------------------
# Convex (PANT-1151, GH #142): deploy-key liveness and a parity fetcher for
# the env vars a Convex deployment holds. Both talk to the deployment's own
# HTTP API with `Authorization: Convex <deploy key>`, the auth the Convex CLI
# and the Deployment Platform API use. No `npx convex` subprocess.
# ---------------------------------------------------------------------------

# Reference tag on a deploy-key reference: the deployment URL, for keys that
# don't name their deployment (preview / project keys) or a deployment that
# is not at the default `https://<name>.convex.cloud`.
CONVEX_URL_TAG = "convex_url"

_CONVEX_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def convex_deployment_url(value: str, override: str = "") -> str:
    """The deployment URL a Convex key authenticates against, or "".

    Called inside the resolver boundary. Only the part before `|` is read:
    `prod:<name>|...` and `dev:<name>|...` deploy keys and `<name>|...`
    admin keys name their deployment, which is public (it is the client's
    CONVEX_URL). `preview:` and `project:` keys name a team and project, not
    a deployment, so they need `override` (the `convex_url` tag)."""
    if override:
        return override.rstrip("/")
    head, sep, _ = value.strip().partition("|")
    if not sep:
        return ""
    parts = head.split(":")
    if len(parts) == 1:
        name = parts[0]
    elif len(parts) == 2 and parts[0] in ("prod", "dev"):
        name = parts[1]
    else:
        return ""
    if not name or not set(name) <= _CONVEX_NAME_CHARS:
        return ""
    return f"https://{name}.convex.cloud"


def _convex_headers(value: str) -> Dict[str, str]:
    return {"Authorization": f"Convex {value.strip()}"}


class ConvexLivenessAdapter(CredentialKindLivenessAdapter):
    """Convex: `GET <deployment>/api/check_admin_key` with the stored deploy
    key. It is the endpoint the dashboard uses to validate a key: it reads
    nothing from the deployment (no data, no env vars) and answers a valid
    key of any permission level with 200. A key for another deployment, or
    a deleted one, gets 403 `BadDeployKey`; a malformed one gets 401.

    Only `*-deploy-key` / `*-admin-key` references are probed (or a
    `liveness_kind` tag). The deployment comes from the key itself, or from
    the `convex_url` tag. With neither (a preview or project key with no
    tag) nothing is sent: a request to the wrong deployment would read as a
    false dead."""

    PATH = "/api/check_admin_key"
    NO_URL = -1  # boundary sentinel: never a real HTTP status

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "convex",
            HTTPProbe(url="https://<deployment>.convex.cloud" + self.PATH, header="Authorization",
                      scheme="Convex", dead_statuses=(401, 403)),
            probe_kinds=("deploy-key", "admin-key"),
            not_probed={
                "url": "deployment URL -- config, not a credential",
                "deployment": "deployment name -- config, not a credential",
            },
            transport=transport, timeout=timeout,
        )

    def check(self, ref, resolver) -> LivenessResult:
        if not self.can_probe(ref):
            return super().check(ref, resolver)
        override = (getattr(ref, "tags", None) or {}).get(CONVEX_URL_TAG, "")
        used = {}

        def boundary(value: str) -> int:
            base = convex_deployment_url(value, override)
            if not base:
                return self.NO_URL
            used["url"] = base + self.PATH
            return self._transport("GET", used["url"], _convex_headers(value), self._timeout)

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.NO_URL:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=f"key names no deployment and no {CONVEX_URL_TAG!r} tag -- not probed")
        return LivenessResult(ref.name, self.provider, self.probe.classify(code), http_status=code,
                              detail=f"GET {used['url']} -> {code}")


register_liveness_adapter("convex", ConvexLivenessAdapter)


class ConvexEnvError(RuntimeError):
    """Reading a Convex deployment's env vars failed. Carries the HTTP status
    at most -- never a key, a value or a response body."""


class ConvexEnvVarMissing(ConvexEnvError):
    """The deployment has no env var of that name."""


# json_transport(method, url, headers, timeout) -> (status, body). The body
# is only read for a 2xx; an error body is never read.
JSONTransport = Callable[[str, str, Mapping[str, str], float], Tuple[int, bytes]]


def _default_json_transport(method: str, url: str, headers: Mapping[str, str],
                            timeout: float) -> Tuple[int, bytes]:
    headers = {"User-Agent": "portunus-liveness", **headers}
    req = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        return code, b""
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ConvexEnvError(f"request failed: {type(reason).__name__}") from None


def convex_env_fetcher(resolver, deploy_key_ref, var: str,
                       transport: Optional[JSONTransport] = None,
                       timeout: float = _DEFAULT_TIMEOUT) -> Callable:
    """Digesting parity fetcher for env var `var` on the Convex deployment
    that `deploy_key_ref` (a registered deploy key) authenticates against.

    Uses the Deployment Platform API's `GET /api/v1/list_environment_variables`
    (Convex has no single-variable read on that API). Everything happens
    inside the deploy key's resolver boundary: the response is parsed there,
    `var` is digested there, and the rest of the response is dropped. Only
    the digest leaves. A non-200 raises with the status code alone."""
    send = transport or _default_json_transport
    override = (getattr(deploy_key_ref, "tags", None) or {}).get(CONVEX_URL_TAG, "")

    def fetch(digest):
        def boundary(key: str) -> bytes:
            base = convex_deployment_url(key, override)
            if not base:
                raise ConvexEnvError(f"deploy key names no deployment and no {CONVEX_URL_TAG!r} tag")
            code, body = send("GET", base + "/api/v1/list_environment_variables",
                              _convex_headers(key), timeout)
            if code != 200:
                raise ConvexEnvError(f"list_environment_variables -> {code}")
            try:
                env = json.loads(body)["environmentVariables"]
            except (ValueError, KeyError, TypeError):
                raise ConvexEnvError("unexpected list_environment_variables response") from None
            finally:
                del body
            value = env.get(var) if isinstance(env, dict) else None
            del env
            if not isinstance(value, str):
                raise ConvexEnvVarMissing(f"no env var {var!r} on the deployment")
            try:
                return digest(value)
            finally:
                del value

        return resolver.resolve_call("{{secret:%s}}" % deploy_key_ref.name, boundary)

    return digesting(fetch)


# ---------------------------------------------------------------------------
# Parity targets: where else a reference's value is supposed to live.
# ---------------------------------------------------------------------------

# Reference tag listing a reference's parity targets, separated by spaces
# (`--tags` splits on commas, so a comma can't be set from the CLI; commas
# and semicolons are accepted too), e.g.
# `gcp convex:social-engine-prod-convex-deploy-key:AUTUMN_SECRET_KEY`.
PARITY_TAG = "parity_targets"
_SPEC_SEP = re.compile(r"[\s,;]+")


class ParityTargetError(ValueError):
    """A parity target spec is malformed or names something unknown."""


def parity_specs(ref) -> List[str]:
    raw = (getattr(ref, "tags", None) or {}).get(PARITY_TAG, "")
    return [s for s in _SPEC_SEP.split(raw) if s]


def parity_references(registry) -> List:
    """References a parity sweep covers: a `parity_targets` tag, not
    dropped/revoked."""
    return [ref for ref in registry
            if parity_specs(ref) and ref.state not in ("dropped", "revoked")]


def _convex_var_for(ref) -> str:
    """The env var name a reference is injected as, when there is exactly one."""
    names = list((getattr(ref, "injected_as", None) or {}).keys())
    return names[0] if len(names) == 1 else ""


def parity_fetchers(ref, specs: Iterable[str], registry, broker, resolver,
                    backend_for_kind: Callable[[str], object],
                    convex_transport: Optional[JSONTransport] = None) -> Dict[str, Callable]:
    """Build one fetcher per target spec. Specs:

    - `ref` -- the reference's own value, resolved as normal (its routed backend)
    - `<backend>[:<project>]` -- its copy in that backend (`gcp`, `local`, ...);
      the project defaults to the reference's own
    - `convex:<deploy-key-ref>[:<VAR>]` -- env var VAR on the Convex deployment
      that deploy key belongs to; VAR defaults to the reference's single
      `injected_as` name

    Raises ParityTargetError for a malformed spec, so a typo is reported
    rather than read as drift."""
    fetchers: Dict[str, Callable] = {}
    for spec in specs:
        kind, _, rest = spec.partition(":")
        if spec == "ref":
            fetchers[spec] = reference_fetcher(resolver, ref.name)
        elif kind == "convex":
            key_name, _, var = rest.partition(":")
            key_ref = registry.get(key_name) if key_name else None
            if key_ref is None:
                raise ParityTargetError(f"{spec!r}: no deploy-key reference {key_name!r} in registry")
            var = var or _convex_var_for(ref)
            if not var:
                raise ParityTargetError(f"{spec!r}: name the env var (convex:<deploy-key-ref>:<VAR>)")
            fetchers[spec] = convex_env_fetcher(resolver, key_ref, var, transport=convex_transport)
        else:
            try:
                backend = backend_for_kind(kind)
            except KeyError:
                raise ParityTargetError(f"{spec!r}: unknown target kind {kind!r}") from None
            fetchers[spec] = policy_backend_fetcher(broker, backend, ref, project=rest, kind=kind)
    if len(fetchers) < 2:
        raise ParityTargetError(f"{ref.name}: parity needs at least two targets, got {len(fetchers)}")
    return fetchers


def audit_parity(audit, ref, result: ParityResult) -> None:
    tag = "in_sync" if result.in_sync else ("drift" if len(result.groups) > 1 else "error")
    audit.append("parity", ref.sm_name, tag)


# ---------------------------------------------------------------------------
# Zernio (PANT-1146, GH #174). Only the API key can be sent on its own; the
# webhook signing secret is never accepted as a credential.
# ---------------------------------------------------------------------------


class ZernioLivenessAdapter(CredentialKindLivenessAdapter):
    """Zernio: `GET /api/v1/profiles` with the API key as a bearer token.
    Zernio answers an invalid, revoked or expired key with 401
    (`invalid_credentials`). A 403 is a valid key whose `accounts` resource
    group is switched off, so it stays unknown rather than dead.

    The webhook signing secret is not probed: Zernio never accepts it as a
    credential, and receivers answer a bad signature with 2xx. It is
    verified end to end by `portunus rotate zernio` (a test delivery)."""

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "zernio",
            HTTPProbe(url="https://zernio.com/api/v1/profiles", dead_statuses=(401,)),
            probe_kinds=("api-key",),
            not_probed={
                "webhook-secret": "a webhook signing secret is never sent to Zernio's API; "
                                  "`portunus rotate zernio` verifies it with a test delivery",
            },
            transport=transport, timeout=timeout,
        )


register_liveness_adapter("zernio", ZernioLivenessAdapter)


# ---------------------------------------------------------------------------
# Clerk (PANT-1148, GH #145). Only the instance secret key authenticates the
# Backend API; the publishable key is public and the webhook signing secret
# is never sent to Clerk.
# ---------------------------------------------------------------------------


class ClerkLivenessAdapter(CredentialKindLivenessAdapter):
    """Clerk: `GET https://api.clerk.com/v1/jwks` with the secret key as a
    bearer token. The JWKS endpoint needs the secret key but returns only the
    instance's public signing keys -- no users, sessions or settings. An
    invalid or revoked key gets 401 `clerk_key_invalid` (checked with a bogus
    key on 2026-10-18). A 403 would be an authorization problem on a key
    Clerk accepted, so it stays unknown.

    A value that is plainly not a secret key -- a `pk_` publishable key or a
    `whsec_` webhook secret stored under a `secret-key` name -- reads unknown
    without a request: Clerk would answer 401 and it would look dead."""

    URL = "https://api.clerk.com/v1/jwks"
    NOT_SECRET_KEY = -1  # boundary sentinel: never a real HTTP status
    _NOT_SECRET_PREFIXES = ("pk_", "whsec_")

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "clerk",
            HTTPProbe(url=self.URL, dead_statuses=(401,)),
            probe_kinds=("secret-key",),
            not_probed={
                "publishable-key": "the publishable key is public (it only names the Frontend API "
                                   "host) and authenticates nothing",
                "webhook-secret": "a webhook signing secret is never sent to Clerk's API; it only "
                                  "verifies Svix signatures on incoming webhooks",
            },
            transport=transport, timeout=timeout,
        )

    def check(self, ref, resolver) -> LivenessResult:
        if not self.can_probe(ref):
            return super().check(ref, resolver)

        def boundary(value: str) -> int:
            value = value.strip()
            if value.startswith(self._NOT_SECRET_PREFIXES):
                return self.NOT_SECRET_KEY
            return self._transport(
                self.probe.method, self.probe.url, self.probe.headers_for(value), self._timeout
            )

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.NOT_SECRET_KEY:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: stored value is not a Clerk secret key "
                                         "(pk_/whsec_ prefix)")
        return LivenessResult(ref.name, self.provider, self.probe.classify(code), http_status=code,
                              detail=f"{self.probe.method} {self.probe.url} -> {code}")


register_liveness_adapter("clerk", ClerkLivenessAdapter)


# ---------------------------------------------------------------------------
# Autumn (PANT-1150, GH #143). The 2026-09-13 incident's dead key:
# `social-engine-prod-autumn-secret-key` in GCP Secret Manager had been
# invalid for ~4.5 months and nothing noticed.
#
# Checked against api.useautumn.com on 2026-11-23 with bogus keys: Autumn
# answers EVERY auth failure with 401 and tells them apart only by the body's
# `code` -- `invalid_secret_key` (a well-formed key Autumn doesn't know),
# `invalid_request` ("Invalid authorization token prefix"), `no_secret_key`
# (no Authorization header). Auth runs before routing, so even an unknown
# path gets the same 401s. Only `invalid_secret_key` proves the stored key is
# dead. The error message echoes the start of the key back, so the body is
# read only to pull out `code`, and only when it is one of the known codes.
# ---------------------------------------------------------------------------

# transport(method, url, headers, body, timeout) -> (HTTP status, error code).
# The error code is one of `AUTUMN_ERROR_CODES` or "" -- never anything else
# from the body.
AutumnTransport = Callable[[str, str, Mapping[str, str], Optional[bytes], float], Tuple[int, str]]

AUTUMN_ERROR_CODES = ("invalid_secret_key", "invalid_request", "no_secret_key")
_AUTUMN_BODY_LIMIT = 16 * 1024


def _autumn_error_code(raw: bytes) -> str:
    """The body's `code` if it is one of the known auth codes, else "".
    The parsed body is dropped here: the `message` echoes part of the key."""
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return ""
    code = data.get("code") if isinstance(data, dict) else None
    return code if code in AUTUMN_ERROR_CODES else ""


def _default_autumn_transport(method: str, url: str, headers: Mapping[str, str],
                              body: Optional[bytes], timeout: float) -> Tuple[int, str]:
    """Like `_default_body_transport`, but on an error status reads the
    (bounded) body for the error code. A 2xx body (the plan catalog) is
    never read."""
    headers = {"User-Agent": "portunus-liveness", **headers}
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, ""
    except urllib.error.HTTPError as exc:
        try:
            code = _autumn_error_code(exc.read(_AUTUMN_BODY_LIMIT))
        except OSError:
            code = ""
        finally:
            exc.close()
        return exc.code, code
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise LivenessError(f"request failed: {type(reason).__name__}") from None


class AutumnLivenessAdapter:
    """Autumn: `POST https://api.useautumn.com/v1/plans.list` with `{}` and
    the secret key as a bearer token. It lists the environment's pricing
    plans -- no customers, subscriptions or balances -- and changes nothing.

    401 with `code: invalid_secret_key` is dead. Any other 401 (malformed
    header, no key) is not proof the key is dead and reads unknown, as do
    403, 429 and 5xx.

    The key prefix picks the environment (`am_sk_test_` is sandbox,
    `am_sk_live_` is production, both on the same host) and is named in the
    detail; nothing after the prefix leaves the boundary. A publishable key
    (`am_pk_`), a webhook signing secret (`whsec_`) or any other value is not
    sent. Sweeps skip `*-publishable-key` / `*-webhook-secret` names.

    Autumn has no API that rotates an organization's secret key (the `keys`
    API only mints per-customer `am_jwt_` tokens), so a dead key has to be
    regenerated in the Autumn dashboard."""

    provider = "autumn"
    URL = "https://api.useautumn.com/v1/plans.list"
    BODY = b"{}"
    NOT_SENT = -1  # boundary sentinel: never a real HTTP status
    KEY_PREFIXES = (("am_sk_live_", "live secret key"), ("am_sk_test_", "sandbox secret key"))
    _NOT_SECRET = (("am_pk_", "publishable key"), ("whsec_", "webhook signing secret"))
    _SKIP_NAME_KINDS = ("publishable-key", "webhook-secret")

    def __init__(self, transport: Optional[AutumnTransport] = None, timeout: float = _DEFAULT_TIMEOUT):
        self._transport = transport or _default_autumn_transport
        self._timeout = timeout

    def can_probe(self, ref) -> bool:
        return credential_kind(ref, self._SKIP_NAME_KINDS) == ""

    def check(self, ref, resolver) -> LivenessResult:
        def boundary(value: str) -> Tuple[str, int, str]:
            value = value.strip()
            for prefix, label in self.KEY_PREFIXES:
                if value.startswith(prefix):
                    headers = {"Authorization": f"Bearer {value}", "Content-Type": "application/json"}
                    code, err = self._transport("POST", self.URL, headers, self.BODY, self._timeout)
                    return label, code, err
            for prefix, label in self._NOT_SECRET:
                if value.startswith(prefix):
                    return label, self.NOT_SENT, ""
            return "", self.NOT_SENT, ""

        kind, code, err = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.NOT_SENT:
            what = kind or "unrecognised prefix (not am_sk_live_/am_sk_test_)"
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=f"{what}: not probed -- only an Autumn secret key "
                                         "authenticates the API")
        detail = f"{kind}: POST {self.URL} -> {code}"
        if 200 <= code < 300:
            status = LIVE
        elif code == 401 and err == "invalid_secret_key":
            status = DEAD
            detail += (" (invalid_secret_key) -- regenerate it in the Autumn dashboard "
                       "and re-sync every copy")
        else:
            status = UNKNOWN
            if code == 401:
                detail += f" ({err or 'no error code'}; not proof the key is dead)"
        return LivenessResult(ref.name, self.provider, status, http_status=code, detail=detail)


register_liveness_adapter("autumn", AutumnLivenessAdapter)


# ---------------------------------------------------------------------------
# Stripe (PANT-1134, GH #195). The stored key's TYPE is read from its prefix
# inside the resolver boundary -- the prefix class is the only thing that
# leaves it -- so `liveness check` doubles as the metadata-only answer to
# "is this a standard or a restricted key?".
# ---------------------------------------------------------------------------

# Prefix -> (key type, mode). Longest prefixes first: `sk_org_` before `sk_`.
_STRIPE_KEY_PREFIXES: Tuple[Tuple[str, str, str], ...] = (
    ("sk_org_live_", "organization secret key", "live"),
    ("sk_org_test_", "organization secret key", "test"),
    ("sk_live_", "secret key", "live"),
    ("sk_test_", "secret key", "test"),
    ("rk_live_", "restricted key", "live"),
    ("rk_test_", "restricted key", "test"),
    ("pk_live_", "publishable key", "live"),
    ("pk_test_", "publishable key", "test"),
    ("whsec_", "webhook signing secret", ""),
)


def stripe_key_type(value: str) -> Tuple[str, str]:
    """(key type, mode) of a Stripe value from its prefix alone -- never
    anything after it. ("", "") when the prefix isn't a known Stripe one.
    Only call inside a resolver boundary."""
    value = value.strip()
    for prefix, kind, mode in _STRIPE_KEY_PREFIXES:
        if value.startswith(prefix):
            return kind, mode
    return "", ""


def describe_stripe_key_type(kind: str, mode: str) -> str:
    if not kind:
        return "unrecognised prefix (not sk_/rk_/pk_/whsec_)"
    return f"{mode} {kind}" if mode else kind


class StripeLivenessAdapter(HTTPLivenessAdapter):
    """Stripe: `GET https://api.stripe.com/v1/balance` with a secret or
    restricted key as a bearer token -- a read of the account balance, no
    side effects. Stripe answers an invalid, expired or rolled-and-expired
    key with 401, so 401 is dead.

    A 403 means Stripe authenticated the key but it lacks the permission:
    for a restricted key (`rk_`) without Balance read that is a working
    key, so it reads live with that reason. For any other key a 403 is
    unexpected and reads unknown.

    Every result's detail names the key type taken from the prefix
    (`live restricted key`, `test secret key`, ...); nothing after the
    prefix leaves the boundary. Values that authenticate nothing on their
    own -- a publishable key (`pk_`, which Stripe rejects on server
    endpoints), a webhook signing secret (`whsec_`), an unrecognised prefix
    -- read unknown without a request, never a false dead. Organization
    keys (`sk_org_`) need a `Stripe-Context` header naming an account, so
    they are not probed either. A reference whose name says
    `publishable-key` is skipped by sweeps."""

    URL = "https://api.stripe.com/v1/balance"
    _PROBED_TYPES = ("secret key", "restricted key")
    _SKIP_NAME_KINDS = ("publishable-key", "webhook-secret")

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT):
        super().__init__(
            "stripe",
            HTTPProbe(url=self.URL, dead_statuses=(401,)),
            transport=transport, timeout=timeout,
        )

    def can_probe(self, ref) -> bool:
        return credential_kind(ref, self._SKIP_NAME_KINDS) == ""

    def check(self, ref, resolver) -> LivenessResult:
        def boundary(value: str) -> Tuple[str, str, Optional[int]]:
            kind, mode = stripe_key_type(value)
            if kind not in self._PROBED_TYPES:
                return kind, mode, None
            code = self._transport(
                self.probe.method, self.probe.url, self.probe.headers_for(value.strip()),
                self._timeout,
            )
            return kind, mode, code

        kind, mode, code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        key = describe_stripe_key_type(kind, mode)
        if code is None:
            reason = {
                "publishable key": "a publishable key is public and Stripe rejects it on "
                                   "server endpoints",
                "webhook signing secret": "a webhook signing secret is never sent to Stripe's "
                                          "API; it only verifies incoming webhook signatures",
                "organization secret key": "an organization key needs a Stripe-Context account "
                                           "header to make any account-level call",
            }.get(kind, "not a Stripe API key")
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=f"{key}: not probed -- {reason}")
        status = self.probe.classify(code)
        note = ""
        if code == 403 and kind == "restricted key":
            status, note = LIVE, " (authenticated; key has no Balance read permission)"
        return LivenessResult(ref.name, self.provider, status, http_status=code,
                              detail=f"{key}: {self.probe.method} {self.probe.url} -> {code}{note}")


register_liveness_adapter("stripe", StripeLivenessAdapter)


# ---------------------------------------------------------------------------
# Multica (PANT-1128, GH #201). A workspace personal access token (`mul_...`)
# authenticates the Multica REST API; the cheapest authenticated read is
# `GET /api/me`. Self-hosted instances answer on their own API host.
# ---------------------------------------------------------------------------

# Reference tag: the Multica API base URL, for a self-hosted instance.
MULTICA_URL_TAG = "multica_url"
MULTICA_DEFAULT_URL = "https://api.multica.ai"


def multica_base_url(tag_value: str) -> str:
    """The Multica API base named by a `multica_url` tag value: the tag
    stripped of trailing slashes when it is a bare http(s) URL, the Multica
    Cloud default when empty, "" (not probed) otherwise. Shared by the
    liveness probe and the rotation adapter so a bad tag reads the same in
    both."""
    tagged = (tag_value or "").strip()
    if not tagged:
        return MULTICA_DEFAULT_URL
    parsed = urllib.parse.urlsplit(tagged)
    if (parsed.scheme not in ("http", "https") or not parsed.netloc or "@" in parsed.netloc
            or parsed.query or parsed.fragment):
        return ""
    return tagged.rstrip("/")


class MulticaLivenessAdapter(HTTPLivenessAdapter):
    """Multica: `GET <api>/api/me` with the PAT as a bearer token. It returns
    only the token owner's own profile, with no workspace or issue data. The
    auth middleware answers a missing, unknown, revoked or expired token with
    401 `invalid token` (a bogus `mul_` token got 401 from both
    api.multica.ai and a self-hosted backend on 2026-11-20). Its 403s are a
    temporarily disabled user or a CSRF failure, not a bad token, so they
    stay unknown.

    The API base comes from the `multica_url` tag (a self-hosted instance's
    public API address), else `https://api.multica.ai`. A token checked
    against the wrong instance reads 401, a false dead, so set the tag for
    self-hosted tokens. A tag that isn't an http(s) URL reads unknown with
    no request.

    A value that isn't a `mul_` PAT reads unknown without a request: the
    server would answer 401 for it, and a `mat_` run token or a session JWT
    stored here by mistake isn't the credential this reference names.

    Expiry warning (PANT-1428), the same way the Vercel probe does: the
    rotation adapter records the PAT's `expires_at` (the create/renew
    response carries it) in the reference's `expires_at` tag, and a live
    check appends the date to the detail -- with a rotate-before-then
    warning once it is within `EXPIRY_WARN_DAYS` (14, like Vercel). A PAT
    can only be rotated (`portunus rotation run`, MulticaRotationAdapter)
    while it still works. The tag is metadata (never the value); a wrong
    or missing tag only loses the note, never the live/dead answer."""

    PATH = "/api/me"
    NOT_PAT = -1  # boundary sentinel: never a real HTTP status
    EXPIRY_WARN_DAYS = 14

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT,
                 now: Optional[Callable[[], float]] = None):
        super().__init__("multica",
                         HTTPProbe(url=MULTICA_DEFAULT_URL + self.PATH, dead_statuses=(401,)),
                         transport=transport, timeout=timeout)
        self._now = now or time.time

    @staticmethod
    def base_url(ref) -> str:
        """The API base for `ref`, or "" when the tag is not an http(s) URL."""
        return multica_base_url((getattr(ref, "tags", None) or {}).get(MULTICA_URL_TAG, ""))

    def check(self, ref, resolver) -> LivenessResult:
        base = self.base_url(ref)
        if not base:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=f"{MULTICA_URL_TAG!r} tag is not an http(s) URL -- not probed")
        url = base + self.PATH

        def boundary(value: str) -> int:
            value = value.strip()
            if not value.startswith("mul_"):
                return self.NOT_PAT
            return self._transport("GET", url, self.probe.headers_for(value), self._timeout)

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.NOT_PAT:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: stored value is not a Multica PAT (no mul_ prefix)")
        detail = f"GET {url} -> {code}"
        status = self.probe.classify(code)
        if status == LIVE:
            detail += self._expiry_note(ref)
        return LivenessResult(ref.name, self.provider, status, http_status=code,
                              detail=detail)

    def _expiry_note(self, ref) -> str:
        """Returns "" when the reference carries no readable `expires_at` tag,
        else "expires <date> (in Nd)" / a rotate-before-then warning inside
        the warn window. Reads only the tag; never resolves the value."""
        raw = ((getattr(ref, "tags", None) or {}).get(EXPIRES_AT_TAG, "") or "").strip()
        if not raw:
            return ""
        expires = _parse_expiry(raw)
        if expires is None:
            return ""
        when = time.strftime("%Y-%m-%d", time.gmtime(expires))
        days = int((expires - self._now()) // 86400)
        if days >= self.EXPIRY_WARN_DAYS:
            return f"; expires {when} (in {days}d)"
        return (f"; EXPIRES {when} (in {max(days, 0)}d) -- rotate before then: "
                f"portunus rotation run {shlex.quote(ref.name)}")


register_liveness_adapter("multica", MulticaLivenessAdapter)


# ---------------------------------------------------------------------------
# PostHog (PANT-1130, GH #199). PostHog issues two different credentials that
# are easy to mix up, and each one is checked a different way:
#
# * personal API key (`phx_...`): a developer's key for the private API.
#   Probed with `GET /api/users/@me/`.
# * project API key / project token (`phc_...`): the public, write-only token
#   apps embed to send events. The private API rejects it with 401, so probing
#   it there would read as a false "dead". It is probed with `POST /flags`,
#   the route the SDKs call with it, which answers an unknown token with 401.
#
# Checked against PostHog Cloud on 2026-11-20: a bogus `phx_` key got 401 from
# `/api/users/@me/` on both regions; a bogus `phc_` token got 401 from
# `/flags/?v=2` on both regions; a real project token got 200 from its own
# region and 401 from the other. That last result is why a Cloud key is only
# `dead` when both regions reject it.
# ---------------------------------------------------------------------------

# Reference tag: a PostHog base URL, for a self-hosted instance or to pin one
# Cloud region (`https://eu.posthog.com`). Without it both Cloud regions are tried.
POSTHOG_HOST_TAG = "posthog_host"
POSTHOG_CLOUD_HOSTS = ("https://us.posthog.com", "https://eu.posthog.com")

# transport(method, url, headers, body, timeout) -> HTTP status code
BodyTransport = Callable[[str, str, Mapping[str, str], Optional[bytes], float], int]


def _default_body_transport(method: str, url: str, headers: Mapping[str, str],
                            body: Optional[bytes], timeout: float) -> int:
    """Like `_default_transport`, but can send a request body. The response
    body is never read: `/flags` answers a valid token with the project's
    flag definitions."""
    headers = {"User-Agent": "portunus-liveness", **headers}
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        return code
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise LivenessError(f"request failed: {type(reason).__name__}") from None


class PostHogLivenessAdapter:
    """PostHog: which credential a reference holds decides the probe.

    The stored value's prefix decides first, inside the boundary: `phx_` is
    a personal API key, `phc_` a project token, `phs_` a project secret key
    (not probed: it is only accepted together with the project token, for
    local flag evaluation). An older value without a prefix falls back to the
    `liveness_kind` tag or the reference name (`*-personal-key`,
    `*-project-key`, `*-project-token`, ...). A value nothing identifies is
    not sent.

    Personal key: `GET <host>/api/users/@me/` (Bearer). 401 is dead. 403 is
    a key PostHog accepted that lacks the `user:read` scope, so it stays
    unknown.

    Project token: `POST <host>/flags/?v=2` with `{"api_key": ..,
    "distinct_id": "portunus-liveness"}`. 401 is dead. It records no event
    and creates no person; PostHog does count it as one feature-flag request.

    Host: the `posthog_host` tag, else both Cloud regions (US first). A key
    is live as soon as one host accepts it and dead only when every host
    answers 401. Anything else stays unknown.

    `*-posthog-host` and `*-posthog-tracking` references are configuration,
    not credentials, and are left out of sweeps."""

    provider = "posthog"
    PERSONAL, PROJECT = "personal-key", "project-key"
    # Name suffixes / `liveness_kind` values -> credential.
    KINDS: Dict[str, str] = {
        "personal-key": PERSONAL, "personal-api-key": PERSONAL,
        "project-key": PROJECT, "project-api-key": PROJECT, "project-token": PROJECT,
    }
    CONFIG_KINDS = ("host", "tracking")
    PATHS = {PERSONAL: "/api/users/@me/", PROJECT: "/flags/?v=2"}
    NO_KIND = -1     # boundary sentinel: never a real HTTP status
    SECRET_KEY = -2  # boundary sentinel: phs_ project secret key

    def __init__(self, transport: Optional[BodyTransport] = None, timeout: float = _DEFAULT_TIMEOUT):
        self._transport = transport or _default_body_transport
        self._timeout = timeout

    def can_probe(self, ref) -> bool:
        return credential_kind(ref, self.CONFIG_KINDS) not in self.CONFIG_KINDS

    @staticmethod
    def hosts(ref) -> Tuple[str, ...]:
        """Base URLs to try, or () when the tag is not an http(s) URL."""
        tagged = ((getattr(ref, "tags", None) or {}).get(POSTHOG_HOST_TAG, "") or "").strip()
        if not tagged:
            return POSTHOG_CLOUD_HOSTS
        parsed = urllib.parse.urlsplit(tagged)
        if (parsed.scheme not in ("http", "https") or not parsed.netloc or "@" in parsed.netloc
                or parsed.query or parsed.fragment):
            return ()
        return (tagged.rstrip("/"),)

    def kind_from_name(self, ref) -> str:
        return self.KINDS.get(credential_kind(ref, self.KINDS), "")

    def check(self, ref, resolver) -> LivenessResult:
        if not self.can_probe(ref):
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: PostHog host/tracking setting -- config, not a credential")
        hosts = self.hosts(ref)
        if not hosts:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=f"{POSTHOG_HOST_TAG!r} tag is not an http(s) URL -- not probed")
        named = self.kind_from_name(ref)
        trail: List[Tuple[str, int]] = []   # (request line, status) -- never the value
        picked = {}

        def boundary(value: str) -> int:
            value = value.strip()
            if value.startswith("phs_"):
                return self.SECRET_KEY
            kind = (self.PERSONAL if value.startswith("phx_")
                    else self.PROJECT if value.startswith("phc_") else named)
            if not kind:
                return self.NO_KIND
            picked["kind"] = kind
            code = self.NO_KIND
            for host in hosts:
                url = host + self.PATHS[kind]
                if kind == self.PERSONAL:
                    code = self._transport("GET", url, {"Authorization": f"Bearer {value}"}, None,
                                           self._timeout)
                    trail.append((f"GET {url}", code))
                else:
                    body = json.dumps({"api_key": value, "distinct_id": "portunus-liveness"}).encode()
                    code = self._transport("POST", url, {"Content-Type": "application/json"}, body,
                                           self._timeout)
                    trail.append((f"POST {url}", code))
                if 200 <= code < 300:
                    break
            return code

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.SECRET_KEY:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: phs_ project secret key -- only accepted "
                                         "together with the project token for local flag evaluation")
        if code == self.NO_KIND:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: value has no phx_/phc_ prefix and neither the name nor a "
                                         f"{KIND_TAG!r} tag says personal-key or project-key")
        codes = [c for _, c in trail]
        if any(200 <= c < 300 for c in codes):
            status = LIVE
        elif codes and all(c == 401 for c in codes):
            status = DEAD
        else:
            status = UNKNOWN
        detail = f"{picked['kind']}: " + "; ".join(f"{line} -> {c}" for line, c in trail)
        return LivenessResult(ref.name, self.provider, status, http_status=code, detail=detail)


register_liveness_adapter("posthog", PostHogLivenessAdapter)


# ---------------------------------------------------------------------------
# Linear API keys (PANT-1133, GH #196). Rotation is a dead end (no API issues
# or revokes personal API keys -- docs/rotation.md, provider-rotation-matrix.md),
# so liveness is the only automated check Portunus can give these.
# ---------------------------------------------------------------------------

class LinearLivenessAdapter:
    """Linear: `POST https://api.linear.app/graphql` with `{ viewer { id } }`,
    which returns only the key owner's user id.

    The prefix picks the Authorization header inside the boundary: a
    personal API key (`lin_api_`) is sent raw, as Linear documents it; an
    OAuth access token (`lin_oauth_`) is sent as a Bearer token. A value
    with neither prefix is not sent: the wrong header form would read as a
    false `dead`.

    401 (`AUTHENTICATION_ERROR`) is dead. Everything else -- 400 (Linear
    answers rate limiting with `RATELIMITED` on 400), 403, 5xx -- is
    unknown. The response body is never read."""

    provider = "linear"
    URL = "https://api.linear.app/graphql"
    BODY = json.dumps({"query": "{ viewer { id } }"}).encode()
    NO_KIND = -1  # boundary sentinel: never a real HTTP status
    KINDS = (("lin_api_", "personal API key", ""), ("lin_oauth_", "OAuth access token", "Bearer "))

    def __init__(self, transport: Optional[BodyTransport] = None, timeout: float = _DEFAULT_TIMEOUT):
        self._transport = transport or _default_body_transport
        self._timeout = timeout

    def check(self, ref, resolver) -> LivenessResult:
        picked = {}

        def boundary(value: str) -> int:
            value = value.strip()
            for prefix, label, scheme in self.KINDS:
                if value.startswith(prefix):
                    picked["kind"] = label
                    headers = {"Authorization": scheme + value, "Content-Type": "application/json"}
                    return self._transport("POST", self.URL, headers, self.BODY, self._timeout)
            return self.NO_KIND

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.NO_KIND:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: value has no lin_api_ (personal API key) or "
                                         "lin_oauth_ (OAuth access token) prefix")
        status = LIVE if 200 <= code < 300 else DEAD if code == 401 else UNKNOWN
        return LivenessResult(ref.name, self.provider, status, http_status=code,
                              detail=f"{picked['kind']}: POST {self.URL} -> {code}")


register_liveness_adapter("linear", LinearLivenessAdapter)


# ---------------------------------------------------------------------------
# Anthropic (PANT-1132, GH #197). Two credentials share the `anthropic`
# provider and must not be checked the same way:
#
# * LLM API key (`sk-ant-api...`): probed with `GET /v1/models?limit=1`. The
#   Models API is free -- no tokens are billed, unlike even a 1-token Messages
#   request -- and needs the same `x-api-key` auth as every other call.
# * Claude Code OAuth setup-token (`sk-ant-oat...`, e.g. `claude-code-oauth`):
#   minted by `claude setup-token`, valid ~1 year, and only meant for Claude
#   Code. It is not sent anywhere; the check reads its expiry date from the
#   `expires_at` tag and warns ahead of it.
#
# Checked against api.anthropic.com on 2026-11-20: a bogus `sk-ant-api03-`
# key got 401 `authentication_error` from `/v1/models`, with or without the
# `anthropic-version` header.
# ---------------------------------------------------------------------------

# Reference tag: when a Claude Code OAuth setup-token expires (`YYYY-MM-DD`).
EXPIRES_AT_TAG = "expires_at"
ANTHROPIC_MODELS_URL = "https://api.anthropic.com/v1/models?limit=1"
ANTHROPIC_VERSION = "2023-06-01"
# Days before `expires_at` at which a setup-token stops reading `live`.
OAUTH_EXPIRY_WARN_DAYS = 30


def _parse_expiry(raw: str) -> Optional[int]:
    """`YYYY-MM-DD` (end of that day, UTC) or a full ISO-8601 timestamp ->
    epoch seconds. None when unparseable."""
    from datetime import datetime, timedelta, timezone

    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
            day = datetime.strptime(raw, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return int((day + timedelta(days=1)).timestamp()) - 1
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


class AnthropicLivenessAdapter:
    """Anthropic: an LLM API key gets a live probe, a Claude Code OAuth
    setup-token gets an expiry check.

    Which one a reference holds: the `liveness_kind` tag (`api-key` or
    `oauth-setup-token`), else the name (`*-api-key`; `*claude-code-oauth*`,
    `*-oauth`, `*-setup-token`), else the stored value's prefix, read inside
    the boundary. A value that is not an `sk-ant-` key is never sent.

    API key: `GET https://api.anthropic.com/v1/models?limit=1` with
    `x-api-key` and `anthropic-version`. Free (no tokens billed). 401 is
    dead. 403 (`permission_error`) is a key Anthropic accepted, so it stays
    unknown, as do 429/529/5xx. The Models API does not look at the credit
    balance: a valid key on an organization out of credit still reads live.
    An `sk-ant-admin` Admin API key is not probed: the Models API would reject
    it with 401, a false dead.

    OAuth setup-token: no request. `expires_at` past -> dead; within
    `OAUTH_EXPIRY_WARN_DAYS` -> unknown (so `liveness check` exits non-zero as
    the reminder); later -> live; no tag -> unknown. `live` here means "not
    expired", not "probed" -- a revoked setup-token still reads live. Renewal
    is manual: re-run `claude setup-token`, store the new value, update the tag."""

    provider = "anthropic"
    API, OAUTH = "api-key", "oauth-setup-token"
    KINDS: Dict[str, str] = {
        "api-key": API, "anthropic-api-key": API,
        "oauth-setup-token": OAUTH, "setup-token": OAUTH, "oauth-token": OAUTH, "oauth": OAUTH,
    }
    NOT_KEY = -1     # boundary sentinels: never a real HTTP status
    ADMIN_KEY = -2
    OAUTH_VALUE = -3

    def __init__(self, transport: Optional[Transport] = None, timeout: float = _DEFAULT_TIMEOUT,
                 now: Optional[Callable[[], float]] = None,
                 warn_days: int = OAUTH_EXPIRY_WARN_DAYS):
        self._transport = transport or _default_transport
        self._timeout = timeout
        self._now = now or time.time
        self.warn_days = warn_days

    def kind_from_name(self, ref) -> str:
        if "claude-code-oauth" in ref.name:
            return self.OAUTH
        return self.KINDS.get(credential_kind(ref, self.KINDS), "")

    def check(self, ref, resolver) -> LivenessResult:
        named = self.kind_from_name(ref)
        if named == self.OAUTH:
            return self.check_expiry(ref)

        def boundary(value: str) -> int:
            value = value.strip()
            if value.startswith("sk-ant-oat"):
                return self.OAUTH_VALUE
            if value.startswith("sk-ant-admin"):
                return self.ADMIN_KEY
            if not value.startswith("sk-ant-"):
                return self.NOT_KEY
            return self._transport("GET", ANTHROPIC_MODELS_URL,
                                   {"x-api-key": value, "anthropic-version": ANTHROPIC_VERSION},
                                   self._timeout)

        code = resolver.resolve_call("{{secret:%s}}" % ref.name, boundary)
        if code == self.OAUTH_VALUE:
            return self.check_expiry(ref)
        if code == self.ADMIN_KEY:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: sk-ant-admin Admin API key -- the Models API "
                                         "only accepts LLM API keys")
        if code == self.NOT_KEY:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail="not probed: stored value is not an Anthropic key (no sk-ant- prefix)")
        if 200 <= code < 300:
            status = LIVE
        elif code == 401:
            status = DEAD
        else:
            status = UNKNOWN
        return LivenessResult(ref.name, self.provider, status, http_status=code,
                              detail=f"GET {ANTHROPIC_MODELS_URL} -> {code}")

    def check_expiry(self, ref) -> LivenessResult:
        """Expiry-date check for a Claude Code OAuth setup-token. Reads only
        the `expires_at` tag; never resolves or sends the value."""
        raw = (getattr(ref, "tags", None) or {}).get(EXPIRES_AT_TAG, "") or ""
        prefix = "oauth-setup-token (not probed): "
        if not raw.strip():
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=prefix + f"no {EXPIRES_AT_TAG!r} tag -- set it to the token's "
                                                  "expiry date (YYYY-MM-DD, ~1 year after `claude setup-token`)")
        expires = _parse_expiry(raw)
        if expires is None:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=prefix + f"{EXPIRES_AT_TAG!r} tag is not a date (YYYY-MM-DD)")
        when = time.strftime("%Y-%m-%d", time.gmtime(expires))
        left = expires - int(self._now())
        if left < 0:
            return LivenessResult(ref.name, self.provider, DEAD,
                                  detail=prefix + f"expired {when} -- re-run `claude setup-token`")
        days = left // 86400
        if days < self.warn_days:
            return LivenessResult(ref.name, self.provider, UNKNOWN,
                                  detail=prefix + f"expires {when} (in {days} days) -- re-run "
                                                  "`claude setup-token` and update the tag")
        return LivenessResult(ref.name, self.provider, LIVE,
                              detail=prefix + f"expires {when} (in {days} days)")


register_liveness_adapter("anthropic", AnthropicLivenessAdapter)
