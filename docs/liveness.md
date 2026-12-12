# Liveness & Parity

Rotation answers "can Portunus mint a new credential?". Liveness answers the
question that went unanswered in the 2026-09-13 incident (GH #141): **does
the stored copy still work at all?** A dead Vercel deploy token and an
invalid Autumn key sat in GCP Secret Manager for months because nothing ever
exercised them.

## Liveness checks

A liveness adapter makes one cheap, authenticated, read-only call against
the provider's own API and classifies the HTTP status (the `neon` probe
connects to the database instead; see the table below):

| Verdict | Meaning |
|---|---|
| `live` | any 2xx |
| `dead` | the provider rejected the credential (by default 401 or 403) |
| `unknown` | no adapter, reference not resolvable (gated, locked, missing value), network error, or any other status (429, 5xx, ...) |

An outage or rate limit is never reported as `dead`.

The value is resolved through the normal boundary-only resolver and goes
only into the outbound request header. The response body is never read, so
a provider error that echoes the key back cannot reach a result, a log line
or the audit log. Gated and locked references are not probed: the broker's
policy check runs first and they come back `unknown`.

```sh
portunus liveness check <name> [<name> ...] [--json]
portunus liveness check --all [--json]
portunus liveness status [--failing] [--json]
```

`check` exits `0` when every probed reference is live, `2` if any is dead and
`1` if any check could not reach a verdict, so a scheduler can alert on the
exit code alone. `--all` probes every reference whose provider has a
liveness adapter and that is not dropped or revoked.

The adapter is picked from the reference's `provider` field. Set the
`liveness_provider` tag to override it, for example for an Autumn key
registered under provider `gcp` (`retag --tags` replaces the whole tags dict, so
include any existing tags):

```sh
portunus retag social-engine-prod-autumn-secret-key --tags liveness_provider=autumn
```

### The escalation clock

Every check is appended to the audit log (`liveness`, result `live:200`,
`dead:401`, ...) and recorded in `PORTUNUS_HOME/liveness-status.json` (0600).
A reference that fails keeps its `first_failed_at` and a
`consecutive_failures` count until a live check clears them, so
`portunus liveness status --failing` lists dead keys oldest first, with how
long each has been failing.

MCP equivalents: `portunus_liveness_check(names?, all?)` and
`portunus_liveness_status(failing?)`.

### Adding a provider

Most providers only need an `HTTPProbe`:

```python
from portunus.liveness import HTTPLivenessAdapter, HTTPProbe, register_liveness_adapter

register_liveness_adapter("example", lambda: HTTPLivenessAdapter(
    "example", HTTPProbe(url="https://api.example.com/v1/me")))
```

`HTTPProbe` takes `method`, `header` and `scheme` (`scheme=""` sends the raw
value, for providers that use something like `X-Api-Key`), `query_param`
(send the value as that URL query parameter instead of a header; the result's
`detail` shows only the base URL) and `dead_statuses`.

When a provider issues several credentials and only some can be sent on
their own (a token can, its OAuth client secret can't), use
`CredentialKindLivenessAdapter`. It probes only the kinds listed in
`probe_kinds`. Every other kind reads `unknown` with a reason and no
request, and `liveness check --all` skips it. The kind comes from the
reference's `liveness_kind` tag, or else from the reference name's suffix
(`event-api-prod-eventbrite-private-token` -> `private-token`). Use the provider's cheapest endpoint that needs
authentication and never returns business data. Confirm it against the
provider's API docs and a real key.

### Registered providers

| Provider | Probe | Dead | Notes |
|---|---|---|---|
| `github` | `GET https://api.github.com/rate_limit` (Bearer) | 401 only | Doesn't count against the rate limit. GitHub's 403 can mean rate-limited, so it reads `unknown`. GitHub App private keys aren't bearer tokens: they read `unknown` without a request. A stored `ghs_` installation token reads `dead` after its 1-hour expiry. See [rotation.md](rotation.md#github-per-credential-subtype). |
| `eventbrite` | `GET https://www.eventbriteapi.com/v3/users/me/` (Bearer) | 401 only | Probes `*-private-token` only. The app's API (client) key and OAuth client id/secret are not bearer tokens: `unknown`, no request. Tag `liveness_kind=private-token` on an `api-key` reference that is really a personal token. |
| `ticketmaster` | `GET https://app.ticketmaster.com/discovery/v2/classifications.json?size=1&apikey=<key>` | 401 only | Probes `*-consumer-key` only. 403 can mean a working key without the Discovery product, so it's `unknown`. The consumer secret is never sent: `unknown`. |
| `seatgeek` | `GET https://api.seatgeek.com/2/taxonomies?client_id=<id>` | 401, 403 | Probes `*-client-id` only. An invalid id gets 403 `Invalid client credentials` (code 40302). The secret is only valid next to its id: `unknown`. |
| `meetup` | none | n/a | Every Meetup reference reads `unknown` with the reason, and sweeps skip them. API-key auth was retired on 2019-08-15. The GraphQL API answers a bad token with HTTP 200 (error only in the body, which liveness never reads). Client credentials only work inside an OAuth exchange. |
| `neon` | connect + `SELECT 1` with the stored Postgres connection string | SQLSTATE class 28 (`28P01`, `28000`) | Not HTTP. Uses Portunus's own minimal Postgres client (`portunus.pgwire`, no driver to install): TLS with certificate and hostname verification, SCRAM-SHA-256 (with channel binding when offered) / MD5 / cleartext. Network/TLS errors, a suspended or deleted endpoint, or a missing database read `unknown`. Results show only `host/database` and the SQLSTATE, never the user, password or server message. Works for any Postgres URL; set `liveness_provider=neon` on a reference registered under another provider. Caught the 2026-10-16 server-side password rotation (PANT-1120). |
| `convex` | `GET <deployment>/api/check_admin_key` (`Authorization: Convex <key>`) | 401, 403 | Probes `*-deploy-key` / `*-admin-key` only. Reads nothing from the deployment. 403 is `BadDeployKey` (deleted, or for another deployment); 401 is a malformed key. The deployment URL comes from the key (`prod:<name>\|…`, `dev:<name>\|…`, admin `<name>\|…` → `https://<name>.convex.cloud`) or the `convex_url` tag. Preview and project keys don't name a deployment: without the tag they read `unknown` and nothing is sent. See [Convex](#convex). |
| `vercel` | `GET https://api.vercel.com/v5/user/tokens/current` (Bearer) | 401, or 403 with `invalidToken: true` | The token's own metadata, with no project or deployment data. Vercel uses 403 for every auth failure, including a missing token (`missingToken`), so a 403 without `invalidToken` reads `unknown`. This adapter reads the response body, but only to extract that flag and `expiresAt`. A live result shows the expiry date, and within 14 days of it the detail warns and names `portunus rotation run <name>`. A dead token can't mint its successor, so rotate before expiry: set `vercel_token_ttl_days` and rotate on a schedule shorter than that (see [rotation.md](rotation.md)). Tag a deploy token stored under `gcp` with `liveness_provider=vercel`. The dead-token response was confirmed live on 2026-09-13 and again with a bogus token on 2026-10-18. The live 200 path hasn't been confirmed against a real token yet. Not the AI Gateway key, which is `vercel-ai`. |

| `browserbase` | `GET https://api.browserbase.com/v1/projects` (`X-BB-API-Key`, raw) | 401 only | `browserbase-project-id` is config, not a key. |
| `firecrawl` | `GET https://api.firecrawl.dev/v2/team/credit-usage` (Bearer) | 401 only | Reads the team's remaining credits; scrapes nothing. 402 (out of credits) reads `unknown`. |
| `healthchecks` | `GET https://healthchecks.io/api/v3/checks/` (`X-Api-Key`, raw) | 401 only | Read-only keys work too. Hosted healthchecks.io only. Ping keys and ping URLs aren't probed, because any request to them records a ping. |
| `pexels` | `GET https://api.pexels.com/v1/curated?per_page=1` (`Authorization`, raw) | 401 only | Counts against the 200 requests/hour limit. |
| `pixabay` | `GET https://pixabay.com/api/?per_page=3&key=…` | 400 only | Pixabay only accepts the key as `?key=` and answers an invalid key with a plain 400. The request is otherwise fixed and valid, so 400 means the key. The key never appears in a result's detail. |
| `serpapi` | `GET https://serpapi.com/account.json?api_key=…` | 401 only | The Account API is free and doesn't count toward the search quota. Query-string key, kept out of the detail like Pixabay's. |
| `shippo` | `GET https://api.goshippo.com/addresses?results=1` (`ShippoToken`) | 401 only | Test and live tokens use the same host. |
| `tremendous` | `GET {host}/api/v2/funding_sources` (Bearer) | 401 only | Sandbox (`testflight.tremendous.com`) and production (`api.tremendous.com`) keys only work on their own host, so the host comes from the key prefix (`TEST_` / `PROD_`). For an older key with no prefix, set the `tremendous_env` tag to `sandbox` or `production`. With neither, the key reads `unknown` and no request is sent. |
| `vercel-ai` | `GET https://ai-gateway.vercel.sh/v1/credits` (Bearer) | 401 only | Vercel AI Gateway API key, not the Vercel deploy token. |
| `apns` | HTTP/2 `POST /3/device/<64 zeros>` to the APNs sandbox (or production) host with a JWT signed by the stored `.p8` | 403 `InvalidProviderToken` only | A push that can't be delivered. Needs the `apns_team_id` tag and the key ID. See [APNs auth keys](#apns-auth-keys). |
| `zernio` | `GET https://zernio.com/api/v1/profiles` (Bearer) | 401 only | Probes `*-api-key` only. 401 (`invalid_credentials`) is an invalid, revoked or expired key. A 403 is a valid key with its `accounts` group switched off, so it reads `unknown`. The webhook signing secret is never sent to Zernio's API: it reads `unknown` with no request, and sweeps skip it. `portunus rotate zernio` verifies it with a test delivery instead (see [zernio-rotation.md](zernio-rotation.md)). Tag a key stored under `gcp` with `liveness_provider=zernio`. |
| `stripe` | `GET https://api.stripe.com/v1/balance` (Bearer) | 401 only | Probes secret (`sk_`) and restricted (`rk_`) keys. The key type comes from the prefix inside the resolver boundary and is named in the detail (`live restricted key: GET … -> 200`), and nothing after the prefix leaves the boundary. A 403 on a restricted key means Stripe accepted it but it lacks Balance read, so it reads `live` with that note. On a secret key a 403 reads `unknown`. Publishable keys (`pk_`), webhook secrets (`whsec_`), organization keys (`sk_org_`, which need a `Stripe-Context` header) and unrecognised values read `unknown` with no request. Sweeps skip `*-publishable-key` / `*-webhook-secret` names. Tag keys stored under `gcp` with `liveness_provider=stripe`. Not confirmed against a real key yet. Rotation: `StripeRotationAdapter`, `auto` through the v2 IAM preview API (see [rotation.md](rotation.md#stripe-api-keys)). |
| `clerk` | `GET https://api.clerk.com/v1/jwks` (Bearer) | 401 only | Probes `*-clerk-secret-key` only. JWKS needs the secret key but returns only the instance's public signing keys, with no users, sessions or settings. A bogus `sk_test_` key got 401 `clerk_key_invalid` on 2026-10-18. A 403 reads `unknown`. The publishable key is public and the webhook signing secret is never sent to Clerk, so both read `unknown` with no request and sweeps skip them. A `pk_`/`whsec_` value stored under a secret-key name is also not sent, since it would read as a false `dead`. The live 200 path hasn't been confirmed against a real key yet. Tag keys stored under `gcp` with `liveness_provider=clerk`. See [Clerk](#clerk). |
| `autumn` | `POST https://api.useautumn.com/v1/plans.list` with `{}` (Bearer) | 401 with `code: invalid_secret_key` only | Lists the environment's pricing plans: no customers, subscriptions or balances. Autumn answers every auth failure with 401 (`invalid_request` for a malformed header, `no_secret_key` for none), so the adapter reads the error body, but only to extract that `code` when it is one of those three; the message echoes the start of the key and is dropped. Any other 401, 403, 429 or 5xx reads `unknown`. Probes `am_sk_live_` (production) and `am_sk_test_` (sandbox) keys, named in the detail. A publishable key (`am_pk_`), a webhook secret (`whsec_`) or any other value isn't sent, and sweeps skip `*-publishable-key` / `*-webhook-secret` names. Bogus `am_sk_live_` and `am_sk_test_` keys got 401 `invalid_secret_key` on 2026-11-23. The live 200 path hasn't been confirmed against a real key yet. Tag keys stored under `gcp` with `liveness_provider=autumn`. No rotation API. See [Autumn](#autumn). |
| `multica` | `GET <api>/api/me` (Bearer) | 401 only | Multica workspace personal access token (`mul_…`). Returns only the token owner's profile. A missing, unknown, revoked or expired PAT gets 401 `invalid token`; Multica's 403s are a temporarily disabled user or a CSRF failure, so they read `unknown`. The API base is the `multica_url` tag (a self-hosted instance's public API address), else `https://api.multica.ai`. A token sent to the wrong instance would read as a false `dead`, so tag self-hosted tokens. A stored value without the `mul_` prefix (a `mat_` run token, a session JWT) is not sent and reads `unknown`. On a live check, an `expires_at` tag (recorded by the rotation adapter, PANT-1428) adds the expiry date to the detail, with a rotate-before-then warning inside the last 14 days -- the same note the Vercel probe adds. A bogus `mul_` token got 401 from both `api.multica.ai` and a self-hosted backend on 2026-11-20, and a valid credential got 200 on the same route. See [Multica](#multica). |
| `posthog` | personal key (`phx_`): `GET <host>/api/users/@me/` (Bearer); project token (`phc_`): `POST <host>/flags/?v=2` with the token in the JSON body | 401 on every host tried | The value's prefix picks the probe: a project token sent to the private API gets 401, a false `dead`. An unprefixed value falls back to the name (`*-personal-key`, `*-project-key`, `*-project-token`) or a `liveness_kind` tag; otherwise it isn't sent. `phs_` secret keys and `*-posthog-host` / `*-posthog-tracking` config aren't probed. Hosts: the `posthog_host` tag, else US then EU Cloud. A key only works on its own region, so it's `dead` only when every host answers 401. A 403 on the personal route (missing `user:read` scope) reads `unknown`. See [PostHog](#posthog). |
| `linear` | `POST https://api.linear.app/graphql` with `{ viewer { id } }` | 401 only | Personal API key (`lin_api_…`) sent raw in `Authorization`, as Linear documents it; OAuth access token (`lin_oauth_…`) sent as Bearer. Returns only the key owner's user id. A value with neither prefix isn't sent (the wrong header form would read as a false `dead`). Linear answers rate limiting with 400 `RATELIMITED`, so 400/403/5xx read `unknown`. A bogus key got 401 `AUTHENTICATION_ERROR` on 2026-11-20. No rotation adapter: Linear has no API that issues or revokes personal API keys. See [Linear](#linear). |
| `anthropic` | LLM API key (`sk-ant-api…`): `GET https://api.anthropic.com/v1/models?limit=1` (`x-api-key` + `anthropic-version`); Claude Code OAuth setup-token: no request, expiry date only | 401 (API key); `expires_at` in the past (setup-token) | The Models API is free (no tokens billed), so it is cheaper than a 1-token Messages call. A bogus `sk-ant-api03-` key got 401 `authentication_error` on 2026-11-20. 403/429/529/5xx read `unknown`. It doesn't check the credit balance, so a valid key on an organization out of credit still reads `live`. Setup-tokens (`claude-code-oauth*`, `*-oauth`, `*-setup-token`, `liveness_kind=oauth-setup-token`, or an `sk-ant-oat` value) are never sent: the check reads the `expires_at` tag. An `sk-ant-admin` Admin API key or a non-`sk-ant-` value isn't sent either. The live 200 path hasn't been confirmed against a real key yet. See [Anthropic](#anthropic). |

Each of the long-tail probes above (PANT-1125, GH #204) returned its listed dead status for a
bogus key when it was added. They haven't been confirmed against a real live key yet, so the
first sweep on a machine that holds those keys is that confirmation. Keys under another
provider need the `liveness_provider` tag, e.g. `liveness_provider=serpapi`. Requests
carry a `portunus-liveness` User-Agent: Pexels and Pixabay reject urllib's default one with 403.

Long-tail providers with no probe yet. They read `unknown` (no adapter):

| Provider | Why not |
|---|---|
| Fly.io | The Machines API needs an org slug, and an org-scoped `FlyV1` token checked against the wrong org would read as a false `dead`. GraphQL (`api.fly.io/graphql`) returns 200 even for a bad token. |
| Grafana Cloud (stack-scoped) | Prometheus/Loki push credentials are basic auth (`username:token`) against a per-stack URL, and those are three separate references. |
| Qdrant Cloud | `qdrant-cloud-api-key` is checked against the cluster URL, which is stored separately (`qdrant-cloud-url`). A probe needs both. |
| Slack incoming webhooks | The URL is the credential. The only call is a POST to it, and a valid payload posts a message. |
| Slack OAuth app credentials | Client secret, signing secret and verification token don't authenticate any read-only call on their own. |

Autumn (#143), Linear (#196), Vercel (#144), Convex (#142) and Clerk (#145), the provider sub-issues of #141, are
the `autumn`, `linear`, `vercel`, `convex` and `clerk` rows above.

The event-source probes (PANT-1126 / #203) pick their adapter from `provider`, so they only
apply once the references carry their real provider rather than `gcp`. See
`scripts/backfill_event_api_providers.py` and [rotation.md](rotation.md#event-source-apis-used-by-event-api-meetup-eventbrite-ticketmaster-seatgeek).

## APNs auth keys

APNs (PANT-1127, GH #202) has no read-only endpoint, so the `apns` probe sends a push that can't
be delivered:

- **Token**: an ES256 JWT (`kid` = key ID, `iss` = team ID, `iat` = now) signed with the stored
  `.p8`, inside the resolver boundary. The JWT is itself a credential for an hour, so it only
  goes into the `authorization` header.
- **Request**: `POST /3/device/000…0` (64 zeros, which is no device's token) as a silent
  `background` push (`{"aps":{"content-available":1}}`, priority 5) with `apns-expiration: 0`,
  so APNs doesn't store or retry it either. Nothing reaches a device or a Push Notifications
  Console delivery log.
- **Why it works**: APNs checks the provider token before the device token. A freshly generated
  key that Apple never issued got `403 InvalidProviderToken` on both hosts, with or without
  `apns-topic` (checked 2026-10-18). A key APNs accepts gets past that and the request is refused
  for the device token: `400 BadDeviceToken`. The live half hasn't been confirmed against a real
  key yet, so the first check on a machine that holds one is that confirmation.

| Response | Verdict |
|---|---|
| any 2xx; 400 `BadDeviceToken`, `DeviceTokenNotForTopic`, `MissingTopic`, `BadTopic`, `TopicDisallowed`; 410 `Unregistered` | `live` (authentication passed) |
| 403 `InvalidProviderToken` | `dead` |
| 403 `BadEnvironmentKeyIdInToken` (key limited to the other environment), `UnrelatedKeyIdInToken`, `ExpiredProviderToken` (local clock off by over an hour), 429, 5xx, anything else | `unknown` |

Like `vercel`, this probe reads the response body, because APNs puts the reason there.
The body is a fixed `{"reason": "..."}` object that never echoes the token. Only a reason on
Apple's documented list (`APNS_REASONS`) reaches the result. Anything else shows as
`(unrecognised)`.

Configuration, all as reference tags (`retag --tags` replaces the whole dict):

| Tag | Required | Meaning |
|---|---|---|
| `liveness_provider=apns` | if `provider` isn't `apns` | picks this probe |
| `apns_team_id` | yes | the 10-character Team ID (the JWT `iss`) |
| `apns_key_id` | unless the name ends in it (`apns-authkey-B9FVCQ4GB4`) | the 10-character key ID |
| `apns_env` | no | `sandbox` (default) or `production`. Matters only for environment-limited keys. |
| `apns_topic` | no | the app's bundle ID. Sent as `apns-topic`. Set it for topic-specific keys. |

Without the team ID or key ID, a key reads `unknown` with no request, and `--all` skips it. A
wrong team ID or key ID reads `dead`, just like a revoked key, so check the tags before
re-issuing.

APNs speaks only HTTP/2, which the standard library can't do, so the probe needs the optional
`h2` package: `pip install 'pantheon-portunus[apns]'`. Without it every APNs check reads
`unknown` with that instruction. Each check opens its own connection and makes one request.
Apple disconnects connections that pile up errors such as `BadDeviceToken`, and limits token
changes to one every 20 minutes *per connection*, so neither touches the production push
server's connections. A daily sweep is plenty: the key doesn't expire, it only gets revoked.

Re-issue runbook: [mobile-credentials-runbook.md](mobile-credentials-runbook.md#apns-auth-key-p8).

## Clerk

Clerk (PANT-1148, GH #145) stores three kinds of value per instance:
`*-clerk-secret-key`, `*-clerk-publishable-key` and `*-clerk-webhook-secret`.
Only the secret key is a credential that authenticates a read-only call, so
it's the only one probed (see the `clerk` row above):

```sh
portunus retag social-engine-prod-clerk-secret-key --tags liveness_provider=clerk
portunus liveness check social-engine-prod-clerk-secret-key
```

**Parity.** The secret and publishable keys are both synced to Vercel
(`CLERK_SECRET_KEY`, `NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY`), so their copies can
drift the way the Autumn key did. `portunus parity check` can compare the
vault/`ref` copy with `gcp` and any `convex:` env var today. There's no
`vercel:` parity target yet, so the Vercel copy can't be compared through
Portunus. A dead Vercel copy only shows up as auth failures in the deployed
app.

**Rotation.** The Backend API has no endpoint for rotating the instance
secret key. Its `rotate` endpoints cover machine secret keys, OAuth
application secrets and SCIM directory keys only. The Clerk
[Platform API](https://github.com/clerk/openapi-specs/blob/main/platform/beta.yml)
does have `POST /v1/platform/applications/{id}/rotate_secret_keys` and a
per-instance variant, with `delay_old_secrets_expiration_hours` for overlap.
It's in private beta and needs a Platform API access token, not the instance
secret key, so auto-rotation isn't built. Rotate in the Clerk Dashboard
(**API keys**) and re-sync every copy.

**Platform config changes (CLI fallback, PANT-1433 / PANT-1435).** Operations
that require the Clerk Platform API (such as changing production `sign_up_mode`)
are not backed by a private-beta Platform API key in Portunus. Use the human-driven
Clerk CLI fallback instead: `clerk auth login` (browser OAuth) followed by
`clerk config patch` (or `clerk api /platform/... --platform`). Do not store a
Clerk CLI browser session in `OAuthBackend`.

## Vercel

Agents must resolve a scoped Vercel access token (`vcp_...`) through Portunus
rather than running `vercel login` or `vercel env pull`. Token liveness and
14-day expiry warnings are probed by the `vercel` adapter (`GET /v5/user/tokens/current`)
and surfaced in `portunus health` from `liveness-status.json` (dead tokens
degrade health; near-expiry tokens emit an advisory warning with the
`portunus rotation run <ref>` command).

## Autumn

Autumn (PANT-1150, GH #143) is the key from the 2026-09-13 incident:
`social-engine-prod-autumn-secret-key` in GCP Secret Manager had been invalid
for about 4.5 months, and Autumn rejected it with
`401 {"code":"invalid_secret_key", ...}`. Production kept working only because
Convex held a different, valid copy (see [Parity](#parity)).

```sh
# --tags replaces the whole dict: include any tags the reference already has
portunus retag social-engine-prod-autumn-secret-key --tags liveness_provider=autumn
portunus liveness check social-engine-prod-autumn-secret-key
#   DEAD     social-engine-prod-autumn-secret-key  provider=autumn  live secret key: POST https://api.useautumn.com/v1/plans.list -> 401 (invalid_secret_key) -- regenerate it in the Autumn dashboard and re-sync every copy  failing for 9s
portunus liveness status --failing
#   DEAD     social-engine-prod-autumn-secret-key  provider=autumn  checked 1s ago  failing for 9s (2 checks)
```

`check` exits `2` on a dead key, and the reference stays in
`liveness status --failing` with its `first_failed_at` until a live check
clears it. That is the escalation clock described above. Scheduled sweeps
belong to #141.

**Why only `invalid_secret_key` is dead.** Checked against
`api.useautumn.com` on 2026-11-23: a well-formed but unknown key gets 401
`invalid_secret_key`, a value without the `am_sk_` prefix gets 401
`invalid_request` ("Invalid authorization token prefix") and a request with no
key gets 401 `no_secret_key`. Autumn authenticates before routing, so an
unknown path gets the same answers. The adapter keeps the `code` only when it
is one of those three, and never reads a 2xx body.

**Probe route.** The ticket proposed `GET /v1/customers?limit=10`. The
current API is RPC-style (`POST /v1/<resource>.<method>`), and listing
customers returns customer data, so the probe uses `POST /v1/plans.list`
instead, which returns only the pricing catalog.

**Rotation.** Autumn has no API that rotates or regenerates an
organization's secret key. The `keys` API (`mint`, `refresh`, `revoke`) only
handles per-customer `am_jwt_` tokens, `atmn login` writes keys through a
browser sign-in, and the Platform API only creates keys for new tenant
organizations. So Portunus can only detect and alert: a human regenerates the
key in the Autumn dashboard, then updates every copy (GCP Secret Manager, the
Convex `AUTUMN_SECRET_KEY` env var, ...) and confirms with
`portunus parity check`.

## Multica

Multica (PANT-1128, GH #201) is the Hive planning-dispatch integration, so a dead
`dostal-tech-multica-pat-token` silently breaks planning dispatch rather than a customer-facing
app. The `multica` probe (see the row above) makes it show up in
`portunus liveness status --failing` instead:

```sh
# --tags replaces the whole dict: include any tags the reference already has
portunus retag dostal-tech-multica-pat-token \
  --tags "liveness_provider=multica,multica_url=https://api.multica.ai"
portunus liveness check dostal-tech-multica-pat-token
```

Leave out `multica_url` for Multica Cloud. For a self-hosted instance, set it to that instance's
API address, the same value as the CLI's `server_url`.

PATs expire. A PAT created in **Settings → API Token** expires after 30 days, 90 days (the
default), 1 year, or never. Only the CLI and daemon renew their own PAT automatically, so a PAT
stored in Portunus will expire unless something renews it. Once it expires the probe reads
`dead` with 401. The rotation adapter (PANT-1428) records the PAT's `expires_at` in the
reference's `expires_at` tag, and a live check appends the date to its detail with a
rotate-before-then warning inside the last 14 days -- the same note the Vercel probe adds.
Re-issue runbook and rotation status:
[rotation.md](rotation.md#multica-personal-access-tokens).

## Anthropic

Anthropic (PANT-1132, GH #197) has two credentials under the `anthropic` provider, with
different renewal paths, so they get different checks. Neither can be rotated by Portunus: both
are `manual` in the [rotation matrix](provider-rotation-matrix.md#anthropic-llm-api-key).

- **LLM API key** (`sk-ant-api…`, e.g. `social-engine-prod-anthropic-api-key`): probed with
  `GET /v1/models?limit=1`. The Models API needs the same `x-api-key` auth as the Messages API but
  bills no tokens, so it is the cheapest real authenticated request. 401 is `dead`. A 403
  (`permission_error`) means Anthropic accepted the key, so it reads `unknown`, like 429, 529 and
  5xx. The Models API doesn't look at billing: a key whose organization has run out of credit still
  reads `live`.
- **Claude Code OAuth setup-token** (`sk-ant-oat…`, `claude-code-oauth`,
  `claude-code-oauth-ffevents-hive`): minted by `claude setup-token`, valid about a year, and only
  meant for Claude Code. It is not sent to any API. The check reads the reference's `expires_at` tag
  (`YYYY-MM-DD` or an ISO-8601 timestamp) instead:

  | `expires_at` | Verdict |
  |---|---|
  | in the past | `dead` |
  | within 30 days | `unknown`, and the detail says to re-run `claude setup-token` |
  | later | `live` (meaning "not expired", not "probed": a revoked setup-token still reads `live`) |
  | missing or not a date | `unknown` |

  The `unknown` verdict makes `portunus liveness check` exit `1`, which is the reminder.

Which check runs: the `liveness_kind` tag (`api-key` or `oauth-setup-token`), else the name, else
the value's prefix (read inside the resolver boundary, never returned).

```sh
# --tags replaces the whole dict: include any tags the reference already has
portunus retag claude-code-oauth --tags "expires_at=2027-10-01"
portunus liveness check claude-code-oauth social-engine-prod-anthropic-api-key
```

After re-issuing a setup-token, store the new value and move `expires_at` forward a year.

## Linear

Linear (PANT-1133, GH #196) keys are a standing credential with no rotation path: Linear's API
can't issue or revoke **personal** API keys (`lin_api_…`), only OAuth application tokens, so the
rotation capability is `manual` and stays that way. Don't re-research it; the evidence is in
[rotation.md](rotation.md#linear-personal-api-key) and
[provider-rotation-matrix.md](provider-rotation-matrix.md#linear-personal-api-key). Liveness is
the only automated check Portunus can give these keys, so a dead one shows up in
`portunus liveness status --failing` instead of in a broken integration:

```sh
# --tags replaces the whole dict: include any tags the reference already has
portunus retag event-api-prod-linear-api-key --tags "liveness_provider=linear"
portunus liveness check event-api-prod-linear-api-key
```

References registered with `provider=linear` don't need the tag. Checked against Linear on
2026-11-20: a bogus key (raw or Bearer) and a missing header all got 401 `AUTHENTICATION_ERROR`.
The live 200 path hasn't been confirmed against a real key yet.

## PostHog

PostHog (PANT-1130, GH #199) issues two credentials that are easy to confuse:

- the **project token** (`phc_…`, "project API key"): public, write-only, embedded in apps to send
  events. Probed with `POST /flags/?v=2`, the route the SDKs call with it. That records no event and
  creates no person, but PostHog counts it as one feature-flag request.
- the **personal API key** (`phx_…`): a developer's key for the private API. Probed with
  `GET /api/users/@me/`, which returns only the key owner's profile.

The private API answers a project token with 401, so probing every PostHog key the same way would
report every healthy project token as `dead`. The probe reads the value's prefix inside the
resolver boundary and picks the route from it.

```sh
# --tags replaces the whole dict: include any tags the reference already has
portunus retag mdostal-com-posthog-project-key --tags "liveness_provider=posthog"
portunus liveness check mdostal-com-posthog-project-key
# self-hosted, or to pin one Cloud region:
portunus retag ffe-posthog-api-key --tags "liveness_provider=posthog,posthog_host=https://eu.posthog.com"
```

Checked against PostHog Cloud on 2026-11-20: a bogus `phx_` key got 401 from `/api/users/@me/` on
both regions, a bogus `phc_` token got 401 from `/flags`, and a real project token got 200 from its
own region and 401 from the other one.

Rotation is a separate question; see
[provider-rotation-matrix.md](provider-rotation-matrix.md#posthog-project-token-and-personal-api-key).
The project token can be reset over the API (hard cutover, no overlap). A personal API key can't
manage keys at all, so it is rolled by hand.

## Parity

`portunus.liveness.parity_check(ref_name, fetchers)` compares one
reference's value across several targets, such as GCP Secret Manager, the
local vault or a Convex deployment. Each target is a zero-argument fetcher
that returns the target's live value. Use `backend_fetcher(backend, sm_name)`
for any Portunus backend.

Values are compared through an HMAC under a random key generated for that
call alone, and each value is dropped before the next fetch. The result only
contains target names grouped by equal value, plus the exception type of any
target that could not be read. It never contains a value, or a fingerprint
that could be compared across runs:

```python
ParityResult(ref_name="autumn-secret-key",
             groups=(("convex", "vercel"), ("gcp",)),  # gcp has drifted
             errors={})
```

A fetcher wrapped in `digesting()` is handed the per-call HMAC instead and
returns the digest, so the value can be digested inside a resolver boundary
and never come back up the stack. `reference_fetcher(resolver, name)` (the
reference's own value, broker policy first), `policy_backend_fetcher(broker,
backend, ref)` (its copy in one specific backend, policy first) and
`convex_env_fetcher(resolver, deploy_key_ref, VAR)` are all digesting.

### `portunus parity check`

```sh
portunus parity check <name> [<name> ...] [--target SPEC ...] [--json]
portunus parity check --all [--json]
```

Targets come from the reference's `parity_targets` tag (space-separated:
`retag --tags` splits on commas), or
from `--target`, which replaces the tag. `--all` covers every reference with
the tag.

| Spec | Reads |
|---|---|
| `ref` | the reference's own value, resolved as normal through its routed backend |
| `gcp[:<project>]` | its copy in GCP Secret Manager (project defaults to the reference's own) |
| `local` | its copy in the local encrypted vault |
| `convex:<deploy-key-ref>[:<VAR>]` | env var `VAR` on the Convex deployment that deploy key belongs to. `VAR` defaults to the reference's single `injected_as` name |

Every target is read under the same broker policy as a resolve, so a gated or
dropped reference reads as an error, not a value. The exit code is `0` when
every reference is in sync, `2` if any has drifted and `1` if a target could
not be read or a spec is malformed. Each run is audited (`parity`, result
`in_sync` / `drift` / `error`). MCP: `portunus_parity_check(names?, all?, targets?)`.

The 2026-09-13 incident, as a parity check:

```sh
portunus retag social-engine-prod-autumn-secret-key \
  --tags "liveness_provider=autumn,parity_targets=gcp convex:social-engine-prod-convex-deploy-key:AUTUMN_SECRET_KEY"
portunus parity check social-engine-prod-autumn-secret-key
#   DRIFT    social-engine-prod-autumn-secret-key  agree: convex:social-engine-prod-convex-deploy-key  |  gcp
```

Parity only says the copies disagree, not which one is right. Run
`portunus liveness check` on the reference to find out whether the vault/GCP
copy still works. Pick the copy to keep before re-syncing: in the incident,
pushing GCP to Convex would have overwritten the working key.

## Convex

Convex's deploy key is a standing credential, not something Portunus rotates
(see below). What Portunus does with it:

- **Liveness.** `portunus liveness check <deploy-key-ref>` sends the key to
  `GET https://<deployment>.convex.cloud/api/check_admin_key`, the endpoint
  the Convex dashboard uses to validate a key. It reads no data and no env
  vars, and answers 200 for a valid key of any permission level.
- **Parity.** `convex:<deploy-key-ref>:<VAR>` targets read
  `GET /api/v1/list_environment_variables` from the
  [Deployment Platform API](https://docs.convex.dev/deployment-platform-api)
  with `Authorization: Convex <deploy key>`. That API has no
  single-variable read, so the whole listing is fetched, `VAR` is digested
  inside the deploy key's boundary, and the rest is dropped. An error
  response's body is never read. A key with read-only permissions is enough.
  The CLI (`npx convex env get`) is not used.

The deployment is taken from the key: `prod:<name>|…` and `dev:<name>|…`
deploy keys and `<name>|…` admin keys map to `https://<name>.convex.cloud`.
Preview (`preview:<team>:<project>|…`) and project (`project:…`) keys name a
project, not a deployment, so they need the `convex_url` tag. Set the tag too
for a deployment that isn't at the default host (for example one in another
region). A key sent to the wrong deployment gets 403, which would read as a
false `dead`.

Not covered yet: rotating the deploy key itself. Convex's Management API has
`create_deploy_key` and `delete_deploy_key` (team access token), but rotating
through them hasn't been built or tested. That is a follow-up.
