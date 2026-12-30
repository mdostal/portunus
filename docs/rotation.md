# Rotation Guide

This document answers: **what rotates automatically, what doesn't, and what you need to do by hand.**

---

## Non-destructive default

Portunus rotation is **non-destructive by default**: the old credential is never revoked or retired
unless you explicitly pass `--retire-old`. Most rotation operations add the new credential and verify
it first, then optionally retire the old one as a separate step.

**Why**: a mid-rotation failure (network error, provider-side reject, vault write failure) with
a prematurely revoked old credential leaves you locked out. The non-destructive default means
a failed rotation always leaves the old credential valid, so you can retry safely. Use `--retire-old`
only when you have confirmed the new credential works and are ready to revoke the old one.

**OAuth refresh token rotation is a special case**: the provider itself rotates the refresh token
as part of the grant (`--retire-old` is meaningless and rejected — there is no superseded
credential to retire, because the old token is already spent at the moment the provider returns a
new one).

---

## Provider capability matrix

| Provider | Credential type | Capability | Notes |
|---|---|---|---|
| `oauth` (any provider) | OAuth 2.0 refresh token | **auto** | `OAuthRefreshRotationAdapter` wraps `OAuthBackend` — one job drives every stored credential. Provider-returned `refresh_token` rotation is persisted immediately. |
| `vercel` | Personal / team access token | **auto** | `VercelRotationAdapter`: create → verify (read-only `GET /v5/user/tokens/current` must return the new token's id) → store. `--retire-old` **deletes** the old token — Vercel has no disable. Proactive rotation of a still-valid token only; a dead token is a liveness problem (GH #144). See [Vercel access tokens](#vercel-access-tokens). **Not** a Vercel AI API key (unknown). |
| `github` (classic PAT, `ghp_`) | Personal access token (classic) | **manual** | No create/reissue API — GitHub issues classic PATs through its web UI only. See [GitHub](#github-per-credential-subtype). |
| `github` (fine-grained PAT, `github_pat_`) | Fine-grained personal access token | **manual** | The org API can only *revoke* a fine-grained PAT's access, never create or reissue one. |
| `github` (OAuth App token, `gho_`, your own App) | OAuth App user token | **auto** | `GitHubRotationAdapter` resets it via `PATCH /applications/{client_id}/token`. Needs your OAuth App's client secret; destructive by nature, so requires `--retire-old`. |
| `github` (`gh auth login` token, `gho_`) | gh CLI OAuth token | **manual** | Issued by GitHub CLI's own OAuth App — only GitHub holds that client secret, so reset is impossible. Re-run `gh auth login` and re-store. |
| `github` (GitHub App user token, `ghu_`/`ghr_`) | Expiring user-to-server token | not applicable | Rotated by the OAuth refresh grant — store the bundle via `portunus oauth store` and the `oauth` adapter handles it. |
| `github` (installation token, `ghs_`) | GitHub App installation token | not applicable | GitHub expires it after 1 hour; it's re-minted from the App's private key. Nothing to rotate. |
| `github` (App private key) | GitHub App private key (PEM) | **manual** | Generate/delete is UI-only in the App's settings page. |
| `neon` | Postgres connection string (role password) | **auto** | `NeonRotationAdapter`: reset the role password via the Neon API → store the connection string with only its password replaced → wait for Neon's operations → verify with a real connect + `SELECT 1`. A reset is destructive by design (no add-then-retire path), so it requires `--retire-old`. Needs `neon_project_id`, `neon_branch_id` and `neon_api_key_ref` tags; see [Neon Postgres connection strings](#neon-postgres-connection-strings). Liveness: the `neon` probe. |
| `mongodb-atlas` | MongoDB Atlas connection URI (database user) | **auto** | `MongoDBAtlasRotationAdapter`, via the Atlas Admin API v2. Default `new-user` mode is non-destructive: copy the user's roles/scopes into a sibling user `<name>-rot<ts>` → verify with a real connection (`ping`) → store the URI (and optional companion username/password refs) → `--retire-old` **deletes** the old user. `password` mode changes the password in place and requires `--retire-old`. Needs `atlas_group_id` and `atlas_admin_ref` tags, plus `pip install 'pantheon-portunus[mongodb]'` for the verify step; see [MongoDB Atlas connection URIs](#mongodb-atlas-connection-uris). |
| `upstash` | Redis REST token (standard; read-only optional) | **auto** | `UpstashRotationAdapter`: check (Developer API `GET /redis/database/{id}` must return the stored token) → `POST /redis/reset-password/{id}` → store the new REST token → verify with a REST `PING`. The reset also regenerates the read-only token and the Redis password, revokes the old ones at once and restarts the database, so it requires `--retire-old`. Needs `upstash_database_id`, `upstash_api_key_ref` and `upstash_email_ref` (or `upstash_email`) tags; see [Upstash Redis REST tokens](#upstash-redis-rest-tokens). **Not** the Developer API key itself (unknown). |
| `zernio` | API key; webhook signing secret | **auto** | `ZernioRotationAdapter` / `portunus rotate zernio`: rotates **and pushes** to every env-var target (Vercel, Convex) in order. API key: create (copies scope/profiles/permission) → verify (`GET /v1/profiles`) → store → push → `--retire-old` **deletes** the old key. Webhook secret: Portunus generates it → push to receivers (Vercel production redeployed) → `PUT /v1/webhooks/settings` → test delivery must be accepted → rejected deliveries redelivered; `--rollback` restores the previous secret. See [zernio-rotation.md](zernio-rotation.md). |
| `github-password` | Web account password (sign-in) | **auto** | `InboxResetRotationAdapter` / `portunus reset <name>`: request GitHub's reset email → read the link from the account's AgentMail inbox → store a new password → submit it headless. Stops before changing anything on a captcha. See [inbox-reset.md](inbox-reset.md). |
| `stripe` | Secret (`sk_`), restricted (`rk_`) and publishable (`pk_`) API key | **auto** | `StripeRotationAdapter`: roll through Stripe's v2 IAM API (**public preview**) with a grace window → decrypt the new secret locally → verify (key metadata must be `active`; a secret key must authenticate `GET /v1/balance`) → store. `--retire-old` **expires** the old key right after the new one is stored; without it the old key expires on its own when the grace window ends. Needs the `stripe_key_id` tag; see [Stripe API keys](#stripe-api-keys). Liveness: the `stripe` probe, which also reports each key's type from its prefix. |
| `linear` (personal API key) | Personal API key | **manual** | Linear's rotation API covers OAuth *application* tokens only — personal API keys have no programmatic rotation path. Human re-issue required: generate a new key in Linear settings, update the stored credential via `portunus oauth store` (if OAuth-shaped) or `portunus drop --backend local`. |
| `sanity` | Sanity project API token | **auto** | Creates and verifies a viewer or editor token using a separate project management reference. Supports `rotation roll` with Vercel and Secret Manager. See [Sanity project tokens](#sanity-project-tokens). |
| `resend` | API key (`re_...`) | **auto** | `ResendRotationAdapter`: create → verify (read-only `GET /api-keys`, sends no email) → store. `--retire-old` **deletes** the old key — Resend has no disable. Needs `tags["resend_api_key_id"]` for `--retire-old`; see [Resend API keys](#resend-api-keys) below. |
| `convex` | Deploy key (`prod:` / `dev:`) | **auto** | `ConvexRotationAdapter`: create (`POST /v1/deployments/{deployment}/create_deploy_key`) → verify (`GET <deployment>/api/check_admin_key`) → store. `--retire-old` **deletes** the old key (`POST /v1/deployments/{deployment}/delete_deploy_key`). Needs `tags["convex_token_ref"]` (team/personal access token) and `tags["convex_deploy_key_name"]` for `--retire-old`. Admin keys are irrevocable and cannot be rotated. |
| `grafana-cloud` (org access policy token) | Grafana Cloud access policy token (`glc_...`) | **auto** | `GrafanaCloudRotationAdapter`: create a sibling token under the same access policy → verify (read-only GET with the new token) → store. `--retire-old` **deletes** the old token — the API has no disable. Needs `grafana_access_policy_id` + `grafana_region` tags; see [Grafana Cloud access policy tokens](#grafana-cloud-access-policy-tokens). **Not** a self-hosted Grafana admin password (manual) or a stack data-source credential (unknown). |
| `youtrack` (JetBrains Hub permanent token) | `perm:...` token for the YouTrack REST API | **auto** | `YouTrackRotationAdapter` drives `create → verify → store` against the Hub REST API. `--retire-old` **deletes** the old token (Hub has no disable). Needs a Hub URL tag and `hub_token_id`; see below. |
| `gcp` (service-account key) | Service account JSON key | **auto** | `GCPServiceAccountKeyRotationAdapter` drives the full `create → verify → store` cycle. Retirement is opt-in via `--retire-old` (disables the superseded key; deletion is deferred to a future grace-period sweep). The `iam_account` tag on the reference must be set to the service account email. |
| `google-api-key` | Google Cloud API key (`AIza...`) | **auto** | `GoogleCloudAPIKeyRotationAdapter`: copies the old key's restrictions → create → verify (`keys:lookupKey`, plus an optional live probe) → store. `--retire-old` **deletes** the old key, which Google can undelete for 30 days. Refuses a stored value that is a service-account JSON key. Needs `apikeys.googleapis.com` enabled; see [Google Cloud API keys](#google-cloud-api-keys) below. |
| `multica` | Workspace personal access token (`mul_…`) | **auto** | The stored PAT mints its own successor (`POST /api/tokens`), which is verified (`GET /api/me`), stored, and (with `--retire-old`) revoked (`DELETE /api/tokens/{old_id}`, the old id found by matching `token_prefix` in `GET /api/tokens`). A `multica_rotation_mode=keep-alive` tag renews the stored token in place instead (`POST /api/tokens/current/renew`). Liveness: the `multica` probe, which warns ahead of the `expires_at` tag the adapter records. See [Multica personal access tokens](#multica-personal-access-tokens). |
| `sentry` | User / org / internal-integration auth token | **manual** | Sentry's token endpoints accept session auth only and reject any bearer token, so no admin credential can mint or revoke a token. `SentryRotationAdapter` is registered so `rotation run` prints the human re-issue steps. See `provider-rotation-matrix.md`. |
| `n8n` (self-hosted) | Encryption key (`N8N_ENCRYPTION_KEY`) / basic-auth user + password | **manual** | Startup config, not provider tokens. The encryption key protects every credential stored in n8n: rotate it only as a planned, attended operation (decrypt all → re-encrypt all → restart), never on a schedule. Basic auth is ignored on n8n 1.0+. See the [n8n rotation runbook](n8n-rotation-runbook.md). |
| `meetup` | OAuth client id/secret; legacy API key | **manual** | OAuth clients are managed only in Meetup's web UI (Meetup Pro required). API-key auth was retired on 2019-08-15, so a stored key can't work. See [Meetup](#meetup-oauth-client-and-retired-api-key). |
| `eventbrite` | Private token, API (client) key, OAuth client secret | **manual** | Developer portal only. See [Eventbrite](#eventbrite-private-token-and-oauth-app-credentials). |
| `ticketmaster` | Consumer key / consumer secret | **manual** | Developer portal (*My Apps*) only; no developer-facing key API. See [Ticketmaster](#ticketmaster-consumer-key-and-secret). |
| `seatgeek` | Client id / client secret | **manual** | seatgeek.com/account/develop only; the Platform API is read-only. See [SeatGeek](#seatgeek-client-credentials). |
| `apns` / Apple / Android | APNs auth key, App Store Connect API key, code-signing certificate + profile, Android keystore | **manual** | Apple has no key/certificate API, and an Android keystore is self-generated. Only the APNs key has a liveness probe (`apns`). See [Mobile app signing & push credentials](#mobile-app-signing-push-credentials-apple-android). |

> **Capability vocabulary:**
> - `auto` — a programmatic rotation path exists and Portunus has a real adapter for this credential type.
> - `manual` — no programmatic rotation path exists for *this credential type* (even if other credential types from the same provider are rotatable). **Human re-issue is permanently required** — this is not a backlog item, it is an inherent provider limitation.
> - `not applicable` — the credential is short-lived or rotated by some other mechanism; there is nothing for a rotation adapter to do.
> - `stub` — a real adapter has not been built yet; the provider's programmatic rotation story may or may not exist.

---

## Gated items

An agent needs the owner's approval to rotate a gated item:
`portunus request-approval <name> --action rotate --purpose "..."`. The prompt shows where the value is
sent. The tags on this page can then be changed only by the owner. See
[Access control](access-control.md#approval-windows).

---

## OAuth refresh token rotation

OAuth credentials stored via `portunus oauth store` are automatically eligible for periodic
refresh through `run_periodic_oauth_refresh()`. No per-provider or per-credential job is needed
— the single adapter iterates `list_oauth_credentials()` and drives every entry.

What happens on each rotation run:

1. `OAuthBackend.access()` calls the provider's token endpoint with the stored `refresh_token`.
2. A fresh `access_token` is minted (this is what callers normally get at resolution time).
3. If the provider returns a new `refresh_token` in the response (some providers, confirmed live
   for Codex CLI's subscription login against `auth.openai.com/oauth/token`, rotate the refresh
   token on every use), the new token is persisted back via `store_oauth_credential` immediately —
   using the spent token for a future refresh would fail.

**The adapter never implements its own refresh grant.** The same `OAuthRefreshTokenAuth` path
that mints at resolution time is the rotation path — one implementation, no drift.

---

## Manual providers

The following providers have **no auto-rotation path** for their stored credential type.
No adapter exists, and none can be built without a provider-side API that doesn't exist.
Human re-issue is the only option.

### Linear (personal API key)

Linear's API supports rotating OAuth *application* tokens (tokens issued to an OAuth app), but
**personal API keys** (the `lin_api_...` tokens generated in account settings) have no
programmatic rotation endpoint. If you store a Linear personal API key in Portunus, you must:

1. Generate a new key in your [Linear API settings](https://linear.app/settings/api).
2. Re-store it: `portunus drop <name> <sm_name> --backend local` (or via the UI).
3. Revoke the old key in Linear settings.

This is final: don't re-research it (evidence: [provider-rotation-matrix.md](provider-rotation-matrix.md#linear-personal-api-key)). What Portunus can do is tell you when a stored key has stopped working: the `linear` liveness probe, see [liveness.md](liveness.md#linear).

### n8n (encryption key, basic auth)

Both are startup configuration values with no provider API. The encryption key is the
highest-blast-radius manual rotation here: rotated carelessly, every credential stored inside n8n
becomes unreadable. Never put it on a schedule. Follow the
[n8n rotation runbook](n8n-rotation-runbook.md), which also explains why the basic-auth values
do nothing on n8n 1.0+.

### Event-source APIs used by `event-api` (Meetup, Eventbrite, Ticketmaster, SeatGeek)

`event-api` stores these in GCP Secret Manager (`example-project`) as
`event-api-{dev,prod}-<provider>-*`. None of the four providers has an API
for issuing or rotating these credentials (research:
[provider-rotation-matrix.md](provider-rotation-matrix.md)), so rotating
one is always a human re-issue. Portunus can't write a new value to a GCP
backend, so step 3 of each runbook is a `gcloud` call made by a human.

**Before the first rotation**, backfill the real provider. These references were
imported as `provider=gcp` (the vault backend), which also makes
`rotation run` pick the GCP service-account adapter for them:

```sh
python3 scripts/backfill_event_api_providers.py          # dry run: lists what changes
python3 scripts/backfill_event_api_providers.py --apply  # sets provider only; tags/values untouched; audited as `retag`
```

Shared re-issue procedure (provider-specific steps below):

1. Re-issue the credential in the provider's UI (below). Keep the old one working.
2. Write the new value to a file with mode 0600. Don't paste it into a shell
   argument or an agent chat.
3. Add it as a new Secret Manager version (the old version stays as a rollback):
   `gcloud secrets versions add <sm_name> --project=example-project --data-file=<file>`, then `shred -u <file>`.
4. `portunus liveness check <name>` where the credential kind has a probe
   (see [liveness.md](liveness.md#registered-providers)). It should read `live`.
5. Redeploy or restart `event-api` so it reads the new version, and check it
   (event ingestion for that source succeeds). This repo doesn't document how
   `event-api` loads secrets; check its deploy config.
6. Revoke the old credential in the provider's UI, then disable the previous
   Secret Manager version: `gcloud secrets versions disable <old-version> --secret=<sm_name> --project=example-project`.
7. Do `dev` before `prod`. Each env has its own references, and usually its own app registration.

#### Meetup (OAuth client and retired API key)

- **`event-api-*-meetup-key`**: Meetup retired API-key auth on 2019-08-15,
  so this value can't authenticate any Meetup endpoint. Don't re-issue it.
  Confirm `event-api` no longer reads it (grep its source and deploy config),
  then retire the reference (`portunus state <name> revoked`) and delete the
  secret from `example-project`. If `event-api` still reads it, that Meetup
  integration is already broken and needs moving to OAuth.
- **`event-api-*-meetup-client-{id,secret}`**: in Meetup's OAuth client
  settings (meetup.com/graphql/oauth/list; needs the Meetup Pro account that
  owns the client), reset the client secret, or create a new client if the page
  doesn't offer a reset. A new client means a new `client-id` too, plus
  re-registering the redirect URI. The client id isn't secret: it changes
  only with a new client. Store the new value(s) using steps 2–6. Note: a
  lapsed Pro subscription disables every client under it, which looks
  exactly like a revoked secret.
- Liveness: none possible. Meetup's GraphQL API answers an invalid token
  with HTTP 200 and the error only in the body, and client credentials only
  work inside an OAuth exchange. `liveness check` reports these as
  `unknown` with the reason, and `--all` skips them.

#### Eventbrite (private token and OAuth app credentials)

Everything is on the Eventbrite account's *API Keys* page
(eventbrite.com/platform/api-keys, or Account Settings > Developer Links > API Keys), per app:

- **`*-eventbrite-private-token`** (personal OAuth token): regenerate it
  there. Assume the old one stops working as soon as it's regenerated
  (not verified: whether Eventbrite allows any overlap), so update Secret
  Manager straight away (steps 2–5), or do it in a quiet window. The
  liveness probe (`GET /v3/users/me/`) covers this one.
- **`*-eventbrite-api-key`** (the app's client key) and
  **`*-eventbrite-oauth-client-{id,secret}`**: there is no in-place reset.
  Create a new API key / app on the same page, switch `event-api` to it
  (steps 2–5), then delete the old app (step 6). Users who authorized the old
  app via OAuth must re-authorize.
- If a stored `*-eventbrite-api-key` is really a personal token, tag it
  `liveness_kind=private-token` so liveness probes it. `retag --tags`
  replaces the whole dict, so include any existing tags.

#### Ticketmaster (consumer key and secret)

- Developer portal: developer-account.ticketmaster.com, then *My Apps*, then the app
  used by `event-api`. Regenerate the key if the app page offers it,
  otherwise create a new app with the same API products. (Not verified
  without a logged-in account: which of the two the portal offers.) A new app gets a new
  key *and* secret, so update both references together.
  `*-ticketmaster-callback-url` is config. Change it only if the new app's
  redirect URL differs.
- Liveness: `*-ticketmaster-consumer-key` is probed with
  `GET /discovery/v2/classifications.json?size=1&apikey=…` (401 = dead).
  The consumer secret isn't accepted on its own by any read endpoint, so it
  reads `unknown`.

#### SeatGeek (client credentials)

- seatgeek.com/account/develop, then the client `event-api` uses. Regenerate the
  secret if the page offers it, otherwise register a new client, which also
  changes `*-seatgeek-client-id`. (Not verified without a logged-in
  account: whether in-place secret regeneration exists.)
- Liveness: `*-seatgeek-client-id` is probed with
  `GET /2/taxonomies?client_id=…` (403 `Invalid client credentials` = dead).
  The secret is only valid next to its id, so it reads `unknown`.

### Mobile app signing & push credentials (Apple, Android)

APNs auth keys, App Store Connect API keys, Apple code-signing certificates (with their
provisioning profiles) and Android signing keystores. Apple has no public API that issues or
revokes any of them, and an Android keystore is a file you generate yourself. No adapter, by
design (PANT-1127). Follow the
[mobile credentials runbook](mobile-credentials-runbook.md). It covers each type, and the
Android upload-key reset, which needs Google Play to act.

The APNs key is the only one with a liveness probe: `apns` sends a JWT signed with the key to a
device token that can't exist and reads APNs's answer
([liveness.md](liveness.md#apns-auth-keys)).

### GCP service-account keys -- now auto

GCP service-account key rotation is now handled by `GCPServiceAccountKeyRotationAdapter`
via `portunus rotation run <ref-name> [--retire-old]`. The reference must have:

- `provider=gcp` in its registry entry
- `tags["iam_account"]` set to the full service account email
  (e.g. `sa@project.iam.gserviceaccount.com`)
- optionally `tags["gcp_key_format"]`, when the stored value isn't the raw key file:
  - `json` (default) -- the whole key file, as gcloud writes it
  - `base64` -- base64 of the whole key file (e.g. `*-service-account-base64` refs)
  - `private_key` -- only the `private_key` PEM, for a key stored as split fields (a
    `*-private-key` ref next to a `*-client-email` ref). Rotate the private-key ref only:
    the client email belongs to the service account, so it doesn't change. A bare PEM has
    no key id, so `tags["gcp_key_id"]` must hold the stored key's `private_key_id` for
    `--retire-old`; the adapter rewrites it after each successful store.

  Split refs stay split on purpose: their consumers read separate env vars, and merging them
  into one JSON ref would break every consumer.

Prefer Workload Identity Federation where possible -- WIF credentials require no rotation.

### GitHub (per credential subtype)

Researched 2026-10-16 against GitHub's REST docs ([OAuth app endpoints](https://docs.github.com/en/rest/apps/oauth-applications),
[org PAT endpoints](https://docs.github.com/en/rest/orgs/personal-access-tokens),
[credential revocation](https://docs.github.com/en/rest/credentials/revoke),
[installation tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app),
[App private keys](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/managing-private-keys-for-github-apps)).
Like Linear, GitHub has no single answer — it depends on which kind of token you stored:

- **Classic PAT (`ghp_`) and fine-grained PAT (`github_pat_`) — manual.** No API creates or reissues
  either. `POST /credentials/revoke` and the org fine-grained-PAT endpoints can only *revoke*; GitHub
  says "new credentials will need to be generated" in the UI. Generate a new token in
  Settings → Developer settings, re-store it, then revoke the old one.
- **OAuth App token (`gho_`) from an OAuth App you own — auto.** `PATCH /applications/{client_id}/token`
  ("reset a token") swaps it for a new one without the user, authenticated with the App's
  `client_id:client_secret`. GitHub says changes "take effect immediately", so the old token stops
  working the moment the reset returns. There's no add-then-retire path, which means the
  non-destructive default can't hold. The adapter therefore:
  1. refuses unless you pass `--retire-old` to acknowledge it;
  2. refuses **before** any API call when the reference doesn't live in the local vault, since it
     couldn't store the result;
  3. checks that the old token is still valid (`POST /applications/{client_id}/token`; reset only
     works on a valid token);
  4. resets, **stores the new token first** (the old one is already dead), then verifies the new
     one with the same check endpoint.

  Tag the reference with `github_client_id` (the App's client ID) and `github_client_secret_ref`
  (the name of a Portunus reference holding the App's client secret, which is resolved through
  the normal boundary-only resolver):

  ```sh
  # --tags replaces the whole tags dict -- include any existing tags you want to keep
  portunus retag my-oauth-token \
      --tags github_token_type=oauth_app,github_client_id=Iv1.abc123,github_client_secret_ref=my-oauth-app-secret
  portunus rotation run my-oauth-token --retire-old
  ```
- **`gh auth login` token (also `gho_`) — manual.** It's issued by GitHub CLI's own OAuth App, and
  only GitHub holds that App's client secret. Re-run `gh auth login` and re-store it. Without the
  two tags above, the adapter treats any `gho_` token this way.
- **GitHub App user token (`ghu_` with a `ghr_` refresh token) — not applicable here.** Store the
  refresh bundle via `portunus oauth store` (token endpoint `https://github.com/login/oauth/access_token`).
  The `oauth` refresh adapter rotates it, and GitHub's rotated `ghr_` is persisted back.
- **Installation token (`ghs_`) — not applicable.** It expires after 1 hour and is re-minted from the
  App's private key.
- **GitHub App private key — manual.** Generating and deleting keys is UI-only.

The subtype comes from the `github_token_type` tag when it's set (`classic_pat`, `fine_grained_pat`,
`oauth_app`, `app_user`, `app_installation`, `app_private_key`). Otherwise the adapter reads the
token's documented prefix inside the resolver boundary. Refusals never make a GitHub API call.

---

## Grafana Cloud access policy tokens

`GrafanaCloudRotationAdapter` rotates a Grafana Cloud **organization-level access policy token**
via `portunus rotation run <ref-name> [--retire-old]`
(API: https://grafana.com/docs/grafana-cloud/developer-resources/api-reference/cloud-api/).
The reference needs `provider=grafana-cloud`, and its tags control the rotation:

| Tag | Meaning |
|---|---|
| `grafana_access_policy_id` | **Required.** Id of the access policy the token belongs to. The new token is created under the same policy, so it has the same scopes. |
| `grafana_region` | **Required.** The policy's region (e.g. `us`, `prod-us-east-0`). Every token endpoint takes it as `?region=`. |
| `grafana_token_id` | Id of the token currently stored. Required for `--retire-old`. The adapter rewrites it to the new token's id after every successful store. |
| `grafana_admin_ref` | Name of another reference holding a token whose policy has `accesspolicies:write` (and `accesspolicies:delete` for `--retire-old`), used to create and delete tokens. Defaults to the reference itself, which only works if the rotated token's own policy grants those scopes. |
| `grafana_token_ttl_days` | Optional. Sets `expiresAt` on the new token. Without it the new token never expires. |
| `grafana_verify_path` | Optional. Overrides the verify call, as a `/api/...` path on `https://grafana.com` (e.g. `/api/orgs/<slug>`). Use it when the policy lacks `accesspolicies:read`. |

Phases:

1. **create**: `POST https://www.grafana.com/api/v1/tokens?region=<region>` with the admin token,
   body `{accessPolicyId, name, displayName[, expiresAt]}`.
2. **verify**: a read-only GET with the **new** token, by default
   `GET /api/v1/accesspolicies/<policyId>?region=<region>`. Only HTTP 200 passes. On failure nothing
   is stored, and the adapter tries to delete the new, unused token.
3. **store**: the new token goes to the local backend.
4. **retire** (`--retire-old` only): `DELETE /api/v1/tokens/<old_id>?region=<region>`. **This cannot
   be undone.** Pass `--retire-old` only after every consumer has the new token. Without it, the old
   token id is added to the `grafana-cloud` binding's `superseded_key_ids`, and
   `portunus rotation audit` lists it until it is retired.

**Out of scope for this adapter:** a self-hosted Grafana instance's admin password is `manual`
(changing it requires the current password), and Grafana Cloud stack-scoped data-source credentials
(Prometheus remote-write token, Loki push credentials) are `unknown`. They use a different API surface
and need their own research.

---

## Sanity project tokens

Set provider `sanity` on the local-vault reference. Configure `sanity_project_id`,
`sanity_management_ref` (a second reference with token management permissions),
and `sanity_role` (`viewer` by default, or `editor` for write access). Record the
current token's ID in `sanity_token_id` before retiring it. The adapter records
the replacement ID when it stores the new key.

Use `rotation_targets` with Vercel and Secret Manager specs as described below.
For multiple Vercel projects, `vercel_deploy_hook_refs` accepts a space-separated
list of hook URL reference names. Use `rotation roll <ref> --dry-run --keep-old`
to review the full plan. Vercel rolls require `--keep-old`. Once all deployments
are serving with the replacement, delete the former token by its recorded ID
in Sanity.

## Resend API keys

`ResendRotationAdapter` rotates a Resend API key via `portunus rotation run <ref-name> [--retire-old]`
(API: https://resend.com/docs/api-reference/api-keys). The reference needs `provider=resend`, and
its tags control the rotation:

| Tag | Meaning |
|---|---|
| `resend_api_key_id` | Id of the key currently stored. Required for `--retire-old` (a Resend token does not encode its id). The adapter rewrites it to the new key's id after every successful store. |
| `resend_admin_ref` | Name of another reference holding a `full_access` key, used to create and delete keys. Defaults to the reference itself, which only works if the rotated key is `full_access`. |
| `resend_permission` | `full_access` (default) or `sending_access`. Use `sending_access` together with `resend_admin_ref` for least privilege. |
| `resend_domain_id` | Optional; limits a `sending_access` key to one domain. |

Phases:

1. **create**: `POST /api-keys` with the admin key.
2. **verify**: `GET /api-keys?limit=1` with the **new** key. It only reads and sends no email.
   A `full_access` key gets 200. A `sending_access` key gets 401 `restricted_api_key` ("restricted
   to only send emails"), and Resend only sends that for a valid key. Any other answer (invalid,
   not active, suspended) aborts the rotation. Nothing is stored, and the adapter tries to delete
   the new, unused key.
3. **store**: the new token goes to the local backend.
4. **retire** (`--retire-old` only): `DELETE /api-keys/{old_id}`. **This cannot be undone.**
   Resend has no disable, so pass `--retire-old` only after every consumer has the new key.
   Without it, the old key id is added to the `resend` binding's `superseded_key_ids`, and
   `portunus rotation audit` lists it until it is retired.

### Roll everywhere: `portunus rotation roll`

`rotation run` only updates the vault. `portunus rotation roll <ref-name>` also pushes the new key
to every place that holds a copy, checks each copy, and only then deletes the old key
(GH #230, `src/portunus/rollout.py`):

1. **rotate**: create, verify and store, as above.
2. **push**: write the new value to every target in the `rotation_targets` tag, then POST the
   Vercel deploy hook so the new env takes effect.
3. **verify**: read back every target that can be read and check it holds the new value
   (compared in-process, never printed), then run each `rotation_verify` check.
4. **retire**: delete the old key at Resend. Pass `--keep-old` to skip this.

If step 2 or 3 fails, everything is rolled back. The targets already written get the old value
back, the vault gets the old value, the `resend_api_key_id` tag is restored, the new key is
deleted at Resend and the deploy hook fires again. Anything that could not be undone is named in
the error (`ROLLBACK INCOMPLETE, fix by hand: ...`). The old key is never touched before every
check passes.

| Tag | Meaning |
|---|---|
| `rotation_targets` | Space-separated target specs (below). |
| `rotation_verify` | Space-separated verify specs (below). Optional. |
| `rotation_verify_args` | JSON object passed as the verify function's args. Default `{}`. `portunus retag --tags` splits on commas, so from the CLI this can only be an object with a single key, such as `{"to":"ops@example.com"}`. |
| `rotation_verify_expect` | If the verify function returns an object with a `status` field, it must equal this value. Default `sent`. |
| `vercel_deploy_hook_ref` | A reference holding a Vercel deploy hook URL, POSTed after the Vercel push. |
| `vercel_team_id` | Team for the Vercel env upsert (`?teamId=`). |
| `vercel_env_target` | Vercel environment to write. Default `production`. |

| Target spec | Writes | Read back? |
|---|---|---|
| `convex:<deploy-key-ref>[:<VAR>]` | `POST /api/v1/update_environment_variables` on the deployment the deploy key names (`convex_url` tag on the key overrides) | yes, `list_environment_variables` |
| `vercel:<token-ref>:<project>[:<VAR>]` | `POST /v10/projects/<project>/env?upsert=true` as an `encrypted` var | no, Vercel doesn't return encrypted values |
| `gcp:<project>[:<secret>]` | a new Secret Manager version, through the project's vault binding (same path as `portunus gcp add-version`); the secret defaults to the reference's sm_name | yes |

`VAR` defaults to the reference's single `injected_as` name.

| Verify spec | Passes when |
|---|---|
| `convex-fn:<deploy-key-ref>:<module:function>` | Convex runs the function as admin (`POST /api/function`) with `status: success`, and any returned `status` field equals `rotation_verify_expect` |

Example for `flayr-resend-api-key`:

```sh
# --tags REPLACES every tag, so repeat the ones already set (resend_api_key_id, resend_admin_ref, ...)
portunus retag flayr-resend-api-key --tags \
  'resend_api_key_id=<current id>,rotation_targets=convex:flayr-convex-prod-deploy-key:RESEND_API_KEY vercel:work-vercel-token:social-engine:RESEND_API_KEY gcp:example-project:social-engine-prod-resend-api-key,vercel_deploy_hook_ref=social-engine-deploy-hook'
portunus rotation roll flayr-resend-api-key --dry-run      # prints the plan, touches nothing
portunus rotation roll flayr-resend-api-key --yes
portunus rotation roll flayr-resend-api-key --yes --skip-target gcp:example-project:social-engine-prod-resend-api-key
```

`--skip-target` leaves a target out. Use it while a target's credential is unusable, for example
an expired gcloud login. Otherwise its write fails and the whole roll is rolled back.

The verify function has to send through the new key, without a user session, and return
`{status: "sent"}` once Resend accepts the email. flayr's `emailSend:sendTest` doesn't fit:
it is a `superAdminMutation` that needs a signed-in user, and it only schedules
`internal.emailSend.runTest`, so it never reports a send result. Until flayr has a function like
that, leave `rotation_verify` unset. The Convex and GCP read-backs plus Resend's own key check
still run.

---

## Google Cloud API keys

`GoogleCloudAPIKeyRotationAdapter` rotates a Google Cloud API key (`AIza...`, managed by
`apikeys.googleapis.com`) via `portunus rotation run <ref-name> [--retire-old]`
(API: https://cloud.google.com/api-keys/docs/reference/rest). The reference needs
`provider=google-api-key`. This is **not** the `gcp` provider: an API key has no private key and
does not act as a service account, so it has its own adapter.

The adapter checks the stored value's format before any API call. A service-account JSON key is
refused with a pointer to provider `gcp`. Any value that is not an `AIza...` key string is refused
too. So a reference whose name doesn't say which kind it is (for example `flayr-vertex-ai-*-key`)
can be tagged `google-api-key`, and the adapter stops rather than rotating the wrong kind.

**Prerequisites:** `apikeys.googleapis.com` must be enabled on the key's project. The calling
identity needs `apikeys.keys.create`, `apikeys.keys.get`, `apikeys.keys.getKeyString`,
`apikeys.keys.lookup`, `apikeys.keys.delete`, and `serviceusage.operations.get` to poll the create operation. The predefined role `roles/serviceusage.apiKeysAdmin`
grants them. If the old key is bound to a service account (`serviceAccountEmail`), the new key is
bound to the same one, which may also need `iam.serviceAccounts.actAs` on it.

| Tag | Meaning |
|---|---|
| `google_api_key_admin_ref` | Name of a reference whose value is a Google OAuth2 access token (`cloud-platform` scope) for the identity above. Resolved through `Resolver.resolve_call()`. If unset, the adapter uses `gcloud auth print-access-token` (the ambient gcloud login). |
| `google_api_key_name` | Resource name of the key currently stored (`projects/<number>/locations/global/keys/<id>`). Optional: without it the adapter finds the key with `keys:lookupKey` on the stored value. The adapter rewrites it to the new key's name after every successful store. |
| `google_api_key_verify_url` | Optional. A read-only URL the key is allowed to call, such as `https://generativelanguage.googleapis.com/v1beta/models` for a Gemini key. The new key must get a 200 from it, sent in `x-goog-api-key`, before it is stored. The call is retried for about a minute while the new key propagates. |

Phases:

1. **find old**: get the old key (`GET .../keys/<id>`). Its `restrictions` (API targets and
   referrer, IP or app limits) and `serviceAccountEmail` are copied to the new key, so a rotation
   never widens what the key can call.
2. **create**: `POST projects/<number>/locations/global/keys`. This is a long-running operation,
   which the adapter polls until done. Then `GET .../keys/<new-id>/keyString`.
3. **verify**: `keys:lookupKey` on the **new** string must return the new key's name. The
   `google_api_key_verify_url` probe runs as well if that tag is set. On failure nothing is
   stored, and the adapter tries to delete the new, unused key.
4. **store**: the new key string goes to the local backend.
5. **retire** (`--retire-old` only): `DELETE .../keys/<old-id>`. Google keeps a deleted key for
   30 days, and `gcloud services api-keys undelete <id>` restores it in that window. Without
   `--retire-old`, the old key name is added to the `google-api-key` binding's
   `superseded_key_ids`, and `portunus rotation audit` lists it until it is retired.

---

## Vercel access tokens

`VercelRotationAdapter` rotates a Vercel personal or team access token (e.g. `vercel-deploy-token`)
via `portunus rotation run <ref-name> [--retire-old]` (API: https://vercel.com/docs/rest-api,
"Authentication" endpoints). The reference needs `provider=vercel`, and its tags control the
rotation:

| Tag | Meaning |
|---|---|
| `vercel_token_id` | Id of the token currently stored. Optional: when absent, the adapter asks Vercel for it (`GET /v5/user/tokens/current` with the stored token) before creating anything. The adapter rewrites it to the new token's id after every successful store. |
| `vercel_admin_ref` | Name of another reference holding a token allowed to create and delete tokens. Defaults to the reference itself. |
| `vercel_team_id` / `vercel_team_slug` | Optional; create the new token on behalf of that team (`teamId` wins). |
| `vercel_project_id` | Optional; scopes the new token to one project. |
| `vercel_token_ttl_days` | Optional; sets `expiresAt` on the new token. Without it the new token never expires. |

Phases:

1. **create**: `POST /v3/user/tokens` with the admin token. Vercel returns the new token's value
   only once, in this response.
2. **verify**: `GET /v5/user/tokens/current` with the **new** token. It only reads. It must answer
   200 with the id that create returned. Any other answer aborts the rotation. Nothing is stored,
   and the adapter tries to delete the new, unused token.
3. **store**: the new token goes to the local backend.
4. **retire** (`--retire-old` only): `DELETE /v3/user/tokens/{old_id}`. **This cannot be undone.**
   Vercel has no disable, so pass `--retire-old` only after every consumer has the new token. If
   the old id is neither tagged nor discoverable, `--retire-old` refuses before creating anything.
   Without it, the old token id is added to the `vercel` binding's `superseded_key_ids`, and
   `portunus rotation audit` lists it until it is retired.

**Rotation vs. liveness (GH #144).** This adapter is for rotating a token *before* it expires or
is revoked. A token that is already dead (`invalidToken: true`) cannot authenticate the create
call, so it can't rotate itself: point `vercel_admin_ref` at a different, valid token, or re-issue
it by hand. Detecting dead tokens is liveness's job (`liveness.py`, GH #144). Setting
`vercel_token_ttl_days` and rotating on a schedule keeps tokens from reaching that state.

---

## Neon Postgres connection strings

`NeonRotationAdapter` (provider `neon`) rotates the password inside a stored Neon connection string
(e.g. `shop-example-database-url-dev`) via `portunus rotation run <ref-name> --retire-old`. API:
[reset role password](https://api-docs.neon.tech/reference/resetprojectbranchrolepassword) and
[get operation](https://api-docs.neon.tech/reference/getprojectoperation). Each Neon branch has its
own roles and passwords, so a dev and a prod branch are separate references with separate tags.

| Tag | Meaning |
|---|---|
| `neon_project_id` | **Required.** The Neon project id (Console: Settings → General). |
| `neon_branch_id` | **Required.** The branch whose role is reset (`br-...`; Console: Branches). |
| `neon_api_key_ref` | **Required.** Name of another reference holding a Neon API key with access to the project. The connection string itself can't call the Neon API. |
| `neon_role_name` | Optional. Defaults to the connection string's user; if set it must match it, or the adapter refuses before resetting anything. |

Phases:

1. **reset**: `POST /projects/{project_id}/branches/{branch_id}/roles/{role}/reset_password`
   with the API key. The response carries the new password once. `423 Locked` and `503`, which
   Neon documents as safe to retry, are retried twice.
2. **store**: the stored connection string with only the password replaced. Host (including a
   `-pooler` suffix), database and query string (`sslmode`, `channel_binding`) are kept. It is
   written to the local vault straight away, before verifying, because Neon retires the old
   password as soon as it applies the reset.
3. **wait**: every operation the reset returned is polled
   (`GET /projects/{project_id}/operations/{id}`) until `finished`. Neon says the old password
   "remains valid until last operation finishes" and the new one is ready only then.
4. **verify**: a real connect + `SELECT 1` with the new string, retried for a few seconds.

**`--retire-old` is required.** There is no way to add a second password and retire the old one
later, so Portunus's non-destructive default can't hold. The flag acknowledges that every consumer
holding the old string stops working once Neon applies the reset, and the reset also drops open
connections to the branch. If a step after the reset fails, the error says the new string **is
stored**: don't re-run blindly, check the branch in the Neon Console first. The reference must live
in the local backend, which is checked before the reset.

**Liveness.** A password Neon rotated server-side (the 2026-10-16 `shop-example-database-url-dev`
incident) is caught by the `neon` liveness probe, not by this adapter: `portunus liveness check`
connects with the stored string and runs `SELECT 1`. See [liveness.md](liveness.md).

---

## MongoDB Atlas connection URIs

`MongoDBAtlasRotationAdapter` (provider `mongodb-atlas`, PANT-1131) rotates the database user inside
a stored Atlas connection URI (`mongodb+srv://user:password@cluster0.xxxxx.mongodb.net/...`) via
`portunus rotation run <ref-name>`. API: the Atlas Administration API v2
[Database Users](https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/group/endpoint-database-users)
endpoints and [cluster status](https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/operation/operation-getgroupclusterstatus),
media type `application/vnd.atlas.2023-01-01+json`.

**Admin credential.** The URI can't call the Atlas API. Store a separate reference holding
`<id>:<secret>`:

- a **service account** (Atlas's recommendation): `client_id:client_secret`. Portunus swaps it for a
  1-hour Bearer token at `POST https://cloud.mongodb.com/api/oauth/token` (client credentials).
- a legacy **programmatic API key**: `public_key:private_key`, sent with HTTP Digest auth. Set
  `atlas_auth=api-key`.

Either one needs the **Project Database Access Admin** role (or Project Owner) on the project. If
the project has an API access list, add the IP Portunus runs from.

| Tag | Meaning |
|---|---|
| `atlas_group_id` | **Required.** The Atlas project id, 24 hex characters (Project Settings → Project ID). |
| `atlas_admin_ref` | **Required.** Name of the reference holding the admin credential described above. |
| `atlas_auth` | Optional. `service-account` (default) or `api-key`. |
| `atlas_rotation_mode` | Optional. `new-user` (default, non-destructive) or `password` (in place, needs `--retire-old`). |
| `atlas_auth_db` | Optional. The user's authentication database. Defaults to the URI's `authSource`, else `admin`. |
| `atlas_cluster_name` | Optional. If set, the adapter waits for the cluster's `changeStatus` to reach `APPLIED` before verifying. Atlas says new users can't log in while it is `PENDING`. |
| `atlas_username_ref` / `atlas_password_ref` | Optional. References that hold the same user's name or password separately (for example `mercatus-liber-mongodb-username` / `-password`). They are rewritten together with the URI so they stay in sync. |

**`new-user` mode (default)**, the non-destructive path:

1. **read**: `GET /groups/{groupId}/databaseUsers/{authDb}/{user}`. The adapter refuses x.509, AWS
   IAM, LDAP and OIDC users, which have no password to rotate.
2. **create**: `POST /groups/{groupId}/databaseUsers` creates `<user>-rot<unix-ts>` (any earlier
   `-rot<ts>` suffix is replaced) with a random 32-character alphanumeric password. It copies the
   old user's `roles`, `scopes`, `labels` and `description`.
3. **wait** (if `atlas_cluster_name` is set), then **verify**: a real connection plus `ping` with
   the new URI, retried while the user propagates. **If verification fails, the new user is
   deleted and nothing is stored.** The old credential stays valid.
4. **store**: the URI with only `user:password` replaced (hosts, database and options kept), plus
   the companion refs.
5. **retire** (only with `--retire-old`): `DELETE` the old user. Leave it off until every consumer
   has been re-injected with the new URI. Atlas allows 100 database users per project by default,
   so retire old users eventually.

**`password` mode** sends `PATCH .../databaseUsers/{authDb}/{user}` with a new password. The adapter
stores the result first, then waits and verifies (the same posture as Neon). Every consumer holding
the old URI stops working once Atlas applies the change, so `--retire-old` is required.

**Verify needs pymongo.** Portunus has no MongoDB wire client of its own, so the verify step uses
the optional `mongodb` extra (`pip install 'pantheon-portunus[mongodb]'`). Without it the adapter
refuses before touching Atlas.

All references involved must live in the local backend, which is checked before any Atlas call. No
admin credential, password or URI appears in results, audit entries or errors. Atlas errors are
reduced to `errorCode`/`detail`, and driver errors to their class name and code.

**Not covered:** self-hosted MongoDB (no Atlas API) is `manual`: rotate with `db.updateUser()` and
re-store the URI.

## Upstash Redis REST tokens

`UpstashRotationAdapter` (provider `upstash`) rotates the REST token an Upstash Redis database
hands out (`UPSTASH_REDIS_REST_TOKEN`, e.g. `*-upstash-redis-rest-token`) via
`portunus rotation run <ref-name> --retire-old`. API (Developer API, HTTP Basic auth with
`EMAIL:API_KEY`): [get database](https://upstash.com/docs/devops/developer-api/redis/get_database)
and [reset password](https://upstash.com/docs/devops/developer-api/redis/reset_password).

The REST token is not a separate credential from the database password: Upstash's REST docs say
"You can revoke both *Standard* and *Read Only* tokens by resetting password of your database", and
the reset-password response carries the new `password`, `rest_token` and `read_only_rest_token`.
There's no endpoint that rotates the REST token alone.

| Tag | Meaning |
|---|---|
| `upstash_database_id` | **Required.** The database id (Console: the database's details, or `GET /v2/redis/databases`). |
| `upstash_api_key_ref` | **Required.** Name of another reference holding a **Read/Write** Developer API key (Console: Account → Management API). A read-only key gets no tokens back, and the adapter refuses before resetting. |
| `upstash_email_ref` / `upstash_email` | **One is required.** The account email the API key belongs to (the basic-auth username), as a reference name (e.g. `orchestration-dev-upstash-email`) or a literal address. |
| `upstash_read_only_token_ref` | Optional. A reference holding the database's read-only token. The reset revokes it too; when this tag is set the new one is stored there. |
| `upstash_rest_url_ref` | Optional. A reference holding the REST URL (e.g. `*-upstash-redis-rest-url`) used to verify. Defaults to `https://<endpoint>` from the API response. |

Phases:

1. **check**: `GET /redis/database/{id}`. Refuses, with nothing reset, when the response has no
   `rest_token` (credential protection is on, or the API key or team role is read-only; a reset
   would then revoke the token without handing Portunus the new one), or when the returned token
   isn't the stored one. That catches a wrong database id, an ACL-user token (which a reset doesn't
   change), or a token that was already rotated elsewhere.
2. **reset**: `POST /redis/reset-password/{id}`. It isn't retried, because a second reset would
   revoke the first one's tokens.
3. **store**: the new REST token is written to the local vault straight away, before verifying,
   because the old one is already revoked. The read-only token is stored too when
   `upstash_read_only_token_ref` is set.
4. **verify**: `GET <rest-url>/ping` with the new token must return `{"result":"PONG"}`. It is
   retried for about 20 seconds, because the reset restarts the database.

**`--retire-old` is required.** The reset revokes the old standard and read-only tokens and the
Redis password at once. It also restarts the database, so it's briefly unavailable, and it closes
every open TCP connection. Every consumer holding an old token or password breaks until it gets the
new value, so Portunus's non-destructive default can't hold here. That's the same exception as
Neon's role reset and GitHub's OAuth App token reset. ACL users' passwords and REST tokens aren't
changed by a reset. If a step after the reset fails, the error says whether the new token **is
stored**. Don't re-run blindly: a second run resets again. Check the database in the Upstash Console
first. Every reference written must live in the local backend, which is checked before the reset.

**Not covered.** The Developer API key (`*-upstash-api-key`) is the admin credential this adapter
uses. Rotating it is a separate question, still `unknown` in
[provider-rotation-matrix.md](provider-rotation-matrix.md). `*-upstash-redis-rest-url` and
`*-upstash-email` are config, not credentials. A database with credential protection on (Prod Pack)
can't be rotated this way. Reset it in the Console, where the new values are shown once, and
re-store them.

---

## YouTrack (Hub permanent tokens)

`YouTrackRotationAdapter` rotates the JetBrains Hub permanent token (`perm:...`) that a
YouTrack REST client authenticates with, via `portunus rotation run <ref-name> [--retire-old]`.
The current token authenticates its own replacement -- no separate admin credential.

1. `GET <hub>/api/rest/users/me` with the current token gives the owner's user id.
2. A new token is created under that user with the **same scope** as the current one.
3. `GET users/me` with the new token must return the same user, or the new token is deleted
   and nothing is stored.
4. The new token is stored; with `--retire-old` the old one is **deleted**. Hub has no way to
   disable a permanent token, so this is irreversible; leave it off until consumers have the
   new token.

The reference needs `provider=youtrack` and these tags:

| Tag | Purpose |
|---|---|
| `hub_url` | Hub service URL, e.g. `https://yt.example.com/hub`. Optional if one of the next two is set. |
| `youtrack_url` | YouTrack URL; Hub is taken as its built-in `/hub` (`…/youtrack` → `…/hub`). |
| `youtrack_url_ref` | Name of a reference that stores the YouTrack URL (e.g. `work-orchestration-dev-youtrack-base-url`); resolved through the normal resolver. |
| `hub_token_id` | Hub id of the token currently stored. Required for `--retire-old` and to copy its scope. List ids with `GET <hub>/api/rest/users/{userId}/permanenttokens?fields=id,name` (`{userId}` from `GET <hub>/api/rest/users/me?fields=id`). The adapter sets it to the new token's id after each rotation; without `--retire-old` the old id is listed under the `youtrack` binding's `superseded_key_ids`. |
| `hub_scope` | Comma-separated Hub service ids, used only when `hub_token_id` is not set. |

The Hub URL is per install, so the adapter never assumes one.

---

## Multica personal access tokens

`demo-tech-multica-pat-token` is a Multica personal access token (PAT, `mul_…`). Hive's
planning dispatch authenticates with it. Status (re-checked 2026-11-20, PANT-1128):

- **Liveness: built.** The `multica` probe (`GET /api/me`) reads `dead` on 401, and once the
  reference carries an `expires_at` tag (the rotation adapter records it from the
  create/renew response) a live check notes the date and warns within 14 days of it, the same
  way the Vercel probe does. See [liveness.md](liveness.md#multica).
- **Rotation: built (`auto`, PANT-1428).** The 2026-09-14 matrix listed Multica as
  `unknown` because Multica had published nothing about managing PATs. It has since: its docs
  ([Authentication and tokens](https://multica.ai/docs/auth-tokens)) and the open-source server
  (`server/cmd/server/router.go`, `server/internal/handler/personal_access_token.go` in
  `multica-ai/multica`) expose these routes:

  | Call | What it does |
  |---|---|
  | `POST /api/tokens` `{"name", "expires_in_days"}` | creates a PAT; the response carries the full token once |
  | `GET /api/tokens` | lists PATs: id, name, `token_prefix`, `expires_at`, `last_used_at` (never the token) |
  | `DELETE /api/tokens/{id}` | revokes a PAT (204; idempotent) |
  | `POST /api/tokens/current/renew` | extends the PAT used for the request to 90 days from now, but only once fewer than 7 days remain. Earlier calls are a no-op (`renewed: false`) |

  These routes require a human credential (`RequireHumanActor`). A `mul_` PAT counts as one, and
  an agent run's `mat_` token doesn't (upstream MUL-8154). The self-hosted backend Hive uses
  predates that guard: on 2026-11-20 it answered `GET /api/tokens` with 200 for a `mat_` run
  token (metadata only, no token values). Upgrade it to close that gap.

**The adapter (PANT-1428):** `MulticaRotationAdapter` (`provider=multica`, the same
create → verify (`GET /api/me`) → store → revoke shape as the Vercel adapter):

```bash
portunus rotation run demo-tech-multica-pat-token            # non-destructive default
portunus rotation run demo-tech-multica-pat-token --retire-old  # also DELETE the old PAT
```

- The stored token itself authenticates every call (a `mul_` PAT is a human actor), so no
  separate admin credential is needed.
- The new PAT gets 90 days by default; tag `multica_expires_in_days` to override. The
  reference's `multica_url` tag selects a self-hosted base, exactly as in the liveness probe.
- After storing, the adapter records `multica_token_id` and `expires_at` tags on the
  reference -- the liveness probe warns ahead of that date. Without `--retire-old` the old
  token's id is listed as superseded instead of deleted, so every consumer picks up the new
  value first.
- **Keep-alive mode** (cheap alternative, no new token): tag
  `multica_rotation_mode=keep-alive` and `rotation run` renews the stored token in place
  (`POST /api/tokens/current/renew` extends it to 90 days once fewer than 7 days remain;
  earlier calls are a no-op). Good for a PAT whose copies are hard to redeploy.
- The create/verify/revoke path has NOT been run against a real PAT yet (self-hosted backend,
  2026-12-09) -- run a real `rotation run --retire-old` once and record it here.

**Manual re-issue (fallback, e.g. when the stored token is already dead -- a dead token can't
authenticate the create call):**

1. Sign in to the Multica web app as the account that owns the token, the same instance Hive
   uses (`multica_url`, or Multica Cloud).
2. Open **Settings → API Token** and create a token. Give it a name that says what it's for
   (e.g. `portunus-hive-dispatch`) and pick an expiry. 90 days is preselected. A shorter expiry
   needs re-issuing more often, while "never" doesn't expire at all, so treat it like a password.
   The full token is shown once.
3. Store it without echoing it: `portunus drop` (or the `portunus-prompt` flow so the value never
   passes through an agent), replacing `demo-tech-multica-pat-token`.
4. Verify: `portunus liveness check demo-tech-multica-pat-token` must read `live`.
5. Back in **Settings → API Token**, revoke the old token. The list shows each token's prefix
   and last-used time, so you can tell them apart. Revocation is immediate everywhere the old
   value was copied.

`multica auth logout` and web logout don't revoke a PAT on the server. Only step 5 does.

## Chrome saved logins (`--also-update-chrome`)

`rotation run` and `rotation roll` can also push the new value into a saved login in a Portunus-owned Chrome test profile (PANT-2973, the sink deferred by operator decision Q4 on 2026-12-08, #182). It is opt-in:

```bash
portunus rotation run <ref> --also-update-chrome chrome:Default:https://example.test:alice \
  --user-data-dir ~/portunus-test-profile --yes
portunus rotation roll <ref> --also-update-chrome work-login --user-data-dir ~/portunus-test-profile --dry-run
```

`--also-update-chrome` takes a registered chrome reference or a raw `chrome:<profile>:<origin>:<username>`. It needs `--user-data-dir`, because real Chrome profiles have no write-back driver. `--chrome` picks the Chrome binary. The step runs `portunus browser update <chrome-ref> --from <rotated-ref>` for you, with the same consent, digest check and single `chrome.writeback` audit entry:

- **Before the rotation:** the flags, the profile, the saved login and the driver are checked first. If any of them is wrong, the run stops and nothing is rotated. Without a terminal you have to pass `--yes`, which also counts as the Chrome consent. `--dry-run` writes nothing, so it doesn't need `--yes`. In a terminal without `--yes`, you're asked before Chrome is touched. `roll --dry-run` lists the Chrome step.
- **After the rotation:** the new value goes into Chrome and is checked by reading it back and comparing SHA-256 digests. Neither value is printed.
- **A Chrome failure never fails or undoes the rotation.** A delivery error, a failed check, a declined confirm or a crash is reported on stderr as `rotation kept; Chrome not updated: ...`, along with the exact `portunus browser update ...` retry command, shell-quoted and including `--chrome` if you passed it. The exit code is still the rotation's own, so check stderr or the `chrome.writeback` audit entry.

To update Chrome after a rotation that ran without the flag, run the standalone command:

```bash
portunus browser update chrome:Default:https://example.test:alice --from <rotated-ref> \
  --user-data-dir ~/portunus-test-profile        # add --dry-run to see the plan first
```

The driver, the consent model, how the value is checked and what was tested live are in [backends.md, Write-back](backends.md#write-back-test-profiles-only).

---

## Liveness checks

Rotation only fixes credentials Portunus *can* rotate. Most stored GitHub tokens are manual, and
they can die silently (expired, revoked, rotated by hand somewhere else). The shared liveness
framework ([liveness.md](liveness.md)) has a `github` probe, so `portunus liveness check` asks
GitHub whether each stored token still works:

```sh
portunus liveness check --all              # every reference with a registered probe, github included
portunus liveness check my-token --json
portunus liveness status --failing         # dead/unknown references, oldest failure first
```

The GitHub probe calls `GET /rate_limit` with the stored token. It doesn't count against the rate
limit and accepts every bearer-token type. `200` means live and `401` means dead. Anything else
(network error, 5xx, 403) is `unknown`, not a guess. App private keys aren't bearer tokens, so
they're reported `unknown` without any request. `liveness check` exits 2 when anything is dead.

---

## Stripe API keys

`StripeRotationAdapter` rolls a Stripe API key without the Dashboard, through
Stripe's **v2 IAM API**: `POST /v2/iam/api_keys/{id}/rotate`.

> **Preview caveat.** That API is a public preview, so Portunus sends
> `Stripe-Version: 2026-11-18.preview`. Stripe documents it for Stripe Apps with the
> `api_key_write` permission. Whether a merchant's own secret key may call it is not
> confirmed. If Stripe rejects the call (401/403/404), the error says so, and the stored
> key and the Stripe key are both left as they were. Then roll the key in the Dashboard
> and re-store it with `portunus drop`. Override the version with the `stripe_api_version`
> tag when Stripe moves the API out of preview.

**One run:**

1. Portunus generates a throwaway RSA-3072 keypair for this run.
2. It rotates with `expire_current_key_in_minutes` set to the grace window, so the old key
   keeps working. For a secret key it sends the public key. Stripe returns the new secret
   encrypted to it (compact JWE), and Portunus decrypts it only inside the resolver
   boundary. In test mode Stripe may return the plaintext token instead.
3. Verify. `GET /v2/iam/api_keys/{new_id}` must report `active` with the same key type.
   A secret key must also authenticate `GET /v1/balance`. A restricted key passes on a
   `permission_error`, because that proves the key authenticated. If verification fails,
   nothing is stored, the new key is expired (best effort), and the old key keeps working.
4. Store the new value through the boundary-only backend write. The value never reaches
   stdout, chat or agent context.
5. Update the reference: `stripe_key_id` becomes the new id, `rotation_requested` is
   removed, and a `locked` reference goes back to `enabled`. The old id is tracked as
   superseded in the `stripe` rotation binding.
6. With `--retire-old`: `POST /v2/iam/api_keys/{old_id}/expire`. If that fails, the run
   errors, but the new key is already stored, and the old key still expires when the grace
   window ends.

Every run is written to the audit chain (`rotate:stripe-key`) and to `portunus_rotation_audit`.
The audit records key ids and outcomes only, never key material.

**Tags:**

| Tag | Required | Meaning |
|---|---|---|
| `stripe_key_id` | yes | The Stripe API key object id, from the v2 IAM API (`GET /v2/iam/api_keys`) or the Dashboard. |
| `stripe_key_type` | no | `secret_key` or `publishable_key`. When omitted, it is classified from the stored value's prefix (`sk_`/`rk_` → secret, `pk_` → publishable). |
| `stripe_admin_ref` | publishable keys | A reference holding a secret key that authorizes the call. A publishable key can't authenticate the API. A secret key rotates itself when this tag is unset. |
| `stripe_context` | no | Sent as the `Stripe-Context` header, e.g. a connected account id. |
| `stripe_grace_minutes` | no | 1–10080. Default 10080 (7 days, Stripe's maximum). |
| `stripe_api_version` | no | Overrides the preview `Stripe-Version`. |

**Leaked key, e.g. one pasted into chat.** Roll it and expire the old one at once:

```bash
portunus rotation-bindings set stripe --status real
# --tags REPLACES the whole tag dict: include the reference's existing tags too
portunus retag <secret-ref> --tags "<existing tags>,stripe_key_id=<id>"
portunus rotation run <secret-ref> --retire-old
# publishable key: authorize with the (new) secret key
portunus retag <publishable-ref> --tags "<existing tags>,stripe_key_id=<id>,stripe_admin_ref=<secret-ref>"
portunus rotation run <publishable-ref> --retire-old
```

Rotate the secret key first, so that the publishable rotation authenticates with the new
secret.

**Restricted keys follow the same path (PANT-1134).** Early research assumed a separate
`POST /v1/restricted_keys` API for `rk_` keys. That endpoint doesn't exist in Stripe's API
reference (`docs.stripe.com/api/restricted_keys` returned 404 on 2026-11-20). A restricted key
is rolled through the same v2 IAM call as a standard secret key, or in the Dashboard. So there is
no separate `StripeRestrictedKeyRotationAdapter`.

**Dashboard fallback.** If the v2 IAM call is rejected, open
<https://dashboard.stripe.com/apikeys>, choose **...** > **Rotate key** on the key, and pick an
expiry (up to 7 days) to keep the old key working during the switch. Store the new value with
`portunus drop`, then confirm it with `portunus liveness check <ref>`.

**Which key type is stored?** `portunus liveness check <ref>` reads the prefix inside the
resolver boundary and reports only its label (for example `live restricted key`), never the
value.

---

## Adding a new OAuth credential

Any credential stored via `portunus oauth store` is immediately eligible for auto-rotation
through the periodic refresh job — no registration step required. The `list_oauth_credentials()`
call that drives the job enumerates them automatically.
