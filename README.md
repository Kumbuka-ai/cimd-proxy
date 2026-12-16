<!--
Copyright (c) 2026 JBAConsult - Architekturberatung Johannes Bayer-Albert
SPDX-License-Identifier: Apache-2.0
-->

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Kumbuka-ai/kumbuka-designsystem/main/assets/brand/kumbuka-logo-white.svg">
    <img src="https://raw.githubusercontent.com/Kumbuka-ai/kumbuka-designsystem/main/assets/brand/kumbuka-logo-navy.svg" alt="kumbuka.ai" width="200">
  </picture>
</p>

<h1 align="center">cimd-proxy</h1>

<p align="center">
  <b>Let MCP clients connect by URL alone, to the identity provider you already run.</b><br>
  A self-hosted OAuth 2.1 authorization server that accepts Client ID Metadata Documents outward,
  federates sign-in to your Keycloak realm inward, and relays the provider's tokens without reading them.
</p>

<p align="center">
  <a href="https://github.com/Kumbuka-ai/cimd-proxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Kumbuka-ai/cimd-proxy/ci.yml?branch=main&style=flat-square&label=CI&color=FF5B1F" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-FF5B1F?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.13-15233F?style=flat-square&logo=python&logoColor=white" alt="Python 3.13"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/FastAPI-15233F?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI"></a>
  <a href="#what-the-proxy-reads-stores-and-signs"><img src="https://img.shields.io/badge/interactive_tokens-relayed_unread-15233F?style=flat-square&labelColor=FF5B1F" alt="Interactive tokens relayed unread"></a>
  <a href="#what-the-proxy-reads-stores-and-signs"><img src="https://img.shields.io/badge/access_tokens-hash_only-15233F?style=flat-square&labelColor=FF5B1F" alt="Personal access tokens stored as hashes"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=Kumbuka-ai_cimd-proxy"><img src="https://sonarcloud.io/api/project_badges/measure?project=Kumbuka-ai_cimd-proxy&metric=alert_status" alt="Quality gate status"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#personal-access-tokens">Personal access tokens</a> ·
  <a href="#configuration">Configuration</a> ·
  <a href="#development">Development</a> ·
  <a href="#license">License</a>
</p>

## The problem

MCP clients cannot register with your authorization server. Hosted assistants
expect to hand over a URL and be admitted; a classic OIDC provider expects a
client that was registered beforehand, with an identifier somebody typed in.
The gap between those two positions is where connections fail.

There is a second gap behind the first. An upstream that does not honour the
RFC 8707 `resource` parameter cannot mint a correctly audienced token for a
client it has just met, so even a successful login yields a token the resource
server rejects.

## What this does

`cimd-proxy` presents an OAuth 2.1 authorization server to the client, accepts
a Client ID Metadata Document — or a dynamic registration — as the client's
identity, and federates the actual authentication to the identity provider you
already run. Each protected resource is mapped onto a pre-configured upstream
client whose audience mapper is already set, and the upstream token response is
relayed through unchanged.

The upstream today is **Keycloak**: the proxy derives the authorization and
token endpoints from a realm issuer (`<issuer>/protocol/openid-connect/…`).
Your realm needs one client per protected resource and no further changes. No
fork, no extension, no custom authenticator. Identity and policy stay where
they are: in your provider, on your infrastructure.

## Highlights

- **Connect by URL** — an `https` `client_id` is read as a Client ID Metadata
  Document; RFC 7591 dynamic registration works too, statelessly.
- **Tokens relayed, not minted** — on the interactive path the provider's token
  response passes through unchanged; only the refresh token is sealed.
- **No server-side session state** — authorization state, codes, registrations
  and refresh tokens travel as encrypted envelopes (Fernet).
- **Hardened fetch** — SSRF and DNS-rebinding protection, no redirects, a
  capped body, no development-mode loopback exception.
- **One audience per resource** — RFC 8707 `resource` routes each request to
  the upstream client configured for it.
- **Optional personal access tokens** — long-lived agent tokens, stored as
  SHA-256 hashes only, exchanged for short-lived provider tokens.
- **Fail loud at start** — every required setting is checked; a missing value
  is a startup error, never a silent default.

## How it works

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP client
    participant P as cimd-proxy
    participant D as Client metadata URL
    participant K as Keycloak realm

    C->>P: GET /.well-known/oauth-authorization-server
    C->>P: GET /authorize (client_id, redirect_uri, resource, PKCE S256)
    P->>D: fetch metadata document (SSRF-guarded, cached)
    D-->>P: client_id, redirect_uris
    P->>K: redirect to realm sign-in (resource's upstream client, own PKCE)
    K-->>P: GET /callback (code, state)
    P-->>C: redirect to redirect_uri (sealed code, iss)
    C->>P: POST /token (code, code_verifier)
    P->>K: redeem upstream code for the resource's client
    K-->>P: token response
    P-->>C: same token response, refresh_token sealed
```

The client's PKCE challenge is checked by the proxy at `/token`; the proxy runs
its own PKCE exchange with the upstream. A refresh opens the sealed refresh
token, learns from it which resource and upstream client it belongs to, and
relays the new upstream response the same way. A client whose `client_id` is
not an `https` URL is expected to have registered at `/register`, and its
registration envelope takes the place of the metadata fetch.

## What the proxy reads, stores and signs

**On the interactive path the proxy does not read the token.** It does not
issue, verify, parse or sign the tokens of an authorization-code sign-in. The
upstream token response is relayed verbatim, with a single exception: the
`refresh_token` field is replaced by a sealed envelope carrying the upstream
refresh token together with the resource identifier, so a refresh can be
routed without any server-side session state. This is unchanged whether or not
personal access tokens are switched on.

**Personal access tokens are a second path, off unless configured**, and on
that path the proxy does more, all of it named here:

- It **issues** the personal access token itself — `kmb_pat_`, 256 bits of
  randomness, a checksum — and hands it out exactly once.
- It **stores**, in PostgreSQL, the SHA-256 of that token with its owner,
  organization, resources, permission set, expiry, last use and revocation.
  Never the token.
- It **verifies** the owner's own access token at the management endpoints, by
  asking the provider (token introspection) rather than by parsing it.
- It **signs** one thing: an assertion for the JWT Authorization Grant
  (RFC 7523), valid for at most 60 seconds and verified by the provider against
  the proxy's published keys. The access token an agent receives is issued by
  the provider, never by the proxy.
- It **reads** the provider's token response on this path in two places: it
  drops a `refresh_token`, and when a personal access token is created it reads
  the granted `scope` of a trial exchange. It does not parse the access token.

What it enforces on the interactive path is the boundary:

- a metadata document URL must be `https`, with a non-empty path, no userinfo
  and no fragment; there is no host allowlist — the address filter below is
  what keeps the fetch from becoming an internal probe
- SSRF and DNS-rebinding protection — every resolved address is filtered
  against private, loopback, link-local, reserved, multicast and unspecified
  ranges, and the socket is pinned to the exact address that was validated,
  with the hostname carried only in `Host` and TLS SNI
- no development-mode loopback exception exists
- a metadata document or registration may not carry a client secret or a
  shared-secret authentication method; the proxy serves public clients only
- PKCE S256 is required
- the document body is capped incrementally, redirects are refused
- `redirect_uri` follows RFC 8252: byte-equal match, except that the port of a
  loopback `http` redirect is ignored
- RFC 8707 `resource` binding, with scheme-based normalisation of the root
  path only — nothing else is folded

## Endpoints

| Path | Method | Purpose |
|---|---|---|
| `/.well-known/oauth-authorization-server` | GET | RFC 8414 discovery document |
| `/.well-known/openid-configuration` | GET | Alias for the discovery document |
| `/authorize` | GET | Authorization endpoint; validates the client identity |
| `/callback` | GET | Upstream redirect target, echoes `iss` per RFC 9207 |
| `/token` | POST | Authorization code and refresh grants; token exchange for personal access tokens when configured |
| `/register` | POST | RFC 7591 dynamic client registration |
| `/healthz` | GET | Liveness probe |
| `/pat/tokens` | POST, GET | Create a personal access token, list your own (configured only) |
| `/pat/tokens/{id}` | DELETE | Revoke one of your own (configured only) |
| `/pat/jwks.json` | GET | Public keys the provider verifies assertions with (configured only) |

A client identifies itself in one of two ways at `/authorize`. An `https` URL
is read as a Client ID Metadata Document and fetched under the rules above; a
registration envelope from `/register` is read as a dynamic registration.
Anything else is a typed refusal.

<details>
<summary><b>Standards</b></summary>

- `draft-ietf-oauth-client-id-metadata-document-02` — CIMD
- RFC 8414 — authorization server metadata
- RFC 9728 — protected resource metadata (published by the resource server;
  `deploy/caddy/example.caddy` shows how, and the `pat-*` commands read it)
- RFC 8707 — resource indicators
- RFC 7591 — dynamic client registration
- RFC 9207 — `iss` in the authorization response
- RFC 7636 — PKCE, S256 only
- RFC 8252 — redirect URIs of native clients
- RFC 8693 — token exchange, for personal access tokens
- RFC 7523 — JWT Authorization Grant, towards the provider
- RFC 7662 — token introspection, for the owner at the management endpoints

</details>

## Quick start

```bash
cp deploy/.env.example deploy.env
# edit deploy.env: public URL, a fresh secret key, your Keycloak realm, your resources
docker run --rm --env-file deploy.env -p 8080:8080 ghcr.io/kumbuka-ai/cimd-proxy:v0.6.1
curl -s http://127.0.0.1:8080/.well-known/oauth-authorization-server
```

Every required value is checked at start. A missing one is a loud startup
error, never a default that quietly does something else.

`deploy/` carries the reference shape for a compose-based deployment behind an
existing reverse proxy: a compose fragment, an annotated environment template,
and a Caddy example covering both the proxy's own site and the protected
resource metadata a resource server has to publish. [`deploy/README.md`](deploy/README.md)
walks through bringing it up, verifying a connection layer by layer, and
rotating keys.

> [!NOTE]
> Personal access tokens are off by default. To switch them on, provision the
> database and run the `ghcr.io/kumbuka-ai/cimd-proxy-migrations` image of the
> same tag (Flyway plus this repository's migrations) before the first start and
> after every upgrade; the proxy refuses to start while its schema is behind the
> code.

## Personal access tokens

A person creates a long-lived token for an agent and gives it a permission set
— a list of the provider's client scopes, each of which carries roles. The
agent sends the token to `/token` and gets back an ordinary short-lived access
token from the provider that carries only the roles of that set. When it runs
out, the agent exchanges again. There is no refresh token on this path.

This path uses Keycloak-specific features: organizations, an identity provider
of type JWT Authorization Grant, and the admin API to link an owner to it.

```bash
# The owner, with an access token from an interactive sign-in:
curl -s -X POST https://auth.example.com/pat/tokens \
  -H "Authorization: Bearer $OWNER_ACCESS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "nightly-agent", "resources": ["https://mcp.example.com/mcp"],
       "scopes": ["agent-read"], "expires_in_days": 30}'
# -> {"token": "kmb_pat_…", "id": "…", "expires_at": "…", …}   (shown once)

# The agent, whenever it needs a token:
curl -s https://auth.example.com/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d subject_token="$PAT"
# -> {"access_token": "…", "expires_in": …, "issued_token_type": "…access_token"}
```

A token that names more than one resource needs a `resource` parameter on the
exchange.

### From a terminal: `pat-create`

The package ships three commands that do the owner's part without curl. Each
one signs in through the proxy in a browser, exactly as an MCP client does --
dynamic registration with a loopback redirect on `127.0.0.1`, PKCE S256, a
checked `state` and `iss` -- and uses the access token of that sign-in for one
management call, in memory only.

```bash
pipx install "git+https://github.com/Kumbuka-ai/cimd-proxy@v0.6.1"   # or: uvx --from … pat-create
pat-create --resource https://mcp.example.com/mcp --name nightly-agent > nightly.pat
pat-create --resource https://mcp.example.com/mcp --name reader --set agent-read --expires-in-days 30
pat-list   --resource https://mcp.example.com/mcp
pat-revoke --resource https://mcp.example.com/mcp 7c4e…
```

- Without `--set` the token carries every permission set its owner may hold
  (`"all_permitted_scopes": true`); each `--set` narrows it to the sets named.
- The token is printed on stdout once, and nowhere else; what was created is
  described on stderr. No command takes a secret as an argument.
- The proxy is found from the resource's protected resource metadata
  (RFC 9728); `--proxy` or `CIMD_PAT_PROXY` names it instead, and
  `CIMD_PAT_RESOURCE` can stand in for `--resource`.
- `--organization` picks the organization when the owner has several,
  `--no-browser` prints the sign-in URL instead of opening it,
  `--login-scope` (default `openid`) is the scope of the sign-in, and
  `--allow-long-lifetime` permits more than 365 days.
- The commands import only the standard library and `httpx`, none of the
  server's dependencies; `python -m cimd_proxy.pat_cli create|list|revoke …`
  is the same as the three scripts.

<details>
<summary><b>The rules</b></summary>

- Expiry is mandatory: 90 days by default, anything above 365 days only with
  `"allow_long_lifetime": true`.
- A permission set may contain only scopes listed in `PAT_SCOPES`, and only
  scopes the owner may carry: at creation the proxy performs a trial exchange
  and refuses the token if the provider withholds any requested scope.
- Instead of naming a set, a creation may send `"all_permitted_scopes": true`:
  the trial exchange then asks for every scope in `PAT_SCOPES`, and the token's
  set is what the provider grants at every named resource, stored as a fixed
  list. A role the owner gains later does not widen it; an owner who may carry
  none of them gets no token.
- Every token is bound to exactly one organization of its owner. An owner in
  several names one with `"organization"`; an owner in none gets no token. The
  exchange requests exactly that organization, so a token never comes back
  naming another.
- Management needs a token from an interactive sign-in. A token obtained from
  a personal access token carries no session and is refused, so a leaked
  personal access token cannot mint more.
- A user sees and revokes only their own tokens. A revoked or expired token,
  or one with a wrong checksum, is refused — the last without a database
  lookup. A revoked token stays as a row: revocation is recorded, not deleted.
- The database role the proxy runs as may read and insert tokens and update
  only their last use and revocation; the migration refuses to grant anything
  to a superuser or `BYPASSRLS` role.

</details>

What the provider has to provide — an identity provider of type JWT
Authorization Grant, a confidential client per resource, client scopes per
permission set — and how keys are rotated is in [`deploy/README.md`](deploy/README.md).

## Configuration

All configuration is environment variables; [`deploy/.env.example`](deploy/.env.example)
is the annotated template. The resource table is indexed rather than embedded
JSON, because these values are written into an env file and read through
`docker compose --env-file`, where embedded JSON does not quote reliably.
Indices are read contiguously from zero; a set index above a gap is a loud
startup error rather than a silently shortened table.

<details>
<summary><b>Core settings</b></summary>

| Variable | Default | Meaning |
|---|---|---|
| `PROXY_PUBLIC_URL` | required | Public origin of the proxy; published as `issuer` |
| `PROXY_SECRET_KEY` | required | Fernet key for all envelopes; rotating it invalidates issued refresh tokens |
| `PROXY_PORT` | `8080` | Listen port |
| `PROXY_BIND_HOST` | `0.0.0.0` | Listen address |
| `LOG_LEVEL` | `INFO` | Log level (JSON lines, with redaction) |
| `CIMD_DEBUG` | `false` | Extra diagnostics on metadata document handling |
| `CIMD_CACHE_TTL_MIN` / `_MAX` | `300` / `86400` | Bounds in seconds for caching a fetched document; its `Cache-Control: max-age` is honoured within them |
| `CIMD_MAX_BYTES` | `5120` | Hard cap on the document body |
| `CIMD_FETCH_TIMEOUT` | `5` | Fetch timeout in seconds |
| `PROXY_SCOPES_SUPPORTED` | `openid offline_access` | `scopes_supported` in discovery; empty omits the field |
| `PROXY_DEFAULT_SCOPE` | `openid offline_access` | Scope used when a client sends none |
| `DEFAULT_RESOURCE` | empty | Resource used when a client sends none; must be in the table. Empty means clients must send one |
| `RESOURCE_n_URL` | required per row | Resource identifier exactly as clients send it (RFC 8707) |
| `RESOURCE_n_ISSUER` | required per row | Keycloak realm issuer that authenticates for it |
| `RESOURCE_n_CLIENT_ID` | required per row | Upstream client the proxy uses for it |
| `RESOURCE_n_CLIENT_SECRET` | empty | Secret of that client; empty for a public upstream client |

</details>

<details>
<summary><b>Personal access token settings</b> (only with <code>PAT_DATABASE_URL</code>)</summary>

Without `PAT_DATABASE_URL`, none of these may be set: the feature is either
fully configured or off.

| Variable | Default | Meaning |
|---|---|---|
| `PAT_DATABASE_URL` | unset (off) | PostgreSQL connection as the runtime role; switches the feature on |
| `PAT_DATABASE_SCHEMA` | `cimd_proxy` | Schema holding the token table |
| `PAT_REALM_ISSUER` | required | Realm the tokens live in; every resource accepting them must use it |
| `PAT_IDP_ALIAS` | required | Alias of the JWT Authorization Grant identity provider that trusts the proxy |
| `PAT_ADMIN_CLIENT_ID` / `_SECRET` | required | Confidential client used for introspection and owner linking |
| `PAT_SCOPES` | required | Client scopes a permission set may be built from |
| `PAT_SIGNING_KEY_n_KID` / `_FILE` | required (index 0) | Indexed table of RSA signing keys (PEM files); all are published at `/pat/jwks.json` |
| `PAT_SIGNING_KID` | required | The key that signs |
| `PAT_ASSERTION_ISSUER` | `PROXY_PUBLIC_URL` | `iss` of the assertions |
| `RESOURCE_n_PAT_CLIENT_ID` / `_SECRET` | empty | Confidential upstream client for the exchange; a resource without it does not accept personal access tokens |

The migrations image reads Flyway's own `FLYWAY_URL`, `FLYWAY_USER` and
`FLYWAY_PASSWORD`; with both user and password empty it exits without touching
a database, and with only one of them set it fails.

</details>

## Development

```bash
python -m pip install -e ".[test,dev]"
python -m ruff check src tests
python -m ruff format --check src tests
python -m pytest --cov=src/cimd_proxy
```

The suite has these layers:

| Directory | What it covers |
|---|---|
| `tests/unit` | Configuration, envelopes, fetcher, PKCE, token format, redirect policy |
| `tests/endpoint` | Each HTTP endpoint against the app |
| `tests/e2e` | The full flow along both registration routes against a fake provider |
| `tests/red_probes` | Gate probes in pairs (see below) |
| `tests/integration` | A real PostgreSQL and a real Keycloak in containers |

The tests under `tests/integration` need Docker; without it they are skipped
with the reason printed, unless `CIMD_PROXY_REQUIRE_INTEGRATION=1` is set, as
in CI, where a missing Docker fails the run. `measurements/` holds the probes
the personal-access-token path was built on and the observed red runs of its
gates.

The test suite ships **red probes in pairs**: a guarded run that must reject
and a bypassed control run that must admit, plus a strict-xfail control that
captures the observed red state of each gate. A gate that has never been seen
failing is not a gate, and a suite that only ever proves the happy path proves
nothing about the boundary.

## Project layout

```text
src/cimd_proxy/          the proxy: one module per endpoint, plus fetcher, envelopes, config
src/cimd_proxy/migrations/  Flyway migrations of the personal-access-token store
tests/                   unit, endpoint, e2e, red_probes, integration
deploy/                  env template, compose fragment, Caddy example, deployment guide
docker/                  entrypoint of the migrations image
measurements/            probes and recorded red runs behind the token path
Dockerfile               the proxy image
Dockerfile.migrations    the migrations image
```

## Versioning

Tags carry a `v` prefix (`v0.6.0`, `v0.6.1`, …). A tag push publishes two
multi-architecture images (amd64, arm64) under that tag and `latest`:
`ghcr.io/kumbuka-ai/cimd-proxy` and `ghcr.io/kumbuka-ai/cimd-proxy-migrations`.
The release refuses a tag that does not match the package version or that is
already published.

## Security

`cimd-proxy` sits on an authentication path. Please report vulnerabilities as
described in [`SECURITY.md`](SECURITY.md), not in a public issue.

## Related

`cimd-proxy` is a standalone tool and needs nothing beyond a Keycloak realm
(and, for personal access tokens, PostgreSQL). It came out of
[Kumbuka](https://github.com/Kumbuka-ai/kumbuka), a self-hostable, governed
memory and control layer for AI assistants that is reached over MCP. Kumbuka
needed its own MCP services to be connectable from hosted assistants without
handing anybody a client secret; the gap described above was in the way, and
the proxy is what closed it. It is released on its own because the gap is not
Kumbuka's alone. If you run MCP servers behind an identity provider, the same
problem is probably sitting in your backlog.

Its CI uses the shared security gates of
[Kumbuka-ai/workflows](https://github.com/Kumbuka-ai/workflows).

## License

Apache-2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

Copyright (c) 2026 JBAConsult - Architekturberatung Johannes Bayer-Albert.
