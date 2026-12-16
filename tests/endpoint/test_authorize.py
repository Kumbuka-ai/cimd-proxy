# Copyright (c) 2026 JBAConsult - Architekturberatung Johannes Bayer-Albert
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import pytest
from starlette.testclient import TestClient

from cimd_proxy.envelope import AuthorizeEnvelope, EnvelopeCodec, RegistrationEnvelope

from ..helpers import install_fake_fetcher, valid_document

_CLIENT_ID = "https://claude.ai/mcp"
_REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"


def _authorize_params(**overrides: str) -> dict[str, str]:
    params = {
        "response_type": "code",
        "client_id": _CLIENT_ID,
        "redirect_uri": _REDIRECT_URI,
        "code_challenge": "challenge-abcdefghijklmnopqrstuvwx",
        "code_challenge_method": "S256",
        "state": "opaque-state",
        "resource": "https://log.example",
        "scope": "openid",
    }
    params.update(overrides)
    return params


class TestAuthorizeMissing:
    @pytest.mark.parametrize(
        "drop", ["response_type", "client_id", "redirect_uri", "code_challenge"]
    )
    def test_missing_required(self, client: TestClient, app, drop: str) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        params = _authorize_params()
        params.pop(drop)
        r = client.get("/authorize", params=params)
        assert r.status_code == 400
        assert "invalid_request" in r.text


class TestAuthorizeBadResource:
    def test_missing_resource_no_default(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        params = _authorize_params()
        params.pop("resource")
        r = client.get("/authorize", params=params)
        assert r.status_code == 400
        assert "invalid_target" in r.text

    def test_unknown_resource(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        params = _authorize_params(resource="https://unknown.example")
        r = client.get("/authorize", params=params)
        assert r.status_code == 400
        assert "invalid_target" in r.text


class TestAuthorizeResourceTrailingSlash:
    """RFC 3986 §6.2.3 tolerance on the requested resource URI.

    The RESOURCE_n table stores ``https://log.example`` — no trailing slash,
    because ``_load_resources`` rstrips it. A client that sends the RFC-3986
    canonical form ``https://log.example/`` (empty path folded to ``/``) is
    naming the same resource and must reach the upstream. Anything beyond a
    root-only trailing slash — a longer path, a case fold — is a different
    identifier and stays refused.
    """

    def test_trailing_slash_on_root_is_tolerated(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get(
            "/authorize",
            params=_authorize_params(resource="https://log.example/"),
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text
        loc = urlparse(r.headers["location"])
        assert loc.netloc == "issuer.example"

    def test_exact_table_form_still_admitted(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get(
            "/authorize",
            params=_authorize_params(resource="https://log.example"),
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text

    def test_extra_path_still_refused(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get("/authorize", params=_authorize_params(resource="https://log.example/foo"))
        assert r.status_code == 400
        assert "invalid_target" in r.text

    def test_case_not_folded(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get("/authorize", params=_authorize_params(resource="https://LOG.example"))
        assert r.status_code == 400
        assert "invalid_target" in r.text

    def test_upstream_state_carries_table_url_not_client_url(
        self, client: TestClient, app, config
    ) -> None:
        # The authorize envelope is packed with entry.url (the table form) even
        # when the client sent the trailing-slash form. That is how a refresh
        # envelope issued today opens against the table tomorrow — and how a
        # v0.2.0 envelope, packed with the same rule, keeps opening under
        # v0.2.1.
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get(
            "/authorize",
            params=_authorize_params(resource="https://log.example/"),
            follow_redirects=False,
        )
        assert r.status_code == 302
        q = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
        codec = EnvelopeCodec.from_key_string(config.secret_key)
        opened = codec.open_authorize(q["state"])
        assert opened.resource == "https://log.example"


class TestAuthorizePkceMethod:
    def test_plain_refused(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get("/authorize", params=_authorize_params(code_challenge_method="plain"))
        assert r.status_code == 400
        assert "invalid_request" in r.text


class TestAuthorizeRedirectUriExact:
    def test_missing_from_document_refused(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get(
            "/authorize",
            params=_authorize_params(redirect_uri="https://claude.ai/api/mcp/auth_callback/"),
        )
        assert r.status_code == 400
        assert "redirect_uri" in r.text

    def test_case_and_port_are_not_normalised(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get(
            "/authorize",
            params=_authorize_params(redirect_uri="https://claude.ai:443/api/mcp/auth_callback"),
        )
        assert r.status_code == 400
        assert "redirect_uri" in r.text


class TestAuthorizeHappyPath:
    def test_redirects_to_upstream_with_envelope_state(
        self, client: TestClient, app, config
    ) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get("/authorize", params=_authorize_params(), follow_redirects=False)
        assert r.status_code == 302
        loc = urlparse(r.headers["location"])
        assert loc.scheme == "https"
        assert loc.netloc == "issuer.example"
        assert loc.path == "/realms/x/protocol/openid-connect/auth"
        q = {k: v[0] for k, v in parse_qs(loc.query).items()}
        assert q["response_type"] == "code"
        assert q["client_id"] == "log-mcp"  # upstream client id, not the CIMD URL
        assert q["redirect_uri"] == "https://mcp-auth.example/callback"
        assert q["code_challenge_method"] == "S256"
        # state must be a Fernet envelope opening to our sealed AuthorizeEnvelope
        codec = EnvelopeCodec.from_key_string(config.secret_key)
        opened = codec.open_authorize(q["state"])
        assert isinstance(opened, AuthorizeEnvelope)
        assert opened.client_id == _CLIENT_ID
        assert opened.redirect_uri == _REDIRECT_URI
        assert opened.resource == "https://log.example"
        assert opened.state == "opaque-state"


class TestAuthorizeScope:
    def test_client_scope_reaches_upstream_unchanged(self, client: TestClient, app) -> None:
        # A request that carries ``scope`` reaches the upstream with EXACTLY
        # that scope. The proxy fills silence with a configured default; it
        # never appends to a client's request.
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        r = client.get(
            "/authorize", params=_authorize_params(scope="openid"), follow_redirects=False
        )
        assert r.status_code == 302
        q = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
        assert q["scope"] == "openid"

    def test_missing_scope_uses_configured_default(
        self, app_factory, client: TestClient, app
    ) -> None:
        # The DEFAULT env (from conftest, no PROXY_DEFAULT_SCOPE) falls back
        # to the shipped default "openid offline_access".
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        params = _authorize_params()
        params.pop("scope")
        r = client.get("/authorize", params=params, follow_redirects=False)
        assert r.status_code == 302
        q = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
        assert q["scope"] == "openid offline_access"

    def test_missing_scope_respects_configured_override(self, app_factory) -> None:
        app = app_factory(PROXY_DEFAULT_SCOPE="openid profile email")
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        client = TestClient(app)  # type: ignore[arg-type]
        params = _authorize_params()
        params.pop("scope")
        r = client.get("/authorize", params=params, follow_redirects=False)
        assert r.status_code == 302
        q = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
        assert q["scope"] == "openid profile email"

    def test_client_scope_beats_configured_default(self, app_factory) -> None:
        # Even with a fat default configured, a client that asks for less
        # gets less. The proxy does not append to a client's request.
        app = app_factory(PROXY_DEFAULT_SCOPE="openid offline_access profile")
        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        client = TestClient(app)  # type: ignore[arg-type]
        r = client.get(
            "/authorize", params=_authorize_params(scope="openid"), follow_redirects=False
        )
        assert r.status_code == 302
        q = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
        assert q["scope"] == "openid"

    def test_forwarded_log_carries_via(self, client: TestClient, app, caplog) -> None:
        # authorize.forwarded carries ``via`` so an operator reading the log
        # can tell a CIMD hit from a DCR hit.
        import logging

        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        with caplog.at_level(logging.INFO, logger="cimd_proxy.authorize"):
            r = client.get("/authorize", params=_authorize_params(), follow_redirects=False)
        assert r.status_code == 302
        forwarded = [
            rec
            for rec in caplog.records
            if isinstance(rec.msg, dict) and rec.msg.get("event") == "authorize.forwarded"
        ]
        assert forwarded, "expected an authorize.forwarded log record"
        assert forwarded[0].msg.get("via") == "cimd"

    def test_forwarded_log_carries_scope(self, client: TestClient, app, caplog) -> None:
        # authorize.forwarded MUST carry the chosen scope — that log line is
        # the diagnostic that closed the earlier round-trip through the Caddy
        # access log. Without it the operator cannot see what the proxy sent.
        import logging

        install_fake_fetcher(app, valid_document(_CLIENT_ID, _REDIRECT_URI))
        with caplog.at_level(logging.INFO, logger="cimd_proxy.authorize"):
            r = client.get("/authorize", params=_authorize_params(), follow_redirects=False)
        assert r.status_code == 302
        forwarded = [
            rec
            for rec in caplog.records
            if getattr(rec, "event", None) == "authorize.forwarded"
            or (isinstance(rec.msg, dict) and rec.msg.get("event") == "authorize.forwarded")
        ]
        assert forwarded, "expected an authorize.forwarded log record"
        payload = forwarded[0].msg if isinstance(forwarded[0].msg, dict) else vars(forwarded[0])
        assert payload.get("scope") == "openid"


class TestAuthorizeCimdLoopback:
    """The RFC 8252 §7.3 / §8.3 rule holds on the CIMD entry path too.

    The CIMD document lists ``http://127.0.0.1:<port>/callback`` as one of
    its ``redirect_uris``; a client that arrives with a different port on
    the same loopback IP literal is still admitted (§8.3), and one that
    tries the DNS name ``localhost`` cannot even land in the document
    (§7.3, enforced at fetch time in :func:`validate_document`).
    """

    def test_cimd_document_loopback_port_may_vary(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, "http://127.0.0.1:51580/callback"))
        r = client.get(
            "/authorize",
            params=_authorize_params(redirect_uri="http://127.0.0.1:43127/callback"),
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text
        loc = urlparse(r.headers["location"])
        assert loc.netloc == "issuer.example"

    def test_cimd_document_admits_arbitrary_host(self, client: TestClient, app) -> None:
        # The host allowlist is gone: a CIMD client_id under an unfamiliar
        # domain reaches the upstream as long as the document itself is
        # well-formed.
        install_fake_fetcher(
            app,
            valid_document("https://beliebige-fremde-domain.example/mcp", _REDIRECT_URI),
            skip_dns=True,
        )
        r = client.get(
            "/authorize",
            params=_authorize_params(client_id="https://beliebige-fremde-domain.example/mcp"),
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text


class TestAuthorizeDcrRoute:
    """A ``client_id`` that opens as a RegistrationEnvelope drives the DCR route.

    The upstream request shape is identical to the CIMD route — same upstream
    ``client_id``, same envelope-in-state — and the only externally visible
    difference is the ``via`` field on ``authorize.forwarded``. That is the
    whole point of the second route: same wire, second registration protocol.
    """

    def _make_client_id(self, config, *redirect_uris: str) -> str:
        codec = EnvelopeCodec.from_key_string(config.secret_key)
        envelope = RegistrationEnvelope(
            redirect_uris=tuple(redirect_uris),
            token_endpoint_auth_method="none",
            client_id_issued_at=int(time.time()),
            client_name="Claude",
        )
        return codec.pack_registration(envelope)

    def test_dcr_client_id_redirects_to_upstream(self, client: TestClient, app, config) -> None:
        cid = self._make_client_id(config, _REDIRECT_URI)
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": _REDIRECT_URI,
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text
        loc = urlparse(r.headers["location"])
        assert loc.netloc == "issuer.example"

    def test_dcr_redirect_uri_off_registration_refused(
        self, client: TestClient, app, config
    ) -> None:
        # The registered ``redirect_uris`` do not include the one the client
        # tries — refuse without redirecting, same class of refusal as CIMD.
        cid = self._make_client_id(config, "https://claude.ai/some/other/cb")
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": _REDIRECT_URI,
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
            follow_redirects=False,
        )
        assert r.status_code == 400
        assert "redirect_uri" in r.text

    def test_neither_url_nor_envelope_refused(self, client: TestClient) -> None:
        # A client_id that is neither a https URL nor a valid envelope is
        # refused typed — this is the "alles andere" case from the Auftrag.
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": "not-a-url-not-an-envelope",
                "redirect_uri": _REDIRECT_URI,
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
        )
        assert r.status_code == 400
        assert "invalid_client" in r.text

    def test_dcr_loopback_port_may_vary(self, client: TestClient, config) -> None:
        # RFC 8252 §8.3: the port at which the native client actually listens
        # is chosen at run time, so port equality is dropped when both the
        # registered and the requested URI are loopback http URIs.
        cid = self._make_client_id(config, "http://127.0.0.1:51580/callback")
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "http://127.0.0.1:43127/callback",
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text
        loc = urlparse(r.headers["location"])
        assert loc.netloc == "issuer.example"

    def test_dcr_loopback_path_still_matches(self, client: TestClient, config) -> None:
        # The path must still match exactly — only the port is agnostic.
        cid = self._make_client_id(config, "http://127.0.0.1:51580/callback")
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "http://127.0.0.1:43127/other-path",
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
        )
        assert r.status_code == 400
        assert "redirect_uri" in r.text

    def test_dcr_loopback_host_family_must_match(self, client: TestClient, config) -> None:
        # A registration on 127.0.0.1 does NOT accept a [::1] request — the
        # port-agnostic rule relaxes only the port, not the host literal.
        cid = self._make_client_id(config, "http://127.0.0.1:51580/callback")
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "http://[::1]:51580/callback",
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
        )
        assert r.status_code == 400
        assert "redirect_uri" in r.text

    def test_dcr_loopback_scheme_relaxation_does_not_extend_to_https(
        self, client: TestClient, config
    ) -> None:
        # A registration for http://127.0.0.1:X is not accepted as https on
        # the same host — the loopback relaxation is only about the port.
        cid = self._make_client_id(config, "http://127.0.0.1:51580/callback")
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "https://127.0.0.1:51580/callback",
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
        )
        assert r.status_code == 400
        assert "redirect_uri" in r.text

    def test_dcr_loopback_ipv6_registers_and_matches(self, client: TestClient, config) -> None:
        # Same port-agnostic rule applies to the IPv6 loopback literal.
        cid = self._make_client_id(config, "http://[::1]:51580/callback")
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": "http://[::1]:43127/callback",
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text

    def test_sibling_envelope_refused(self, client: TestClient, config) -> None:
        # A refresh envelope presented in the client_id slot must NOT unpack —
        # the tag field on every envelope is what stops it.
        from cimd_proxy.envelope import RefreshEnvelope

        codec = EnvelopeCodec.from_key_string(config.secret_key)
        rt = codec.pack_refresh(RefreshEnvelope(resource="r", upstream_refresh_token="x"))
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": rt,
                "redirect_uri": _REDIRECT_URI,
                "code_challenge": "chal-abcdefghijklmnopqrstuvwx",
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://log.example",
                "scope": "openid",
            },
        )
        assert r.status_code == 400
        assert "invalid_client" in r.text


class TestAuthorizeCimdEntryGranularity:
    """A CIMD entry that fails the shape check is dropped, not the document.

    The Claude Code CLI publishes ``http://localhost/callback`` next to
    ``http://127.0.0.1/callback``; before the loopback name was admitted, the
    one entry locked the client out whichever URI it asked for.
    """

    _CLI_CLIENT_ID = "https://claude.ai/oauth/claude-code-client-metadata"

    @pytest.mark.parametrize(
        "redirect_uri",
        ["http://127.0.0.1:56896/callback", "http://localhost:56896/callback"],
    )
    def test_cli_document_reaches_upstream(
        self, client: TestClient, app, redirect_uri: str
    ) -> None:
        install_fake_fetcher(
            app,
            valid_document(
                self._CLI_CLIENT_ID, "http://localhost/callback", "http://127.0.0.1/callback"
            ),
        )
        r = client.get(
            "/authorize",
            params=_authorize_params(client_id=self._CLI_CLIENT_ID, redirect_uri=redirect_uri),
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text
        loc = urlparse(r.headers["location"])
        assert loc.netloc == "issuer.example"

    def test_document_without_usable_entry_refused(self, client: TestClient, app) -> None:
        install_fake_fetcher(app, valid_document(_CLIENT_ID, "http://example.com/callback"))
        r = client.get(
            "/authorize",
            params=_authorize_params(redirect_uri="http://example.com/callback"),
            follow_redirects=False,
        )
        assert r.status_code == 400
        assert "error=invalid_client" in r.text
        assert "http://example.com/callback" in r.text
        assert "location" not in r.headers

    def test_dropped_entry_is_not_registered(self, client: TestClient, app) -> None:
        install_fake_fetcher(
            app, valid_document(_CLIENT_ID, "http://example.com/cb", "https://app.example/cb")
        )
        r = client.get(
            "/authorize",
            params=_authorize_params(redirect_uri="http://example.com/cb"),
            follow_redirects=False,
        )
        # Refused before step 4 has passed, so no redirect (OAuth 2.1 §4.1.2.1).
        assert r.status_code == 400
        assert "redirect_uri is not registered" in r.text
        assert "location" not in r.headers

    def test_kept_entry_still_reaches_upstream(self, client: TestClient, app) -> None:
        install_fake_fetcher(
            app, valid_document(_CLIENT_ID, "http://example.com/cb", "https://app.example/cb")
        )
        r = client.get(
            "/authorize",
            params=_authorize_params(redirect_uri="https://app.example/cb"),
            follow_redirects=False,
        )
        assert r.status_code == 302, r.text
