# Copyright (c) 2026 JBAConsult - Architekturberatung Johannes Bayer-Albert
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from cimd_proxy.errors import (
    InvalidClient,
    InvalidGrant,
    InvalidRequest,
    InvalidTarget,
    OAuthError,
    ServerError,
    TemporarilyUnavailable,
    UnauthorizedClient,
    UnsupportedGrantType,
)


class TestOAuthErrors:
    def test_shape(self) -> None:
        e = InvalidTarget("no such resource")
        assert e.error == "invalid_target"
        assert e.status_code == 400
        assert e.as_dict() == {
            "error": "invalid_target",
            "error_description": "no such resource",
        }

    def test_hierarchy(self) -> None:
        assert issubclass(InvalidRequest, OAuthError)
        assert issubclass(InvalidTarget, OAuthError)
        assert issubclass(InvalidClient, OAuthError)
        assert issubclass(UnauthorizedClient, OAuthError)
        assert issubclass(InvalidGrant, OAuthError)
        assert issubclass(ServerError, OAuthError)
        assert issubclass(TemporarilyUnavailable, OAuthError)
        assert issubclass(UnsupportedGrantType, OAuthError)

    def test_server_and_temp_are_5xx(self) -> None:
        assert ServerError("boom").status_code == 502
        assert TemporarilyUnavailable("later").status_code == 503


def test_unsupported_grant_type_shape() -> None:
    e = UnsupportedGrantType("no such grant")
    assert (e.error, e.status_code) == ("unsupported_grant_type", 400)
