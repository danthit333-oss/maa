from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from app.config import Settings
from app import security


class _SigningKey:
    key = "test-public-key"


class _JwkClient:
    def __init__(self, url: str):
        self.url = url

    def get_signing_key_from_jwt(self, token: str) -> _SigningKey:
        return _SigningKey()


def _request() -> SimpleNamespace:
    settings = Settings(
        oidc_issuer="http://identity.example/realms/honeypot",
        oidc_jwks_url="http://identity.example/certs",
    )
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(settings=settings)))


def _bearer() -> HTTPAuthorizationCredentials:
    return HTTPAuthorizationCredentials(scheme="Bearer", credentials="signed-token")


@pytest.mark.parametrize(
    ("role", "authorizer"),
    [
        ("honeypot-viewer", security.require_analyst_key),
        ("honeypot-analyst", security.require_analyst_key),
        ("honeypot-operator", security.require_analyst_key),
        ("honeypot-admin", security.require_analyst_key),
        ("honeypot-analyst", security.require_export_key),
        ("honeypot-operator", security.require_export_key),
        ("honeypot-admin", security.require_export_key),
        ("report-export", security.require_export_key),
    ],
)
def test_oidc_roles_are_authorized(monkeypatch, role, authorizer):
    monkeypatch.setattr(security, "PyJWKClient", _JwkClient)
    monkeypatch.setattr(
        security.jwt,
        "decode",
        lambda *args, **kwargs: {"realm_access": {"roles": [role]}},
    )

    assert authorizer(_request(), None, _bearer()) is None


def test_viewer_cannot_export(monkeypatch):
    monkeypatch.setattr(security, "PyJWKClient", _JwkClient)
    monkeypatch.setattr(
        security.jwt,
        "decode",
        lambda *args, **kwargs: {"realm_access": {"roles": ["honeypot-viewer"]}},
    )

    with pytest.raises(HTTPException) as error:
        security.require_export_key(_request(), None, _bearer())

    assert error.value.status_code == 403


def test_unknown_role_cannot_read(monkeypatch):
    monkeypatch.setattr(security, "PyJWKClient", _JwkClient)
    monkeypatch.setattr(
        security.jwt,
        "decode",
        lambda *args, **kwargs: {"realm_access": {"roles": ["offline_access"]}},
    )

    with pytest.raises(HTTPException) as error:
        security.require_analyst_key(_request(), None, _bearer())

    assert error.value.status_code == 403
