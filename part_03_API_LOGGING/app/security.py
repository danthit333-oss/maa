"""Sensor API-key and analyst OIDC authorization."""

from __future__ import annotations

import secrets
from typing import Annotated

import jwt
from jwt import PyJWKClient
from fastapi import HTTPException, Request, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer


api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)


def _matches(presented: str | None, expected: str) -> bool:
    return bool(presented and secrets.compare_digest(presented, expected))


def require_ingest_key(
    request: Request,
    api_key: Annotated[str | None, Security(api_key_header)],
) -> None:
    if not _matches(api_key, request.app.state.settings.resolved_ingest_key()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid ingest API key")


def require_analyst_key(
    request: Request,
    api_key: Annotated[str | None, Security(api_key_header)],
    bearer: Annotated[HTTPAuthorizationCredentials | None, Security(bearer_scheme)],
) -> None:
    _require_analyst_access(
        request,
        api_key,
        bearer,
        request.app.state.settings.oidc_read_role_set,
    )


def require_export_key(
    request: Request,
    api_key: Annotated[str | None, Security(api_key_header)],
    bearer: Annotated[HTTPAuthorizationCredentials | None, Security(bearer_scheme)],
) -> None:
    _require_analyst_access(
        request,
        api_key,
        bearer,
        request.app.state.settings.oidc_export_role_set,
    )


def _require_analyst_access(
    request: Request,
    api_key: str | None,
    bearer: HTTPAuthorizationCredentials | None,
    allowed_roles: set[str],
) -> None:
    settings = request.app.state.settings
    if _matches(api_key, settings.resolved_analyst_key()):
        return
    if bearer and settings.oidc_issuer and settings.oidc_jwks_url:
        try:
            signing_key = PyJWKClient(settings.oidc_jwks_url).get_signing_key_from_jwt(
                bearer.credentials
            )
            claims = jwt.decode(
                bearer.credentials,
                signing_key.key,
                algorithms=["RS256"],
                audience=settings.oidc_audience,
                issuer=settings.oidc_issuer,
            )
            roles = set(claims.get("realm_access", {}).get("roles", []))
            if roles.intersection(allowed_roles):
                return
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account does not have the required monitoring role",
            )
        except HTTPException:
            raise
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid bearer token"
            ) from exc
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Monitoring authentication required",
    )
