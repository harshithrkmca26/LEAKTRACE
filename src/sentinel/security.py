"""External OIDC bearer-token validation and API role dependencies."""

from collections.abc import Callable
from functools import lru_cache
from typing import Any

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from sentinel.config import settings

bearer_scheme = HTTPBearer(auto_error=False)


@lru_cache(maxsize=4)
def _jwks_client(url: str) -> Any:
    import jwt

    return jwt.PyJWKClient(url, cache_jwk_set=True, lifespan=300)


def get_token_claims(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Bearer token required")
    if not settings.oidc_configured:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="OIDC is not configured")
    try:
        import jwt

        jwks = _jwks_client(settings.oidc_jwks_url)
        signing_key = jwks.get_signing_key_from_jwt(credentials.credentials).key
        claims = jwt.decode(
            credentials.credentials,
            signing_key,
            algorithms=["RS256", "ES256"],
            audience=settings.oidc_audience,
            issuer=settings.oidc_issuer,
            options={"require": ["exp", "iat", "sub"]},
        )
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise ValueError("missing subject")
    except Exception as exc:
        # Do not expose token parsing details to callers.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid access token") from exc

    # Device workload identities use their separately issued, scoped credentials.
    # Human identities must carry a provider-asserted MFA method claim.
    if claims.get("client_type") != "device":
        methods = claims.get("amr", [])
        if isinstance(methods, str):
            methods = [methods]
        if not isinstance(methods, list) or not set(
            method for method in methods if isinstance(method, str)
        ).intersection(settings.oidc_mfa_amr):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="MFA authentication is required")
    return claims


def require_roles(*allowed_roles: str) -> Callable[..., dict[str, Any]]:
    def dependency(claims: dict[str, Any] = Depends(get_token_claims)) -> dict[str, Any]:
        check_roles(claims, allowed_roles)
        return claims

    return dependency


def check_roles(claims: dict[str, Any], allowed_roles: tuple[str, ...]) -> None:
    if claims.get("client_type") == "device":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Human identity required")
    roles = claims.get("roles", [])
    if isinstance(roles, str):
        roles = [roles]
    if not isinstance(roles, list) or not set(
        role for role in roles if isinstance(role, str)
    ).intersection(allowed_roles):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role")


def require_device_writer(claims: dict[str, Any] = Depends(get_token_claims)) -> dict[str, Any]:
    scopes = claims.get("scope", "")
    if isinstance(scopes, str):
        scopes = scopes.split()
    if not isinstance(scopes, (list, tuple, set)):
        scopes = []
    if claims.get("client_type") != "device" or "endpoint:write" not in scopes:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Device telemetry scope required")
    return claims
