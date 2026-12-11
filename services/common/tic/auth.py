"""Validazione JWT Keycloak + RBAC (admin > analyst > viewer). Ogni servizio valida in proprio (zero trust)."""
import hmac
import logging
import time
from dataclasses import dataclass, field

import httpx
import jwt
from fastapi import Depends, Header, HTTPException, Request

from .settings import env
from .tenancy import ALL, SLUG_RE, Scope, resolve, scope_ctx

RANK = {"viewer": 1, "client_viewer": 1, "analyst": 2, "mssp_analyst": 2, "admin": 3, "mssp_admin": 3}
MSSP_ROLES = {"admin", "analyst", "mssp_admin", "mssp_analyst"}     # ruoli che vedono/gestiscono tutti i clienti
log = logging.getLogger("auth")
_jwks: dict = {"keys": {}, "at": 0.0}


@dataclass
class User:
    sub: str
    username: str
    email: str | None
    roles: list[str] = field(default_factory=list)
    internal: bool = False
    tenants: list[str] = field(default_factory=list)         # gruppi Keycloak (claim 'tenants') per gli utenti cliente

    @property
    def mssp(self) -> bool:
        return self.internal or bool(set(self.roles) & MSSP_ROLES)

    def rank(self) -> int:
        return 99 if self.internal else max([RANK.get(r, 0) for r in self.roles] or [0])


async def _signing_key(kid: str):
    stale = time.time() - _jwks["at"]
    if kid not in _jwks["keys"] and (stale > 30 or not _jwks["keys"]):
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.get(env("KEYCLOAK_JWKS_URL", required=True))
            r.raise_for_status()
        _jwks["keys"] = {k["kid"]: jwt.PyJWK(k).key for k in r.json()["keys"]
                         if k.get("use", "sig") == "sig" and k.get("kty") == "RSA"}  # salta le chiavi di cifratura
        _jwks["at"] = time.time()
    return _jwks["keys"].get(kid)


def _internal_ok(key: str | None) -> bool:
    expected = env("INTERNAL_API_KEY", "")
    return bool(key and expected and hmac.compare_digest(key, expected))


async def current_user(
    authorization: str | None = Header(default=None),
    x_internal_key: str | None = Header(default=None),
) -> User:
    if _internal_ok(x_internal_key):
        return User(sub="service", username="service", email=None, roles=["admin"], internal=True)
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Token mancante")
    token = authorization.split(" ", 1)[1]
    try:
        kid = jwt.get_unverified_header(token).get("kid", "")
        key = await _signing_key(kid)
        if key is None:
            raise HTTPException(401, "Chiave di firma sconosciuta")
        claims = jwt.decode(
            token, key, algorithms=["RS256"], issuer=env("KEYCLOAK_ISSUER", required=True),
            options={"verify_aud": False, "require": ["exp", "iss", "sub"]},
        )
    except HTTPException:
        raise
    except httpx.HTTPError:
        raise HTTPException(503, "Keycloak non raggiungibile")
    except jwt.PyJWTError as e:
        log.info("token rifiutato: %s", str(e)[:200])
        raise HTTPException(401, "Token non valido")
    if claims.get("azp") != env("KEYCLOAK_CLIENT_ID", required=True):
        raise HTTPException(401, "Token emesso per un client diverso")
    roles = claims.get("roles") or claims.get("realm_access", {}).get("roles", [])
    tenants = [str(t).strip("/").lower() for t in (claims.get("tenants") or [])]
    return User(claims["sub"], claims.get("preferred_username", claims["sub"]), claims.get("email"), roles, tenants=tenants)


def require(min_role: str):
    """Dependency: richiede almeno il ruolo indicato (la chiave interna passa sempre)."""
    async def dep(request: Request, user: User = Depends(current_user)) -> User:
        if user.rank() < RANK[min_role]:
            raise HTTPException(403, f"Ruolo '{min_role}' richiesto")
        scope_ctx.set(resolve(user, request.headers.get("x-tenant")))     # da qui le query DB sono limitate al cliente
        return user
    return dep


async def internal_only(request: Request, x_internal_key: str | None = Header(default=None)) -> None:
    if not _internal_ok(x_internal_key):
        raise HTTPException(403, "Solo chiamate interne")
    want = (request.headers.get("x-tenant") or "").strip().lower()
    scope_ctx.set(Scope((want,)) if want and want != "all" and SLUG_RE.match(want) else ALL)
