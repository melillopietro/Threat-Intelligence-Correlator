"""Multi-tenancy MSSP: ambito (scope) del cliente per richiesta. La chiave del cliente e' lo slug (immutabile).
Lo scope viaggia in un ContextVar letto dal pool DB, che lo applica come impostazione di sessione usata dalle policy RLS."""
import re
from contextvars import ContextVar
from dataclasses import dataclass

from fastapi import HTTPException

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")


@dataclass(frozen=True)
class Scope:
    tenants: tuple[str, ...] | None          # None = tutti i clienti (solo MSSP / servizi interni)

    def csv(self) -> str:
        return "*" if self.tenants is None else ",".join(self.tenants)

    def single(self) -> str:
        """Cliente su cui scrivere: obbligatorio uno solo."""
        if self.tenants is not None and len(self.tenants) == 1:
            return self.tenants[0]
        raise HTTPException(400, "Seleziona un cliente per questa operazione")

    @property
    def all(self) -> bool:
        return self.tenants is None


ALL = Scope(None)
scope_ctx: ContextVar[Scope | None] = ContextVar("tenant_scope", default=None)   # None = nessuno scope => il DB non restituisce nulla


def current() -> Scope:
    s = scope_ctx.get()
    if s is None:
        raise HTTPException(403, "Ambito cliente non determinato")
    return s


def resolve(user, header: str | None) -> Scope:
    """MSSP: tutti i clienti o quello scelto con X-Tenant. Utenti cliente: solo i propri (claim 'tenants')."""
    want = (header or "").strip().lower()
    if want in ("", "all", "*"):
        want = ""
    elif not SLUG_RE.match(want):
        raise HTTPException(400, "Cliente non valido")
    if user.mssp:
        return Scope((want,)) if want else ALL
    mine = [t for t in (user.tenants or ["default"]) if SLUG_RE.match(t)]
    if want and want not in mine:
        raise HTTPException(403, "Cliente non consentito")
    return Scope((want,)) if want else Scope(tuple(mine))
