import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from tic import bus, sla, tenancy
from tic.auth import require

from . import config
from .mailer import send_mail
from .state import S

router = APIRouter()
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class SmtpIn(BaseModel):
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(ge=1, le=65535)
    security: Literal["starttls", "ssl", "none"] = "starttls"
    username: str = ""
    password: str | None = None        # None = mantieni la password attuale; "" = rimuovi
    from_addr: str


class NotifyIn(BaseModel):
    min_score: float = Field(ge=0, le=100)
    extra_recipients: list[str] = []
    digest_window: float = Field(ge=0, le=86400)
    digest_urgent_window: float = Field(ge=0, le=3600)
    digest_detail_top: int = Field(ge=1, le=20)


def _emails(xs: list[str]) -> list[str]:
    bad = [x for x in xs if not EMAIL.match(x)]
    if bad:
        raise HTTPException(422, f"Indirizzi non validi: {', '.join(bad)}")
    return xs


@router.get("/settings/smtp")
async def get_smtp(_=Depends(require("admin"))):
    return await config.smtp_conf(S["pool"], reveal=False)


@router.put("/settings/smtp")
async def put_smtp(body: SmtpIn, user=Depends(require("admin"))):
    _emails([body.from_addr])
    cur = await config.load(S["pool"], "smtp") or {}
    enc = cur.get("password_enc", "") if body.password is None else (config.encrypt(body.password) if body.password else "")
    await config.save(S["pool"], "smtp", {"host": body.host, "port": body.port, "security": body.security, "username": body.username,
                                          "password_enc": enc, "from_addr": body.from_addr}, user.username)
    return await config.smtp_conf(S["pool"], reveal=False)


@router.post("/settings/smtp/test")
async def test_smtp(body: dict, user=Depends(require("admin"))):
    to = _emails([body.get("to", "")])
    try:
        await send_mail(S["pool"], to, "[TEST] Threat Intel Correlator - SMTP OK", f"Mail di test richiesta da {user.username}.")
    except Exception as e:
        raise HTTPException(502, f"Invio SMTP fallito: {e}")
    return {"sent_to": to}


def _notify_key() -> tuple[str, str | None]:
    """Con un cliente selezionato si modifica la sua sovrascrittura, altrimenti le impostazioni globali."""
    sc = tenancy.current()
    t = sc.tenants[0] if sc.tenants and len(sc.tenants) == 1 else None
    return (f"notify:{t}" if t else "notify"), t


@router.get("/settings/notify")
async def get_notify(_=Depends(require("admin"))):
    return await config.notify_conf(S["pool"], _notify_key()[1])


@router.put("/settings/notify")
async def put_notify(body: NotifyIn, user=Depends(require("admin"))):
    d = body.model_dump(); d["extra_recipients"] = _emails(body.extra_recipients)
    key, t = _notify_key()
    await config.save(S["pool"], key, d, user.username)
    return await config.notify_conf(S["pool"], t)


class SlaPair(BaseModel):
    ack_hours: int = Field(ge=1, le=87600)
    resolve_hours: int = Field(ge=1, le=87600)


class SlaIn(BaseModel):
    CRITICAL: SlaPair
    HIGH: SlaPair
    MEDIUM: SlaPair
    LOW: SlaPair


def _sla_key() -> tuple[str, str | None]:
    sc = tenancy.current()
    t = sc.tenants[0] if sc.tenants and len(sc.tenants) == 1 else None
    return (f"sla:{t}" if t else "sla"), t


async def _sla_view(tenant: str | None) -> dict:
    key = f"sla:{tenant}" if tenant else "sla"
    return {"effective": await sla.effective(S["pool"], tenant), "defaults": sla.defaults(), "customized": bool(await config.load(S["pool"], key)), "tenant": tenant,
            "scope": "cliente" if tenant else "globale"}


@router.get("/settings/sla")
async def get_sla(_=Depends(require("viewer"))):
    """Obiettivi SLA effettivi per severita' (ore): presa in carico e gestione, dalla prima rilevazione."""
    return await _sla_view(_sla_key()[1])


@router.put("/settings/sla")
async def put_sla(body: SlaIn, user=Depends(require("admin"))):
    key, t = _sla_key()
    try:
        cfg = sla.validate(body.model_dump())
    except ValueError as e:
        raise HTTPException(422, str(e))
    await config.save(S["pool"], key, cfg, user.username)
    await bus.publish(S["redis"], "sla.changed", {"tenant": t})
    return await _sla_view(t)


@router.delete("/settings/sla")
async def reset_sla(user=Depends(require("admin"))):
    """Ripristina i valori predefiniti (globale) oppure elimina la sovrascrittura del cliente selezionato."""
    key, t = _sla_key()
    await S["pool"].execute("DELETE FROM app_settings WHERE key=$1", key)
    await bus.publish(S["redis"], "sla.changed", {"tenant": t})
    return await _sla_view(t)
