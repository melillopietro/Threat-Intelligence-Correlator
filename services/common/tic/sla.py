"""SLA per categoria di severita': due scadenze dal momento della prima rilevazione (presa in carico e gestione/risoluzione), in ore.
Impostazioni globali con sovrascrittura opzionale per cliente (app_settings: chiavi 'sla' e 'sla:<slug>')."""
from .settings import env

SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
_DEF = {"CRITICAL": (24, 72), "HIGH": (72, 168), "MEDIUM": (168, 720), "LOW": (336, 2160)}


def defaults() -> dict:
    """Valori di partenza (modificabili da env o, meglio, dalle impostazioni): Critica 24 h / 72 h, Alta 72 h / 7 gg, Media 7 gg / 30 gg, Bassa 14 gg / 90 gg."""
    return {s: {"ack_hours": int(env(f"SLA_{s}_ACK_HOURS", str(a))), "resolve_hours": int(env(f"SLA_{s}_RESOLVE_HOURS", str(r)))} for s, (a, r) in _DEF.items()}


def merge(base: dict, over: dict | None) -> dict:
    out = {s: dict(v) for s, v in base.items()}
    for s, v in (over or {}).items():
        if s in out and isinstance(v, dict):
            out[s].update({k: int(x) for k, x in v.items() if k in ("ack_hours", "resolve_hours")})
    return out


def validate(cfg: dict) -> dict:
    """Controlla e normalizza: tutte le severita', ore intere 1..87600, gestione >= presa in carico. Solleva ValueError."""
    out = {}
    for s in SEVS:
        v = cfg.get(s)
        if not isinstance(v, dict):
            raise ValueError(f"Manca la severita' {s}")
        a, r = int(v.get("ack_hours", 0)), int(v.get("resolve_hours", 0))
        if not (1 <= a <= 87600 and 1 <= r <= 87600):
            raise ValueError(f"{s}: le ore devono essere comprese tra 1 e 87600")
        if r < a:
            raise ValueError(f"{s}: la scadenza di gestione non puo' precedere quella di presa in carico")
        out[s] = {"ack_hours": a, "resolve_hours": r}
    return out


async def load_all(pool) -> tuple[dict, dict]:
    """(configurazione globale effettiva, {slug cliente: configurazione effettiva})."""
    g = merge(defaults(), await pool.fetchval("SELECT value FROM app_settings WHERE key='sla'"))
    per = {r["key"].split(":", 1)[1]: merge(g, r["value"]) for r in await pool.fetch("SELECT key, value FROM app_settings WHERE key LIKE 'sla:%'")}
    return g, per


async def effective(pool, tenant: str | None) -> dict:
    g, per = await load_all(pool)
    return per.get(tenant, g) if tenant else g


def fmt_hours(h: int) -> str:
    return f"{h // 24} gg" if h >= 168 and h % 24 == 0 else f"{h} h"
