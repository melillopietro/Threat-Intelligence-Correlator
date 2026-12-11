"""Impostazioni modificabili da UI (SMTP, notifiche), salvate in DB. La password SMTP è cifrata (Fernet) con una chiave
derivata da SETTINGS_SECRET (env). I valori in env restano come default quando nulla è stato salvato."""
from tic.settings import env, env_bool

from tic.secrets import SCHEMA, decrypt, encrypt, load, save   # noqa: F401  (condivisi con gli altri servizi)


def _security_from_env() -> str:
    return "starttls" if env_bool("SMTP_STARTTLS", True) else "none"


async def smtp_conf(pool, reveal: bool = True) -> dict:
    d = await load(pool, "smtp")
    if d:
        pw = decrypt(d.get("password_enc", "")) if d.get("password_enc") else ""
        conf = {"host": d["host"], "port": int(d["port"]), "security": d.get("security", "starttls"), "username": d.get("username", ""),
                "password": pw, "from_addr": d["from_addr"], "source": "ui"}
    else:
        conf = {"host": env("SMTP_HOST", ""), "port": int(env("SMTP_PORT", "587")), "security": _security_from_env(),
                "username": env("SMTP_USER", ""), "password": env("SMTP_PASSWORD", ""), "from_addr": env("SMTP_FROM", ""), "source": "env"}
    if not reveal:
        conf["password_set"] = bool(conf.pop("password"))
    return conf


async def notify_conf(pool, tenant: str | None = None) -> dict:
    """Impostazioni notifiche: globali, con sovrascrittura opzionale per cliente (chiave 'notify:<slug>'). L'SMTP e' sempre globale."""
    d = dict(await load(pool, "notify") or {})
    if tenant:
        d.update(await load(pool, f"notify:{tenant}") or {})
    extra_env = [x.strip() for x in (env("NOTIFY_EXTRA_RECIPIENTS", "") or "").split(",") if x.strip()]
    return {
        "min_score": float(d.get("min_score", env("NOTIFY_MIN_SCORE", "60"))),
        "extra_recipients": d.get("extra_recipients", extra_env),
        "digest_window": float(d.get("digest_window", env("DIGEST_WINDOW_SECONDS", "300"))),
        "digest_urgent_window": float(d.get("digest_urgent_window", env("DIGEST_URGENT_WINDOW_SECONDS", "30"))),
        "digest_detail_top": int(d.get("digest_detail_top", env("DIGEST_DETAIL_TOP", "3"))),
        "source": "ui" if d else "env", "tenant_override": bool(tenant and await load(pool, f"notify:{tenant}")),
    }
