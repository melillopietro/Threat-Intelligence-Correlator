"""Integrazioni esterne per cliente. Oggi: GLPI (CMDB in ingresso, ticket bidirezionali). Le chiavi sono cifrate in app_settings."""
import asyncio
import logging
import re
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from tic import bus, secrets, tenancy
from tic.auth import require
from tic.db import make_pool
from tic.http import internal_post
from tic.settings import env
from tic.tenancy import ALL, scope_ctx

from . import glpi
from .glpi import GlpiClient, GlpiError

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("integrations")
S: dict = {"running": set()}

SCHEMA = secrets.SCHEMA
SEV_PRIORITY = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2}
SEV_IT = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "bassa"}


# ------------------------------------------------------------------ configurazione (per cliente, cifrata)
class GlpiIn(BaseModel):
    enabled: bool = False
    base_url: str = Field(default="", max_length=300)
    app_token: str | None = None            # None = mantieni, "" = rimuovi
    user_token: str | None = None
    verify_ssl: bool = True
    sync_inventory: bool = True
    sync_types: list[Literal["Computer", "NetworkEquipment"]] = ["Computer", "NetworkEquipment"]
    sync_interval_seconds: int = Field(default=3600, ge=300, le=604800)
    auto_ticket_enabled: bool = False
    auto_ticket_min_score: int = Field(default=80, ge=0, le=100)
    auto_ticket_kev_only: bool = False
    ticket_entity_id: int | None = Field(default=None, ge=0)
    ticket_group_id: int | None = Field(default=None, ge=0)
    ticket_urgency: int = Field(default=4, ge=1, le=5)
    sync_ticket_status: bool = True

    @field_validator("sync_types")
    @classmethod
    def _types(cls, v):
        return list(dict.fromkeys(v)) or ["Computer"]


async def load_conf(tenant: str) -> dict:
    return await secrets.load(S["pool"], f"glpi:{tenant}") or {}


def public_conf(tenant: str, d: dict) -> dict:
    app, usr = secrets.decrypt(d.get("app_token_enc", "")), secrets.decrypt(d.get("user_token_enc", ""))
    out = {k: d.get(k, v) for k, v in GlpiIn().model_dump().items() if k not in ("app_token", "user_token")}
    out.update(tenant=tenant, configured=bool(d.get("base_url") and app and usr), app_token_set=bool(app), user_token_set=bool(usr),
               app_token_hint=secrets.hint(app), user_token_hint=secrets.hint(usr), auto_ticket_since=d.get("auto_ticket_since"))
    return out


def creds(d: dict) -> tuple[str, str, str, bool]:
    app, usr = secrets.decrypt(d.get("app_token_enc", "")), secrets.decrypt(d.get("user_token_enc", ""))
    if not (d.get("base_url") and app and usr):
        raise HTTPException(409, "GLPI non configurato per questo cliente (URL, App-Token e User-Token)")
    return d["base_url"], app, usr, bool(d.get("verify_ssl", True))


def client(d: dict, transport=None) -> GlpiClient:
    base, app, usr, ssl = creds(d)
    return GlpiClient(base, app, usr, ssl, transport=transport or S.get("transport"))


async def load_state(tenant: str) -> dict:
    return await secrets.load(S["pool"], f"glpi_state:{tenant}") or {}


async def save_state(tenant: str, patch: dict):
    cur = await load_state(tenant)
    await secrets.save(S["pool"], f"glpi_state:{tenant}", {**cur, **patch}, "system")


# ------------------------------------------------------------------ verifica live
async def verify_glpi(base_url: str, app_token: str, user_token: str, verify_ssl: bool, transport=None) -> dict:
    steps: list[dict] = []

    def add(step, ok, message, http=None, **extra):
        steps.append({"step": step, "ok": ok, "message": message, "http_status": http, **extra})

    try:
        g = GlpiClient(base_url, app_token, user_token, verify_ssl, transport=transport)
    except GlpiError as e:
        add("URL", False, e.message)
        return {"ok": False, "steps": steps, "assets_found": None}
    try:
        async with g:
            add("initSession", True, "App-Token e User-Token accettati", 200)
            for name, path in (("getActiveProfile", "getActiveProfile"), ("getGlpiConfig", "getGlpiConfig")):
                try:
                    d = (await g.request("GET", path)).json()
                    if name == "getActiveProfile":
                        prof = d.get("active_profile", d) if isinstance(d, dict) else {}
                        add(name, True, f"Profilo attivo: {prof.get('name', '?')}" + (f" · entità: {', '.join(str(x) for x in (d.get('active_entity', {}) or {}).get('entities', {}) .keys())[:60]}" if isinstance(d, dict) and d.get('active_entity') else ""), 200)
                    else:
                        cfg = d.get("cfg_glpi", d) if isinstance(d, dict) else {}
                        add(name, True, f"Versione GLPI: {cfg.get('version', 'non esposta')}", 200)
                except GlpiError as e:
                    add(name, False, e.message, e.status)
            totals = {}
            for itemtype, label in (("Computer", "Computer"), ("NetworkEquipment", "NetworkEquipment"), ("Software", "Software"), ("SoftwareVersion", "SoftwareVersion"), ("Ticket", "Ticket")):
                try:
                    total, r = await g.probe(itemtype)
                    totals[itemtype] = total
                    add(label, True, f"Lettura consentita · {total if total is not None else '?'} elementi", r.status_code, total=total)
                except GlpiError as e:
                    msg = e.message + (" — il profilo dell'utente API non ha il diritto di lettura su questo tipo" if e.status in (401, 403) else "")
                    add(label, False, msg, e.status)
    except GlpiError as e:
        add("initSession", False, e.message, e.status)
        for s in ("Computer", "NetworkEquipment", "Software", "SoftwareVersion", "Ticket"):
            add(s, False, "non verificato (sessione non aperta)")
        return {"ok": False, "steps": steps, "assets_found": None}
    found = (totals.get("Computer") or 0) + (totals.get("NetworkEquipment") or 0)
    ok = all(s["ok"] for s in steps if s["step"] in ("initSession", "Computer", "NetworkEquipment", "Software", "SoftwareVersion", "Ticket"))
    return {"ok": ok, "steps": steps, "assets_found": found, "totals": totals}


# ------------------------------------------------------------------ sincronizzazione inventario (CMDB in ingresso)
def map_asset(itemtype: str, it: dict) -> dict:
    kind = itemtype.lower()
    typ = it.get("computertypes_id") if itemtype == "Computer" else it.get("networkequipmenttypes_id")
    clean = lambda v: (v.strip() if isinstance(v, str) and v.strip() else None)
    return {"asset_id": f"glpi-{kind}-{it['id']}", "external_id": f"{itemtype}:{it['id']}", "hostname": clean(it.get("name")) or f"{kind}-{it['id']}",
            "asset_type": (clean(typ) or ("network_equipment" if itemtype == "NetworkEquipment" else "computer")).lower()[:64],
            "asset_owner": clean(it.get("users_id")) if isinstance(it.get("users_id"), str) else None,
            "owner_team": clean(it.get("groups_id")) if isinstance(it.get("groups_id"), str) else None,
            "notes": f"Importato da GLPI ({itemtype} #{it['id']})"}


CORP = {"inc", "incorporated", "corp", "corporation", "ltd", "limited", "llc", "gmbh", "foundation", "software", "project", "the", "company", "co", "group", "sa", "srl", "spa", "ag",
        "bv", "plc", "technologies", "technology", "international", "org", "projects"}
NOISE = re.compile(r"\((?:x?64|x?86|32|64)[- ]?bit\)|\bx(?:64|86)\b|\b(?:32|64)-bit\b", re.I)


def _tokens(s: str) -> list[str]:
    return re.findall(r"[a-z0-9+.#\-]+", NOISE.sub(" ", s or "").lower())


def clean_vendor(v: str) -> str:
    """GLPI usa nomi commerciali ('Apache Software Foundation'): per il matching CPE serve il vendor come in NVD ('apache')."""
    t = _tokens(v)
    return "_".join([x for x in t if x not in CORP] or t)[:64]


def clean_product(vendor: str, product: str) -> str:
    t, vt = _tokens(product), vendor.split("_")
    if len(t) > len(vt) and t[:len(vt)] == vt:            # 'Apache HTTP Server' con vendor 'apache' -> http_server
        t = t[len(vt):]
    return "_".join(t)[:100] or product.strip().lower()


def map_software(asset_pk: str, sw: dict) -> dict:
    vendor = clean_vendor(sw["vendor"]) or (_tokens(sw["product"]) or ["unknown"])[0]
    return {"software_id": f"{asset_pk}-sv{sw['sv_id']}"[:64], "external_id": f"SoftwareVersion:{sw['sv_id']}", "vendor": vendor,
            "product": clean_product(vendor, sw["product"]), "version": sw["version"]}


async def run_sync(tenant: str, conf: dict, transport=None) -> dict:
    counts = dict(assets_found=0, assets_inserted=0, assets_updated=0, assets_skipped=0, software_upserted=0, software_deactivated=0, errors=0)
    asset_url, sw_url = env("ASSET_SERVICE_URL", required=True), env("SOFTWARE_SERVICE_URL", required=True)
    cache: dict = {}
    async with client(conf, transport) as g:
        for itemtype in conf.get("sync_types") or ["Computer", "NetworkEquipment"]:
            batch, raw = [], []

            async def flush():
                if not batch:
                    return
                r = await internal_post(asset_url + "/internal/sync", {"source": "glpi", "items": batch}, tenant)
                counts["assets_inserted"] += r["inserted"]; counts["assets_updated"] += r["updated"]; counts["assets_skipped"] += r["skipped"]
                batch.clear()

            async for it in g.paginate(itemtype, 100, expand_dropdowns="true"):
                if it.get("is_deleted") or it.get("is_template") or "id" not in it:
                    continue
                counts["assets_found"] += 1
                a = map_asset(itemtype, it)
                batch.append(a); raw.append((itemtype, it, a))
                if len(batch) >= 100:
                    await flush()
            await flush()
            if itemtype == "Computer":
                for _, it, a in raw:
                    try:
                        sws = await g.computer_software(int(it["id"]), cache)
                        r = await internal_post(sw_url + "/internal/sync", {"source": "glpi", "asset_id": a["asset_id"], "items": [map_software(a["asset_id"], s) for s in sws]}, tenant)
                        counts["software_upserted"] += r["inserted"] + r["updated"]; counts["software_deactivated"] += r["deactivated"]
                    except (GlpiError, httpx.HTTPError) as e:
                        counts["errors"] += 1
                        log.warning("sync GLPI %s: software di %s: %s", tenant, a["asset_id"], e)
    await bus.publish(S["redis"], "inventory.changed", {"kind": "glpi", "op": "sync", "ids": [], "tenant": tenant})
    return counts


async def run_and_record(tenant: str, trigger: str = "schedule"):
    if tenant in S["running"]:
        return
    S["running"].add(tenant)
    now = datetime.now(timezone.utc).isoformat()
    try:
        await save_state(tenant, {"running": True, "last_attempt_at": now, "trigger": trigger})
        conf = await load_conf(tenant)
        c = await run_sync(tenant, conf)
        await save_state(tenant, {"running": False, "last_sync_at": datetime.now(timezone.utc).isoformat(), "last_sync_ok": True,
                                  "last_sync_message": f"{c['assets_found']} asset letti, {c['software_upserted']} software" + (f", {c['errors']} errori" if c["errors"] else ""), "counts": c})
        log.info("sync GLPI %s: %s", tenant, c)
    except (GlpiError, httpx.HTTPError, HTTPException) as e:
        msg = getattr(e, "message", None) or getattr(e, "detail", None) or str(e)
        await save_state(tenant, {"running": False, "last_sync_ok": False, "last_sync_message": str(msg)[:300]})
        log.warning("sync GLPI %s fallita: %s", tenant, msg)
    finally:
        S["running"].discard(tenant)


# ------------------------------------------------------------------ ticket
def item_for_asset(asset_id: str) -> tuple[str, int] | None:
    m = re.fullmatch(r"glpi-(computer|networkequipment)-(\d+)", asset_id or "")
    return ({"computer": "Computer", "networkequipment": "NetworkEquipment"}[m.group(1)], int(m.group(2))) if m else None


def ticket_payload(a: dict, cve_summary: str, conf: dict) -> dict:
    ctx, bd = a.get("context") or {}, a.get("breakdown") or {}
    asset, sw = ctx.get("asset", {}), ctx.get("software", {})
    web = env("WEB_PUBLIC_URL", "")
    e = glpi.esc
    parts = [
        f"<p><b>CVE:</b> {e(a['cve_id'])} — severità {e(SEV_IT.get(a['severity'], a['severity']))}, score {e(a['score'])}/100</p>",
        f"<p>{e(cve_summary)}</p>" if cve_summary else "",
        f"<p><b>Asset:</b> {e(asset.get('hostname'))} ({e(asset.get('ip_address'))}) · zona {e(asset.get('network_zone'))} · criticità {e(asset.get('business_criticality'))}"
        + (" · <b>esposto a Internet</b>" if asset.get("internet_exposed") else "") + "</p>",
        f"<p><b>Software:</b> {e(sw.get('vendor'))} {e(sw.get('product'))} {e(sw.get('version'))}</p>",
        (f"<p><b>Formula score:</b> CVSS {e(bd.get('cvss'))} + EPSS {e(bd.get('epss'))} + KEV {e(bd.get('kev'))} + RCE {e(bd.get('rce'))} + POC {e(bd.get('poc'))} + 0-day {e(bd.get('zero_day'))}"
         f" = {e(bd.get('raw'))} × contesto {e(bd.get('context_multiplier'))}</p>") if bd else "",
        f"<p><b>Intervento consigliato:</b> {('aggiornare a versione >= ' + e(a['fixed_version'])) if a.get('fixed_version') else 'vedere l’advisory del vendor'}</p>",
        f"<p><b>Scadenze SLA:</b> presa in carico entro {e(a.get('ack_due'))}, gestione entro {e(a.get('resolve_due'))}</p>",
        f"<p><b>Alert:</b> <a href=\"{e(web)}/alerts?open={a['id']}\">{e(web)}/alerts?open={a['id']}</a></p>" if web else "",
    ]
    payload = {"name": f"[TIC] {a['cve_id']} su {asset.get('hostname', '?')} (score {a['score']})", "content": "".join(p for p in parts if p),
               "type": 1, "urgency": int(conf.get("ticket_urgency", 4)), "priority": SEV_PRIORITY.get(a["severity"], 3)}
    if conf.get("ticket_entity_id") is not None:
        payload["entities_id"] = int(conf["ticket_entity_id"])
    if conf.get("ticket_group_id"):
        payload["_groups_id_assign"] = int(conf["ticket_group_id"])
    return payload


async def create_ticket_for_alert(alert_id: int, transport=None) -> dict:
    """Idempotente: se l'alert ha gia' un ticket lo restituisce. La 'prenotazione' atomica evita doppi ticket con richieste concorrenti."""
    pool = S["pool"]
    a = await pool.fetchrow("SELECT * FROM alerts WHERE id=$1", alert_id)
    if not a:
        raise HTTPException(404, "Alert non trovato")
    a = dict(a)
    if a.get("external_ticket_id"):
        return {"created": False, "ticket_id": a["external_ticket_id"], "url": a["external_ticket_url"], "status": a["external_ticket_status"]}
    conf = await load_conf(a["tenant_id"])
    if not conf.get("enabled"):
        raise HTTPException(409, "GLPI non abilitato per questo cliente")
    claimed = await pool.fetchval("UPDATE alerts SET external_ticket_system='glpi', external_ticket_status='creazione' WHERE id=$1 AND external_ticket_id IS NULL "
                                  "AND (external_ticket_status IS NULL OR external_ticket_status='errore') RETURNING id", alert_id)
    if not claimed:
        raise HTTPException(409, "Creazione del ticket gia' in corso per questo alert")
    try:
        summary = await pool.fetchval("SELECT left(description, 600) FROM cves WHERE cve_id=$1", a["cve_id"]) or ""
        async with client(conf, transport) as g:
            tid = await g.create_ticket(ticket_payload(a, summary, conf))
            linked = None
            it = item_for_asset((a.get("context") or {}).get("asset", {}).get("asset_id") or a.get("asset_id"))
            if it:
                try:
                    await g.link_item(tid, it[0], it[1]); linked = f"{it[0]}:{it[1]}"
                except GlpiError as e:
                    log.warning("ticket %s creato ma non collegato a %s: %s", tid, it, e)
        url = f"{glpi.glpi_root(conf['base_url'])}/front/ticket.form.php?id={tid}"
        await pool.execute("UPDATE alerts SET external_ticket_id=$2, external_ticket_url=$3, external_ticket_status='nuovo' WHERE id=$1", alert_id, str(tid), url)
        await bus.publish(S["redis"], "alert.updated", {"alert_id": alert_id, "tenant": a["tenant_id"]})
        log.info("ticket GLPI #%s creato per alert %s (%s)", tid, alert_id, a["cve_id"])
        return {"created": True, "ticket_id": str(tid), "url": url, "status": "nuovo", "linked_item": linked}
    except Exception:
        await pool.execute("UPDATE alerts SET external_ticket_status='errore' WHERE id=$1 AND external_ticket_id IS NULL", alert_id)
        raise


async def sync_ticket_status(tenant: str, conf: dict, transport=None):
    """Legge lo stato dei ticket GLPI collegati agli alert ancora attivi; a 'risolto'/'chiuso' lascia una nota tracciabile sull'alert."""
    rows = await S["pool"].fetch("SELECT id, external_ticket_id, external_ticket_status FROM alerts WHERE tenant_id=$1 AND external_ticket_id IS NOT NULL "
                                 "AND status IN ('open','acknowledged') AND coalesce(external_ticket_status,'') NOT IN ('risolto','chiuso','eliminato') LIMIT 200", tenant)
    if not rows:
        return 0
    n = 0
    async with client(conf, transport) as g:
        for r in rows:
            st = await g.ticket_status(int(r["external_ticket_id"]))
            label = "eliminato" if st is None else glpi.TICKET_STATUS.get(st, str(st))
            if label != r["external_ticket_status"]:
                note = f"Ticket GLPI #{r['external_ticket_id']} {label} (stato rilevato il {datetime.now().strftime('%d/%m/%Y %H:%M')})" if label in ("risolto", "chiuso", "eliminato") else None
                await S["pool"].execute("UPDATE alerts SET external_ticket_status=$2, note=CASE WHEN $3::text IS NULL THEN note ELSE "
                                        "left(coalesce(note || E'\\n', '') || $3, 2000) END WHERE id=$1", r["id"], label, note)
                await bus.publish(S["redis"], "alert.updated", {"alert_id": r["id"], "tenant": tenant})
                n += 1
    return n


async def auto_tickets(tenant: str, conf: dict):
    if not conf.get("auto_ticket_enabled") or not conf.get("auto_ticket_since"):
        return
    kev = "AND (flags->>'kev')::boolean" if conf.get("auto_ticket_kev_only") else ""
    rows = await S["pool"].fetch(
        f"SELECT id FROM alerts WHERE tenant_id=$1 AND status='open' AND external_ticket_id IS NULL AND external_ticket_status IS NULL AND first_seen >= $2::timestamptz "
        f"AND score >= $3 {kev} ORDER BY score DESC LIMIT 10", tenant, datetime.fromisoformat(conf["auto_ticket_since"]), float(conf.get("auto_ticket_min_score", 80)))
    for r in rows:
        try:
            await create_ticket_for_alert(r["id"])
        except (GlpiError, HTTPException, httpx.HTTPError) as e:
            log.warning("auto-ticket alert %s: %s", r["id"], getattr(e, "message", None) or getattr(e, "detail", None) or e)


async def scheduler():
    scope_ctx.set(ALL)
    last_status: dict[str, float] = {}
    while True:
        try:
            for r in await S["pool"].fetch("SELECT key, value FROM app_settings WHERE key LIKE 'glpi:%'"):
                tenant, conf = r["key"].split(":", 1)[1], r["value"]
                if not conf.get("enabled"):
                    continue
                st = await load_state(tenant)
                if conf.get("sync_inventory", True) and tenant not in S["running"]:
                    last = st.get("last_attempt_at")
                    wait = conf.get("sync_interval_seconds", 3600) if st.get("last_sync_ok", True) else min(conf.get("sync_interval_seconds", 3600), 600)
                    if not last or datetime.now(timezone.utc) - datetime.fromisoformat(last) >= timedelta(seconds=wait):
                        asyncio.create_task(run_and_record(tenant))
                try:
                    await auto_tickets(tenant, conf)
                    if conf.get("sync_ticket_status", True) and asyncio.get_event_loop().time() - last_status.get(tenant, 0) > 300:
                        last_status[tenant] = asyncio.get_event_loop().time()
                        await sync_ticket_status(tenant, conf)
                except (GlpiError, HTTPException, httpx.HTTPError) as e:
                    log.warning("GLPI %s: %s", tenant, getattr(e, "message", None) or getattr(e, "detail", None) or e)
        except Exception as e:
            log.warning("scheduler: %s", e)
        await asyncio.sleep(30)


@asynccontextmanager
async def lifespan(app):
    S["pool"] = await make_pool("CVE_DB", SCHEMA)
    S["redis"] = bus.client()
    t = asyncio.create_task(scheduler())
    yield
    t.cancel()


app = FastAPI(title="integrations-service", lifespan=lifespan)


@app.get("/healthz")
async def healthz():
    return {"ok": True}


# ------------------------------------------------------------------ API
@app.get("/settings/glpi")
async def get_glpi(_=Depends(require("admin"))):
    tenant = tenancy.current().single()
    return {**public_conf(tenant, await load_conf(tenant)), "state": await load_state(tenant)}


@app.put("/settings/glpi")
async def put_glpi(body: GlpiIn, user=Depends(require("admin"))):
    tenant = tenancy.current().single()
    cur = await load_conf(tenant)
    if body.enabled or body.base_url:
        try:
            base = glpi.normalize_base_url(body.base_url)
            glpi.check_ssrf(base)
        except GlpiError as e:
            raise HTTPException(422, e.message)
    else:
        base = ""
    d = body.model_dump(exclude={"app_token", "user_token"})
    d["base_url"] = base
    d["app_token_enc"] = secrets.merge_secret(cur.get("app_token_enc", ""), body.app_token)
    d["user_token_enc"] = secrets.merge_secret(cur.get("user_token_enc", ""), body.user_token)
    if body.enabled and not (secrets.decrypt(d["app_token_enc"]) and secrets.decrypt(d["user_token_enc"]) and base):
        raise HTTPException(422, "Per abilitare GLPI servono URL, App-Token e User-Token")
    # l'apertura automatica vale solo per gli alert NUOVI da quando viene attivata (niente raffica di ticket sullo storico)
    d["auto_ticket_since"] = cur.get("auto_ticket_since") if cur.get("auto_ticket_enabled") and body.auto_ticket_enabled else (datetime.now(timezone.utc).isoformat() if body.auto_ticket_enabled else None)
    await secrets.save(S["pool"], f"glpi:{tenant}", d, user.username)
    log.info("config GLPI di %s aggiornata da %s", tenant, user.username)
    return {**public_conf(tenant, d), "state": await load_state(tenant)}


class VerifyIn(BaseModel):
    base_url: str | None = None
    app_token: str | None = None
    user_token: str | None = None
    verify_ssl: bool | None = None


@app.post("/settings/glpi/verify")
async def verify(body: VerifyIn | None = None, _=Depends(require("admin"))):
    tenant = tenancy.current().single()
    cur = await load_conf(tenant)
    b = body or VerifyIn()
    base = b.base_url or cur.get("base_url", "")
    app_t = b.app_token if b.app_token else secrets.decrypt(cur.get("app_token_enc", ""))
    usr_t = b.user_token if b.user_token else secrets.decrypt(cur.get("user_token_enc", ""))
    if not (base and app_t and usr_t):
        raise HTTPException(422, "Inserisci URL, App-Token e User-Token (anche solo per provarli) prima di verificare")
    return await verify_glpi(base, app_t, usr_t, cur.get("verify_ssl", True) if b.verify_ssl is None else b.verify_ssl, transport=S.get("transport"))


@app.post("/integrations/glpi/sync", status_code=202)
async def sync_now(_=Depends(require("analyst"))):
    tenant = tenancy.current().single()
    conf = await load_conf(tenant)
    creds(conf)
    if tenant in S["running"]:
        raise HTTPException(409, "Sincronizzazione gia' in corso")
    asyncio.create_task(run_and_record(tenant, "manual"))
    return {"accepted": True}


@app.get("/integrations/glpi/status")
async def glpi_status(_=Depends(require("viewer"))):
    tenant = tenancy.current().single()
    conf = await load_conf(tenant)
    return {"enabled": bool(conf.get("enabled")), "state": await load_state(tenant), "running": tenant in S["running"]}


@app.post("/alerts/{alert_id}/glpi-ticket")
async def glpi_ticket(alert_id: int, _=Depends(require("analyst"))):
    try:
        return await create_ticket_for_alert(alert_id)
    except GlpiError as e:
        raise HTTPException(502, e.message)
    except httpx.HTTPError:
        raise HTTPException(502, "GLPI non raggiungibile")
