import asyncio
import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query

from tic import bus
from tic.auth import require
from tic.db import make_pool
from tic.settings import env
from tic.tenancy import ALL, scope_ctx

from . import admin_api, ai, config, report, reports
from .mailer import send_mail as _send
from .state import S

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("notification")
RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
MAX_ATTEMPTS = 5

SCHEMA = """
CREATE TABLE IF NOT EXISTS notifications (
  id bigserial PRIMARY KEY, alert_id bigint NOT NULL, state_hash text NOT NULL, status text NOT NULL,
  asset_id text, digest_id text,
  severity text, flags jsonb, attempts int DEFAULT 0, last_error text, recipients text[], subject text,
  next_attempt timestamptz DEFAULT now(), sent_at timestamptz, created_at timestamptz DEFAULT now(),
  UNIQUE (alert_id, state_hash));
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS asset_id text;
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
ALTER TABLE notifications ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS digest_id text;
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS urgent boolean NOT NULL DEFAULT false;
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS claimed_at timestamptz;
CREATE INDEX IF NOT EXISTS notifications_queued ON notifications (tenant_id, asset_id) WHERE status = 'queued';
SELECT tic_rls('notifications');
"""


async def send_mail(to, subject, body):
    await _send(S["pool"], to, subject, body)


def recipients(a, conf: dict) -> list[str]:
    extra = conf["extra_recipients"]
    owner = a["context"]["asset"].get("owner_email")
    return list(dict.fromkeys(([owner] if owner else []) + extra))


def significant(prev: dict | None, a: dict) -> bool:
    """Re-invia solo per nuovo match o cambio di stato rilevante (severità in aumento, nuova KEV/PoC/zero-day)."""
    if not prev:
        return True
    pf, cf = prev["flags"] or {}, a["flags"]
    return (RANK[a["severity"]] > RANK.get(prev["severity"], 0) or (cf["kev"] and not pf.get("kev"))
            or (cf["poc"] and not pf.get("poc")) or (cf["zero_day"] and not pf.get("zero_day")))


def urgent(a: dict) -> bool:
    """KEV su asset esposto a Internet: mail immediata, mai in digest."""
    return bool(a["flags"].get("kev") and a["context"]["asset"].get("internet_exposed"))


def eligible(a: dict, conf: dict) -> bool:
    exposed = a["context"]["asset"].get("internet_exposed")
    return a["score"] >= conf["min_score"] or (a["flags"].get("kev") and exposed)


async def process(row):
    pool = S["pool"]
    a = dict(row)
    conf = await config.notify_conf(pool, a["tenant_id"])
    n = await pool.fetchrow("SELECT * FROM notifications WHERE alert_id=$1 AND state_hash=$2", a["id"], a["state_hash"])
    if n is None:
        prev = await pool.fetchrow("SELECT severity, flags FROM notifications WHERE alert_id=$1 AND status='sent' "
                                   "ORDER BY id DESC LIMIT 1", a["id"])
        if not eligible(a, conf) or not significant(prev, a):
            await pool.execute("INSERT INTO notifications (alert_id,state_hash,status,severity,flags,asset_id,tenant_id) VALUES ($1,$2,'skipped',$3,$4,$5,$6) "
                               "ON CONFLICT DO NOTHING", a["id"], a["state_hash"], a["severity"], a["flags"], a["asset_id"], a["tenant_id"])
            return
        # tutto passa dal digest per asset; gli urgenti (KEV + Internet) usano una finestra molto più breve
        await pool.execute("INSERT INTO notifications (alert_id,state_hash,status,severity,flags,asset_id,tenant_id,urgent) VALUES ($1,$2,'queued',$3,$4,$5,$6,$7) "
                           "ON CONFLICT DO NOTHING", a["id"], a["state_hash"], a["severity"], a["flags"], a["asset_id"], a["tenant_id"], urgent(a))
        return
    to = recipients(a, conf)
    cve = dict(await pool.fetchrow("SELECT * FROM cves WHERE cve_id=$1", a["cve_id"]))
    kev = await pool.fetchrow("SELECT * FROM kev WHERE cve_id=$1", a["cve_id"])
    subject = report.build_subject(a, cve)
    try:
        if not to:
            raise RuntimeError("nessun destinatario (owner_email assente e NOTIFY_EXTRA_RECIPIENTS vuoto)")
        body = report.build_body(a, cve, dict(kev) if kev else None, await ai.hunting_suggestions(a, cve), env("DASHBOARD_BASE_URL", ""))
        await send_mail(to, subject, body)
        await pool.execute("UPDATE notifications SET status='sent', sent_at=now(), attempts=attempts+1, recipients=$2, subject=$3, last_error=NULL WHERE id=$1",
                           n["id"], to, subject)
        log.info("mail inviata: %s -> %s", subject, to)
    except Exception as e:
        att = n["attempts"] + 1
        status = "failed" if att < MAX_ATTEMPTS else "dead"
        await pool.execute("UPDATE notifications SET status=$2, attempts=$3, last_error=$4, recipients=$5, subject=$6, "
                           "next_attempt=now() + ($3 * interval '2 minutes') WHERE id=$1", n["id"], status, att, str(e)[:500], to, subject)
        log.warning("invio fallito (%d/%d): %s", att, MAX_ATTEMPTS, e)



async def flush_digests():
    """Una mail per asset: raggruppa gli alert accodati quando il più vecchio ha superato la finestra DIGEST_WINDOW_SECONDS."""
    pool = S["pool"]
    await pool.execute("UPDATE notifications SET status='queued', claimed_at=NULL WHERE status='sending' AND claimed_at < now() - interval '10 minutes'")
    gconf = await config.notify_conf(pool)                      # le finestre del digest sono globali
    window, urgent_window = gconf["digest_window"], gconf["digest_urgent_window"]
    assets = [(r["tenant_id"], r["asset_id"]) for r in await pool.fetch(
        "SELECT tenant_id, asset_id FROM notifications WHERE status='queued' GROUP BY tenant_id, asset_id "
        "HAVING (min(created_at) <= now() - make_interval(secs => $1) "
        "OR min(created_at) FILTER (WHERE urgent) <= now() - make_interval(secs => $2)) AND bool_and(next_attempt <= now())",
        window, urgent_window)]
    for tenant_id, asset_id in assets:
        conf = await config.notify_conf(pool, tenant_id)        # soglie/destinatari: eventuale sovrascrittura del cliente
        rows = await pool.fetch(
            "SELECT n.id AS nid, n.attempts, n.state_hash AS nhash, a.* FROM notifications n JOIN alerts a ON a.id = n.alert_id "
            "WHERE n.status='queued' AND n.tenant_id=$1 AND n.asset_id=$2 ORDER BY a.score DESC", tenant_id, asset_id)
        # alert chiusi, o modificati dopo l'accodamento (avranno una nuova riga con il nuovo state_hash): non inclusi
        stale = [r["nid"] for r in rows if r["status"] not in ("open", "acknowledged") or r["nhash"] != r["state_hash"]]
        valid = [dict(r) for r in rows if r["nid"] not in stale]
        if stale:
            await pool.execute("UPDATE notifications SET status='skipped', last_error='alert chiuso o superato' WHERE id = ANY($1)", stale)
        if not valid:
            continue
        # blocco atomico: solo chi riesce a passare le righe da 'queued' a 'sending' le spedisce (niente doppi invii tra istanze)
        claimed = {r["id"] for r in await pool.fetch(
            "UPDATE notifications SET status='sending', claimed_at=now() WHERE id = ANY($1) AND status='queued' RETURNING id", [v["nid"] for v in valid])}
        valid = [v for v in valid if v["nid"] in claimed]
        if not valid:
            continue
        ids = [v["nid"] for v in valid]
        digest_id = uuid.uuid4().hex[:12]
        try:
            items = []
            for v in valid:
                cve = dict(await pool.fetchrow("SELECT * FROM cves WHERE cve_id=$1", v["cve_id"]))
                kev = await pool.fetchrow("SELECT * FROM kev WHERE cve_id=$1", v["cve_id"])
                items.append((v, cve, dict(kev) if kev else None))
            asset = valid[0]["context"]["asset"]
            to = recipients(valid[0], conf)
            if not to:
                raise RuntimeError("nessun destinatario (owner_email assente e NOTIFY_EXTRA_RECIPIENTS vuoto)")
            ai_block = await ai.hunting_suggestions(items[0][0], items[0][1])
            dash = env("DASHBOARD_BASE_URL", "")
            if len(items) == 1:
                subject = report.build_subject(*items[0][:2])
                body = report.build_body(items[0][0], items[0][1], items[0][2], ai_block, dash)
            else:
                subject = report.build_digest_subject(asset, items)
                body = report.build_digest(asset, items, conf["digest_detail_top"], ai_block, dash)
            await send_mail(to, subject, body)
            await pool.execute("UPDATE notifications SET status='sent', sent_at=now(), attempts=attempts+1, recipients=$2, subject=$3, "
                               "digest_id=$4, last_error=NULL WHERE id = ANY($1)", ids, to, subject, digest_id)
            log.info("digest inviato: %s (%d alert) -> %s", subject, len(items), to)
        except Exception as e:
            dead = [v["nid"] for v in valid if v["attempts"] + 1 >= MAX_ATTEMPTS]
            await pool.execute("UPDATE notifications SET attempts=attempts+1, last_error=$2, next_attempt=now() + ((attempts+1) * interval '2 minutes'), "
                               "status=CASE WHEN id = ANY($3) THEN 'dead' ELSE 'queued' END WHERE id = ANY($1)", ids, str(e)[:500], dead)
            log.warning("digest fallito per %s: %s", asset_id, e)


async def worker():
    scope_ctx.set(ALL)          # processo di sistema: tutti i clienti
    while True:
        try:
            rows = await S["pool"].fetch(
                "SELECT a.* FROM alerts a LEFT JOIN notifications n ON n.alert_id=a.id AND n.state_hash=a.state_hash "
                "WHERE a.status IN ('open','acknowledged') AND (n.id IS NULL OR (n.status IN ('failed','pending') "
                "AND n.next_attempt <= now())) ORDER BY a.score DESC LIMIT 500")
            for r in rows:
                await process(r)
            await flush_digests()
        except Exception as e:      # tabella alerts non ancora creata, DB giu', ecc.
            log.warning("worker: %s", e)
        try:
            await asyncio.wait_for(S["wake"].wait(), 20)
        except asyncio.TimeoutError:
            pass
        S["wake"].clear()


async def listener():
    scope_ctx.set(ALL)
    while True:
        try:
            async for _ in bus.listen(S["redis"], "alert.created"):
                S["wake"].set()
        except Exception:
            await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(app):
    S["pool"] = await make_pool("CVE_DB", SCHEMA + config.SCHEMA + reports.SCHEMA)
    S["redis"] = bus.client()
    S["wake"] = asyncio.Event()
    tasks = [asyncio.create_task(worker()), asyncio.create_task(listener()), asyncio.create_task(reports.scheduler())]
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(title="notification-service", lifespan=lifespan)
app.include_router(admin_api.router)
app.include_router(reports.router)


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.get("/notifications")
async def list_notifications(status: str | None = None, limit: int = Query(50, le=200), _=Depends(require("analyst"))):
    """Una riga per mail realmente inviata (digest), non una per alert: la severita' mostrata e' la massima del gruppo."""
    rows = await S["pool"].fetch(
        "SELECT coalesce(digest_id, status || ':' || coalesce(asset_id, id::text)) AS gid, min(id) AS id, count(*) AS alerts, min(status) AS status, "
        "(array_agg(severity ORDER BY CASE severity WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END DESC))[1] AS severity, "
        "max(attempts) AS attempts, max(last_error) AS last_error, (array_agg(recipients))[1] AS recipients, max(subject) AS subject, "
        "max(sent_at) AS sent_at, min(created_at) AS created_at FROM notifications "
        "WHERE ($1::text IS NULL OR status=$1) AND status <> 'skipped' GROUP BY 1 ORDER BY min(id) DESC LIMIT $2", status, limit)
    return {"items": [dict(r) for r in rows]}


@app.get("/notifications/report/{alert_id}")
async def alert_report(alert_id: int, _=Depends(require("viewer"))):
    """Report tecnico dell'alert (stesso contenuto della mail, senza blocco AI): consultabile in piattaforma."""
    pool = S["pool"]
    a = await pool.fetchrow("SELECT * FROM alerts WHERE id=$1", alert_id)
    if not a:
        raise HTTPException(404, "Alert non trovato")
    a = dict(a)
    cve = dict(await pool.fetchrow("SELECT * FROM cves WHERE cve_id=$1", a["cve_id"]))
    kev = await pool.fetchrow("SELECT * FROM kev WHERE cve_id=$1", a["cve_id"])
    return {"subject": report.build_subject(a, cve), "body": report.build_body(a, cve, dict(kev) if kev else None, None, env("DASHBOARD_BASE_URL", ""))}
