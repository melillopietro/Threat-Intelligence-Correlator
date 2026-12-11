import asyncio
import hashlib
import json
import logging
from datetime import datetime
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from pydantic import BaseModel

from tic import bus
from tic.alertcsv import alerts_to_csv
from tic.auth import require
from tic.db import make_pool
from tic.http import internal_get
from tic.settings import env
from tic.tenancy import ALL, SLUG_RE, scope_ctx

from tic import sla

from . import scoring
from .matching import match_osv, match_software, software_keys

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("matching")
S: dict = {"pending": set(), "full": True, "wake": None, "lock": None}

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
  slug text PRIMARY KEY, name text NOT NULL, nis2_sector text, country_code text, dora_applicable boolean NOT NULL DEFAULT false,
  active boolean NOT NULL DEFAULT true, created_at timestamptz DEFAULT now());
INSERT INTO tenants (slug, name) VALUES ('default', 'Cliente predefinito') ON CONFLICT DO NOTHING;
SELECT tic_rls('tenants', 'slug');

CREATE TABLE IF NOT EXISTS alerts (
  id bigserial PRIMARY KEY, tenant_id text NOT NULL, cve_id text NOT NULL, asset_id text NOT NULL, software_id text NOT NULL,
  score double precision NOT NULL, severity text NOT NULL, breakdown jsonb, state_hash text NOT NULL,
  status text NOT NULL DEFAULT 'open', note text, confidence text, fixed_version text,
  labels text[] DEFAULT '{}', flags jsonb DEFAULT '{}', context jsonb,
  first_seen timestamptz DEFAULT now(), last_seen timestamptz DEFAULT now(),
  updated_at timestamptz DEFAULT now(), resolved_at timestamptz, updated_by text);
-- migrazione dalle versioni mono-cliente: gli alert esistenti vanno nel cliente 'default'
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS ack_due timestamptz;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolve_due timestamptz;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS acknowledged_at timestamptz;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS external_ticket_system text;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS external_ticket_id text;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS external_ticket_url text;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS external_ticket_status text;
UPDATE alerts SET acknowledged_at = updated_at WHERE acknowledged_at IS NULL AND status IN ('acknowledged','resolved','false_positive');
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
ALTER TABLE alerts ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_cve_id_asset_id_software_id_key;
CREATE UNIQUE INDEX IF NOT EXISTS alerts_uniq ON alerts (tenant_id, cve_id, asset_id, software_id);
CREATE INDEX IF NOT EXISTS alerts_sev ON alerts (status, score DESC);
CREATE INDEX IF NOT EXISTS alerts_tenant ON alerts (tenant_id, status);
SELECT tic_rls('alerts');
"""


def state_hash(cve_id, asset_id, sw_id, severity, flags) -> str:
    raw = f"{cve_id}|{asset_id}|{sw_id}|{severity}|{flags['kev']}|{flags['poc']}|{flags['zero_day']}"
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


async def load_inventory():
    assets = await internal_get(env("ASSET_SERVICE_URL", required=True) + "/internal/assets")
    sw = await internal_get(env("SOFTWARE_SERVICE_URL", required=True) + "/internal/software")
    return {(a["tenant_id"], a["asset_id"]): a for a in assets}, sw


async def rematch(cve_ids: set[str] | None):
    """cve_ids=None -> rematch completo; altrimenti solo le CVE indicate."""
    pool, r = S["pool"], S["redis"]
    assets, software = await load_inventory()
    sla_cfg = await sla.load_all(pool)
    by_key: dict[str, list[dict]] = {}
    for s in software:
        if (s["tenant_id"], s["asset_id"]) in assets:
            for k in software_keys(s):
                by_key.setdefault(k, []).append(s)

    found: dict[tuple, dict] = {}
    if by_key:
        q = "SELECT * FROM cves WHERE products && $1::text[]" + (" AND cve_id = ANY($2)" if cve_ids is not None else "")
        rows = await pool.fetch(q, list(by_key), *([list(cve_ids)] if cve_ids is not None else []))
        for cve in rows:
            cve = dict(cve)
            seen = set()
            for key in cve["products"]:
                for s in by_key.get(key, []):
                    sk = (s["tenant_id"], s["software_id"])
                    if sk in seen:
                        continue
                    m = match_osv(cve.get("osv_affected") or [], s) if cve.get("source") == "osv" else match_software(cve["cpe_matches"], s)
                    if not m:
                        continue
                    seen.add(sk)
                    a = assets[(s["tenant_id"], s["asset_id"])]
                    sc = scoring.compute(cve, a)
                    flags = {"kev": cve["in_kev"], "poc": "POC" in cve["labels"], "zero_day": "ZERO-DAY" in cve["labels"],
                             "rce": "RCE" in cve["labels"]}
                    found[(s["tenant_id"], cve["cve_id"], a["asset_id"], s["software_id"])] = dict(
                        **sc, **m, labels=cve["labels"], flags=flags,
                        hash=state_hash(cve["cve_id"], a["asset_id"], s["software_id"], sc["severity"], flags),
                        context={"asset": {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in a.items()},
                                 "software": {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in s.items()}})

    scope = "" if cve_ids is None else " WHERE cve_id = ANY($1)"
    existing = {(x["tenant_id"], x["cve_id"], x["asset_id"], x["software_id"]): x for x in
                await pool.fetch("SELECT id, tenant_id, cve_id, asset_id, software_id, state_hash, status FROM alerts" + scope,
                                 *([list(cve_ids)] if cve_ids is not None else []))}
    new = changed = 0
    for key, f in found.items():
        old = existing.get(key)
        await pool.execute(
            "INSERT INTO alerts (tenant_id,cve_id,asset_id,software_id,score,severity,breakdown,state_hash,confidence,fixed_version,labels,flags,context,ack_due,resolve_due) "
            "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, now() + make_interval(hours => $14::int), now() + make_interval(hours => $15::int)) ON CONFLICT (tenant_id,cve_id,asset_id,software_id) DO UPDATE SET "
            "score=EXCLUDED.score, severity=EXCLUDED.severity, breakdown=EXCLUDED.breakdown, state_hash=EXCLUDED.state_hash, "
            "confidence=EXCLUDED.confidence, fixed_version=EXCLUDED.fixed_version, labels=EXCLUDED.labels, flags=EXCLUDED.flags, "
            "context=EXCLUDED.context, last_seen=now(), updated_at=now(), ack_due=alerts.first_seen + make_interval(hours => $14::int), resolve_due=alerts.first_seen + make_interval(hours => $15::int), "
            "status=CASE WHEN alerts.status='resolved' THEN 'open' ELSE alerts.status END, "
            "resolved_at=CASE WHEN alerts.status='resolved' THEN NULL ELSE alerts.resolved_at END",
            *key, f["score"], f["severity"], f["breakdown"], f["hash"], f["confidence"], f["fixed_version"],
            f["labels"], f["flags"], f["context"], *hours(sla_cfg, key[0], f["severity"]))
        if not old or old["state_hash"] != f["hash"] or old["status"] == "resolved":
            new += old is None
            changed += old is not None
            row_id = old["id"] if old else await pool.fetchval(
                "SELECT id FROM alerts WHERE tenant_id=$1 AND cve_id=$2 AND asset_id=$3 AND software_id=$4", *key)
            await bus.publish(r, "alert.created", {"alert_id": row_id, "tenant": key[0], "reason": "new" if not old else "state_changed"})
    stale = [x["id"] for k, x in existing.items() if k not in found and x["status"] in ("open", "acknowledged")]
    if stale:
        await pool.execute("UPDATE alerts SET status='resolved', resolved_at=now(), updated_at=now(), "
                           "note=coalesce(note,'') || ' [risolto automaticamente: software non più vulnerabile o rimosso]' WHERE id = ANY($1)", stale)
    log.info("rematch %s: %d match, %d nuovi, %d cambiati, %d auto-risolti",
             "completo" if cve_ids is None else f"{len(cve_ids)} CVE", len(found), new, changed, len(stale))


def hours(cfg: tuple[dict, dict], tenant: str, severity: str) -> tuple[int, int]:
    g, per = cfg
    v = per.get(tenant, g)[severity]
    return v["ack_hours"], v["resolve_hours"]


async def recompute_sla():
    """Ricalcola le scadenze SLA degli alert dopo una modifica delle impostazioni (le scadenze partono sempre dalla prima rilevazione)."""
    pool = S["pool"]
    cfg = await sla.load_all(pool)
    for t in [r["tenant_id"] for r in await pool.fetch("SELECT DISTINCT tenant_id FROM alerts")]:
        for sv in sla.SEVS:
            a, rs = hours(cfg, t, sv)
            await pool.execute("UPDATE alerts SET ack_due = first_seen + make_interval(hours => $3::int), resolve_due = first_seen + make_interval(hours => $4::int) WHERE tenant_id=$1 AND severity=$2", t, sv, a, rs)
    log.info("scadenze SLA ricalcolate")


async def worker():
    scope_ctx.set(ALL)          # processo di sistema: elabora tutti i clienti
    try:
        await recompute_sla()
    except Exception:
        log.exception("ricalcolo SLA all'avvio")
    """Coalesce eventi: attende 3s per raggruppare raffiche (es. import CSV o molte CVE NVD insieme)."""
    while True:
        await S["wake"].wait()
        await asyncio.sleep(3)
        S["wake"].clear()
        full, ids = S["full"], set(S["pending"])
        S["full"], S["pending"] = False, set()
        try:
            await rematch(None if full else ids)
            await bus.publish(S["redis"], "matching.done", {})
        except (httpx.HTTPError, OSError) as e:
            log.warning("Inventario non disponibile (%s): riprovo tra 15s", e)
            S["full"] = S["full"] or full
            S["pending"] |= ids
            await asyncio.sleep(15)
            S["wake"].set()
        except Exception:
            log.exception("rematch fallito")
            S["full"] = S["full"] or full
            S["pending"] |= ids
            await asyncio.sleep(30)
            S["wake"].set()


async def listener():
    scope_ctx.set(ALL)
    while True:
        try:
            async for ch, msg in bus.listen(S["redis"], "cve.updated", "inventory.changed", "sla.changed"):
                if ch == "sla.changed":
                    await recompute_sla()
                    continue
                if ch == "inventory.changed":
                    S["full"] = True
                else:
                    S["pending"].add(msg["cve_id"])
                S["wake"].set()
        except Exception as e:
            log.warning("Redis listener: %s", e)
            await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(app):
    S["pool"] = await make_pool("CVE_DB", SCHEMA)
    S["redis"] = bus.client()
    S["wake"] = asyncio.Event()
    S["wake"].set()          # rematch completo all'avvio
    tasks = [asyncio.create_task(worker()), asyncio.create_task(listener())]
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(title="matching-engine", lifespan=lifespan)


@app.get("/healthz")
async def healthz():
    return {"ok": True}


SLA_EXPR = ("CASE WHEN a.status = 'false_positive' THEN 'na' WHEN a.status = 'resolved' THEN CASE WHEN a.resolved_at <= a.resolve_due THEN 'met' ELSE 'missed' END "
            "WHEN now() > a.resolve_due OR (a.status = 'open' AND now() > a.ack_due) THEN 'breached' "
            "WHEN (a.status = 'open' AND now() > a.ack_due - 0.25 * (a.ack_due - a.first_seen)) OR now() > a.resolve_due - 0.25 * (a.resolve_due - a.first_seen) THEN 'at_risk' ELSE 'ok' END")

ALERT_COLS = ("a.ack_due, a.resolve_due, a.acknowledged_at, a.resolved_at, a.external_ticket_system, a.external_ticket_id, a.external_ticket_url, a.external_ticket_status, " + SLA_EXPR + " AS sla_status, a.id, a.tenant_id, a.cve_id, a.asset_id, a.software_id, a.score, a.severity, a.status, a.labels, a.flags, a.confidence, "
              "a.fixed_version, a.first_seen, a.last_seen, a.note, a.updated_by, a.context->'asset'->>'hostname' AS hostname, "
              "a.context->'software'->>'product' AS product, a.context->'software'->>'vendor' AS vendor, a.context->'software'->>'version' AS version, "
              "a.context->'asset'->>'network_zone' AS network_zone, (a.context->'asset'->>'internet_exposed')::boolean AS internet_exposed")


SORTS = {"score": "a.score", "severity": "a.score", "cve_id": "a.cve_id", "hostname": "a.context->'asset'->>'hostname'",
         "product": "a.context->'software'->>'product'", "status": "a.status", "sla": "a.resolve_due", "resolve_due": "a.resolve_due", "first_seen": "a.first_seen", "last_seen": "a.last_seen"}


def alert_filters(vendor, status, severity, asset_id, q, sla_f=None, kev=None, internet_exposed=None, label=None) -> tuple[str, list]:
    where, args = ["true"], []
    def add(c, v): args.append(v); where.append(c.replace("?", f"${len(args)}"))
    if vendor: add("lower(a.context->'software'->>'vendor') = ?", vendor.lower())
    if status == "active": where.append("a.status IN ('open','acknowledged')")      # aperti + in carico: e' la base di sla_breached / sla_at_risk
    elif status: add("a.status = ?", status)
    if severity: add("a.severity = ?", severity.upper())
    if asset_id: add("a.asset_id = ?", asset_id)
    if sla_f in ("ok", "at_risk", "breached", "met", "missed"): add("(" + SLA_EXPR + ") = ?", sla_f)
    if q: add("(a.cve_id ILIKE ? OR a.context->'asset'->>'hostname' ILIKE ? OR a.context->'software'->>'product' ILIKE ?)", f"%{q}%")
    # stesse definizioni dei contatori della dashboard: kev_open = flags.kev, asset esposti = context.asset.internet_exposed
    if kev is not None: where.append("coalesce((a.flags->>'kev')::boolean, false) = " + ("true" if kev else "false"))
    if internet_exposed is not None: where.append("coalesce((a.context->'asset'->>'internet_exposed')::boolean, false) = " + ("true" if internet_exposed else "false"))
    if label:
        if label.upper() not in ("RCE", "ZERO-DAY", "POC"): raise HTTPException(422, "label non valida (RCE, ZERO-DAY, POC)")
        add("? = ANY(a.labels)", label.upper())
    return " AND ".join(where), args


def order_by(sort: str | None, dir: str | None) -> str:
    col = SORTS.get(sort or "", "a.score")
    return f"{col} {'ASC' if (dir or '').lower() == 'asc' else 'DESC'}, a.id"


@app.get("/alerts")
async def list_alerts(vendor: str | None = None, status: str | None = None, severity: str | None = None, asset_id: str | None = None,
                      q: str | None = None, sla: str | None = None, kev: bool | None = None, internet_exposed: bool | None = None, label: str | None = None,
                      sort: str | None = None, dir: str | None = None,
                      limit: int = Query(50, le=200), offset: int = 0, _=Depends(require("viewer"))):
    w, args = alert_filters(vendor, status, severity, asset_id, q, sla, kev, internet_exposed, label)
    rows = await S["pool"].fetch(f"SELECT {ALERT_COLS} FROM alerts a WHERE {w} ORDER BY {order_by(sort, dir)} LIMIT {limit} OFFSET {offset}", *args)
    return {"items": [dict(r) for r in rows], "total": await S["pool"].fetchval(f"SELECT count(*) FROM alerts a WHERE {w}", *args)}


@app.get("/alerts/export")
async def export_alerts(format: str = "csv", vendor: str | None = None, status: str | None = None, severity: str | None = None,
                        asset_id: str | None = None, q: str | None = None, sla: str | None = None, kev: bool | None = None,
                        internet_exposed: bool | None = None, label: str | None = None, sort: str | None = None, dir: str | None = None,
                        _=Depends(require("viewer"))):
    """Export con gli stessi filtri e ordinamento della lista (max 20.000 righe). CSV in italiano, JSON con i valori delle API."""
    w, args = alert_filters(vendor, status, severity, asset_id, q, sla, kev, internet_exposed, label)
    rows = [dict(r) for r in await S["pool"].fetch(
        "SELECT a.id, a.cve_id, a.severity, a.score, a.status, a.labels, a.flags, a.fixed_version, a.confidence, a.first_seen, a.last_seen, a.resolved_at, a.ack_due, a.resolve_due, " + SLA_EXPR + " AS sla_status, a.context, "
        f"c.epss, c.cvss_score FROM alerts a JOIN cves c USING (cve_id) WHERE {w} ORDER BY {order_by(sort, dir)} LIMIT 20000", *args)]
    stamp = datetime.now().strftime("%Y%m%d")
    if format == "json":
        return Response(json.dumps(rows, default=str, ensure_ascii=False), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="alert_{stamp}.json"'})
    return Response(alerts_to_csv(rows), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="alert_{stamp}.csv"'})


SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def _vk(v: str) -> tuple:
    import re
    return tuple(int(x) for x in re.findall(r"\d+", v or "")) or (0,)


@app.get("/alerts/patch-priorities")
async def patch_priorities(limit: int = Query(25, le=100), _=Depends(require("viewer"))):
    """Un aggiornamento per prodotto chiude piu' CVE: gruppi per cliente/asset/software ordinati per score massimo."""
    rows = await S["pool"].fetch("SELECT tenant_id, severity, score, fixed_version, flags, context FROM alerts WHERE status='open'")
    cfg = await sla.load_all(S["pool"])
    groups: dict[tuple, dict] = {}
    for r in rows:
        a, sw = r["context"]["asset"], r["context"]["software"]
        g = groups.setdefault((r["tenant_id"], a["asset_id"], sw["software_id"]), {"tenant": r["tenant_id"], "hostname": a["hostname"], "owner": a.get("asset_owner") or a.get("owner_team"),
                                                                                  "software": f"{sw['vendor']} {sw['product']} {sw['version']}", "upgrade_to": "", "cves": 0, "kev": 0, "max_score": 0.0,
                                                                                  "internet_exposed": bool(a.get("internet_exposed")), "sev": "LOW"})
        g["cves"] += 1; g["kev"] += bool(r["flags"].get("kev")); g["max_score"] = max(g["max_score"], r["score"])
        if SEV_ORDER.index(r["severity"]) < SEV_ORDER.index(g["sev"]): g["sev"] = r["severity"]
        if r["fixed_version"] and _vk(r["fixed_version"]) > _vk(g["upgrade_to"]): g["upgrade_to"] = r["fixed_version"]
    out = []
    for g in sorted(groups.values(), key=lambda x: (-x["max_score"], -x["cves"]))[:limit]:
        sev_ = g.pop("sev")
        g["recommended_window"] = "24-72 h" if g["kev"] and g["internet_exposed"] else sla.fmt_hours(hours(cfg, g["tenant"], sev_)[1])
        g["max_score"] = round(g["max_score"]); g["upgrade_to"] = g["upgrade_to"] or None
        out.append(g)
    return out


@app.get("/alerts/facets/vendors")
async def alert_vendors(_=Depends(require("viewer"))):
    rows = await S["pool"].fetch("SELECT lower(context->'software'->>'vendor') AS vendor, count(*) AS alerts FROM alerts "
                                 "WHERE status='open' GROUP BY 1 ORDER BY 2 DESC")
    return [dict(r) for r in rows]


@app.get("/alerts/summary")
async def summary(_=Depends(require("viewer"))):
    p = S["pool"]
    sev = {r["severity"]: r["n"] for r in await p.fetch("SELECT severity, count(*) n FROM alerts WHERE status='open' GROUP BY 1")}
    top = await p.fetch("SELECT tenant_id, asset_id, context->'asset'->>'hostname' AS hostname, count(*) n, max(score) max_score, "
                        "bool_or((context->'asset'->>'internet_exposed')::boolean) exposed FROM alerts "
                        "WHERE status='open' GROUP BY 1,2,3 ORDER BY max_score DESC, n DESC LIMIT 8")
    trend = await p.fetch("SELECT to_char(d, 'MM-DD') AS day, count(a.id) AS n FROM generate_series(now()::date-13, now()::date, '1 day') d "
                          "LEFT JOIN alerts a ON a.first_seen::date = d::date GROUP BY d ORDER BY d")
    kev = await p.fetchval("SELECT count(*) FROM alerts WHERE status='open' AND (flags->>'kev')::boolean")
    exposed_alerts = await p.fetchval("SELECT count(*) FROM alerts WHERE status='open' AND (context->'asset'->>'internet_exposed')::boolean")
    exposed = await p.fetchval("SELECT count(DISTINCT (tenant_id, asset_id)) FROM alerts WHERE status='open' AND (context->'asset'->>'internet_exposed')::boolean")
    top_alerts = await p.fetch(f"SELECT {ALERT_COLS} FROM alerts a WHERE a.status='open' ORDER BY a.score DESC LIMIT 8")
    ack = await p.fetchval("SELECT count(*) FROM alerts WHERE status='acknowledged'")
    slac = await p.fetchrow("SELECT count(*) FILTER (WHERE sla = 'breached') AS breached, count(*) FILTER (WHERE sla = 'at_risk') AS at_risk FROM (SELECT " + SLA_EXPR + " AS sla FROM alerts a WHERE a.status IN ('open','acknowledged')) x")
    return {"by_severity": sev, "open_total": sum(sev.values()), "acknowledged": ack, "sla_breached": slac["breached"], "sla_at_risk": slac["at_risk"], "kev_open": kev, "exposed_assets_at_risk": exposed, "exposed_alerts": exposed_alerts,
            "top_assets": [dict(r) for r in top], "trend": [dict(r) for r in trend], "top_alerts": [dict(r) for r in top_alerts]}


@app.get("/alerts/{alert_id}")
async def get_alert(alert_id: int, _=Depends(require("viewer"))):
    r = await S["pool"].fetchrow("SELECT a.*, " + SLA_EXPR + " AS sla_status FROM alerts a WHERE a.id=$1", alert_id)
    if not r:
        raise HTTPException(404, "Alert non trovato")
    return dict(r)


class AlertPatch(BaseModel):
    status: str
    note: str | None = None


@app.patch("/alerts/{alert_id}")
async def patch_alert(alert_id: int, body: AlertPatch, user=Depends(require("analyst"))):
    if body.status not in ("open", "acknowledged", "false_positive", "resolved"):
        raise HTTPException(422, "status non valido")
    res = await S["pool"].execute(
        "UPDATE alerts SET status=$2, note=coalesce($3, note), updated_by=$4, updated_at=now(), "
        "resolved_at=CASE WHEN $2 IN ('resolved','false_positive') THEN now() ELSE NULL END, "
        "acknowledged_at=CASE WHEN $2 = 'open' THEN NULL ELSE coalesce(acknowledged_at, now()) END WHERE id=$1",
        alert_id, body.status, body.note, user.username)
    if res == "UPDATE 0":
        raise HTTPException(404, "Alert non trovato")
    log.info("alert %s -> %s da %s", alert_id, body.status, user.username)
    await bus.publish(S["redis"], "alert.updated", {"alert_id": alert_id})
    return {"ok": True}


# ------------------------------------------------------------------ clienti (tenant)
class TenantIn(BaseModel):
    slug: str
    name: str
    nis2_sector: str | None = None
    country_code: str | None = None
    dora_applicable: bool = False
    active: bool = True


def _tenant_check(t: TenantIn):
    if not SLUG_RE.match(t.slug):
        raise HTTPException(422, "slug non valido: 2-40 caratteri minuscoli, cifre, '-' o '_'")
    if t.country_code and len(t.country_code) != 2:
        raise HTTPException(422, "country_code: 2 lettere (es. IT)")


@app.get("/tenants")
async def list_tenants(_=Depends(require("viewer"))):
    """I clienti visibili all'utente (RLS): un utente cliente vede solo i propri."""
    return [dict(r) for r in await S["pool"].fetch("SELECT * FROM tenants ORDER BY (slug = 'default'), name")]


@app.get("/tenants/overview")
async def tenants_overview(user=Depends(require("viewer"))):
    """Vista MSSP: rischio per cliente. Riservata a chi ha un ruolo MSSP."""
    if not user.mssp:
        raise HTTPException(403, "Riservato agli utenti MSSP")
    scope_ctx.set(ALL)
    rows = await S["pool"].fetch(
        "SELECT t.slug, t.name, t.nis2_sector, t.dora_applicable, t.active, "
        "count(a.id) FILTER (WHERE a.status='open') AS open_alerts, "
        "count(a.id) FILTER (WHERE a.status='open' AND a.severity='CRITICAL') AS critical, "
        "count(a.id) FILTER (WHERE a.status='open' AND a.severity='HIGH') AS high, "
        "count(a.id) FILTER (WHERE a.status='open' AND (a.flags->>'kev')::boolean) AS kev_open, "
        "count(a.id) FILTER (WHERE a.status='open' AND (a.flags->>'kev')::boolean AND (a.context->'asset'->>'internet_exposed')::boolean) AS kev_exposed, "
        "max(a.score) FILTER (WHERE a.status='open') AS max_score "
        "FROM tenants t LEFT JOIN alerts a ON a.tenant_id = t.slug GROUP BY t.slug, t.name, t.nis2_sector, t.dora_applicable, t.active "
        "ORDER BY 7 DESC, 11 DESC NULLS LAST, t.name")
    return [dict(r) for r in rows]


@app.post("/tenants", status_code=201)
async def create_tenant(t: TenantIn, user=Depends(require("admin"))):
    if not user.mssp:
        raise HTTPException(403, "Riservato agli amministratori MSSP")
    _tenant_check(t)
    scope_ctx.set(ALL)
    if await S["pool"].fetchval("SELECT 1 FROM tenants WHERE slug=$1", t.slug):
        raise HTTPException(409, "slug gia' esistente")
    await S["pool"].execute("INSERT INTO tenants (slug,name,nis2_sector,country_code,dora_applicable,active) VALUES ($1,$2,$3,$4,$5,$6)",
                            t.slug, t.name, t.nis2_sector, (t.country_code or "").upper() or None, t.dora_applicable, t.active)
    log.info("cliente %s creato da %s", t.slug, user.username)
    return t


@app.put("/tenants/{slug}")
async def update_tenant(slug: str, t: TenantIn, user=Depends(require("admin"))):
    if not user.mssp:
        raise HTTPException(403, "Riservato agli amministratori MSSP")
    if t.slug != slug:
        raise HTTPException(400, "slug non modificabile")
    _tenant_check(t)
    scope_ctx.set(ALL)
    res = await S["pool"].execute("UPDATE tenants SET name=$2, nis2_sector=$3, country_code=$4, dora_applicable=$5, active=$6 WHERE slug=$1",
                                  slug, t.name, t.nis2_sector, (t.country_code or "").upper() or None, t.dora_applicable, t.active)
    if res == "UPDATE 0":
        raise HTTPException(404, "Cliente non trovato")
    return t
