"""Report automatici: pianificazioni, generazione (testo + CSV allegato), storico consultabile in UI."""
import asyncio
import csv
import io
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Literal
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from tic.alertcsv import alerts_to_csv
from tic import tenancy
from tic.auth import require
from tic.tenancy import ALL, scope_ctx
from tic.i18n import sev, status as status_it
from tic.settings import env

from . import reports_kpi as kpi
from .mailer import send_mail
from .state import S

log = logging.getLogger("notification.reports")
router = APIRouter()
SEV = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS report_schedules (
  id serial PRIMARY KEY, name text NOT NULL, frequency text NOT NULL, weekday int DEFAULT 0, day_of_month int DEFAULT 1,
  hour int NOT NULL DEFAULT 8, minute int NOT NULL DEFAULT 0, recipients text[] NOT NULL DEFAULT '{}',
  min_severity text NOT NULL DEFAULT 'LOW', vendors text[] NOT NULL DEFAULT '{}', only_kev boolean NOT NULL DEFAULT false,
  statuses text[] NOT NULL DEFAULT '{open,acknowledged}', enabled boolean NOT NULL DEFAULT true,
  last_run timestamptz, next_run timestamptz, created_by text, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS report_runs (
  id bigserial PRIMARY KEY, schedule_id int, name text, trigger text, subject text, body text, csv text, counts jsonb,
  status text, recipients text[], error text, created_by text, created_at timestamptz DEFAULT now());
ALTER TABLE report_schedules ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
ALTER TABLE report_schedules ALTER COLUMN tenant_id DROP DEFAULT;
ALTER TABLE report_schedules ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'stato_alert';
ALTER TABLE report_runs ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'stato_alert';
ALTER TABLE report_runs ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
ALTER TABLE report_runs ALTER COLUMN tenant_id DROP DEFAULT;
SELECT tic_rls('report_schedules');
SELECT tic_rls('report_runs');
"""


def tz() -> ZoneInfo:
    return ZoneInfo(env("REPORT_TZ", "Europe/Rome"))


def next_run(s: dict, after: datetime) -> datetime:
    """Prossima esecuzione (UTC) nel fuso REPORT_TZ, strettamente dopo `after`."""
    loc = after.astimezone(tz())
    c = loc.replace(hour=s["hour"], minute=s["minute"], second=0, microsecond=0)
    if s["frequency"] == "daily":
        if c <= loc: c += timedelta(days=1)
    elif s["frequency"] == "weekly":
        c += timedelta(days=(s["weekday"] - c.weekday()) % 7)
        if c <= loc: c += timedelta(days=7)
    else:
        c = c.replace(day=min(s["day_of_month"], 28))
        if c <= loc:
            c = (c.replace(day=1) + timedelta(days=32)).replace(day=min(s["day_of_month"], 28))
    return c.astimezone(timezone.utc)


async def collect(f: dict) -> list[dict]:
    sev = SEV[SEV.index(f.get("min_severity", "LOW")):]
    rows = await S["pool"].fetch(
        "SELECT a.id, a.cve_id, a.severity, a.score, a.status, a.labels, a.flags, a.fixed_version, a.confidence, a.first_seen, a.last_seen, a.resolved_at, a.ack_due, a.resolve_due, "
        "(CASE WHEN a.status = 'false_positive' THEN 'na' WHEN a.status = 'resolved' THEN CASE WHEN a.resolved_at <= a.resolve_due THEN 'met' ELSE 'missed' END "
        "WHEN now() > a.resolve_due OR (a.status = 'open' AND now() > a.ack_due) THEN 'breached' "
        "WHEN (a.status = 'open' AND now() > a.ack_due - 0.25 * (a.ack_due - a.first_seen)) OR now() > a.resolve_due - 0.25 * (a.resolve_due - a.first_seen) THEN 'at_risk' ELSE 'ok' END) AS sla_status, "
        "a.context, c.epss, c.cvss_score FROM alerts a JOIN cves c USING (cve_id) "
        "WHERE a.status = ANY($1) AND a.severity = ANY($2) AND ($3::text[] = '{}' OR lower(a.context->'software'->>'vendor') = ANY($3)) "
        "AND (NOT $4 OR (a.flags->>'kev')::boolean) AND a.tenant_id = $5 ORDER BY a.score DESC, a.cve_id",
        f.get("statuses") or ["open", "acknowledged"], sev, [v.lower() for v in f.get("vendors") or []], bool(f.get("only_kev")), f["tenant_id"])
    return [dict(r) for r in rows]


def to_csv(rows: list[dict]) -> str:
    return alerts_to_csv(rows)


def _vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")) or (0,)


def build_text(name: str, rows: list[dict], since: datetime | None, resolved: int, f: dict, dash: str) -> str:
    L = lambda t: "=" * 70 + f"\n{t}\n" + "=" * 70
    by_sev = {s: sum(1 for r in rows if r["severity"] == s) for s in reversed(SEV)}
    assets = {r["context"]["asset"]["asset_id"]: r["context"]["asset"] for r in rows}
    exposed = [a for a in assets.values() if a["internet_exposed"]]
    out = [L(f"REPORT: {name}"), f"Generato: {datetime.now(tz()).strftime('%d/%m/%Y %H:%M')} ({env('REPORT_TZ', 'Europe/Rome')})",
           "Filtri: severità minima " + sev(f.get("min_severity", "LOW"), False) + (" | solo KEV" if f.get("only_kev") else "")
           + (" | vendor: " + ", ".join(f["vendors"]) if f.get("vendors") else "") + " | stati: " + ", ".join(status_it(x) for x in (f.get("statuses") or ["open", "acknowledged"])), "",
           L("1. RIEPILOGO"), f"- Alert totali:        {len(rows)}   (" + " | ".join(f"{sev(k, False)}: {v}" for k, v in by_sev.items() if v) + ")",
           f"- Su CISA KEV:         {sum(1 for r in rows if r['flags'].get('kev'))}",
           f"- Con exploit pubblico:{sum(1 for r in rows if r['flags'].get('poc')):>3}   | RCE: {sum(1 for r in rows if r['flags'].get('rce'))}   | Zero-day: {sum(1 for r in rows if r['flags'].get('zero_day'))}",
           f"- Asset coinvolti:     {len(assets)}   (esposti a Internet: {len(exposed)})"]
    if since:
        new = sum(1 for r in rows if r["first_seen"] > since)
        out += ["", L(f"2. VARIAZIONI dal {since.astimezone(tz()).strftime('%d/%m/%Y %H:%M')}"), f"- Nuovi alert:    {new}", f"- Alert risolti:  {resolved}"]
    groups: dict[tuple, dict] = {}
    for r in rows:
        a, s = r["context"]["asset"], r["context"]["software"]
        g = groups.setdefault((a["hostname"], s["vendor"], s["product"], s["version"]), {"n": 0, "max": 0, "fix": "", "kev": 0, "exp": a["internet_exposed"]})
        g["n"] += 1; g["max"] = max(g["max"], r["score"]); g["kev"] += bool(r["flags"].get("kev"))
        if r["fixed_version"] and _vkey(r["fixed_version"]) > _vkey(g["fix"]): g["fix"] = r["fixed_version"]
    out += ["", L("3. AZIONI PRIORITARIE (un aggiornamento chiude più CVE)")]
    for (host, vendor, prod, ver), g in sorted(groups.items(), key=lambda kv: (-kv[1]["max"], -kv[1]["n"]))[:12]:
        out.append(f"- {host}: {vendor} {prod} {ver} -> " + (f"aggiornare a >= {g['fix']}" if g["fix"] else "vedi dettaglio alert")
                   + f"  [{g['n']} CVE, {g['kev']} KEV, score max {g['max']:.0f}{', ESPOSTO' if g['exp'] else ''}]")
    out += ["", L("4. ASSET PIÙ A RISCHIO")]
    per_asset: dict[str, list] = {}
    for r in rows:
        per_asset.setdefault(r["context"]["asset"]["hostname"], []).append(r)
    for host, rs in sorted(per_asset.items(), key=lambda kv: -max(x["score"] for x in kv[1]))[:10]:
        a = rs[0]["context"]["asset"]
        out.append(f"- {host:<32} {a['network_zone']:<14} alert: {len(rs):<4} score max: {max(x['score'] for x in rs):.0f}  owner: {a.get('owner_team') or 'n/d'}")
    vend: dict[str, int] = {}
    for r in rows:
        v = r["context"]["software"]["vendor"]; vend[v] = vend.get(v, 0) + 1
    out += ["", L("5. PER VENDOR")] + [f"- {v:<28} {n}" for v, n in sorted(vend.items(), key=lambda kv: -kv[1])[:15]]
    out += ["", L("6. PRIMI 20 ALERT PER SCORE")]
    for r in rows[:20]:
        s = r["context"]["software"]
        out.append(f"{r['score']:>4.0f} {sev(r['severity']):<9} {r['cve_id']:<16} {r['context']['asset']['hostname'][:26]:<27} {(s['product'] + ' ' + s['version'])[:24]:<25} "
                   + ",".join(r["labels"] + (["KEV"] if r["flags"].get("kev") else [])))
    out += ["", f"Elenco completo ({len(rows)} righe) nel CSV allegato e in {dash.rstrip('/')}/reports", ""]
    return "\n".join(out)


async def run(name: str, f: dict, trigger: str, user: str, recipients: list[str], tenant: str, schedule_id: int | None = None,
              since: datetime | None = None, category: str = "stato_alert", month: str | None = None) -> int:
    pool = S["pool"]
    if category not in kpi.CATEGORIES:
        raise HTTPException(422, f"Categoria sconosciuta: {category}")
    f = {**f, "tenant_id": tenant}
    tname = await pool.fetchval("SELECT name FROM tenants WHERE slug=$1", tenant) or tenant
    dash = env("DASHBOARD_BASE_URL", "")
    cat_label, monthly = kpi.CATEGORIES[category]
    # le pianificazioni mensili guardano al mese appena concluso; la generazione manuale al mese in corso (parziale)
    start, end, label = _month_bounds(month, previous=(trigger == "schedule"))
    if category == "cve_gestite":
        rows, body = await kpi.cve_gestite(pool, tenant, tname, start, end, label, dash)
    elif category == "executive":
        rows, body = await _executive(pool, tenant, start, end, label, dash)
    elif category == "kev_esposizione":
        rows, body = await kpi.kev_esposizione(pool, tenant, tname, dash)
    elif category == "patch_priority":
        rows, body = await kpi.patch_priority(pool, tenant, tname, dash)
    elif category == "vendor":
        rows, body = await kpi.vendor_risk(pool, tenant, tname, dash)
    else:
        rows = await collect(f)
        resolved = await pool.fetchval("SELECT count(*) FROM alerts WHERE status='resolved' AND resolved_at > $1 AND tenant_id = $2", since, tenant) if since else 0
        body = build_text(f"{name} - {tname}", rows, since, resolved, f, dash)
    csv_text = to_csv(rows)
    suffix = f" {label}" if monthly else ""
    subject = f"[REPORT] {cat_label}{suffix} - {tname} - {datetime.now(tz()).strftime('%d/%m/%Y')} ({len(rows)} alert)"
    counts = {s_: sum(1 for r in rows if r["severity"] == s_) for s_ in SEV} | {"total": len(rows)}
    status, error = "generated", None
    if recipients:
        try:
            await send_mail(pool, recipients, subject, body, [(f"report_{category}_{datetime.now(tz()).strftime('%Y%m%d')}.csv", csv_text, "text/csv")])
            status = "sent"
        except Exception as e:
            status, error = "failed", str(e)[:500]
            log.warning("invio report '%s' fallito: %s", name, e)
    return await pool.fetchval(
        "INSERT INTO report_runs (schedule_id,name,trigger,subject,body,csv,counts,status,recipients,error,created_by,tenant_id,category) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id", schedule_id, name, trigger, subject, body, csv_text, counts, status, recipients, error, user, tenant, category)


async def _executive(pool, tenant: str, start, end, label: str, dash: str):
    t = await pool.fetchrow("SELECT * FROM tenants WHERE slug=$1", tenant)
    if not t:
        raise HTTPException(404, "Cliente non trovato")
    rows = await collect({"tenant_id": tenant, "statuses": ["open"]})
    new_n = await pool.fetchval("SELECT count(*) FROM alerts WHERE tenant_id=$1 AND first_seen >= $2 AND first_seen < $3", tenant, start, end)
    res_n = await pool.fetchval("SELECT count(*) FROM alerts WHERE tenant_id=$1 AND resolved_at >= $2 AND resolved_at < $3", tenant, start, end)
    ack_n = await pool.fetchval("SELECT count(*) FROM alerts WHERE tenant_id=$1 AND status='acknowledged'", tenant)
    kev = await pool.fetch(
        "SELECT a.cve_id, a.score, a.context->'asset'->>'hostname' AS host, (a.context->'asset'->>'internet_exposed')::boolean AS exposed, k.due_date "
        "FROM alerts a JOIN kev k USING (cve_id) WHERE a.tenant_id=$1 AND a.status='open' ORDER BY (a.context->'asset'->>'internet_exposed')::boolean DESC, a.score DESC LIMIT 10", tenant)
    return rows, build_executive(dict(t), label, rows, new_n, res_n, ack_n, [dict(k) for k in kev], dash)


async def scheduler():
    scope_ctx.set(ALL)          # processo di sistema: esegue le pianificazioni di tutti i clienti
    while True:
        try:
            pool = S["pool"]
            now = datetime.now(timezone.utc)
            for s in await pool.fetch("SELECT * FROM report_schedules WHERE enabled AND next_run <= now()"):
                s = dict(s)
                await run(s["name"], s, "schedule", "scheduler", s["recipients"], s["tenant_id"], s["id"], s["last_run"], s["category"])
                await pool.execute("UPDATE report_schedules SET last_run=$2, next_run=$3 WHERE id=$1", s["id"], now, next_run(s, now))
        except Exception as e:
            log.warning("scheduler: %s", e)
        await asyncio.sleep(30)


class Filters(BaseModel):
    min_severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "LOW"
    vendors: list[str] = []
    only_kev: bool = False
    statuses: list[str] = ["open", "acknowledged"]


class ScheduleIn(Filters):
    category: str = "stato_alert"
    name: str = Field(min_length=1, max_length=120)
    frequency: Literal["daily", "weekly", "monthly"]
    weekday: int = Field(0, ge=0, le=6)
    day_of_month: int = Field(1, ge=1, le=28)
    hour: int = Field(8, ge=0, le=23)
    minute: int = Field(0, ge=0, le=59)
    recipients: list[str] = []
    enabled: bool = True


class GenerateIn(Filters):
    category: str = "stato_alert"
    month: str | None = None            # 'YYYY-MM' per le categorie mensili (default: mese in corso)
    name: str = "Report on-demand"
    send_to: list[str] = []


def _check(emails: list[str]):
    bad = [e for e in emails if not EMAIL.match(e)]
    if bad:
        raise HTTPException(422, f"Indirizzi non validi: {', '.join(bad)}")


COLS = ["name", "category", "frequency", "weekday", "day_of_month", "hour", "minute", "recipients", "min_severity", "vendors", "only_kev", "statuses", "enabled"]


@router.get("/reports/schedules")
async def list_schedules(_=Depends(require("analyst"))):
    return [dict(r) for r in await S["pool"].fetch("SELECT * FROM report_schedules ORDER BY id")]


@router.post("/reports/schedules", status_code=201)
async def create_schedule(b: ScheduleIn, user=Depends(require("admin"))):
    _check(b.recipients)
    if b.category not in kpi.CATEGORIES:
        raise HTTPException(422, "Categoria sconosciuta")
    d = b.model_dump()
    nr = next_run(d, datetime.now(timezone.utc)) if b.enabled else None
    sid = await S["pool"].fetchval(f"INSERT INTO report_schedules ({','.join(COLS)},next_run,created_by,tenant_id) VALUES ({','.join(f'${i+1}' for i in range(len(COLS)+3))}) RETURNING id",
                                   *[d[c] for c in COLS], nr, user.username, tenancy.current().single())
    return {"id": sid, "next_run": nr}


@router.put("/reports/schedules/{sid}")
async def update_schedule(sid: int, b: ScheduleIn, _=Depends(require("admin"))):
    _check(b.recipients)
    if b.category not in kpi.CATEGORIES:
        raise HTTPException(422, "Categoria sconosciuta")
    d = b.model_dump()
    nr = next_run(d, datetime.now(timezone.utc)) if b.enabled else None
    res = await S["pool"].execute(f"UPDATE report_schedules SET {','.join(f'{c}=${i+2}' for i, c in enumerate(COLS))}, next_run=${len(COLS)+2} WHERE id=$1",
                                  sid, *[d[c] for c in COLS], nr)
    if res == "UPDATE 0":
        raise HTTPException(404, "Pianificazione non trovata")
    return {"id": sid, "next_run": nr}


@router.delete("/reports/schedules/{sid}", status_code=204)
async def delete_schedule(sid: int, _=Depends(require("admin"))):
    await S["pool"].execute("DELETE FROM report_schedules WHERE id=$1", sid)


@router.post("/reports/schedules/{sid}/run")
async def run_schedule_now(sid: int, user=Depends(require("analyst"))):
    s = await S["pool"].fetchrow("SELECT * FROM report_schedules WHERE id=$1", sid)
    if not s:
        raise HTTPException(404, "Pianificazione non trovata")
    return {"run_id": await run(s["name"], dict(s), "manual", user.username, s["recipients"], s["tenant_id"], sid, s["last_run"], s["category"])}


@router.post("/reports/generate")
async def generate(b: GenerateIn, user=Depends(require("analyst"))):
    _check(b.send_to)
    return {"run_id": await run(b.name, b.model_dump(), "manual", user.username, b.send_to, tenancy.current().single(), category=b.category, month=b.month)}


@router.get("/reports/runs")
async def list_runs(limit: int = Query(30, le=200), _=Depends(require("analyst"))):
    rows = await S["pool"].fetch("SELECT id, tenant_id, category, schedule_id, name, trigger, subject, counts, status, recipients, error, created_by, created_at "
                                 "FROM report_runs ORDER BY id DESC LIMIT $1", limit)
    return [dict(r) for r in rows]


@router.get("/reports/runs/{rid}")
async def get_run(rid: int, _=Depends(require("analyst"))):
    r = await S["pool"].fetchrow("SELECT id, name, subject, body, counts, status, recipients, error, created_at FROM report_runs WHERE id=$1", rid)
    if not r:
        raise HTTPException(404, "Report non trovato")
    return dict(r)


@router.get("/reports/runs/{rid}/csv")
async def run_csv(rid: int, _=Depends(require("analyst"))):
    c = await S["pool"].fetchval("SELECT csv FROM report_runs WHERE id=$1", rid)
    if c is None:
        raise HTTPException(404, "Report non trovato")
    return Response(c, media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="report_{rid}.csv"'})


class ExecutiveIn(BaseModel):
    month: str | None = None            # 'YYYY-MM'; default: mese precedente
    send_to: list[str] = []


def _month_bounds(month: str | None, previous: bool = False) -> tuple[datetime, datetime, str]:
    """Mese richiesto (YYYY-MM); senza indicazione: mese in corso, oppure il precedente se previous=True."""
    now = datetime.now(tz())
    first = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if month:
        try:
            y, m = map(int, month.split("-")); start = datetime(y, m, 1, tzinfo=tz())
        except Exception:
            raise HTTPException(422, "month: formato YYYY-MM")
    else:
        start = (first - timedelta(days=1)).replace(day=1) if previous else first
    end = (start.replace(day=28) + timedelta(days=4)).replace(day=1)
    label = start.strftime("%Y-%m") + (" (in corso)" if start == first else "")
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc), label


@router.get("/reports/categories")
async def categories(_=Depends(require("viewer"))):
    return [{"id": k, "label": v[0], "monthly": v[1]} for k, v in kpi.CATEGORIES.items()]


@router.post("/reports/executive")
async def executive_report(b: ExecutiveIn, user=Depends(require("analyst"))):
    """Relazione esecutiva mensile NIS2/DORA per il cliente selezionato (alias della categoria 'executive')."""
    _check(b.send_to)
    return {"run_id": await run("Relazione esecutiva NIS2/DORA", {}, "manual", user.username, b.send_to, tenancy.current().single(), category="executive", month=b.month)}


def build_executive(t: dict, label: str, rows: list[dict], new_n: int, res_n: int, ack_n: int, kev: list[dict], dash: str) -> str:
    L = lambda x: "=" * 70 + f"\n{x}\n" + "=" * 70
    by = {s_: sum(1 for r in rows if r["severity"] == s_) for s_ in reversed(SEV)}
    worst = next((s_ for s_ in reversed(SEV) if by[s_]), None)
    assets = {r["context"]["asset"]["asset_id"]: r["context"]["asset"] for r in rows}
    exposed = [a for a in assets.values() if a["internet_exposed"]]
    out = [L(f"RELAZIONE ESECUTIVA MENSILE - GESTIONE DELLE VULNERABILITÀ"),
           f"Cliente:   {t['name']}" + (f"  (settore NIS2: {t['nis2_sector']})" if t.get("nis2_sector") else "") + (f"  [{t['country_code']}]" if t.get("country_code") else ""),
           f"Periodo:   {label}   |   DORA applicabile: {'Sì' if t.get('dora_applicable') else 'No'}",
           f"Generata:  {datetime.now(tz()).strftime('%d/%m/%Y %H:%M')}", "",
           L("1. SINTESI PER LA DIREZIONE"),
           f"- Livello di rischio attuale: {sev(worst, False).upper() if worst else 'NESSUN ALERT APERTO'}",
           f"- Vulnerabilità aperte sull'inventario: {len(rows)}  (" + " | ".join(f"{sev(k, False)}: {v}" for k, v in by.items() if v) + ")" if rows else "- Nessuna vulnerabilità aperta sull'inventario.",
           f"- Con sfruttamento attivo confermato (CISA KEV): {sum(1 for r in rows if r['flags'].get('kev'))}",
           f"- Asset coinvolti: {len(assets)}, di cui esposti a Internet: {len(exposed)}", "",
           L("2. ANDAMENTO NEL MESE"),
           f"- Nuove vulnerabilità rilevate nel mese: {new_n}", f"- Vulnerabilità chiuse nel mese:          {res_n}",
           f"- In carico al team (prese in carico):    {ack_n}", "",
           L("3. SFRUTTAMENTO ATTIVO - PRIORITÀ IMMEDIATA")]
    out += [f"- {k['cve_id']}  {k['host']}  score {k['score']:.0f}  " + ("[ESPOSTO A INTERNET] " if k["exposed"] else "") + f"scadenza remediation CISA: {k['due_date'] or 'n/d'}" for k in kev] or ["- Nessuna vulnerabilità in CISA KEV aperta."]
    groups: dict[tuple, dict] = {}
    for r in rows:
        a_, s_ = r["context"]["asset"], r["context"]["software"]
        g = groups.setdefault((a_["hostname"], s_["vendor"], s_["product"], s_["version"]), {"n": 0, "max": 0, "fix": ""})
        g["n"] += 1; g["max"] = max(g["max"], r["score"])
        if r["fixed_version"] and _vkey(r["fixed_version"]) > _vkey(g["fix"]): g["fix"] = r["fixed_version"]
    out += ["", L("4. AZIONI DI REMEDIATION CONSIGLIATE (in ordine di priorità)")]
    for (host, vendor, prod, ver), g in sorted(groups.items(), key=lambda kv: (-kv[1]["max"], -kv[1]["n"]))[:10]:
        out.append(f"- {host}: {vendor} {prod} {ver} -> " + (f"aggiornare a >= {g['fix']}" if g["fix"] else "consultare le indicazioni del vendor") + f"  ({g['n']} vulnerabilità, score max {g['max']:.0f})")
    out += ["", L("5. LETTURA IN CHIAVE NIS2 / DORA"),
            "- NIS2 (art. 21): le misure di gestione dei rischi includono la gestione e la divulgazione delle vulnerabilità; questa relazione documenta",
            "  l'identificazione, la prioritizzazione e lo stato di remediation sull'inventario del cliente.",
            "- DORA (artt. 8-9, se applicabile): identificazione del rischio ICT e prevenzione, inclusa la gestione tempestiva di patch e aggiornamenti.",
            "- Questo documento è un supporto operativo e non sostituisce valutazioni di conformità o consulenza legale.", "",
            L("6. LIMITI DEL DATO"),
            "- L'analisi riguarda solo gli asset e il software presenti nell'inventario fornito; software non censito non è coperto.",
            "- Fonti: NVD, CISA KEV, EPSS, CVE.org. Lo score è contestuale all'asset (criticità, esposizione, ambiente).", "",
            f"Dettaglio e CSV completo: {dash.rstrip('/')}/reports", ""]
    return "\n".join(out)
