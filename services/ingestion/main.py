import asyncio
import csv
import types
import io
import json
import logging
import re
import time
from contextlib import asynccontextmanager
from datetime import date, datetime, timedelta, timezone

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Response
from pydantic import BaseModel

from tic import bus
from tic.auth import require
from tic import guidance, llm, mindmap, secrets, stix
from tic.aliases import alias_cpe
from tic.db import make_pool
from tic.http import internal_get
from tic.settings import env, env_bool
from tic.tenancy import ALL, scope_ctx

from . import licenses, aienrich, collectors, osint, sources, store, verify
from . import telemetry as tel
from .labels import compute_labels

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("ingestion")
S: dict = {}


def _dt(s):
    return datetime.fromisoformat(s).replace(tzinfo=timezone.utc) if s else None


def _nvd_ts(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%S.000")


async def upsert_many(parsed_list: list[dict], http: httpx.AsyncClient) -> int:
    """Arricchisce in batch (KEV/EPSS/PoC), calcola labels, salva e pubblica cve.updated. Ritorna le CVE cambiate."""
    if not parsed_list:
        return 0
    pool, r = S["pool"], S["redis"]
    ids = [p["cve_id"] for p in parsed_list]
    olds = {x["cve_id"]: x for x in await pool.fetch("SELECT * FROM cves WHERE cve_id = ANY($1)", ids)}
    kevs = {x["cve_id"]: x for x in await pool.fetch("SELECT * FROM kev WHERE cve_id = ANY($1)", ids)}
    # CVE già presenti e con lo stesso last_modified: nulla da fare
    todo = [p for p in parsed_list if not (p["cve_id"] in olds and olds[p["cve_id"]]["last_modified"] == _dt(p["last_modified"]))]
    if not todo:
        return 0
    need_epss = [p["cve_id"] for p in todo if p["cve_id"] not in olds or olds[p["cve_id"]]["epss"] is None]
    epss = await sources.fetch_epss(http, need_epss) if need_epss else {}
    sem = asyncio.Semaphore(8)

    async def poc(cid):
        async with sem:
            return cid, await sources.fetch_poc(http, cid)
    need_poc = [p["cve_id"] for p in todo if not (p["cve_id"] in olds and olds[p["cve_id"]]["poc_checked"])]
    pocs = dict(await asyncio.gather(*[poc(c) for c in need_poc]))

    n_changed = 0
    for parsed in todo:
        cid, old, kev = parsed["cve_id"], olds.get(parsed["cve_id"]), kevs.get(parsed["cve_id"])
        d = {k: v for k, v in parsed.items() if k != "kev_added_nvd"}
        d["in_kev"], d["kev_date_added"], d["kev_ransomware"] = bool(kev), kev["date_added"] if kev else None, kev["ransomware_use"] if kev else None
        d["epss"], d["epss_percentile"] = epss.get(cid, (old["epss"], old["epss_percentile"]) if old else (None, None))
        if old and old["poc_checked"]:
            d["poc_urls"], d["has_poc"] = old["poc_urls"], old["has_poc"]
        else:
            d["poc_urls"] = pocs.get(cid, []); d["has_poc"] = bool(d["poc_urls"])
        d["poc_checked"] = True
        d["published"], d["last_modified"] = _dt(d["published"]), _dt(d["last_modified"])
        d["labels"] = compute_labels(d)
        await pool.execute(store.UPSERT, *[d.get(c) for c in store.COLS])
        changes = []
        if not old:
            changes.append("new")
        else:
            if old["in_kev"] != d["in_kev"]: changes.append("kev")
            if old["has_poc"] != d["has_poc"]: changes.append("poc")
            if set(old["labels"]) != set(d["labels"]): changes.append("labels")
            if old["cvss_score"] != d["cvss_score"]: changes.append("cvss")
            if old["cpe_matches"] != d["cpe_matches"]: changes.append("affected")
        if changes:
            n_changed += 1
            await bus.publish(r, "cve.updated", {"cve_id": cid, "changes": changes})
    return n_changed


async def upsert_cve(parsed: dict, http: httpx.AsyncClient) -> bool:
    return bool(await upsert_many([parsed], http))


async def upsert_items(items: list[dict], http: httpx.AsyncClient, chunk: int = 50) -> int:
    parsed = [sources.parse_nvd(i) for i in items]
    return sum([await upsert_many(parsed[i:i + chunk], http) for i in range(0, len(parsed), chunk)])


# --------------------------------------------------------------------- loops
async def nvd_loop():
    pool = S["pool"]
    async with httpx.AsyncClient(timeout=60) as http:
        async def body(run):
            now = datetime.now(timezone.utc)
            last = await store.get_state(pool, "nvd_last_sync")
            start = _dt(last) if last else now - timedelta(days=min(int(env("NVD_INITIAL_LOOKBACK_DAYS", "7")), 119))
            start = max(start, now - timedelta(days=119))
            items = await sources.fetch_nvd(http, lastModStartDate=_nvd_ts(start), lastModEndDate=_nvd_ts(now))
            await upsert_items(items, http)
            await store.set_state(pool, "nvd_last_sync", now.isoformat())
            S["last_nvd"] = now.isoformat()
            run.items = len(items)
            if items:
                log.info("NVD: %d CVE elaborate", len(items))
        await tel.loop("nvd", body)


async def kev_loop():
    pool = S["pool"]
    async with httpx.AsyncClient(timeout=60) as http:
        async def body(run):
            etag = await store.get_state(pool, "kev_etag")
            data, new_etag = await sources.fetch_kev(http, etag)
            promoted = []
            if data:
                for v in data["vulnerabilities"]:
                    await pool.execute(
                        "INSERT INTO kev VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (cve_id) DO UPDATE SET "
                        "ransomware_use=EXCLUDED.ransomware_use, required_action=EXCLUDED.required_action, "
                        "due_date=EXCLUDED.due_date, notes=EXCLUDED.notes",
                        v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
                        date.fromisoformat(v["dateAdded"]), v.get("requiredAction"),
                        date.fromisoformat(v["dueDate"]) if v.get("dueDate") else None,
                        v.get("knownRansomwareCampaignUse"), v.get("notes"))
                # CVE gia' note e ora in KEV: ricalcola flag/labels e notifica il motore di matching
                promoted = await pool.fetch("SELECT c.* FROM cves c JOIN kev k USING(cve_id) WHERE NOT c.in_kev")
                for row in promoted:
                    k = await pool.fetchrow("SELECT * FROM kev WHERE cve_id=$1", row["cve_id"])
                    d = dict(row); d["in_kev"] = True
                    await pool.execute("UPDATE cves SET in_kev=true, kev_date_added=$2, kev_ransomware=$3, labels=$4, updated_at=now() WHERE cve_id=$1",
                                       row["cve_id"], k["date_added"], k["ransomware_use"], compute_labels(d))
                    await bus.publish(S["redis"], "cve.updated", {"cve_id": row["cve_id"], "changes": ["kev"]})
                if etag != new_etag:
                    await store.set_state(pool, "kev_etag", new_etag or "")
                run.items = len(data["vulnerabilities"])
                log.info("KEV: %d voci, %d CVE promosse", len(data["vulnerabilities"]), len(promoted))
            S["last_kev"] = datetime.now(timezone.utc).isoformat()
        await tel.loop("kev", body)


async def backfill_loop():
    """Scarica da NVD le CVE in KEV non ancora presenti (storico), rispettando il rate limit."""
    if not env_bool("NVD_BACKFILL_KEV", True):
        return
    pool = S["pool"]
    async with httpx.AsyncClient(timeout=60) as http:
        pending = {"n": 1}

        async def body(run):
            ids = [r["cve_id"] for r in await pool.fetch(
                "SELECT cve_id FROM kev WHERE cve_id NOT IN (SELECT cve_id FROM cves) ORDER BY date_added DESC LIMIT 50")]
            items = []
            for cid in ids:
                items += await sources.fetch_nvd(http, cveId=cid)
            await upsert_items(items, http)
            run.items = len(ids)
            pending["n"] = len(ids)
        await tel.loop("kev_backfill", body, every=lambda: 2 if pending["n"] else 3600, first_delay=30)


async def epss_loop():
    pool = S["pool"]
    ctx = S["ctx"]
    async with httpx.AsyncClient(timeout=60) as http:
        async def body(run):
            ids = [r["cve_id"] for r in await pool.fetch("SELECT cve_id FROM cves WHERE cve_id LIKE 'CVE-%'")]
            scores = await sources.fetch_epss(http, ids)
            olds = {r["cve_id"]: (r["epss"] or 0) for r in await pool.fetch("SELECT cve_id, epss FROM cves WHERE cve_id = ANY($1)", list(scores))}
            keys = list(scores)
            for i in range(0, len(keys), 5000):
                ch = keys[i:i + 5000]
                await pool.execute("UPDATE cves c SET epss=t.e, epss_percentile=t.p FROM unnest($1::text[], $2::float8[], $3::float8[]) AS t(id, e, p) WHERE c.cve_id = t.id",
                                   ch, [scores[c][0] for c in ch], [scores[c][1] for c in ch])
            for cid, (e, _p) in scores.items():
                if any(olds.get(cid, 0) < t <= e for t in (0.1, 0.5, 0.9)):       # salto di soglia significativo
                    await bus.publish(S["redis"], "cve.updated", {"cve_id": cid, "changes": ["epss"]})
            today = date.today()
            await collectors.record_epss_history(pool, scores, today)
            # prima esecuzione: baseline di 7 giorni fa per le CVE con EPSS non trascurabile, cosi' S1 funziona subito
            if await pool.fetchval("SELECT count(DISTINCT day) FROM epss_history") < 2:
                cand = [r["cve_id"] for r in await pool.fetch("SELECT cve_id FROM cves WHERE cve_id LIKE 'CVE-%' AND epss >= 0.05 AND NOT in_kev ORDER BY epss DESC LIMIT 3000")]
                base = await sources.fetch_epss(http, cand, (today - timedelta(days=7)).isoformat())
                if base:
                    await collectors.record_epss_history(pool, base, today - timedelta(days=7))
            n = await collectors.scan_s1(ctx, today)
            S["last_epss"] = datetime.now(timezone.utc).isoformat()
            run.items = len(scores)
            log.info("EPSS aggiornato per %d CVE, %d segnali S1", len(scores), n)
        await tel.loop("epss", body, first_delay=120)


def query_cpe(sw: dict) -> str | None:
    """CPE da interrogare su NVD: quello fornito, oppure quello generato con vendor/product riallineati (alias)."""
    cpe = sw.get("cpe_23") or ""
    p = re.split(r"(?<!\\):", cpe)
    if len(p) != 13 or p[5] in ("*", "-", ""):
        return None            # versione ignota: nessuna query (e nessun alert in matching)
    return cpe if sw.get("cpe_source") == "provided" else alias_cpe(cpe)


async def inventory_loop():
    """Backfill guidato dall'inventario: per ogni CPE installato scarica da NVD tutte le CVE che lo riguardano
    (NVD valuta i range di versione lato server). Rilancia al cambio inventario o dopo INVENTORY_RESYNC_HOURS."""
    pool = S["pool"]
    ttl = int(env("INVENTORY_RESYNC_HOURS", "24")) * 3600
    base = env("SOFTWARE_SERVICE_URL", required=True) + "/internal/software"
    async with httpx.AsyncClient(timeout=120) as http:
        async def body(run):
            cpes = sorted({c for s_ in await internal_get(base) if (c := query_cpe(s_))})
            S["inv"] = {"total": len(cpes), "done": 0, "current": None, "cves": 0}
            for cpe in cpes:
                key = f"inv_sync:{cpe}"
                last = await store.get_state(pool, key)
                if last and time.time() - float(last) < ttl:
                    S["inv"]["done"] += 1
                    continue
                S["inv"]["current"] = cpe
                try:
                    items = await sources.fetch_nvd(http, cpeName=cpe, isVulnerable="")
                    await upsert_items(items, http)
                    await store.set_state(pool, key, str(time.time()))
                    S["inv"]["cves"] += len(items)
                    run.items += len(items)
                    log.info("Inventario %s: %d CVE", cpe, len(items))
                except Exception as e:      # un CPE problematico non deve bloccare gli altri
                    log.warning("Inventario %s: %s", cpe, e)
                S["inv"]["done"] += 1
            S["inv"]["current"] = None
        await tel.loop("inventory", body, first_delay=15)


async def inventory_listener():
    """Cambio inventario: sincronizza subito i CPE (NVD) e i pacchetti (OSV)."""
    while True:
        try:
            async for _ in bus.listen(S["redis"], "inventory.changed"):
                tel.wake("inventory"); tel.wake("osv_inventory")
        except Exception:
            await asyncio.sleep(5)


async def advisory_loop():
    """Arricchisce da CVE.org (soluzioni, workaround, SSVC). Priorita': CVE con alert sull'inventario, poi KEV, poi le piu' recenti."""
    scope_ctx.set(ALL)          # processo di sistema: priorita' in base agli alert di tutti i clienti
    pool = S["pool"]
    sem = asyncio.Semaphore(4)
    left = {"n": 1}
    async with httpx.AsyncClient(timeout=30) as http:
        async def one(cid):
            async with sem:
                adv = await sources.fetch_advisory(http, cid)
            await pool.execute("UPDATE cves SET advisory=$2, advisory_checked=true WHERE cve_id=$1", cid, adv or None)

        async def body(run):
            for _ in range(10):                  # fino a 400 CVE per esecuzione
                try:
                    rows = await pool.fetch("SELECT c.cve_id FROM cves c WHERE c.cve_id LIKE 'CVE-%' AND NOT c.advisory_checked ORDER BY "
                                            "EXISTS (SELECT 1 FROM alerts a WHERE a.cve_id = c.cve_id) DESC, c.in_kev DESC, c.last_modified DESC LIMIT 40")
                except Exception:       # tabella alerts non ancora creata dal matching-engine
                    rows = await pool.fetch("SELECT cve_id FROM cves WHERE cve_id LIKE 'CVE-%' AND NOT advisory_checked ORDER BY in_kev DESC, last_modified DESC LIMIT 40")
                if not rows:
                    break
                await asyncio.gather(*[one(r["cve_id"]) for r in rows])
                run.items += len(rows)
                await asyncio.sleep(1)
            S["advisory_pending"] = left["n"] = await pool.fetchval("SELECT count(*) FROM cves WHERE cve_id LIKE 'CVE-%' AND NOT advisory_checked")
        await tel.loop("cve_org", body, every=lambda: 30 if left["n"] else 1800, first_delay=25)


@asynccontextmanager
async def lifespan(app):
    S["pool"] = await make_pool("CVE_DB", store.SCHEMA + store.SCHEMA_V2 + store.SCHEMA_V3 + secrets.SCHEMA)
    S["redis"] = bus.client()
    http = httpx.AsyncClient(timeout=60)
    S["ctx"] = ctx = types.SimpleNamespace(pool=S["pool"], redis=S["redis"], http=http)
    await tel.init(S["pool"])
    await load_nvd_key()                      # chiave NVD: DB cifrato (UI) > .env
    scope_ctx.set(ALL)
    new = [tel.loop("euvd", lambda run: collectors.euvd(ctx, run), first_delay=20),
           tel.loop("osv_enrich", lambda run: collectors.osv_enrich(ctx, run), first_delay=45),
           tel.loop("osv_inventory", lambda run: collectors.osv_inventory(ctx, run), first_delay=30)]
    new += [tel.loop(fid, (lambda f: (lambda run: collectors.feed(f, ctx, run)))(fid), first_delay=10 + 5 * i) for i, fid in enumerate(f for f in tel.SOURCES if f.startswith("feed_"))]
    new += [tel.loop("ransomlook", lambda run: osint.ransomlook(ctx, run), first_delay=30),
            tel.loop("attack", lambda run: osint.attack(ctx, run), first_delay=40),
            tel.loop("ai_auto", lambda run: aienrich.ai_auto(ctx, run), first_delay=120)]
    new += [tel.loop(fid, (lambda f: (lambda run: osint.articles(f, ctx, run)))(fid), first_delay=150 + 7 * i) for i, fid in enumerate(f for f in tel.SOURCES if f.startswith("osint_"))]
    tasks = [asyncio.create_task(f()) for f in (nvd_loop, kev_loop, backfill_loop, epss_loop, advisory_loop, inventory_loop, inventory_listener)] + [asyncio.create_task(c) for c in new]
    yield
    for t in tasks:
        t.cancel()
    await http.aclose()
    await S["pool"].close()


app = FastAPI(title="ingestion-service", lifespan=lifespan)


@app.get("/healthz")
async def healthz():
    return {"ok": True}


LIST_COLS = ("cve_id, published, last_modified, severity, cvss_score, cvss4_score, cvss3_score, epss, epss_percentile, "
             "in_kev, has_poc, labels, left(description, 300) AS summary, "
             "source, euvd_id IS NOT NULL AS has_euvd, EXISTS (SELECT 1 FROM signals s WHERE s.cve_id = cves.cve_id AND s.kind='S1' AND s.outcome IS NULL) AS s1, "
             "(SELECT array_agg(v) FROM (SELECT DISTINCT split_part(p, ':', 1) v FROM unnest(products) p LIMIT 3) t) AS vendors, "
             "(SELECT count(DISTINCT split_part(p, ':', 1)) FROM unnest(products) p) AS vendor_count")


CVE_SORTS = {"cve_id": "cve_id", "cvss_score": "cvss_score", "epss": "epss", "last_modified": "last_modified", "published": "published"}


def cve_filters(q, vendor, label, kev, min_cvss, min_epss, cwe, s1=None, since_hours=None) -> tuple[str, list]:
    where, args = ["true"], []
    def add(cond, v): args.append(v); where.append(cond.replace("?", f"${len(args)}"))
    if q: add("(cve_id ILIKE ? OR description ILIKE ?)", f"%{q}%")
    if vendor: add("EXISTS (SELECT 1 FROM unnest(products) p WHERE p LIKE ?)", vendor.lower().replace("%", "") + ":%")
    if label: add("? = ANY(labels)", label.upper())
    if kev is not None: add("in_kev = ?", kev)
    if min_cvss is not None: add("cvss_score >= ?", min_cvss)
    if min_epss is not None: add("epss >= ?", min_epss / 100.0)          # la UI invia percentuali
    if cwe: add("? = ANY(cwes)", cwe.upper() if cwe.upper().startswith("CWE-") else f"CWE-{cwe}")
    if since_hours: add("published > now() - make_interval(hours => ?)", since_hours)      # stessa condizione di stats.last_24h (published)
    if s1: where.append("EXISTS (SELECT 1 FROM signals s WHERE s.cve_id = cves.cve_id AND s.kind='S1' AND s.outcome IS NULL)")
    return " AND ".join(where), args


def cve_order(sort, dir) -> str:
    col = CVE_SORTS.get(sort or "", "last_modified")
    return f"{col} {'ASC' if (dir or '').lower() == 'asc' else 'DESC'} NULLS LAST, cve_id"


@app.get("/cves")
async def list_cves(q: str | None = None, vendor: str | None = None, label: str | None = None, kev: bool | None = None,
                    min_cvss: float | None = None, min_epss: float | None = None, cwe: str | None = None, s1: bool | None = None, since_hours: int | None = Query(None, ge=1, le=8760),
                    sort: str | None = None, dir: str | None = None,
                    limit: int = Query(50, le=200), offset: int = 0, _=Depends(require("viewer"))):
    w, args = cve_filters(q, vendor, label, kev, min_cvss, min_epss, cwe, s1, since_hours)
    rows = await S["pool"].fetch(f"SELECT {LIST_COLS} FROM cves WHERE {w} ORDER BY {cve_order(sort, dir)} LIMIT {limit} OFFSET {offset}", *args)
    total = await S["pool"].fetchval(f"SELECT count(*) FROM cves WHERE {w}", *args)
    return {"items": [dict(r) for r in rows], "total": total}


@app.get("/cves/export")
async def export_cves(format: str = "csv", q: str | None = None, vendor: str | None = None, label: str | None = None, kev: bool | None = None,
                      min_cvss: float | None = None, min_epss: float | None = None, cwe: str | None = None, s1: bool | None = None,
                      since_hours: int | None = Query(None, ge=1, le=8760), sort: str | None = None, dir: str | None = None, _=Depends(require("viewer"))):
    """Export con gli stessi filtri e ordinamento della lista (max 20.000 righe)."""
    w, args = cve_filters(q, vendor, label, kev, min_cvss, min_epss, cwe, s1, since_hours)
    rows = [dict(r) for r in await S["pool"].fetch(
        "SELECT cve_id, published, last_modified, cvss4_score, cvss3_score, cvss_score, epss, epss_percentile, in_kev, labels, cwes, products, description "
        f"FROM cves WHERE {w} ORDER BY {cve_order(sort, dir)} LIMIT 20000", *args)]
    stamp = datetime.now().strftime("%Y%m%d")
    if format == "json":
        return Response(json.dumps(rows, default=str, ensure_ascii=False), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="cve_{stamp}.json"'})
    out = io.StringIO(); out.write("\ufeff")
    wr = csv.writer(out)
    wr.writerow(["CVE", "Pubblicata", "Ultima modifica", "CVSS v4", "CVSS v3", "EPSS", "Percentile EPSS", "CISA KEV", "Tag", "Debolezze (CWE)", "Vendor", "Descrizione"])
    for r in rows:
        vendors = sorted({p.split(":")[0] for p in r["products"] or []})
        wr.writerow([r["cve_id"], r["published"].isoformat() if r["published"] else "", r["last_modified"].isoformat() if r["last_modified"] else "",
                     r["cvss4_score"], r["cvss3_score"], r["epss"], r["epss_percentile"], "Sì" if r["in_kev"] else "No", " ".join(r["labels"]),
                     " ".join(r["cwes"] or []), " ".join(vendors[:10]), (r["description"] or "").replace("\n", " ")])
    return Response(out.getvalue(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="cve_{stamp}.csv"'})


def remediation(d: dict) -> dict:
    """Remediation sempre disponibile in piattaforma: versioni corrette per prodotto (dai range CPE NVD) + testi del vendor."""
    fixes: dict[str, set] = {}
    for m in d.get("cpe_matches") or []:
        if m.get("vulnerable") and m.get("versionEndExcluding"):
            p = re.split(r"(?<!\\):", m["criteria"])
            fixes.setdefault(f"{p[3]} {p[4]}", set()).add(m["versionEndExcluding"])
    key = lambda v: tuple(int(x) for x in re.findall(r"\d+", v)) or (0,)
    adv = d.get("advisory") or {}
    unaffected = []
    for a in adv.get("affected", []):
        for v in a.get("versions", []):
            if v.get("status") == "unaffected" and v.get("version") not in (None, "0"):
                unaffected.append({"product": f"{a.get('vendor')} {a.get('product')}", "version": v.get("version"), "less_than": v.get("lessThan")})
    patch_refs = list(dict.fromkeys(r["url"] for r in d.get("refs") or [] if "Patch" in (r.get("tags") or [])))[:8]
    advisory_refs = [u for u in dict.fromkeys(r["url"] for r in d.get("refs") or [] if "Vendor Advisory" in (r.get("tags") or [])) if u not in patch_refs][:8]
    return {"fixed_versions": [{"product": k, "fixed_in": sorted(v, key=key)} for k, v in sorted(fixes.items())][:30],
            "unaffected_versions": unaffected[:20], "solutions": adv.get("solutions", []), "workarounds": adv.get("workarounds", []),
            "patch_links": patch_refs, "advisory_links": advisory_refs}


@app.get("/cves/facets/vendors")
async def vendor_facets(q: str | None = None, _=Depends(require("viewer"))):
    rows = await S["pool"].fetch(
        "SELECT v AS vendor, count(*) AS cves FROM (SELECT DISTINCT cve_id, split_part(p, ':', 1) v FROM cves, unnest(products) p) t "
        "WHERE ($1::text IS NULL OR v ILIKE $1) GROUP BY v ORDER BY cves DESC, v LIMIT 400", f"%{q}%" if q else None)
    return [dict(r) for r in rows]


@app.get("/cves/{cve_id}")
async def get_cve(cve_id: str, _=Depends(require("viewer"))):
    cid = cve_id.upper() if cve_id.upper().startswith("CVE-") else cve_id         # gli ID GHSA sono case-sensitive
    row = await S["pool"].fetchrow("SELECT * FROM cves WHERE cve_id=$1", cid)
    if not row:
        raise HTTPException(404, "CVE non trovata")
    if not row["advisory_checked"]:       # arricchimento on-demand: la UI non deve attendere il loop
        async with httpx.AsyncClient(timeout=20) as http:
            adv = await sources.fetch_advisory(http, row["cve_id"])
        await S["pool"].execute("UPDATE cves SET advisory=$2, advisory_checked=true WHERE cve_id=$1", row["cve_id"], adv or None)
        row = await S["pool"].fetchrow("SELECT * FROM cves WHERE cve_id=$1", cid)
    d = dict(row)
    d["guidance"] = guidance.mitigations(d["cwes"], d["labels"], d["in_kev"])
    if cid.startswith("CVE-") and not row["osv_checked"]:      # OSV/GHSA on-demand se non ancora arricchita
        try:
            r = await S["ctx"].http.get(f"https://api.osv.dev/v1/vulns/{cid}", headers=collectors.UA)
            d["osv"] = collectors.osv_summary(r.json()) if r.status_code == 200 else None
        except Exception:
            d["osv"] = None
        await S["pool"].execute("UPDATE cves SET osv=$2, osv_checked=true WHERE cve_id=$1", cid, d["osv"])
    # fonti europee e istituzionali (EUVD on-demand se non ancora presente), advisory che citano la CVE, segnale early warning
    eu = await S["pool"].fetchrow("SELECT * FROM euvd_records WHERE $1 = ANY(cve_ids) LIMIT 1", cid)
    if not eu and cid.startswith("CVE-") and not await store.get_state(S["pool"], f"euvd_neg:{cid}"):
        try:
            rec = await collectors.euvd_for_cve(S["ctx"], cid)
            eu = await S["pool"].fetchrow("SELECT * FROM euvd_records WHERE euvd_id=$1", rec["euvd_id"]) if rec else None
        except Exception:
            eu = None
        if not eu:
            await store.set_state(S["pool"], f"euvd_neg:{cid}", "1")
    d["euvd"] = dict(eu) if eu else None
    d["advisories_ext"] = [dict(r) for r in await S["pool"].fetch("SELECT source, title, url, published FROM advisories WHERE $1 = ANY(cves) ORDER BY published DESC NULLS LAST LIMIT 12", cid)]
    sig = await S["pool"].fetchrow("SELECT kind, detected_at, detail, outcome, resolved_at FROM signals WHERE cve_id=$1 AND kind='S1'", cid)
    d["signal"] = dict(sig) if sig else None
    d["remediation"] = remediation(d)
    # verifica e mitigazioni specifiche per gli asset realmente impattati (RLS: solo quelli dei clienti dell'utente)
    targets = []
    for r in await S["pool"].fetch("SELECT context->'asset' AS asset, context->'software' AS software, fixed_version FROM alerts "
                                   "WHERE cve_id=$1 AND status IN ('open','acknowledged') ORDER BY score DESC LIMIT 6", cid):
        targets.append((r["asset"], r["software"], r["fixed_version"]))
    d["technical"] = guidance.technical_multi(d, targets)
    d["technical_scope"] = "asset" if targets else "generica"
    seen, affected = set(), []
    for m in d.pop("cpe_matches"):
        if m.get("vulnerable"):
            item = {k: v for k, v in m.items() if k != "vulnerable"}
            key = json.dumps(item, sort_keys=True)
            if key not in seen:             # righe CPE identiche (stessi range) mostrate una sola volta
                seen.add(key); affected.append(item)
    d["affected"] = affected[:150]
    d["kev"] = dict(k) if (k := await S["pool"].fetchrow("SELECT * FROM kev WHERE cve_id=$1", cid)) else None
    return d


@app.get("/stats")
async def stats(_=Depends(require("viewer"))):
    p = S["pool"]
    row = await p.fetchrow(
        "SELECT count(*) total, count(*) FILTER (WHERE in_kev) kev, "
        "count(*) FILTER (WHERE published > now()-interval '24 hours') last_24h, "
        "count(*) FILTER (WHERE 'RCE'=ANY(labels)) rce, count(*) FILTER (WHERE 'ZERO-DAY'=ANY(labels)) zero_day, "
        "count(*) FILTER (WHERE 'POC'=ANY(labels)) poc FROM cves")
    latest = await p.fetch(f"SELECT {LIST_COLS} FROM cves ORDER BY last_modified DESC NULLS LAST LIMIT 12")
    return {**dict(row), "latest": [dict(r) for r in latest],
            "sync": {k: S.get(k) for k in ("last_nvd", "last_kev", "last_epss")},
            "inventory_sync": S.get("inv"),
            "advisory_pending": S.get("advisory_pending"), "signals_open": await p.fetchval("SELECT count(*) FROM signals WHERE outcome IS NULL"),
            "kev_backfill_missing": await p.fetchval("SELECT count(*) FROM kev WHERE cve_id NOT IN (SELECT cve_id FROM cves)")}


# ------------------------------------------------------------------ collector, qualita' dei dati, segnali, advisory
@app.get("/sources")
async def sources_attribution(_=Depends(require("viewer"))):
    """Fonti, licenze e attribuzioni: visibile a tutti gli utenti (anche clienti)."""
    return [{"id": cid, "label": m["label"], "url": m["url"], "enabled": await tel.enabled(cid), **(licenses.info(cid) or {})}
            for cid, m in tel.SOURCES.items() if cid in licenses.REGISTRY]


@app.get("/collectors")
async def collectors_status(_=Depends(require("analyst"))):
    return await tel.status_list()


@app.get("/collectors/quality")
async def collectors_quality(_=Depends(require("analyst"))):
    gates = await tel.quality_gates()
    return {"overall": "fail" if any(g["status"] == "fail" for g in gates) else "warn" if any(g["status"] == "warn" for g in gates) else "ok", "gates": gates}


@app.post("/collectors/{cid}/run", status_code=202)
async def collector_run(cid: str, user=Depends(require("admin"))):
    if cid not in tel.SOURCES:
        raise HTTPException(404, "Collector sconosciuto")
    if cid in tel.T["running"] or cid in tel.T["manual"]:
        raise HTTPException(409, "Esecuzione già in corso o già richiesta")
    if not await tel.enabled(cid):
        raise HTTPException(409, "Collector disabilitato: abilitalo prima")
    tel.wake(cid, manual=True)
    log.info("sync manuale di %s richiesta da %s", cid, user.username)
    return {"accepted": True}


class CollectorPatch(BaseModel):
    enabled: bool | None = None
    interval_seconds: int | None = None


@app.patch("/collectors/{cid}")
async def collector_patch(cid: str, body: CollectorPatch, _=Depends(require("admin"))):
    if cid not in tel.SOURCES:
        raise HTTPException(404, "Collector sconosciuto")
    if body.enabled is None and body.interval_seconds is None:
        raise HTTPException(422, "Nulla da aggiornare")
    if body.interval_seconds is not None and not tel.MIN_INTERVAL <= body.interval_seconds <= tel.MAX_INTERVAL:
        raise HTTPException(422, f"Intervallo non valido: da {tel.MIN_INTERVAL} secondi a 7 giorni")
    if body.enabled is not None:
        await S["pool"].execute("UPDATE collector_sources SET enabled=$2, updated_at=now() WHERE id=$1", cid, body.enabled)
    if body.interval_seconds is not None:
        await S["pool"].execute("UPDATE collector_sources SET interval_seconds=$2, updated_at=now() WHERE id=$1", cid, body.interval_seconds)
        tel.recalc(cid)
    return {"id": cid, "enabled": await tel.enabled(cid), "interval_seconds": await tel.interval(cid)}


@app.get("/collectors/{cid}/runs")
async def collector_runs(cid: str, limit: int = Query(30, le=200), _=Depends(require("analyst"))):
    rows = await S["pool"].fetch("SELECT id, trigger, status, started_at, finished_at, items, error_message FROM collector_runs WHERE source_id=$1 ORDER BY id DESC LIMIT $2", cid, limit)
    return [dict(r) for r in rows]


@app.get("/signals")
async def list_signals(limit: int = Query(20, le=100), include_confirmed: bool = False, _=Depends(require("viewer"))):
    """Early warning S1: CVE con EPSS in salita brusca non ancora in CISA KEV (e, a parte, quelle poi confermate da KEV)."""
    rows = await S["pool"].fetch(
        "SELECT s.cve_id, s.detected_at, s.detail, s.outcome, s.resolved_at, c.cvss_score, c.labels, left(c.description, 200) AS summary "
        "FROM signals s JOIN cves c USING (cve_id) WHERE s.kind='S1' AND ($2 OR s.outcome IS NULL) ORDER BY (s.detail->>'delta')::float DESC LIMIT $1", limit, include_confirmed)
    return [dict(r) for r in rows]


@app.get("/advisories")
async def list_advisories(cve: str | None = None, source: str | None = None, limit: int = Query(30, le=200), _=Depends(require("viewer"))):
    rows = await S["pool"].fetch(
        "SELECT source, title, url, published, summary, cves FROM advisories WHERE ($1::text IS NULL OR $1 = ANY(cves)) AND ($2::text IS NULL OR source=$2) "
        "ORDER BY published DESC NULLS LAST LIMIT $3", cve.upper() if cve else None, source, limit)
    return [dict(r) for r in rows]


# ------------------------------------------------------------------ contesto di minaccia, AI, STIX, mappa concettuale
@app.get("/cves/{cve_id}/context")
async def cve_context(cve_id: str, _=Depends(require("viewer"))):
    return await osint.context_for(S["pool"], cve_id if not cve_id.upper().startswith("CVE-") else cve_id.upper())


def _cid(cve_id: str) -> str:
    return cve_id.upper() if cve_id.upper().startswith("CVE-") else cve_id


@app.get("/ai/status")
async def ai_status(_=Depends(require("analyst"))):
    used = await aienrich.used_today(S["pool"])
    return {**llm.info(), "base_url": None, "auto_enabled": env_bool("AI_AUTO_ENABLED", False), "max_per_day": int(env("AI_MAX_PER_DAY", "100")), "used_today": used,
            "data_policy": "Al provider si inviano solo dati pubblici sulle CVE: mai inventario, asset o dati dei clienti."}


@app.get("/cves/{cve_id}/ai")
async def get_ai(cve_id: str, _=Depends(require("viewer"))):
    r = await S["pool"].fetchrow("SELECT result, provider, model, generated_at, generated_by, auto FROM cve_ai WHERE cve_id=$1", _cid(cve_id))
    return {"configured": llm.configured(), "available": bool(r), **(dict(r) if r else {})}


@app.post("/cves/{cve_id}/ai")
async def run_ai(cve_id: str, force: bool = False, user=Depends(require("analyst"))):
    cid = _cid(cve_id)
    if not llm.configured():
        raise HTTPException(409, "Provider LLM non configurato: imposta LLM_PROVIDER e LLM_API_KEY in .env")
    if not await S["pool"].fetchval("SELECT 1 FROM cves WHERE cve_id=$1", cid):
        raise HTTPException(404, "CVE non trovata")
    old = await S["pool"].fetchrow("SELECT result, provider, model, generated_at, auto FROM cve_ai WHERE cve_id=$1", cid)
    if old and not force:
        return {"configured": True, "available": True, **dict(old), "cached": True}
    if not aienrich.check_rate(user.username):
        raise HTTPException(429, "Limite orario di arricchimenti AI raggiunto per l'utente")
    if await aienrich.used_today(S["pool"]) >= int(env("AI_MAX_PER_DAY", "100")):
        raise HTTPException(429, "Tetto giornaliero di arricchimenti AI raggiunto")
    try:
        res = await aienrich.enrich(S["pool"], cid, user.username)
    except llm.LLMError as e:
        raise HTTPException(502, f"Arricchimento AI non riuscito: {e}")
    log.info("AI enrichment di %s richiesto da %s", cid, user.username)
    return {"configured": True, "available": True, "result": res, "provider": llm.provider(), "model": llm.model(), "cached": False}


@app.get("/cves/{cve_id}/mindmap")
async def get_mindmap(cve_id: str, _=Depends(require("viewer"))):
    cid = _cid(cve_id)
    d, ctx = await aienrich.gather(S["pool"], cid)
    if not d:
        raise HTTPException(404, "CVE non trovata")
    ai = await S["pool"].fetchval("SELECT result FROM cve_ai WHERE cve_id=$1", cid)
    return (ai or {}).get("mindmap") or mindmap.build(d, ctx)


@app.get("/cves/{cve_id}/stix")
async def get_stix(cve_id: str, _=Depends(require("viewer"))):
    """Bundle STIX 2.1 validato con la libreria stix2. Disponibile anche senza AI; la sintesi AI, se presente, e' una 'note' etichettata."""
    cid = _cid(cve_id)
    d, ctx = await aienrich.gather(S["pool"], cid)
    if not d:
        raise HTTPException(404, "CVE non trovata")
    ai = await S["pool"].fetchval("SELECT result FROM cve_ai WHERE cve_id=$1", cid)
    bundle = stix.build_bundle(d, ctx, ai)
    errs = stix.validate(bundle)
    if errs:
        log.error("bundle STIX non valido per %s: %s", cid, errs)
        raise HTTPException(500, "Bundle STIX non valido: " + "; ".join(errs[:2]))
    return Response(json.dumps(bundle, ensure_ascii=False, default=str), media_type="application/stix+json;version=2.1",
                    headers={"Content-Disposition": f'attachment; filename="{cid}.stix.json"'})


# ------------------------------------------------------------------ chiave NVD da UI (cifrata in DB, priorita' sul .env)
class NvdIn(BaseModel):
    api_key: str | None = None        # None = mantieni; "" = rimuovi (si torna al valore del .env, se presente)


class NvdVerifyIn(BaseModel):
    api_key: str | None = None        # anteprima: prova questa chiave senza salvarla


async def load_nvd_key():
    d = await secrets.load(S["pool"], "nvd_api") or {}
    key = secrets.decrypt(d["key_enc"]) if d.get("key_enc") else ""
    if key:
        sources.set_nvd_key(key, "db")
    else:
        env_key = env("NVD_API_KEY") or ""
        sources.set_nvd_key(env_key, "env")


async def nvd_state() -> dict:
    d = await secrets.load(S["pool"], "nvd_api") or {}
    k = sources.nvd_key()
    return {"configured": bool(k), "source": sources.nvd_source(), "key_hint": secrets.hint(k), "rate_limit_mode": sources.nvd_rate_mode(),
            "last_verified_at": d.get("last_verified_at"), "last_verify_ok": d.get("last_verify_ok"), "last_verify_message": d.get("last_verify_message")}


@app.get("/settings/nvd")
async def get_nvd(_=Depends(require("admin"))):
    return await nvd_state()


@app.put("/settings/nvd")
async def put_nvd(body: NvdIn, user=Depends(require("admin"))):
    if not user.mssp:
        raise HTTPException(403, "La chiave NVD e' globale: solo gli amministratori MSSP possono modificarla")
    if body.api_key is not None and body.api_key and not re.fullmatch(r"[A-Za-z0-9\-]{16,64}", body.api_key.strip()):
        raise HTTPException(422, "Formato chiave NVD non valido (attesi 16-64 caratteri alfanumerici e trattini)")
    cur = await secrets.load(S["pool"], "nvd_api") or {}
    enc = secrets.merge_secret(cur.get("key_enc", ""), body.api_key.strip() if body.api_key else body.api_key)
    await secrets.save(S["pool"], "nvd_api", {**cur, "key_enc": enc, "last_verified_at": None, "last_verify_ok": None, "last_verify_message": None}, user.username)
    await load_nvd_key()                         # effetto immediato sul rate limiter: nessun riavvio
    log.info("chiave NVD aggiornata da %s (sorgente: %s)", user.username, sources.nvd_source())
    return await nvd_state()


@app.post("/settings/nvd/verify")
async def verify_nvd_api(body: NvdVerifyIn | None = None, user=Depends(require("admin"))):
    preview = (body.api_key.strip() if body and body.api_key else None)
    key = preview if preview else (sources.nvd_key() or None)
    nvd, kev, epss = await asyncio.gather(verify.verify_nvd(S["ctx"].http, key), verify.verify_kev(S["ctx"].http), verify.verify_epss(S["ctx"].http))
    now = datetime.now(timezone.utc).isoformat()
    nvd["key_tested"] = "anteprima (non salvata)" if preview else {"db": "chiave salvata da UI", "env": "chiave da .env", "none": "nessuna chiave"}[sources.nvd_source()]
    if not preview:
        cur = await secrets.load(S["pool"], "nvd_api") or {}
        await secrets.save(S["pool"], "nvd_api", {**cur, "last_verified_at": now, "last_verify_ok": nvd["ok"], "last_verify_message": nvd["message"]}, user.username)
    return {"checked_at": now, "nvd": nvd, "kev": kev, "epss": epss, "all_ok": nvd["ok"] and kev["ok"] and epss["ok"]}
