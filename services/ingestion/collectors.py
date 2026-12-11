"""Collector 'commercial-safe': ENISA EUVD, OSV.dev/GHSA, advisory istituzionali RSS, storico EPSS e segnale S1.
Le funzioni di parsing sono pure (testabili); ogni collector riceve ctx (pool, redis, http) e un oggetto Run per contare gli elementi."""
import ast
import asyncio
import email.utils
import html
import logging
import re
from datetime import date, datetime, timedelta, timezone

from defusedxml import ElementTree as ET

from tic import bus
from tic.aliases import ECOSYSTEMS, pkg_key, pkg_name
from tic.http import internal_get
from tic.settings import env

from . import store, telemetry
from .labels import compute_labels

log = logging.getLogger("ingestion.collectors")
UA = {"User-Agent": "threat-intel-correlator/1.0", "Accept": "application/json, application/rss+xml, application/xml;q=0.9, */*;q=0.8", "Accept-Language": "en"}  # il WAF di cisa.gov richiede Accept-Language
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
EUVD = "https://euvdservices.enisa.europa.eu/api"


async def _get_json(ctx, url, **kw):
    for i in range(3):
        r = await ctx.http.get(url, headers=UA, **kw)
        if r.status_code in (429, 500, 502, 503, 504):
            await asyncio.sleep(5 * (i + 1)); continue
        r.raise_for_status()
        return r.json()
    raise RuntimeError(f"Fonte non disponibile: {url}")


# =============================================================== ENISA EUVD
def _euvd_date(s: str | None):
    for fmt in ("%b %d, %Y, %I:%M:%S %p", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            pass
    return None


def _names(raw: str | None, outer: str, inner: str) -> list[str]:
    try:
        return sorted({x[outer][inner] for x in ast.literal_eval(raw or "[]") if x.get(outer, {}).get(inner)})
    except Exception:
        return []


def parse_euvd(it: dict) -> dict:
    aliases = [a.strip() for a in (it.get("aliases") or "").splitlines() if a.strip()]
    return {"euvd_id": it["id"], "cve_ids": [a.upper() for a in aliases if a.upper().startswith("CVE-")], "ghsa_ids": [a for a in aliases if a.upper().startswith("GHSA-")],
            "description": (it.get("description") or "")[:4000], "published": _euvd_date(it.get("datePublished")), "updated": _euvd_date(it.get("dateUpdated")),
            "base_score": float(it["baseScore"]) if it.get("baseScore") not in (None, "") else None, "score_version": it.get("baseScoreVersion"),
            "vector": it.get("baseScoreVector"), "assigner": it.get("assigner"), "epss": float(it["epss"]) if it.get("epss") not in (None, "") else None,
            "vendors": _names(it.get("enisaIdVendor"), "vendor", "name"), "products": _names(it.get("enisaIdProduct"), "product", "name")[:50],
            "refs": [r.strip() for r in (it.get("references") or "").splitlines() if r.strip()][:30]}


EUVD_UPSERT = ("INSERT INTO euvd_records (euvd_id,cve_ids,ghsa_ids,description,published,updated,base_score,score_version,vector,assigner,epss,vendors,products,refs,exploited) "
               "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) ON CONFLICT (euvd_id) DO UPDATE SET cve_ids=EXCLUDED.cve_ids, ghsa_ids=EXCLUDED.ghsa_ids, "
               "description=EXCLUDED.description, updated=EXCLUDED.updated, base_score=EXCLUDED.base_score, vector=EXCLUDED.vector, epss=EXCLUDED.epss, vendors=EXCLUDED.vendors, "
               "products=EXCLUDED.products, refs=EXCLUDED.refs, exploited=euvd_records.exploited OR EXCLUDED.exploited, fetched_at=now()")


async def save_euvd(pool, rec: dict, exploited: bool = False):
    await pool.execute(EUVD_UPSERT, rec["euvd_id"], rec["cve_ids"], rec["ghsa_ids"], rec["description"], rec["published"], rec["updated"], rec["base_score"], rec["score_version"],
                       rec["vector"], rec["assigner"], rec["epss"], rec["vendors"], rec["products"], rec["refs"], exploited)
    if rec["cve_ids"]:
        await pool.execute("UPDATE cves SET euvd_id=$2 WHERE cve_id = ANY($1) AND euvd_id IS DISTINCT FROM $2", rec["cve_ids"], rec["euvd_id"])


async def euvd(ctx, run):
    pool = ctx.pool
    last = await store.get_state(pool, "euvd_last")
    today = date.today()
    start = date.fromisoformat(last) if last else today - timedelta(days=int(env("EUVD_INITIAL_DAYS", "3")))
    page = n = 0
    while page < 90:
        d = await _get_json(ctx, f"{EUVD}/search", params={"fromDate": start.isoformat(), "toDate": today.isoformat(), "size": 100, "page": page})
        items = d.get("items", [])
        for it in items:
            await save_euvd(pool, parse_euvd(it)); n += 1
        if len(items) < 100:
            break
        page += 1
        await asyncio.sleep(0.4)
    for it in await _get_json(ctx, f"{EUVD}/exploitedvulnerabilities"):       # sfruttamento attivo secondo ENISA
        await save_euvd(pool, parse_euvd(it), exploited=True)
    run.items = n
    await store.set_state(pool, "euvd_last", today.isoformat())


async def euvd_for_cve(ctx, cve_id: str) -> dict | None:
    """Ricerca on-demand per CVE (usata dal dettaglio): salva e collega il record."""
    d = await _get_json(ctx, f"{EUVD}/search", params={"text": cve_id, "size": 5, "page": 0})
    for it in d.get("items", []):
        rec = parse_euvd(it)
        if cve_id.upper() in rec["cve_ids"]:
            await save_euvd(ctx.pool, rec)
            return rec
    return None


# =============================================================== OSV.dev / GHSA
SEV_SCORE = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}


def osv_summary(v: dict) -> dict:
    """Estratto compatto di un record OSV per la UI: alias, GHSA, severita', pacchetti con versioni corrette."""
    pk = []
    for a in v.get("affected", []):
        p = a.get("package") or {}
        if not p:
            continue
        fixed = sorted({e["fixed"] for r in a.get("ranges", []) for e in r.get("events", []) if e.get("fixed")})
        pk.append({"ecosystem": p.get("ecosystem"), "name": p.get("name"), "fixed": fixed})
    al = v.get("aliases") or []
    return {"id": v["id"], "aliases": al, "ghsa": sorted({x for x in al + [v["id"]] if x.startswith("GHSA-")}), "summary": v.get("summary"),
            "severity": (v.get("database_specific") or {}).get("severity"), "published": v.get("published"), "modified": v.get("modified"), "packages": pk[:15]}


def osv_to_cve_row(v: dict) -> dict:
    """Vulnerabilita' solo-GHSA (non presente su NVD) trasformata in un record del catalogo, con indice per pacchetto."""
    ds = v.get("database_specific") or {}
    sev = (ds.get("severity") or "").upper()
    keys = sorted({pkg_key(a["package"]["ecosystem"], a["package"]["name"]) for a in v.get("affected", []) if a.get("package")})
    refs = [{"url": r["url"], "source": "osv", "tags": ["Patch"] if r.get("type") == "FIX" else (["Advisory"] if r.get("type") == "ADVISORY" else [])} for r in v.get("references", []) if r.get("url")]
    cwes = [c for c in (ds.get("cwe_ids") or []) if isinstance(c, str)]
    desc = ((v.get("summary") or "") + "\n\n" + (v.get("details") or ""))[:4000].strip()
    row = {"cve_id": v["id"], "published": v.get("published"), "last_modified": v.get("modified"), "vuln_status": "OSV/GHSA", "description": desc,
           "cvss4_score": None, "cvss4_vector": None, "cvss3_score": None, "cvss3_vector": None, "cvss_score": SEV_SCORE.get(sev), "severity": {"MODERATE": "MEDIUM"}.get(sev, sev) or None,
           "cwes": cwes, "refs": refs, "cpe_matches": [], "products": keys, "in_kev": False, "kev_date_added": None, "kev_ransomware": None, "epss": None, "epss_percentile": None,
           "has_poc": False, "poc_urls": [], "poc_checked": True}
    row["labels"] = compute_labels(row)
    return row


def _dt(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None
    except Exception:
        return None


async def osv_enrich(ctx, run):
    """Alias GHSA, severita' e versioni corrette (per pacchetto) per le CVE che contano: con alert sull'inventario o in KEV."""
    pool = ctx.pool
    try:
        ids = [r["cve_id"] for r in await pool.fetch(
            "SELECT c.cve_id FROM cves c WHERE c.cve_id LIKE 'CVE-%' AND NOT c.osv_checked AND (c.in_kev OR EXISTS (SELECT 1 FROM alerts a WHERE a.cve_id = c.cve_id)) "
            "ORDER BY c.in_kev DESC, c.last_modified DESC LIMIT 300")]
    except Exception:
        ids = [r["cve_id"] for r in await pool.fetch("SELECT cve_id FROM cves WHERE cve_id LIKE 'CVE-%' AND NOT osv_checked AND in_kev LIMIT 300")]
    sem = asyncio.Semaphore(4)

    async def one(cid):
        async with sem:
            r = await ctx.http.get(f"https://api.osv.dev/v1/vulns/{cid}", headers=UA)
        data = osv_summary(r.json()) if r.status_code == 200 else None
        await pool.execute("UPDATE cves SET osv=$2, osv_checked=true WHERE cve_id=$1", cid, data)
    await asyncio.gather(*[one(c) for c in ids])
    run.items = len(ids)


async def osv_inventory(ctx, run):
    """Vulnerabilita' sui pacchetti open source dell'inventario (anche GHSA non ancora su NVD), interrogando OSV per nome e versione."""
    pool = ctx.pool
    sw = await internal_get(env("SOFTWARE_SERVICE_URL", required=True) + "/internal/software")
    pairs = sorted({(s["product"], s["version"].lstrip("vV")) for s in sw if s.get("version") and s["version"] not in ("*", "-")})
    queries = [{"package": {"name": p, "ecosystem": eco}, "version": v} for p, v in pairs for eco in ECOSYSTEMS]
    found: dict[str, str] = {}
    for i in range(0, len(queries), 500):
        r = await ctx.http.post("https://api.osv.dev/v1/querybatch", json={"queries": queries[i:i + 500]}, headers=UA)
        r.raise_for_status()
        for res in r.json().get("results", []):
            for v in res.get("vulns", []):
                found[v["id"]] = v.get("modified", "")
    new = 0
    for vid, modified in found.items():
        old = await pool.fetchval("SELECT modified FROM osv_records WHERE osv_id=$1", vid)
        if old and old == _dt(modified):
            continue
        r = await ctx.http.get(f"https://api.osv.dev/v1/vulns/{vid}", headers=UA)
        if r.status_code != 200:
            continue
        v = r.json()
        al = [a for a in (v.get("aliases") or []) if a.upper().startswith("CVE-")]
        pk = v.get("affected", [])
        await pool.execute("INSERT INTO osv_records (osv_id,aliases,summary,published,modified,severity,ecosystems,packages) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) "
                           "ON CONFLICT (osv_id) DO UPDATE SET aliases=EXCLUDED.aliases, summary=EXCLUDED.summary, modified=EXCLUDED.modified, severity=EXCLUDED.severity, fetched_at=now()",
                           vid, v.get("aliases") or [], v.get("summary"), _dt(v.get("published")), _dt(v.get("modified")), (v.get("database_specific") or {}).get("severity"),
                           sorted({a["package"]["ecosystem"] for a in pk if a.get("package")}), sorted({a["package"]["name"] for a in pk if a.get("package")}))
        in_nvd = bool(al) and await pool.fetchval("SELECT 1 FROM cves WHERE cve_id = ANY($1) AND source='nvd' LIMIT 1", [a.upper() for a in al])
        if not vid.upper().startswith("CVE-") and not in_nvd:        # solo-GHSA/OSV: entra nel catalogo con indice per pacchetto
            row = osv_to_cve_row(v)
            row["published"], row["last_modified"] = _dt(row["published"]), _dt(row["last_modified"])
            await pool.execute(store.UPSERT, *[row.get(c) for c in store.COLS])
            affected = [{"package": a["package"], "ranges": a.get("ranges", []), "versions": a.get("versions", [])[:200]} for a in pk if a.get("package")]
            await pool.execute("UPDATE cves SET source='osv', osv_affected=$2, osv=$3, osv_checked=true, advisory_checked=true WHERE cve_id=$1", vid, affected, osv_summary(v))
            await bus.publish(ctx.redis, "cve.updated", {"cve_id": vid, "changes": ["new"]})
            new += 1
    run.items = new


# =============================================================== RSS istituzionali
def _strip(t: str | None) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t or ""))).strip()


def parse_feed(xml: bytes, source: str) -> list[dict]:
    root = ET.fromstring(xml)
    out = []
    for it in root.iter("item"):
        g = lambda tag: next((c.text for c in it if c.tag.split("}")[-1] == tag and c.text), None)
        title, link, desc = _strip(g("title")), (g("link") or "").strip(), g("description")
        body = " ".join([title or "", desc or "", g("encoded") or ""])
        try:
            pub = email.utils.parsedate_to_datetime(g("pubDate")) if g("pubDate") else None
        except Exception:
            pub = None
        out.append({"source": source, "guid": (g("guid") or link or title)[:500], "title": title[:500], "url": link, "published": pub,
                    "summary": _strip(desc)[:600], "cves": sorted({c.upper() for c in CVE_RE.findall(body)})})
    return out


async def feed(cid: str, ctx, run):
    from .telemetry import SOURCES
    pool = ctx.pool
    source = cid.removeprefix("feed_")
    etag = await store.get_state(pool, f"{cid}_etag")
    r = await ctx.http.get(SOURCES[cid]["url"], headers=UA | ({"If-None-Match": etag} if etag else {}))
    if r.status_code == 304:
        return
    r.raise_for_status()
    n = 0
    for a in parse_feed(r.content, source):
        res = await pool.execute("INSERT INTO advisories (source,guid,title,url,published,summary,cves) VALUES ($1,$2,$3,$4,$5,$6,$7) "
                                 "ON CONFLICT (source,guid) DO UPDATE SET title=EXCLUDED.title, summary=EXCLUDED.summary, cves=EXCLUDED.cves, fetched_at=now()",
                                 a["source"], a["guid"], a["title"], a["url"], a["published"], a["summary"], a["cves"])
        n += 1
    run.items = n
    if r.headers.get("ETag"):
        await store.set_state(pool, f"{cid}_etag", r.headers["ETag"])


# =============================================================== EPSS: storico e segnale S1
def detect_s1(epss_now: float | None, epss_before: float | None, in_kev: bool, min_epss: float | None = None, min_delta: float | None = None) -> bool:
    """Early warning S1: l'EPSS sale bruscamente (>= delta in <= 7 giorni, valore finale >= soglia) su una CVE che non e' ancora in CISA KEV."""
    min_epss = float(env("S1_MIN_EPSS", "0.3")) if min_epss is None else min_epss
    min_delta = float(env("S1_MIN_DELTA", "0.15")) if min_delta is None else min_delta
    if in_kev or epss_now is None or epss_before is None:
        return False
    return epss_now >= min_epss and (epss_now - epss_before) >= min_delta


async def record_epss_history(pool, scores: dict[str, tuple[float, float]], day: date):
    ids = list(scores)
    for i in range(0, len(ids), 5000):
        chunk = ids[i:i + 5000]
        await pool.execute("INSERT INTO epss_history (cve_id, day, epss, percentile) SELECT x, $2, y, z FROM unnest($1::text[], $3::float8[], $4::float8[]) AS t(x, y, z) "
                           "ON CONFLICT (cve_id, day) DO UPDATE SET epss=EXCLUDED.epss, percentile=EXCLUDED.percentile",
                           chunk, day, [scores[c][0] for c in chunk], [scores[c][1] for c in chunk])


async def scan_s1(ctx, day: date) -> int:
    """Confronta l'EPSS di oggi con il valore piu' vecchio degli ultimi 7 giorni; registra i segnali S1 e chiude quelli confermati da KEV."""
    pool = ctx.pool
    rows = await pool.fetch(
        "SELECT cur.cve_id, cur.epss AS now_epss, cur.percentile AS now_pct, b.epss AS before_epss, b.day AS before_day, c.in_kev FROM epss_history cur "
        "JOIN LATERAL (SELECT epss, day FROM epss_history WHERE cve_id = cur.cve_id AND day >= $1::date - 7 AND day < $1 ORDER BY day ASC LIMIT 1) b ON true "
        "JOIN cves c ON c.cve_id = cur.cve_id WHERE cur.day = $1 AND cur.epss >= 0.05", day)
    n = 0
    for r in rows:
        if detect_s1(r["now_epss"], r["before_epss"], r["in_kev"]):
            await pool.execute("INSERT INTO signals (cve_id, kind, detail) VALUES ($1,'S1',$2) ON CONFLICT (cve_id, kind) DO UPDATE SET detail=EXCLUDED.detail "
                               "WHERE signals.outcome IS NULL", r["cve_id"],
                               {"epss_now": r["now_epss"], "epss_before": r["before_epss"], "since": r["before_day"].isoformat(), "delta": round(r["now_epss"] - r["before_epss"], 4), "percentile": r["now_pct"]})
            n += 1
    # una CVE segnalata che entra in KEV: il segnale e' confermato (lead time = giorni tra segnale e ingresso)
    await pool.execute("UPDATE signals s SET resolved_at=now(), outcome='kev' FROM cves c WHERE c.cve_id = s.cve_id AND c.in_kev AND s.outcome IS NULL")
    return n
