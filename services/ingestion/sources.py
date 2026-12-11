"""Client verso le fonti esterne con backoff sui 403/429/5xx."""
import asyncio
import logging
import re
import time
from datetime import datetime

import httpx

from tic.settings import env

log = logging.getLogger("ingestion.sources")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
POC_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve}.json"
UA = {"User-Agent": "threat-intel-correlator/1.0"}


# Chiave NVD effettiva: salvata da UI (DB cifrato) con priorita' sul .env. Si aggiorna al volo da set_nvd_key (nessun riavvio).
_nvd = {"key": env("NVD_API_KEY") or "", "source": "env" if env("NVD_API_KEY") else "none"}


def set_nvd_key(key: str, source: str):
    _nvd.update(key=key or "", source=source if key else "none")


def nvd_key() -> str:
    return _nvd["key"]


def nvd_source() -> str:
    return _nvd["source"]


def nvd_delay() -> float:
    return 0.7 if _nvd["key"] else 6.5


def nvd_rate_mode() -> str:
    return "50 richieste / 30 s (0,7 s tra le chiamate)" if _nvd["key"] else "5 richieste / 30 s (6,5 s tra le chiamate)"


_nvd_lock = asyncio.Lock()
_nvd_last = 0.0


async def _throttle():
    """Un solo rate limiter per tutti i loop che interrogano NVD (limite: 50 req/30s con chiave)."""
    global _nvd_last
    async with _nvd_lock:
        wait = _nvd_last + nvd_delay() - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        _nvd_last = time.monotonic()


async def _get(client: httpx.AsyncClient, url, *, params=None, headers=None, tries=4):
    for i in range(tries):
        r = await client.get(url, params=params, headers={**UA, **(headers or {})})
        if r.status_code in (403, 429, 500, 502, 503, 504):
            wait = int(r.headers.get("Retry-After", 0) or 0) or 10 * (i + 1)
            log.warning("%s -> %s, retry in %ss", url, r.status_code, wait)
            await asyncio.sleep(wait)
            continue
        return r
    raise RuntimeError(f"Fonte non disponibile: {url}")


async def fetch_nvd(client, **params) -> list[dict]:
    headers = {"apiKey": nvd_key()} if nvd_key() else {}
    out, start = [], 0
    while True:
        await _throttle()
        r = await _get(client, NVD_URL, params={**params, "resultsPerPage": 2000, "startIndex": start}, headers=headers)
        if r.status_code == 404:
            return out
        r.raise_for_status()
        data = r.json()
        out += data.get("vulnerabilities", [])
        start += data.get("resultsPerPage", 0)
        if start >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
            return out


def _metric(metrics: dict, key: str):
    entries = sorted(metrics.get(key, []) or [], key=lambda m: m.get("type") != "Primary")  # Primary prima
    for m in entries:
        d = m.get("cvssData", {})
        return d.get("baseScore"), d.get("vectorString"), d.get("baseSeverity") or m.get("baseSeverity")
    return None, None, None


def _walk(nodes: list[dict], out: list[dict]):
    for n in nodes or []:
        for m in n.get("cpeMatch", []) or []:
            out.append({k: m[k] for k in ("vulnerable", "criteria", "versionStartIncluding", "versionStartExcluding",
                                          "versionEndIncluding", "versionEndExcluding") if k in m})
        _walk(n.get("children", []), out)


def _product_key(criteria: str) -> str | None:
    p = re.split(r"(?<!\\):", criteria)
    n = lambda x: re.sub(r"[\s\-]+", "_", x.strip().lower())   # stessa normalizzazione di matching.norm
    return f"{n(p[3])}:{n(p[4])}" if len(p) > 5 else None


def parse_nvd(item: dict) -> dict:
    c = item["cve"]
    m = c.get("metrics", {})
    s4, v4, sev4 = _metric(m, "cvssMetricV40")
    s31, v31, sev31 = _metric(m, "cvssMetricV31")
    s30, v30, sev30 = _metric(m, "cvssMetricV30")
    s3, v3, sev3 = (s31, v31, sev31) if s31 is not None else (s30, v30, sev30)
    primary = s4 if s4 is not None else s3          # priorità CVSS v4, fallback v3.x
    severity = (sev4 if s4 is not None else sev3) or None
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                   if d["value"].startswith("CWE-")})
    refs = [{"url": r["url"], "source": r.get("source"), "tags": r.get("tags", [])} for r in c.get("references", [])]
    matches: list[dict] = []
    for cfg in c.get("configurations", []) or []:
        _walk(cfg.get("nodes", []), matches)
    products = sorted({k for m_ in matches if m_.get("vulnerable") and (k := _product_key(m_["criteria"]))})
    return {
        "cve_id": c["id"], "published": c.get("published"), "last_modified": c.get("lastModified"),
        "vuln_status": c.get("vulnStatus"), "description": desc,
        "cvss4_score": s4, "cvss4_vector": v4, "cvss3_score": s3, "cvss3_vector": v3,
        "cvss_score": primary, "severity": severity.upper() if severity else None,
        "cwes": cwes, "refs": refs, "cpe_matches": matches, "products": products,
        "kev_added_nvd": c.get("cisaExploitAdd"),
    }


async def fetch_kev(client, etag: str | None):
    r = await _get(client, KEV_URL, headers={"If-None-Match": etag} if etag else None)
    if r.status_code == 304:
        return None, etag
    r.raise_for_status()
    return r.json(), r.headers.get("ETag")


async def fetch_epss(client, ids: list[str], day: str | None = None) -> dict[str, tuple[float, float]]:
    out = {}
    for i in range(0, len(ids), 100):
        batch = ids[i:i + 100]
        r = await _get(client, EPSS_URL, params={"cve": ",".join(batch), "limit": 100} | ({"date": day} if day else {}))
        if r.status_code == 200:
            for d in r.json().get("data", []):
                out[d["cve"]] = (float(d["epss"]), float(d["percentile"]))
        if i + 100 < len(ids):
            await asyncio.sleep(1)      # pausa solo tra un batch e il successivo
    return out


async def fetch_poc(client, cve_id: str) -> list[str]:
    year = cve_id.split("-")[1]
    r = await _get(client, POC_URL.format(year=year, cve=cve_id), tries=1)
    if r.status_code != 200:
        return []
    try:
        return [x["html_url"] for x in r.json()][:10]
    except Exception:
        return []


def _clean(t: str) -> str:
    import html
    return re.sub(r"\s+\n", "\n", html.unescape(re.sub(r"<[^>]+>", " ", t or ""))).strip()


async def fetch_advisory(client, cve_id: str) -> dict:
    """CVE Record v5 (CVE.org): soluzioni/workaround/exploit dichiarati dal CNA + SSVC CISA. {} se assente."""
    r = await _get(client, f"https://cveawg.mitre.org/api/cve/{cve_id}", tries=2)
    if r.status_code != 200:
        return {}
    d = r.json()
    cna = d.get("containers", {}).get("cna", {})
    txt = lambda k: [_clean(x.get("value", "")) for x in cna.get(k, []) if x.get("lang", "en").startswith("en") and x.get("value")]
    ssvc = {}
    for adp in d.get("containers", {}).get("adp", []):
        for m in adp.get("metrics", []):
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o.get("content", {}).get("options", []):
                    ssvc.update({k.lower().replace(" ", "_"): v for k, v in opt.items()})
    affected = []
    for a in cna.get("affected", [])[:40]:
        affected.append({"vendor": a.get("vendor"), "product": a.get("product"), "default_status": a.get("defaultStatus"),
                         "versions": [{k: v.get(k) for k in ("version", "status", "lessThan", "lessThanOrEqual", "versionType") if v.get(k)}
                                      for v in a.get("versions", [])[:60]]})
    return {"title": cna.get("title"), "solutions": txt("solutions"), "workarounds": txt("workarounds"), "exploits": txt("exploits"),
            "timeline": [{"time": t.get("time"), "value": _clean(t.get("value", ""))} for t in cna.get("timeline", [])][:20],
            "credits": [_clean(c.get("value", "")) for c in cna.get("credits", [])][:10], "ssvc": ssvc, "affected": affected,
            "source": "CVE.org", "assigner": d.get("cveMetadata", {}).get("assignerShortName")}
