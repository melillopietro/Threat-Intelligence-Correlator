"""Verifica live delle API core di ingestion (NVD, CISA KEV, FIRST EPSS): raggiungibilita', autenticazione, latenza."""
import time

import httpx

from . import sources

UA = sources.UA


def _res(ok: bool, status: str, message: str, http: int | None = None, t0: float | None = None, **extra) -> dict:
    return {"ok": ok, "status": status, "message": message, "http_status": http,
            "latency_ms": round((time.monotonic() - t0) * 1000) if t0 else None, **extra}


async def verify_nvd(http: httpx.AsyncClient, key: str | None) -> dict:
    """status: ok_key | ok_nokey | key_rejected | rate_limited | unreachable | unexpected"""
    async def call(k: str | None):
        t0 = time.monotonic()
        r = await http.get(sources.NVD_URL, params={"resultsPerPage": 1}, headers={**UA, **({"apiKey": k} if k else {})}, timeout=25)
        return r, t0
    try:
        r, t0 = await call(key)
    except httpx.HTTPError as e:
        return _res(False, "unreachable", f"NVD non raggiungibile: {type(e).__name__}", mode=None)
    if r.status_code == 200:
        try:
            d = r.json()
        except ValueError:
            return _res(False, "unexpected", "Risposta 200 ma non JSON", 200, t0)
        if "vulnerabilities" not in d or not d.get("totalResults"):
            return _res(False, "unexpected", "Risposta 200 senza 'vulnerabilities' / totalResults", 200, t0)
        return _res(True, "ok_key" if key else "ok_nokey",
                    "API NVD 2.0 raggiungibile, chiave accettata (50 richieste / 30 s)" if key else "API NVD 2.0 raggiungibile, ma senza chiave: modalita' lenta (5 richieste / 30 s)",
                    200, t0, total_results=d["totalResults"])
    if key and r.status_code in (401, 403, 404):
        # NVD risponde 404 (o 403) con l'header 'message' quando la chiave non e' valida: controlla che l'API senza chiave risponda
        reason = r.headers.get("message", "")
        try:
            r2, _ = await call(None)
            base = "API raggiungibile senza chiave" if r2.status_code == 200 else f"anche senza chiave HTTP {r2.status_code}"
        except httpx.HTTPError:
            base = "NVD non raggiungibile nemmeno senza chiave"
        return _res(False, "key_rejected", f"Chiave NVD rifiutata (HTTP {r.status_code}{': ' + reason if reason else ''}); {base}", r.status_code, t0)
    if r.status_code == 429 or r.status_code == 403:
        return _res(False, "rate_limited", f"NVD ha limitato le richieste (HTTP {r.status_code}): riprovare tra qualche secondo", r.status_code, t0)
    return _res(False, "unexpected", f"Risposta inattesa da NVD: HTTP {r.status_code}", r.status_code, t0)


async def verify_kev(http: httpx.AsyncClient) -> dict:
    t0 = time.monotonic()
    try:
        async with http.stream("GET", sources.KEV_URL, headers={**UA, "Accept-Language": "en-US,en;q=0.9"}, timeout=25) as r:
            if r.status_code != 200:
                return _res(False, "unexpected", f"CISA KEV: HTTP {r.status_code}", r.status_code, t0)
            head = b""
            async for chunk in r.aiter_bytes(4096):
                head += chunk
                break
            ok = b"vulnerabilities" in head or head.lstrip().startswith(b"{")
            return _res(ok, "ok" if ok else "unexpected", "CISA KEV raggiungibile" if ok else "CISA KEV: contenuto non JSON", 200, t0, etag=r.headers.get("etag"))
    except httpx.HTTPError as e:
        return _res(False, "unreachable", f"CISA KEV non raggiungibile: {type(e).__name__}")


async def verify_epss(http: httpx.AsyncClient) -> dict:
    t0 = time.monotonic()
    try:
        r = await http.get(sources.EPSS_URL, params={"cve": "CVE-2024-3400"}, headers=UA, timeout=25)
        if r.status_code != 200:
            return _res(False, "unexpected", f"FIRST EPSS: HTTP {r.status_code}", r.status_code, t0)
        data = r.json().get("data") or []
        ok = bool(data) and "epss" in data[0]
        return _res(ok, "ok" if ok else "unexpected", "FIRST EPSS raggiungibile" if ok else "FIRST EPSS: risposta senza dati", 200, t0, sample=data[0] if ok else None)
    except (httpx.HTTPError, ValueError) as e:
        return _res(False, "unreachable", f"FIRST EPSS non raggiungibile: {type(e).__name__}")
