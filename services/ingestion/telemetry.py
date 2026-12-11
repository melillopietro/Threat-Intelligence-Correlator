"""Telemetria dei collector: registro delle fonti, storico esecuzioni, 'esegui ora' e quality gate."""
import asyncio
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from tic.settings import env
from . import licenses

log = logging.getLogger("ingestion.telemetry")

OSINT_LICENSE = "Si conservano titolo, link ed estratto breve (testo completo non conservato): rispettare i termini dell'editore"

# id -> (etichetta, tipo, intervallo di default in secondi, licenza/termini, URL)
SOURCES: dict[str, dict] = {
    "nvd": dict(label="NVD - CVE modificate", kind="api", every=60, url="https://services.nvd.nist.gov/rest/json/cves/2.0",
                license="Dati pubblici NIST (uso consentito, richiede API key per volumi)"),
    "kev": dict(label="CISA KEV - exploit noti", kind="json", every=60, url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                license="Termini CISA non verificati (vedi Fonti e licenze)"),
    "kev_backfill": dict(label="Storico KEV da NVD", kind="api", every=60, url="https://services.nvd.nist.gov/rest/json/cves/2.0", license="Dati pubblici NIST"),
    "epss": dict(label="FIRST EPSS - score e storico giornaliero", kind="api", every=60, url="https://api.first.org/data/v1/epss",
                 license="Dati gratuiti FIRST; licenza esplicita non trovata: citare la fonte"),
    "cve_org": dict(label="CVE.org - soluzioni, workaround, SSVC", kind="api", every=60, url="https://cveawg.mitre.org/api/cve/", license="Dati CVE Program (uso consentito)"),
    "inventory": dict(label="Backfill NVD per CPE dell'inventario", kind="api", every=60, url="https://services.nvd.nist.gov/rest/json/cves/2.0", license="Dati pubblici NIST"),
    "euvd": dict(label="ENISA EUVD - database europeo delle vulnerabilità", kind="api", every=60, url="https://euvd.enisa.europa.eu/",
                 license="Termini ENISA non verificati (vedi Fonti e licenze)"),
    "osv_enrich": dict(label="OSV.dev - alias GHSA e pacchetti per le CVE", kind="api", every=60, url="https://api.osv.dev/v1/vulns/",
                       license="OSV: CC-BY 4.0 / CC0 secondo la sorgente del record"),
    "osv_inventory": dict(label="OSV/GHSA - vulnerabilità sui pacchetti dell'inventario", kind="api", every=60,
                          url="https://api.osv.dev/v1/querybatch", license="OSV: CC-BY 4.0 / CC0; GitHub Advisory Database: CC-BY 4.0"),
    "feed_cisa_ics": dict(label="Advisory CISA ICS (RSS)", kind="rss", every=60, url="https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
                          license="Termini CISA non verificati (vedi Fonti e licenze)"),
    "feed_cert_eu": dict(label="Advisory CERT-EU (RSS)", kind="rss", every=60, url="https://cert.europa.eu/publications/security-advisories-rss",
                         license="CC BY 4.0 (CERT-EU): citare la fonte; si memorizzano solo titolo, link e breve estratto"),
    "feed_cert_agid": dict(label="CERT-AgID (RSS)", kind="rss", every=60, url="https://cert-agid.gov.it/feed/",
                           license="CC BY 4.0 (CERT-AgID): citare la fonte"),
    "feed_ncsc_uk": dict(label="NCSC UK (RSS)", kind="rss", every=60, url="https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml",
                         license="Licenza NCSC UK non verificata (vedi Fonti e licenze)"),
    "osint_unit42": dict(label="CTI: Unit 42 (Palo Alto)", kind="rss", every=60, url="https://unit42.paloaltonetworks.com/feed/", license=OSINT_LICENSE),
    "osint_microsoft": dict(label="CTI: Microsoft Security Blog", kind="rss", every=60, url="https://www.microsoft.com/en-us/security/blog/feed/", license=OSINT_LICENSE),
    "osint_securelist": dict(label="CTI: Securelist (Kaspersky GReAT) - disabilitata: non raggiungibile dal container", enabled=False, kind="rss", every=60, url="https://securelist.com/feed/", license=OSINT_LICENSE),
    "osint_socket": dict(label="CTI: Socket (supply chain open source)", kind="atom", every=60, url="https://socket.dev/api/blog/feed.atom", license=OSINT_LICENSE),
    "osint_dfir": dict(label="CTI: The DFIR Report", kind="rss", every=60, url="https://thedfirreport.com/feed/", license=OSINT_LICENSE),
    "osint_talos": dict(label="CTI: Cisco Talos", kind="rss", every=60, url="https://blog.talosintelligence.com/rss/", license=OSINT_LICENSE),
    "osint_bleeping": dict(label="CTI: BleepingComputer", kind="rss", every=60, url="https://www.bleepingcomputer.com/feed/", license=OSINT_LICENSE),
    "ransomlook": dict(label="RansomLook - gruppi ransomware e attività", kind="api", every=60, url="https://www.ransomlook.io/api/groups",
                       license="CC BY 4.0 (RansomLook): si conservano solo nome del gruppo e conteggi, mai dati delle vittime"),
    "attack": dict(label="MITRE ATT&CK - tecniche e attori", kind="json", every=60, url="https://github.com/mitre-attack/attack-stix-data",
                   license="MITRE ATT&CK®: licenza royalty-free con attribuzione (© The MITRE Corporation)"),
    "ai_auto": dict(label="Arricchimento AI automatico (CVE critiche/KEV su clienti)", kind="ai", every=60, url="", license="Solo dati pubblici sulle CVE inviati al provider LLM configurato"),
}

T: dict = {"pool": None, "wake": {}, "manual": set(), "next": {}, "running": set(), "enabled": {}}   # manual = richiesto ma non ancora partito


class Run:
    def __init__(self):
        self.items = 0


async def init(pool):
    T["pool"] = pool
    await pool.execute("DELETE FROM collector_runs WHERE started_at < now() - interval '30 days'")
    for cid in SOURCES:
        await pool.execute("INSERT INTO collector_sources (id, enabled) VALUES ($1,$2) ON CONFLICT DO NOTHING", cid, SOURCES[cid].get("enabled", True))
    # esecuzioni rimaste 'running' per un riavvio: chiuse come interrotte
    await pool.execute("UPDATE collector_runs SET status='error', finished_at=now(), error_message='interrotta da riavvio del servizio' WHERE status='running'")


def _ev(cid: str) -> asyncio.Event:
    return T["wake"].setdefault(cid, asyncio.Event())


def wake(cid: str, manual: bool = False):
    if manual:
        T["manual"].add(cid)
    _ev(cid).set()


def recalc(cid: str):
    """Nuovo intervallo impostato: interrompe l'attesa in corso, il ciclo riparte con la nuova cadenza."""
    _ev(cid).set()


async def nap(cid: str, seconds: float):
    """Attesa tra due cicli: si interrompe con 'esegui ora' (o con un evento, es. cambio inventario)."""
    ev = _ev(cid)
    ev.clear()
    T["next"][cid] = time.time() + seconds
    try:
        await asyncio.wait_for(ev.wait(), seconds)
    except asyncio.TimeoutError:
        pass


MIN_INTERVAL, MAX_INTERVAL = 30, 7 * 86400
DEFAULT_INTERVAL = 60


async def interval(cid: str) -> int:
    """Intervallo effettivo: impostazione salvata (Admin) oppure 60 s di default."""
    v = await T["pool"].fetchval("SELECT interval_seconds FROM collector_sources WHERE id=$1", cid)
    return int(v) if v else int(SOURCES[cid].get("every", DEFAULT_INTERVAL))


async def enabled(cid: str) -> bool:
    v = await T["pool"].fetchval("SELECT enabled FROM collector_sources WHERE id=$1", cid)
    return True if v is None else v


@asynccontextmanager
async def track(cid: str):
    """Registra un'esecuzione. Le eccezioni sono registrate e rilanciate (il loop le logga e prosegue)."""
    pool = T["pool"]
    trigger = "manual" if cid in T["manual"] else "schedule"
    T["manual"].discard(cid)
    rid = await pool.fetchval("INSERT INTO collector_runs (source_id, trigger, status) VALUES ($1,$2,'running') RETURNING id", cid, trigger)
    T["running"].add(cid)
    run = Run()
    try:
        yield run
        await pool.execute("UPDATE collector_runs SET status='ok', finished_at=now(), items=$2 WHERE id=$1", rid, run.items)
    except Exception as e:
        await pool.execute("UPDATE collector_runs SET status='error', finished_at=now(), items=$2, error_message=$3 WHERE id=$1", rid, run.items, f"{type(e).__name__}: {e}"[:500])
        raise
    finally:
        T["running"].discard(cid)


async def loop(cid: str, body, every: float | None = None, first_delay: float = 0):
    """Esegue `body(run)` a intervalli; rispetta enabled e 'esegui ora'."""
    if first_delay:
        await nap(cid, first_delay)
    while True:
        try:
            if await enabled(cid):
                async with track(cid) as run:
                    await body(run)
        except Exception as e:
            log.warning("collector %s: %s", cid, e)
        base = await interval(cid)                           # riletto dopo l'esecuzione: un cambio di intervallo vale dal ciclo successivo
        fast = every() if callable(every) else None          # catch-up adattivo (backfill): mai piu' lento dell'intervallo impostato
        await nap(cid, min(fast, base) if fast else base)


# ---------------------------------------------------------------- stato e quality gate
async def status_list() -> list[dict]:
    pool = T["pool"]
    out = []
    for cid, meta in SOURCES.items():
        last = await pool.fetchrow("SELECT status, started_at, finished_at, items, error_message, trigger FROM collector_runs WHERE source_id=$1 AND status<>'running' ORDER BY id DESC LIMIT 1", cid)
        last_ok = await pool.fetchrow("SELECT finished_at, items FROM collector_runs WHERE source_id=$1 AND status='ok' ORDER BY id DESC LIMIT 1", cid)
        errors = await pool.fetchval("SELECT count(*) FROM collector_runs WHERE source_id=$1 AND status='error' AND started_at > now() - interval '24 hours'", cid)
        en = await enabled(cid)
        nxt = T["next"].get(cid)
        out.append({"id": cid, "label": meta["label"], "kind": meta["kind"], "interval_seconds": await interval(cid), "license": meta["license"], "url": meta["url"],
                    "enabled": en, "running": cid in T["running"], "last": dict(last) if last else None, "last_ok_at": last_ok["finished_at"] if last_ok else None,
                    "next_run_at": datetime.fromtimestamp(nxt, timezone.utc) if nxt and en else None, "errors_24h": errors,
                    "license_info": licenses.info(cid)})
    return out


async def quality_gates() -> list[dict]:
    pool = T["pool"]
    gates = []
    add = lambda gid, label, status, value, message: gates.append({"id": gid, "label": label, "status": status, "value": value, "message": message})
    # copertura EPSS sulle CVE pubblicate da piu' di 3 giorni (le nuovissime non hanno ancora lo score)
    tot, with_epss = await pool.fetchrow("SELECT count(*), count(epss) FROM cves WHERE cve_id LIKE 'CVE-%' AND published < now() - interval '3 days'")
    cov = 100.0 * with_epss / tot if tot else 100.0
    thr = float(env("QUALITY_EPSS_MIN", "90"))
    add("epss_coverage", "Copertura EPSS", "ok" if cov >= thr else "fail", round(cov, 1), f"{with_epss}/{tot} CVE con score EPSS (soglia {thr:.0f}%)" if cov >= thr
        else f"Copertura EPSS {cov:.1f}% sotto la soglia {thr:.0f}%: {tot - with_epss} CVE senza score")
    # attualita' di ogni fonte abilitata: ultimo successo entro 3 intervalli
    for s in await status_list():
        if not s["enabled"]:
            continue
        age = (datetime.now(timezone.utc) - s["last_ok_at"]).total_seconds() if s["last_ok_at"] else None
        limit = max(3 * s["interval_seconds"], 900)
        if age is None:
            add(f"fresh_{s['id']}", f"Attualità: {s['label']}", "warn", None, "Nessuna esecuzione riuscita ancora")
        elif age > limit:
            add(f"fresh_{s['id']}", f"Attualità: {s['label']}", "fail", round(age / 60), f"Ultimo aggiornamento {round(age / 60)} min fa (atteso entro {round(limit / 60)} min)")
        else:
            add(f"fresh_{s['id']}", f"Attualità: {s['label']}", "ok", round(age / 60), f"Aggiornata {round(age / 60)} min fa")
        if s["enabled"] and s["errors_24h"] >= 3:
            add(f"errors_{s['id']}", f"Errori: {s['label']}", "warn", s["errors_24h"], f"{s['errors_24h']} esecuzioni fallite nelle ultime 24 h")
    miss = await pool.fetchval("SELECT count(*) FROM kev WHERE cve_id NOT IN (SELECT cve_id FROM cves)")
    add("kev_complete", "Completezza KEV", "ok" if miss == 0 else "warn", miss, "Tutte le CVE KEV sono presenti" if miss == 0 else f"{miss} CVE KEV non ancora scaricate da NVD")
    return gates
