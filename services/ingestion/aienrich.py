"""Arricchimento AI selettivo: Executive Summary (IT/EN), 5W, azioni e mappa concettuale. Usa solo dati pubblici sulla CVE (mai inventario o clienti).
L'output del modello e' validato e limitato; la mappa concettuale ricade su quella deterministica se l'AI non ne produce una valida."""
import json
import time
from datetime import datetime, timezone

from tic import llm, mindmap
from tic.settings import env, env_bool

from . import osint

SYSTEM = (
    "Sei un analista di threat intelligence. Scrivi per un Consiglio di Amministrazione e per un SOC. Usa ESCLUSIVAMENTE i fatti forniti nel JSON dell'utente: "
    "non inventare IOC (hash, IP, domini), nomi di attori, date, versioni o attribuzioni; se un dato manca scrivi 'non disponibile'. "
    "I collegamenti a gruppi/attori sono co-citazioni in articoli, non attribuzioni: dillo se li citi. "
    "Rispondi SOLO con un oggetto JSON con queste chiavi: "
    '"executive_summary": {"it": "max 120 parole, linguaggio non tecnico, impatto di business e urgenza", "en": "stesso contenuto in inglese"}, '
    '"five_w": {"who": "...", "what": "...", "when": "...", "where": "...", "why": "..."}, '
    '"recommended_actions": ["max 5 azioni brevi e verificabili"], '
    '"mindmap": {"nodes": [{"id": "n1", "label": "max 6 parole", "type": "cve|branch|product|weakness|exploitation|actor|group|ttp|source|fix|note", "detail": "max 20 parole"}], '
    '"edges": [{"from": "n1", "to": "n2", "label": ""}]}, "limitations": ["limiti dell\'analisi"]. La mappa ha al massimo 25 nodi e un solo nodo di tipo cve come radice.'
)
_rate: dict[str, list[float]] = {}


def check_rate(user: str, per_hour: int = int(env("AI_MAX_PER_USER_HOUR", "10"))) -> bool:
    now = time.time()
    hits = [t for t in _rate.get(user, []) if now - t < 3600]
    if len(hits) >= per_hour:
        _rate[user] = hits
        return False
    _rate[user] = hits + [now]
    return True


async def gather(pool, cid: str) -> tuple[dict, dict]:
    """(cve, context) con i soli dati pubblici necessari ad AI, STIX e mappa."""
    from .main import remediation
    row = await pool.fetchrow("SELECT * FROM cves WHERE cve_id=$1", cid)
    if not row:
        return None, None
    d = dict(row)
    d["remediation"] = remediation(d)
    eu = await pool.fetchrow("SELECT euvd_id, exploited, vendors, products FROM euvd_records WHERE $1 = ANY(cve_ids) LIMIT 1", cid)
    d["euvd"] = dict(eu) if eu else None
    d["advisories_ext"] = [dict(r) for r in await pool.fetch("SELECT source, title, url, published FROM advisories WHERE $1 = ANY(cves) ORDER BY published DESC NULLS LAST LIMIT 8", cid)]
    sig = await pool.fetchrow("SELECT detail, outcome FROM signals WHERE cve_id=$1 AND kind='S1'", cid)
    d["signal"] = dict(sig) if sig else None
    return d, await osint.context_for(pool, cid)


def facts(d: dict, ctx: dict) -> dict:
    fixes = [f"{x['product']} >= {x['fixed_in'][-1]}" for x in (d.get("remediation") or {}).get("fixed_versions", [])[:6]]
    return {
        "cve": d["cve_id"], "descrizione": (d.get("description") or "")[:1500], "cvss": d.get("cvss_score"), "epss": d.get("epss"), "in_cisa_kev": d.get("in_kev"),
        "ransomware_noto_kev": d.get("kev_ransomware"), "etichette": d.get("labels"), "cwe": d.get("cwes"), "prodotti": (d.get("products") or [])[:8], "versioni_corrette": fixes,
        "pubblicata": str(d.get("published"))[:10] if d.get("published") else None, "poc_pubblico": d.get("has_poc"), "segnale_early_warning_epss": bool(d.get("signal")),
        "euvd": ({"id": d["euvd"]["euvd_id"], "sfruttata_secondo_enisa": d["euvd"]["exploited"]} if d.get("euvd") else None),
        "advisory": [{"fonte": a["source"], "titolo": a["title"]} for a in d.get("advisories_ext", [])[:5]],
        "articoli_cti": [{"fonte": a["source"], "titolo": a["title"], "data": str(a["published"])[:10] if a.get("published") else None} for a in ctx.get("articles", [])[:5]],
        "gruppi_ransomware_co_citati": [g["name"] for g in ctx.get("groups", [])[:5]], "attori_co_citati": [a["name"] for a in ctx.get("actors", [])[:5]],
        "tecniche_attack_co_citate": [f"{t['id']} {t['name']}" for t in ctx.get("techniques", [])[:8]],
    }


def _s(v, n) -> str:
    return str(v or "")[:n].strip()


def validate_result(j: dict, d: dict, ctx: dict) -> dict:
    es = j.get("executive_summary") or {}
    if not isinstance(es, dict) or not (es.get("it") or es.get("en")):
        raise llm.LLMError("Risposta priva dell'executive summary")
    w = j.get("five_w") or {}
    mm = mindmap.sanitize(j.get("mindmap")) or mindmap.build(d, ctx)
    return {"executive_summary": {"it": _s(es.get("it"), 1400) or _s(es.get("en"), 1400), "en": _s(es.get("en"), 1400) or _s(es.get("it"), 1400)},
            "five_w": {k: _s(w.get(k), 400) or "non disponibile" for k in ("who", "what", "when", "where", "why")},
            "recommended_actions": [_s(x, 220) for x in (j.get("recommended_actions") or [])[:5] if x],
            "mindmap": mm, "limitations": [_s(x, 220) for x in (j.get("limitations") or [])[:5]] or ["Analisi generata da AI su dati pubblici: verificare prima dell'uso"]}


async def enrich(pool, cid: str, user: str, auto: bool = False) -> dict:
    d, ctx = await gather(pool, cid)
    if not d:
        raise llm.LLMError("CVE non trovata")
    j = await llm.complete_json(SYSTEM, "Fatti pubblici sulla vulnerabilita' (JSON):\n" + json.dumps(facts(d, ctx), ensure_ascii=False, default=str))
    res = validate_result(j, d, ctx)
    await pool.execute("INSERT INTO cve_ai (cve_id, result, provider, model, generated_by, auto) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (cve_id) DO UPDATE SET result=EXCLUDED.result, "
                       "provider=EXCLUDED.provider, model=EXCLUDED.model, generated_at=now(), generated_by=EXCLUDED.generated_by, auto=EXCLUDED.auto",
                       cid, res, llm.provider(), llm.model(), user, auto)
    return res


async def used_today(pool) -> int:
    return await pool.fetchval("SELECT count(*) FROM cve_ai WHERE generated_at >= date_trunc('day', now())")


async def ai_auto(ctx, run):
    """Su CVE critiche o in KEV che impattano almeno un cliente (tutti i clienti, senza inviare dati dei clienti al provider)."""
    if not (env_bool("AI_AUTO_ENABLED", False) and llm.configured()):
        return
    pool = ctx.pool
    left = int(env("AI_MAX_PER_DAY", "100")) - await used_today(pool)
    if left <= 0:
        return
    ids = [r["cve_id"] for r in await pool.fetch(
        "SELECT c.cve_id FROM cves c WHERE (c.in_kev OR c.severity='CRITICAL') AND NOT EXISTS (SELECT 1 FROM cve_ai a WHERE a.cve_id=c.cve_id) "
        "AND EXISTS (SELECT 1 FROM alerts al WHERE al.cve_id=c.cve_id AND al.status IN ('open','acknowledged')) ORDER BY c.in_kev DESC, c.cvss_score DESC NULLS LAST LIMIT $1", min(5, left))]
    for cid in ids:
        try:
            await enrich(pool, cid, "auto", auto=True)
            run.items += 1
        except llm.LLMError as e:
            raise RuntimeError(f"{cid}: {e}")
