"""Composizione della mail tecnica (template a 5 sezioni). Dati strutturati dai feed + check generici + (opzionale) sezione AI marcata."""
import os
import re
import textwrap

from tic import guidance
from tic.i18n import sev

BAR = "=" * 70


def _pct(x):
    return f"{x * 100:.1f}" if x is not None else "n/d"


def refs_by_tag(refs: list[dict], *tags: str, limit=5) -> list[str]:
    return [r["url"] for r in refs if set(tags) & set(r.get("tags") or [])][:limit]


def _sla_line(a: dict) -> str:
    from datetime import timezone
    from zoneinfo import ZoneInfo
    tz = ZoneInfo(os.environ.get("REPORT_TZ", "Europe/Rome"))
    f = lambda d: d.astimezone(tz).strftime("%d/%m/%Y %H:%M") if d else "n/d"
    return f"presa in carico entro {f(a.get('ack_due'))} | gestione entro {f(a.get('resolve_due'))}"


def build_subject(a, c):
    ctx = a["context"]
    return (f"[ALERT - {sev(a['severity'])}] {a['cve_id']} su {ctx['asset']['hostname']} "
            f"({ctx['asset']['network_zone']} | {ctx['software']['product']} {ctx['software']['version']})")


def build_body(a: dict, c: dict, kev: dict | None, ai_block: str | None, dash_url: str) -> str:
    ctx, asset, sw = a["context"], a["context"]["asset"], a["context"]["software"]
    refs = c.get("refs") or []
    patch, advisories = refs_by_tag(refs, "Patch"), refs_by_tag(refs, "Vendor Advisory")
    exploits = (c.get("poc_urls") or [])[:3] + refs_by_tag(refs, "Exploit", limit=3)
    labels = " ".join(f"[{l}]" for l in a["labels"]) or "[-]"
    wrap = lambda t: "\n".join(textwrap.wrap(t, 90, initial_indent="  ", subsequent_indent="  "))
    L = [
        BAR, "1. EXECUTIVE & RISK SUMMARY", BAR,
        f"- CVE ID:              {a['cve_id']}",
        f"- Label rilevate:      {labels}",
        f"- Score Criticità:    {a['score']:.0f} / 100  ({sev(a['severity'])})",
        f"- Metriche Tecniche:   CVSS v4: {c.get('cvss4_score') or 'n/d'} (v3: {c.get('cvss3_score') or 'n/d'}) | "
        f"EPSS: {_pct(c.get('epss'))}% ({_pct(c.get('epss_percentile'))}° perc.) | CISA KEV: {'SI' if c['in_kev'] else 'NO'}",
        f"- Asset Impattato:     {asset['hostname']} ({asset.get('ip_address') or 'n/d'})",
        f"- Contesto Asset:      Zona: {asset['network_zone']} | Esposto Internet: {'SI' if asset['internet_exposed'] else 'NO'} | "
        f"Criticality: {asset['business_criticality']} | Ambiente: {asset['environment']}",
        f"- Software / Versione: {sw['vendor']} {sw['product']} {sw['version']} (Install path: {sw.get('install_path') or 'n/d'})",
        f"- SLA:                {_sla_line(a)}",
        f"- Confidenza match:    {'CPE esatto' if a.get('confidence') == 'cpe_exact' else 'vendor+product+versione (CPE non fornito)'}",
        f"- Owner:               {asset.get('owner_team') or 'n/d'} | Asset owner: {asset.get('asset_owner') or 'n/d'} ({asset.get('owner_email') or 'n/d'})",
        "", BAR, "2. IMPATTO TECNICO E DI BUSINESS", BAR,
        wrap(c.get("description") or "n/d"),
        wrap(f"Contesto: asset in zona {asset['network_zone']}"
             f"{', raggiungibile da Internet' if asset['internet_exposed'] else ''}, criticità business "
             f"'{asset['business_criticality']}', dati classificati '{asset.get('data_classification')}'."),
    ]
    adv = c.get("advisory") or {}
    if adv.get("ssvc"):
        L.append(wrap("Stato di sfruttamento (CISA SSVC): " + ", ".join(f"{k.replace('_', ' ')}={val}" for k, val in adv["ssvc"].items())))
    for t in adv.get("exploits", [])[:2]:
        L.append(wrap("Dichiarazione del vendor sullo sfruttamento: " + t[:700]))
    if kev:
        L.append(wrap(f"CISA KEV: aggiunta il {kev['date_added']}, scadenza remediation {kev['due_date']}. "
                      f"Uso in campagne ransomware: {kev['ransomware_use'] or 'Unknown'}. Azione richiesta: {kev['required_action']}"))
    L += ["", BAR, "3. REMEDIATION & MITIGAZIONE IMMEDIATA", BAR]
    fixed = a.get("fixed_version")
    L.append(f"- Remediation (Patch ufficiale): " + (f"aggiornare {sw['product']} alla versione >= {fixed}." if fixed
             else "versione corretta non indicata nei range CPE: vedere le soluzioni del vendor qui sotto o l'advisory."))
    for t in adv.get("solutions", [])[:2]:
        L.append(wrap("Soluzione indicata dal vendor (CVE.org): " + t[:900]))
    for u in (patch + advisories)[:3]:
        L.append(f"  Advisory/Patch: {u}")
    L.append("- Mitigazione / Workaround (se la patch non è applicabile subito):")
    for t in adv.get("workarounds", [])[:2]:
        L.append(wrap("[vendor] " + t[:900]))
    L += guidance.technical_text(guidance.technical({**c, "labels": a["labels"]}, asset, sw, fixed))
    L += ["", BAR, "4. IDENTIFICAZIONE E VERIFICA COMPROMISSIONE (THREAT HUNTING)", BAR,
          "- Indicatori di Compromissione (IOC) dai feed/bollettini:"]
    for t in adv.get("exploits", [])[:1]:
        L.append(wrap("  * Dal vendor: " + t[:500]))
    if exploits or a["flags"].get("kev"):
        for u in exploits: L.append(f"  * PoC/exploit pubblico (analizzare per pattern/payload): {u}")
        if kev and kev.get("notes"): L.append(f"  * Note CISA: {kev['notes']}")
    else:
        L.append("  * Nessun IOC strutturato nei feed al momento (non implica assenza di sfruttamento).")
    L.append(f"- Checklist di verifica compromissione su {asset['hostname']} [GENERICA - da adattare]:")
    L += [f"  * {x}" for x in guidance.HUNT[guidance.family(asset, sw)]]
    if ai_block:
        L += ["", "- Suggerimenti specifici [GENERATI DA AI - NON DA FEED CERTIFICATI - verificare prima dell'uso]:", ai_block.rstrip()]
    L += ["", BAR, "5. RIFERIMENTI & SECURITY BULLETINS", BAR,
          f"- NVD: https://nvd.nist.gov/vuln/detail/{a['cve_id']}",
          f"- Vendor Bulletin: {(advisories or patch or ['n/d'])[0]}",
          f"- PoC / Exploit Reference: {(exploits or ['n/d'])[0]}",
          f"- Dashboard Link: {dash_url.rstrip('/')}/alerts?cve={a['cve_id']}", ""]
    return "\n".join(L)


def build_digest_subject(asset: dict, items: list[tuple]) -> str:
    top = max(items, key=lambda it: it[0]["score"])[0]
    return (f"[ALERT - {sev(top['severity'])}] {len(items)} CVE su {asset['hostname']} "
            f"({asset['network_zone']} | score max {top['score']:.0f})")


def build_digest(asset: dict, items: list[tuple], detail_top: int, ai_block: str | None, dash_url: str) -> str:
    """items = [(alert, cve, kev|None)] già ordinati per score decrescente.
    Riepilogo di tutti gli alert dell'asset + dettaglio completo (5 sezioni) solo per i primi `detail_top`."""
    sev_count: dict[str, int] = {}
    for a, _, _ in items:
        sev_count[a["severity"]] = sev_count.get(a["severity"], 0) + 1
    sev_line = " | ".join(f"{sev(k, False)}: {sev_count[k]}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if k in sev_count)
    L = [BAR, f"DIGEST ALERT - {asset['hostname']}", BAR,
         f"- Asset:               {asset['hostname']} ({asset.get('ip_address') or 'n/d'})",
         f"- Contesto:            Zona: {asset['network_zone']} | Esposto Internet: {'SI' if asset['internet_exposed'] else 'NO'} | "
         f"Criticality: {asset['business_criticality']} | Ambiente: {asset['environment']}",
         f"- Owner:               {asset.get('owner_team') or 'n/d'} | Asset owner: {asset.get('asset_owner') or 'n/d'} ({asset.get('owner_email') or 'n/d'})",
         f"- Nuovi alert:         {len(items)}  ({sev_line})",
         f"- Dashboard:           {dash_url.rstrip('/')}/alerts?q={asset['hostname']}",
         "", BAR, "ELENCO ALERT (ordinati per score)", BAR,
         f"{'SCORE':<6}{'SEV':<9}{'CVE':<18}{'SOFTWARE':<28}{'TAG':<24}FIX"]
    for a, _, _ in items[:100]:
        sw = a["context"]["software"]
        tags = ",".join(a["labels"] + (["KEV"] if a["flags"].get("kev") else []))
        L.append(f"{a['score']:<6.0f}{sev(a['severity']):<9}{a['cve_id']:<18}{(sw['product'] + ' ' + sw['version'])[:26]:<28}{tags[:22]:<24}"
                 f"{('>= ' + a['fixed_version']) if a.get('fixed_version') else 'vedi advisory'}")
    if len(items) > 100:
        L.append(f"... e altri {len(items) - 100} alert (vedi dashboard)")
    n = min(detail_top, len(items))
    L += ["", BAR, f"DETTAGLIO DEI {n} ALERT PIÙ CRITICI" + (" (gli altri sono in dashboard)" if len(items) > n else ""), BAR, ""]
    for i, (a, c, kev) in enumerate(items[:n]):
        L.append(build_body(a, c, kev, ai_block if i == 0 else None, dash_url))
        L.append("")
    return "\n".join(L)
