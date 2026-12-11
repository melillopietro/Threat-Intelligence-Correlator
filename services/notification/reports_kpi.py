"""Categorie di report predefinite con KPI. Ogni builder ritorna (righe_per_CSV, testo)."""
from datetime import datetime, timezone

from tic import sla
from tic.i18n import sev, status as status_it
from tic.settings import env

CATEGORIES = {
    "stato_alert": ("Stato delle vulnerabilità (generale)", False),
    "cve_gestite": ("CVE gestite nel mese - KPI", True),
    "kev_esposizione": ("Esposizione e sfruttamento attivo (KEV)", False),
    "patch_priority": ("Piano di patch prioritario", False),
    "vendor": ("Rischio per vendor", False),
    "executive": ("Relazione esecutiva NIS2/DORA", True),
}
SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
BAR = "=" * 70
H = lambda t: f"{BAR}\n{t}\n{BAR}"
pct = lambda a, b: f"{(100 * a / b):.0f}%" if b else "n/d"
days = lambda d: f"{d:.1f}"
CSV_COLS = ("a.id, a.cve_id, a.severity, a.score, a.status, a.labels, a.flags, a.fixed_version, a.confidence, a.first_seen, a.last_seen, "
            "a.resolved_at, a.ack_due, a.resolve_due, a.acknowledged_at, a.note, a.context, c.epss, c.cvss_score")


def _age(a: dict, now: datetime) -> float:
    return (now - a["first_seen"]).total_seconds() / 86400


async def cve_gestite(pool, tenant: str, tname: str, start: datetime, end: datetime, label: str, dash: str):
    now = datetime.now(timezone.utc)
    cfg = await sla.effective(pool, tenant)
    handled = [dict(r) for r in await pool.fetch(
        f"SELECT {CSV_COLS} FROM alerts a JOIN cves c USING (cve_id) WHERE a.tenant_id=$1 AND "
        "((a.status IN ('resolved','false_positive') AND a.resolved_at >= $2 AND a.resolved_at < $3) OR "
        " (a.status='acknowledged' AND a.updated_at >= $2 AND a.updated_at < $3)) ORDER BY a.resolved_at NULLS LAST, a.score DESC", tenant, start, end)]
    cnt = lambda where, *a: pool.fetch(f"SELECT severity, count(*) AS n FROM alerts WHERE tenant_id=$1 AND {where} GROUP BY 1", tenant, *a)
    new_by = {r["severity"]: r["n"] for r in await cnt("first_seen >= $2 AND first_seen < $3", start, end)}
    open_start = {r["severity"]: r["n"] for r in await cnt("first_seen < $2 AND (resolved_at IS NULL OR resolved_at >= $2)", start)}
    open_end = {r["severity"]: r["n"] for r in await cnt("first_seen < $2 AND (resolved_at IS NULL OR resolved_at >= $2)", end)}
    open_now = [dict(r) for r in await pool.fetch(
        "SELECT a.cve_id, a.severity, a.score, a.status, a.first_seen, a.ack_due, a.resolve_due, a.context FROM alerts a WHERE a.tenant_id=$1 AND a.status IN ('open','acknowledged')", tenant)]
    resolved = [h for h in handled if h["status"] == "resolved"]
    fp = [h for h in handled if h["status"] == "false_positive"]
    ack = [h for h in handled if h["status"] == "acknowledged"]
    auto = [h for h in resolved if "risolto automaticamente" in (h.get("note") or "")]
    ttr = lambda h: (h["resolved_at"] - h["first_seen"]).total_seconds() / 86400
    res_ok = lambda h: bool(h.get("resolve_due")) and h["resolved_at"] <= h["resolve_due"]
    taken = [h for h in handled if h.get("acknowledged_at") and h.get("ack_due")]
    ack_ok = lambda h: h["acknowledged_at"] <= h["ack_due"]
    # fuori SLA ora: gestione scaduta, oppure ancora aperta oltre la scadenza di presa in carico
    overdue = sorted((a for a in open_now if (a["resolve_due"] and now > a["resolve_due"]) or (a["status"] == "open" and a["ack_due"] and now > a["ack_due"])),
                     key=lambda a: (SEVS.index(a["severity"]), a["resolve_due"] or now))
    late_h = lambda a: (now - (a["resolve_due"] if a["resolve_due"] and now > a["resolve_due"] else a["ack_due"])).total_seconds() / 3600
    tot_new, tot_os, tot_oe = sum(new_by.values()), sum(open_start.values()), sum(open_end.values())
    mttr = sum(ttr(h) for h in resolved) / len(resolved) if resolved else None
    sla_ok = sum(1 for h in resolved if res_ok(h))
    L = [H(f"KPI - CVE GESTITE NEL MESE {label}"), f"Cliente: {tname}", f"Generato: {now.astimezone().strftime('%d/%m/%Y %H:%M')}", "",
         H("1. KPI DI SINTESI"),
         f"- Backlog a inizio mese:               {tot_os}", f"- Nuove vulnerabilità nel mese:        {tot_new}",
         f"- CVE gestite nel mese:                {len(handled)}   (risolte {len(resolved)}, di cui {len(auto)} automatiche | falsi positivi {len(fp)} | prese in carico {len(ack)})",
         f"- Backlog a fine mese:                 {tot_oe}", f"- Tasso di gestione:                   {pct(len(handled), tot_os + tot_new)}   (gestite / (backlog iniziale + nuove))",
         f"- Tempo medio di risoluzione (MTTR):   {days(mttr) + ' giorni' if mttr is not None else 'n/d'}",
         f"- Presa in carico entro SLA:           {pct(sum(1 for h in taken if ack_ok(h)), len(taken))}   ({sum(1 for h in taken if ack_ok(h))}/{len(taken)})",
         f"- Gestione (chiusura) entro SLA:       {pct(sla_ok, len(resolved))}   ({sla_ok}/{len(resolved)})",
         f"- Fuori SLA ora:                       {len(overdue)}", "",
         H("2. DETTAGLIO PER SEVERITÀ"),
         f"{'Severità':<10}{'Nuove':>7}{'Gestite':>9}{'Aperte fine':>13}{'MTTR (gg)':>11}{'Presa SLA':>11}{'Gest. SLA':>11}  Obiettivo (presa / gestione)"]
    for s_ in SEVS:
        hs = [h for h in handled if h["severity"] == s_]; rs = [h for h in resolved if h["severity"] == s_]; ts = [h for h in taken if h["severity"] == s_]
        L.append(f"{sev(s_, False):<10}{new_by.get(s_, 0):>7}{len(hs):>9}{open_end.get(s_, 0):>13}{days(sum(ttr(h) for h in rs) / len(rs)) if rs else '-':>11}"
                 f"{pct(sum(1 for h in ts if ack_ok(h)), len(ts)):>11}{pct(sum(1 for h in rs if res_ok(h)), len(rs)):>11}  {sla.fmt_hours(cfg[s_]['ack_hours'])} / {sla.fmt_hours(cfg[s_]['resolve_hours'])}")
    L += ["", H("3. FUORI SLA (priorità)")]
    L += [f"- {a['cve_id']:<16}{sev(a['severity']):<9} {a['context']['asset']['hostname'][:30]:<31}{a['context']['software']['product']} {a['context']['software']['version']}  "
          f"(scaduta da {late_h(a):.0f} h, {'gestione' if a['resolve_due'] and now > a['resolve_due'] else 'presa in carico'})" for a in overdue[:10]] or ["- Nessuna vulnerabilità fuori SLA."]
    L += ["", H("4. ULTIME CVE GESTITE")]
    L += [f"- {(h['resolved_at'] or h['last_seen']).strftime('%d/%m')}  {h['cve_id']:<16}{status_it(h['status']):<15}{h['context']['asset']['hostname'][:28]:<29}{sev(h['severity'])}"
          for h in sorted(handled, key=lambda h: h["resolved_at"] or h["last_seen"], reverse=True)[:15]] or ["- Nessuna CVE gestita nel periodo."]
    L += ["", H("5. NOTE METODOLOGICHE"),
          "- «Gestita» = alert risolto, classificato falso positivo, oppure preso in carico nel periodo. Le risoluzioni automatiche (software aggiornato/rimosso) sono indicate a parte.",
          "- Gli obiettivi SLA (ore dalla prima rilevazione, per severità) si impostano in Amministrazione e possono essere diversi per cliente; la colonna Obiettivo mostra quelli in vigore.",
          "- Lo storico degli stati non è conservato: il backlog a inizio/fine mese è ricostruito da prima rilevazione e data di chiusura; le «prese in carico» sono datate al primo cambio di stato.",
          f"- Dettaglio e CSV completo (CVE gestite del periodo): {dash.rstrip('/')}/reports", ""]
    return handled, "\n".join(L)


async def _open_rows(pool, tenant: str, extra: str = ""):
    return [dict(r) for r in await pool.fetch(
        f"SELECT {CSV_COLS}, k.due_date, k.ransomware_use FROM alerts a JOIN cves c USING (cve_id) LEFT JOIN kev k USING (cve_id) "
        f"WHERE a.tenant_id=$1 AND a.status='open' {extra} ORDER BY a.score DESC, a.cve_id", tenant)]


async def kev_esposizione(pool, tenant: str, tname: str, dash: str):
    rows = await _open_rows(pool, tenant, "AND (a.flags->>'kev')::boolean")
    today = datetime.now(timezone.utc).date()
    exposed = [r for r in rows if r["context"]["asset"]["internet_exposed"]]
    overdue = [r for r in rows if r["due_date"] and r["due_date"] < today]
    ransom = [r for r in rows if (r.get("ransomware_use") or "").lower() == "known"]
    L = [H("ESPOSIZIONE E SFRUTTAMENTO ATTIVO (CISA KEV)"), f"Cliente: {tname}", "", H("1. KPI"),
         f"- Vulnerabilità KEV aperte:                 {len(rows)}", f"- di cui su asset esposti a Internet:        {len(exposed)}",
         f"- con scadenza remediation CISA superata:   {len(overdue)}", f"- usate in campagne ransomware note:        {len(ransom)}",
         f"- Asset coinvolti:                          {len({(r['context']['asset']['asset_id']) for r in rows})}", "", H("2. ELENCO (esposte per prime)")]
    for r in sorted(rows, key=lambda r: (not r["context"]["asset"]["internet_exposed"], r["due_date"] or today))[:25]:
        a, s = r["context"]["asset"], r["context"]["software"]
        late = f"SCADUTA da {(today - r['due_date']).days} gg" if r["due_date"] and r["due_date"] < today else f"scade il {r['due_date']}" if r["due_date"] else "scadenza n/d"
        L.append(f"- {r['cve_id']:<16}{a['hostname'][:28]:<29}{'[INTERNET] ' if a['internet_exposed'] else '           '}{s['product']} {s['version']}  {late}"
                 + ("  [RANSOMWARE]" if (r.get("ransomware_use") or "").lower() == "known" else "")
                 + f"  | owner: {a.get('asset_owner') or a.get('owner_team') or 'n/d'}")
    L += ["", "- Azione richiesta: applicare il patch o la mitigazione del vendor entro la scadenza CISA; per i dettagli tecnici apri l'alert nella piattaforma.", f"- Dettaglio: {dash.rstrip('/')}/alerts", ""]
    return rows, "\n".join(L)


async def patch_priority(pool, tenant: str, tname: str, dash: str):
    from .reports import _vkey
    cfg = await sla.effective(pool, tenant)
    rows = await _open_rows(pool, tenant)
    groups: dict[tuple, dict] = {}
    for r in rows:
        a, s = r["context"]["asset"], r["context"]["software"]
        g = groups.setdefault((a["hostname"], s["vendor"], s["product"], s["version"]), {"n": 0, "kev": 0, "max": 0, "fix": "", "exp": a["internet_exposed"], "own": a.get("asset_owner") or a.get("owner_team") or "n/d",
                                                                                       "sev": "LOW"})
        g["n"] += 1; g["kev"] += bool(r["flags"].get("kev")); g["max"] = max(g["max"], r["score"])
        if SEVS.index(r["severity"]) < SEVS.index(g["sev"]): g["sev"] = r["severity"]
        if r["fixed_version"] and _vkey(r["fixed_version"]) > _vkey(g["fix"]): g["fix"] = r["fixed_version"]
    L = [H("PIANO DI PATCH PRIORITARIO"), f"Cliente: {tname}", "Un aggiornamento per prodotto chiude più CVE: l'elenco è ordinato per score massimo.", "",
         f"{'#':<3}{'Asset':<28}{'Software':<26}{'Aggiornare a':<14}{'CVE':>4}{'KEV':>5}{'Score':>7}  {'Finestra':<9} Owner"]
    for i, ((host, vendor, prod, ver), g) in enumerate(sorted(groups.items(), key=lambda kv: (-kv[1]["max"], -kv[1]["n"]))[:25], 1):
        window = "24-72 h" if g["kev"] and g["exp"] else sla.fmt_hours(cfg[g["sev"]]["resolve_hours"])
        L.append(f"{i:<3}{host[:27]:<28}{(prod + ' ' + ver)[:25]:<26}{('>= ' + g['fix']) if g['fix'] else 'vedi vendor':<14}{g['n']:>4}{g['kev']:>5}{g['max']:>7.0f}  {window:<9} {g['own']}")
    L += ["", "- «Finestra» = tempo massimo consigliato: 24-72 h per KEV su asset esposti a Internet, altrimenti l'obiettivo SLA di gestione della severità più alta (impostazioni SLA).",
          f"- Per ogni asset trovi verifiche tecniche, mitigazioni e controlli post-patch nel dettaglio alert: {dash.rstrip('/')}/alerts", ""]
    return rows, "\n".join(L)


async def vendor_risk(pool, tenant: str, tname: str, dash: str):
    rows = await _open_rows(pool, tenant)
    by: dict[str, dict] = {}
    for r in rows:
        v = r["context"]["software"]["vendor"]
        g = by.setdefault(v, {"n": 0, "CRITICAL": 0, "HIGH": 0, "kev": 0, "max": 0, "assets": set()})
        g["n"] += 1; g["kev"] += bool(r["flags"].get("kev")); g["max"] = max(g["max"], r["score"]); g["assets"].add(r["context"]["asset"]["asset_id"])
        if r["severity"] in ("CRITICAL", "HIGH"): g[r["severity"]] += 1
    L = [H("RISCHIO PER VENDOR"), f"Cliente: {tname}", "", f"{'Vendor':<26}{'Alert':>6}{'Critica':>9}{'Alta':>6}{'KEV':>5}{'Asset':>7}{'Score max':>11}"]
    for v, g in sorted(by.items(), key=lambda kv: (-kv[1]["CRITICAL"], -kv[1]["max"], -kv[1]["n"]))[:25]:
        L.append(f"{v[:25]:<26}{g['n']:>6}{g['CRITICAL']:>9}{g['HIGH']:>6}{g['kev']:>5}{len(g['assets']):>7}{g['max']:>11.0f}")
    L += ["", f"- Totale vendor con vulnerabilità aperte: {len(by)}   |   alert aperti: {len(rows)}", f"- Dettaglio: {dash.rstrip('/')}/alerts", ""]
    return rows, "\n".join(L)
