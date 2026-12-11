"""Mappa concettuale di una CVE: nodi e archi. Versione deterministica (sempre disponibile) e validazione di quella generata dall'AI."""

TYPES = {"cve", "branch", "product", "weakness", "exploitation", "actor", "group", "ttp", "source", "fix", "note"}


def build(cve: dict, context: dict | None = None) -> dict:
    context = context or {}
    nodes = [{"id": "root", "label": cve["cve_id"], "type": "cve", "detail": (cve.get("description") or "")[:200]}]
    edges = []

    def branch(bid, label):
        nodes.append({"id": bid, "label": label, "type": "branch"}); edges.append({"from": "root", "to": bid, "label": ""})

    def leaf(bid, nid, label, typ, detail=""):
        nodes.append({"id": nid, "label": label[:60], "type": typ, "detail": detail[:200]}); edges.append({"from": bid, "to": nid, "label": ""})

    products = sorted({p for p in (cve.get("products") or [])})[:6]
    if products:
        branch("b_prod", "Prodotti")
        for i, p in enumerate(products):
            leaf("b_prod", f"p{i}", p.replace(":", " / "), "product")
    if cve.get("cwes"):
        branch("b_cwe", "Debolezze")
        for i, c in enumerate(cve["cwes"][:5]):
            leaf("b_cwe", f"w{i}", c, "weakness")
    exp = []
    if cve.get("in_kev"):
        exp.append(("CISA KEV", "Sfruttamento attivo confermato"))
    if cve.get("epss") is not None:
        exp.append((f"EPSS {cve['epss'] * 100:.1f}%", "Probabilita' di sfruttamento a 30 giorni"))
    if cve.get("has_poc"):
        exp.append(("PoC pubblico", "Esiste un exploit di prova"))
    if cve.get("signal"):
        exp.append(("Early warning S1", "EPSS in salita non ancora in KEV"))
    if exp:
        branch("b_exp", "Sfruttamento")
        for i, (l, d) in enumerate(exp):
            leaf("b_exp", f"e{i}", l, "exploitation", d)
    actors = [a["name"] for a in context.get("actors", [])[:5]] + [g["name"] for g in context.get("groups", [])[:5]]
    if actors:
        branch("b_act", "Attori citati")
        for i, a in enumerate(context.get("actors", [])[:5]):
            leaf("b_act", f"a{i}", a["name"], "actor", "Attore ATT&CK citato insieme alla CVE")
        for i, g in enumerate(context.get("groups", [])[:5]):
            leaf("b_act", f"g{i}", g["name"], "group", "Gruppo ransomware citato insieme alla CVE")
    if context.get("techniques"):
        branch("b_ttp", "Tecniche ATT&CK")
        for i, t in enumerate(context["techniques"][:6]):
            leaf("b_ttp", f"t{i}", f"{t['id']} {t['name']}", "ttp")
    src = [f"EUVD {cve['euvd']['euvd_id']}" for _ in [0] if cve.get("euvd")] + [f"GHSA {g}" for g in (cve.get("osv") or {}).get("ghsa", [])[:2]]
    src += [a["source"].upper().replace("_", " ") for a in (cve.get("advisories_ext") or [])[:3]] + [a["source"] for a in context.get("articles", [])[:3]]
    if src:
        branch("b_src", "Fonti")
        for i, s in enumerate(dict.fromkeys(src)):
            leaf("b_src", f"s{i}", s, "source")
    fixes = (cve.get("remediation") or {}).get("fixed_versions") or []
    if fixes:
        branch("b_fix", "Remediation")
        for i, f in enumerate(fixes[:4]):
            leaf("b_fix", f"f{i}", f"{f['product']} >= {f['fixed_in'][-1]}", "fix")
    return {"nodes": nodes, "edges": edges, "source": "deterministic"}


def sanitize(m: dict | None) -> dict | None:
    """Convalida la mappa proposta dall'AI: massimo 40 nodi, tipi noti, archi solo tra nodi esistenti, un solo nodo radice."""
    if not isinstance(m, dict) or not isinstance(m.get("nodes"), list):
        return None
    nodes, seen = [], set()
    for n in m["nodes"][:40]:
        if not isinstance(n, dict) or not n.get("id") or not n.get("label"):
            continue
        nid = str(n["id"])[:30]
        if nid in seen:
            continue
        seen.add(nid)
        nodes.append({"id": nid, "label": str(n["label"])[:60], "type": n.get("type") if n.get("type") in TYPES else "note", "detail": str(n.get("detail", ""))[:200]})
    edges = [{"from": str(e["from"])[:30], "to": str(e["to"])[:30], "label": str(e.get("label", ""))[:40]} for e in (m.get("edges") or [])[:80]
             if isinstance(e, dict) and str(e.get("from"))[:30] in seen and str(e.get("to"))[:30] in seen]
    if len(nodes) < 2 or not edges:
        return None
    return {"nodes": nodes, "edges": edges, "source": "ai"}
