"""Bundle STIX 2.1 deterministico per una CVE (nessun LLM): vulnerability, report, attack-pattern/intrusion-set collegati per co-citazione.
L'eventuale sintesi AI e' inclusa come 'note' etichettata. Le relazioni di co-citazione NON sono attribuzioni (related-to, confidence bassa)."""
import uuid
from datetime import datetime, timezone

NS = uuid.UUID("6f1b6d0e-3c0b-4f0a-9d53-5a6a0f5f2a11")      # namespace per UUIDv5 stabili


def _id(kind: str, name: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, kind + ':' + name)}"


def _ts(v) -> str:
    if isinstance(v, str):
        try:
            v = datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            v = None
    v = v or datetime.now(timezone.utc)
    if v.tzinfo is None:
        v = v.replace(tzinfo=timezone.utc)
    return v.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{v.microsecond // 1000:03d}Z"


def build_bundle(cve: dict, context: dict | None = None, ai: dict | None = None, producer: str = "Threat Intel Correlator") -> dict:
    """cve: riga del catalogo; context: {actors, groups, techniques, articles}; ai: risultato dell'arricchimento (opzionale)."""
    context = context or {}
    now = _ts(None)
    created = _ts(cve.get("published"))
    modified = _ts(cve.get("last_modified") or cve.get("published"))
    if modified < created:
        modified = created
    ident = {"type": "identity", "spec_version": "2.1", "id": _id("identity", producer), "created": now, "modified": now, "name": producer, "identity_class": "system"}
    cid = cve["cve_id"]
    ext = [{"source_name": "cve", "external_id": cid}] if cid.startswith("CVE-") else [{"source_name": "ghsa", "external_id": cid}]
    if cid.startswith("CVE-"):
        ext.append({"source_name": "nvd", "url": f"https://nvd.nist.gov/vuln/detail/{cid}"})
    for r in (cve.get("refs") or [])[:10]:
        if r.get("url", "").startswith("http"):
            ext.append({"source_name": r.get("source") or "reference", "url": r["url"]})
    vuln = {"type": "vulnerability", "spec_version": "2.1", "id": _id("vulnerability", cid), "created": created, "modified": modified, "created_by_ref": ident["id"],
            "name": cid, "description": (cve.get("description") or "")[:3000], "external_references": ext, "labels": [l.lower() for l in (cve.get("labels") or [])] + (["cisa-kev"] if cve.get("in_kev") else [])}
    objs = [ident, vuln]
    refs = [vuln["id"]]
    for t in context.get("techniques", [])[:15]:
        ap = {"type": "attack-pattern", "spec_version": "2.1", "id": _id("attack-pattern", t["id"]), "created": now, "modified": now, "created_by_ref": ident["id"], "name": t["name"],
              "external_references": [{"source_name": "mitre-attack", "external_id": t["id"], "url": t.get("url") or f"https://attack.mitre.org/techniques/{t['id'].replace('.', '/')}/"}],
              "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": x} for x in t.get("tactics", [])]}
        objs.append(ap); refs.append(ap["id"])
        objs.append(_rel(ident, ap, vuln, "Tecnica citata insieme alla CVE in articoli di threat intelligence (co-citazione, non attribuzione)", now))
    for a in context.get("actors", [])[:10]:
        iset = {"type": "intrusion-set", "spec_version": "2.1", "id": _id("intrusion-set", a["name"]), "created": now, "modified": now, "created_by_ref": ident["id"], "name": a["name"],
                "aliases": a.get("aliases", [])[:10]}
        objs.append(iset); refs.append(iset["id"]); objs.append(_rel(ident, iset, vuln, "Attore citato insieme alla CVE in articoli (co-citazione, non attribuzione)", now))
    for g in context.get("groups", [])[:10]:
        iset = {"type": "intrusion-set", "spec_version": "2.1", "id": _id("intrusion-set", "ransom:" + g["name"]), "created": now, "modified": now, "created_by_ref": ident["id"],
                "name": g["name"], "description": "Gruppo ransomware (elenco RansomLook)", "labels": ["ransomware"]}
        objs.append(iset); refs.append(iset["id"]); objs.append(_rel(ident, iset, vuln, "Gruppo ransomware citato insieme alla CVE in articoli (co-citazione, non attribuzione)", now))
    summary = ((ai or {}).get("executive_summary") or {}).get("en") or cve.get("description") or cid
    report = {"type": "report", "spec_version": "2.1", "id": _id("report", cid), "created": now, "modified": now, "created_by_ref": ident["id"], "name": f"Vulnerability analysis {cid}",
              "description": summary[:3000], "report_types": ["vulnerability"], "published": created, "object_refs": refs}
    objs.append(report)
    if ai and ai.get("executive_summary"):
        objs.append({"type": "note", "spec_version": "2.1", "id": _id("note", cid), "created": now, "modified": now, "created_by_ref": ident["id"], "labels": ["ai-generated"],
                     "abstract": "AI-generated executive summary (not from certified feeds: verify before use)", "content": (ai["executive_summary"].get("en") or "")[:3000], "object_refs": [vuln["id"]]})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, 'bundle:' + cid + now)}", "objects": objs}


def _rel(ident: dict, src: dict, dst: dict, desc: str, now: str) -> dict:
    return {"type": "relationship", "spec_version": "2.1", "id": _id("relationship", src["id"] + dst["id"]), "created": now, "modified": now, "created_by_ref": ident["id"],
            "relationship_type": "related-to", "source_ref": src["id"], "target_ref": dst["id"], "description": desc, "confidence": 30}


def validate(bundle: dict) -> list[str]:
    """Validazione con la libreria ufficiale stix2 (schema 2.1); ritorna l'elenco degli errori (vuoto = valido)."""
    import json
    import stix2
    errs = []
    try:
        stix2.parse(json.dumps(bundle), allow_custom=False, version="2.1")
    except Exception as e:           # stix2 solleva eccezioni diverse per tipo di violazione
        errs.append(str(e)[:300])
    ids = {o["id"] for o in bundle["objects"]}
    for o in bundle["objects"]:
        for k in ("source_ref", "target_ref", "created_by_ref"):
            if k in o and o[k] not in ids:
                errs.append(f"{o['id']}: {k} punta a un oggetto assente")
        for r in o.get("object_refs", []):
            if r not in ids:
                errs.append(f"{o['id']}: object_refs punta a un oggetto assente")
    return errs
