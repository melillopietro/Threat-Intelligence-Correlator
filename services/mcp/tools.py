"""Strumenti MCP: strato sottile sulle API interne (ingestion e matching). L'isolamento per cliente e' applicato dai servizi (X-Tenant + RLS)."""
import json

import httpx

from tic.http import internal_headers
from tic.settings import env

MAX_CHARS = 60000


class ToolError(Exception):
    pass


def _obj(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


TENANT = {"type": "string", "description": "Client slug. Only for platform-wide (MSSP) keys; keys bound to a client always use that client."}
TOOLS = [
    {"name": "list_alerts", "description": "List vulnerability alerts (CVE matched against the client's asset/software inventory), highest score first.",
     "inputSchema": _obj({"status": {"type": "string", "enum": ["open", "acknowledged", "resolved", "false_positive"]}, "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                          "vendor": {"type": "string"}, "q": {"type": "string", "description": "CVE id, hostname or product"}, "limit": {"type": "integer", "minimum": 1, "maximum": 50}, "tenant": TENANT})},
    {"name": "get_cve_details", "description": "Enriched details for one CVE or GHSA id: scores, EPSS, KEV, remediation, technical verification/mitigation guidance, EUVD/OSV, institutional advisories, "
     "threat context (articles, ransomware groups, ATT&CK techniques - co-mentions, not attribution) and the AI summary when available.",
     "inputSchema": _obj({"cve_id": {"type": "string", "description": "e.g. CVE-2024-3400"}}, ["cve_id"])},
    {"name": "get_client_posture", "description": "Security posture summary: open alerts by severity, CISA KEV matches, internet-exposed assets at risk, top assets. With a platform-wide key and no tenant, returns one row per client.",
     "inputSchema": _obj({"tenant": TENANT})},
    {"name": "search_cves_by_vendor", "description": "Search the global CVE catalog by vendor name (normalized, e.g. 'paloaltonetworks', 'f5'), optionally filtering by minimum CVSS or CISA KEV.",
     "inputSchema": _obj({"vendor": {"type": "string"}, "min_cvss": {"type": "number", "minimum": 0, "maximum": 10}, "kev": {"type": "boolean"}, "q": {"type": "string"},
                          "limit": {"type": "integer", "minimum": 1, "maximum": 50}}, ["vendor"])},
    {"name": "get_patch_priorities", "description": "Patch plan: one row per asset/software with the version to upgrade to, number of CVEs fixed, KEV count, maximum score and recommended time window.",
     "inputSchema": _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 50}, "tenant": TENANT})},
    {"name": "export_stix_bundle", "description": "STIX 2.1 bundle (validated) for a CVE: vulnerability, report, related ATT&CK techniques and intrusion sets (related-to, low confidence).",
     "inputSchema": _obj({"cve_id": {"type": "string"}}, ["cve_id"])},
]


async def _get(base: str, path: str, tenant: str | None, **params):
    headers = internal_headers() | ({"X-Tenant": tenant} if tenant else {})
    async with httpx.AsyncClient(timeout=60) as c:
        r = await c.get(base + path, headers=headers, params={k: v for k, v in params.items() if v is not None})
    if r.status_code == 404:
        raise ToolError("Non trovato")
    if r.status_code >= 400:
        raise ToolError(f"Servizio interno: HTTP {r.status_code}")
    return r.json()


def resolve_tenant(key: dict, args: dict) -> str | None:
    """Chiave legata a un cliente: sempre quel cliente. Chiave MSSP: il tenant richiesto, altrimenti tutti."""
    asked = (args.get("tenant") or "").strip().lower() or None
    if key["tenant"]:
        if asked and asked != key["tenant"]:
            raise ToolError("Questa chiave e' limitata a un solo cliente")
        return key["tenant"]
    return asked


def _cap(data) -> str:
    s = json.dumps(data, ensure_ascii=False, default=str)
    return s if len(s) <= MAX_CHARS else s[:MAX_CHARS] + f'... [troncato a {MAX_CHARS} caratteri]'


async def call(name: str, args: dict, key: dict):
    ing, mat = env("INGESTION_URL", required=True), env("MATCHING_URL", required=True)
    t = resolve_tenant(key, args)
    lim = lambda d: max(1, min(int(args.get("limit", d)), 50))
    if name == "list_alerts":
        d = await _get(mat, "/alerts", t, status=args.get("status", "open"), severity=args.get("severity"), vendor=args.get("vendor"), q=args.get("q"), limit=lim(20))
        return {"total": d["total"], "alerts": [{"id": a["id"], "tenant": a["tenant_id"], "cve_id": a["cve_id"], "severity": a["severity"], "score": round(a["score"]), "status": a["status"],
                                                   "hostname": a["hostname"], "product": f"{a['product']} {a['version']}", "labels": a["labels"] + (["KEV"] if a["flags"].get("kev") else []),
                                                   "internet_exposed": a["internet_exposed"], "fixed_version": a["fixed_version"], "first_seen": a["first_seen"]} for a in d["items"]]}
    if name == "get_cve_details":
        cid = str(args.get("cve_id", "")).strip()
        if not cid:
            raise ToolError("cve_id obbligatorio")
        d = await _get(ing, f"/cves/{cid}", None)
        ctx = await _get(ing, f"/cves/{cid}/context", None)
        ai = await _get(ing, f"/cves/{cid}/ai", None)
        rem = d.get("remediation", {})
        tech = d.get("technical", {})
        return {"cve_id": d["cve_id"], "source": d.get("source"), "description": (d.get("description") or "")[:1500], "published": d.get("published"), "cvss": d.get("cvss_score"),
                "cvss4": d.get("cvss4_score"), "cvss3": d.get("cvss3_score"), "epss": d.get("epss"), "in_cisa_kev": d.get("in_kev"), "kev": d.get("kev"), "labels": d.get("labels"), "cwes": d.get("cwes"),
                "early_warning_s1": d.get("signal"), "euvd": d.get("euvd") and {"id": d["euvd"]["euvd_id"], "exploited": d["euvd"]["exploited"]}, "osv": d.get("osv"),
                "remediation": {"fixed_versions": rem.get("fixed_versions", [])[:8], "vendor_solutions": (rem.get("solutions") or [])[:2], "vendor_workarounds": (rem.get("workarounds") or [])[:2]},
                "technical_guidance": {"verify_affected": tech.get("verify", [])[:4], "mitigations": tech.get("mitigations", [])[:5], "detection": tech.get("detection", [])[:3], "post_patch": tech.get("post_patch", [])},
                "institutional_advisories": [{"source": a["source"], "title": a["title"], "url": a["url"]} for a in d.get("advisories_ext", [])[:8]],
                "threat_context": {"note": ctx.get("note"), "ransomware_groups": [g["name"] for g in ctx.get("groups", [])], "actors": [a["name"] for a in ctx.get("actors", [])],
                                   "attack_techniques": [f"{x['id']} {x['name']}" for x in ctx.get("techniques", [])], "articles": [{"source": a["source"], "title": a["title"], "url": a["url"]} for a in ctx.get("articles", [])[:6]]},
                "ai_summary": (ai.get("result") or {}).get("executive_summary") if ai.get("available") else None}
    if name == "get_client_posture":
        s = await _get(mat, "/alerts/summary", t)
        out = {"scope": t or "all clients", "open_alerts": s["open_total"], "acknowledged": s.get("acknowledged"), "by_severity": s["by_severity"], "cisa_kev_open": s["kev_open"],
               "internet_exposed_assets_at_risk": s["exposed_assets_at_risk"], "top_assets": [{"tenant": a["tenant_id"], "hostname": a["hostname"], "alerts": a["n"], "max_score": round(a["max_score"]), "internet_exposed": a["exposed"]} for a in s["top_assets"]]}
        if not t:
            out["clients"] = await _get(mat, "/tenants/overview", None)
        out["data_quality"] = (await _get(ing, "/collectors/quality", None))["overall"]
        return out
    if name == "search_cves_by_vendor":
        v = str(args.get("vendor", "")).strip()
        if not v:
            raise ToolError("vendor obbligatorio")
        d = await _get(ing, "/cves", None, vendor=v, min_cvss=args.get("min_cvss"), kev=args.get("kev"), q=args.get("q"), limit=lim(20), sort="cvss_score", dir="desc")
        return {"total": d["total"], "cves": [{"cve_id": c["cve_id"], "cvss": c["cvss_score"], "epss": c["epss"], "kev": c["in_kev"], "labels": c["labels"], "published": c["published"], "summary": (c["summary"] or "")[:200]} for c in d["items"]]}
    if name == "get_patch_priorities":
        return await _get(mat, "/alerts/patch-priorities", t, limit=lim(15))
    if name == "export_stix_bundle":
        cid = str(args.get("cve_id", "")).strip()
        if not cid:
            raise ToolError("cve_id obbligatorio")
        return await _get(ing, f"/cves/{cid}/stix", None)
    raise KeyError(name)
