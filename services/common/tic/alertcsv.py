"""CSV degli alert (report allegati e export dalla UI): intestazioni e valori in italiano, BOM UTF-8 per Excel."""
import csv
import io

from .i18n import criticality, match, sev, sla_status, status, yesno

HEADERS = ["CVE", "Severità", "Score", "Stato", "ID asset", "Hostname", "Indirizzo IP", "Zona di rete", "Esposto a Internet", "Criticità",
           "Team responsabile", "Asset owner", "Email responsabile", "Vendor", "Prodotto", "Versione", "Versione corretta", "Tag", "CISA KEV", "CVSS", "EPSS",
           "Tipo di match", "Prima rilevazione", "Ultima rilevazione", "Data chiusura", "SLA presa in carico entro", "SLA gestione entro", "Stato SLA"]


def alerts_to_csv(rows: list[dict]) -> str:
    out = io.StringIO()
    out.write("﻿")          # BOM UTF-8: Excel legge correttamente gli accenti
    w = csv.writer(out)
    w.writerow(HEADERS)
    for r in rows:
        a, s = r["context"]["asset"], r["context"]["software"]
        w.writerow([r["cve_id"], sev(r["severity"], False), round(r["score"]), status(r["status"]), a["asset_id"], a["hostname"], a.get("ip_address"),
                    a["network_zone"], yesno(a["internet_exposed"]), criticality(a["business_criticality"]), a.get("owner_team"), a.get("asset_owner"), a.get("owner_email"),
                    s["vendor"], s["product"], s["version"], r["fixed_version"] or "", " ".join(r["labels"]), yesno(r["flags"].get("kev")),
                    r["cvss_score"], r["epss"], match(r["confidence"]), r["first_seen"].isoformat(), r["last_seen"].isoformat(), r["resolved_at"].isoformat() if r.get("resolved_at") else "",
                    r["ack_due"].isoformat() if r.get("ack_due") else "", r["resolve_due"].isoformat() if r.get("resolve_due") else "", sla_status(r.get("sla_status") or "na")])
    return out.getvalue()
