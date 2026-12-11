"""Sintesi opzionale via API Claude: query di hunting specifiche per software/versione. Mai bloccante."""
import logging

import httpx

from tic.settings import env

log = logging.getLogger("notification.ai")


async def hunting_suggestions(a: dict, c: dict) -> str | None:
    key = env("ANTHROPIC_API_KEY")
    if not key:
        return None
    sw, asset = a["context"]["software"], a["context"]["asset"]
    prompt = (
        f"Sei un analista SOC. Per {a['cve_id']} su {sw['vendor']} {sw['product']} {sw['version']} "
        f"(host {asset['os_name'] or 'OS ignoto'}), descrizione: {c.get('description', '')[:1200]}\n"
        "Scrivi in italiano, in max 12 righe di testo semplice: (1) log specifici da ispezionare, (2) 2 query SIEM "
        "(KQL e Splunk) per cercare tentativi di sfruttamento, (3) segnali di persistenza tipici. "
        "Non inventare IOC (hash/IP/domini) che non conosci con certezza: se non li conosci scrivi 'non noti'.")
    try:
        async with httpx.AsyncClient(timeout=45) as h:
            r = await h.post("https://api.anthropic.com/v1/messages",
                             headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                             json={"model": env("ANTHROPIC_MODEL", "claude-sonnet-5-5"), "max_tokens": 900,
                                   "messages": [{"role": "user", "content": prompt}]})
            r.raise_for_status()
            text = "".join(b.get("text", "") for b in r.json()["content"])
            return "\n".join("  " + ln for ln in text.splitlines())
    except Exception as e:
        log.warning("Sintesi AI non disponibile: %s", e)
        return None
