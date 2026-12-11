"""Registro delle licenze/termini d'uso delle fonti, con attribuzione da mostrare in UI.

Stato (`status`):
  verified    termini letti dal sito ufficiale il 2026-12-11; riuso con attribuzione consentito
  unverified  pagina dei termini non leggibile in automatico: NON assumere che l'uso commerciale sia consentito
  restricted  termini letti: uso personale/non commerciale o tutti i diritti riservati
Non e' un parere legale: va confermato dal legale/DPO prima di un uso commerciale (vedi docs/LICENSES.md).
"""
from __future__ import annotations

CHECKED = "2026-12-11"

_V, _U, _R = "verified", "unverified", "restricted"
_BLOG_NOTE = "Si conservano solo titolo, link ed estratto breve; il contenuto completo non e' memorizzato."

REGISTRY: dict[str, dict] = {
    "nvd": dict(status=_U, terms="https://nvd.nist.gov/general/nvd-dashboard", attribution="Dati: National Vulnerability Database (NIST)",
                note="Pagina dei termini non leggibile in automatico. Verificare disclaimer 'not endorsed or certified by NVD'."),
    "kev_backfill": dict(status=_U, terms="https://nvd.nist.gov/general/nvd-dashboard", attribution="Dati: National Vulnerability Database (NIST)", note="Come NVD."),
    "inventory": dict(status=_U, terms="https://nvd.nist.gov/general/nvd-dashboard", attribution="Dati: National Vulnerability Database (NIST)", note="Come NVD."),
    "kev": dict(status=_U, terms="https://www.cisa.gov/known-exploited-vulnerabilities-catalog", attribution="Dati: CISA Known Exploited Vulnerabilities Catalog",
                note="Pagina dei termini CISA non leggibile in automatico (404)."),
    "feed_cisa_ics": dict(status=_U, terms="https://www.cisa.gov/news-events/ics-advisories", attribution="Dati: CISA ICS Advisories", note="Come KEV: termini non verificati."),
    "cve_org": dict(status=_U, terms="https://www.cve.org/Legal/TermsOfUse", attribution="Dati: CVE Program (MITRE / CISA)", note="Pagina letta ma senza testo estraibile."),
    "epss": dict(status=_U, terms="https://www.first.org/epss/data", attribution="EPSS: Exploit Prediction Scoring System, FIRST.org",
                 note="FIRST dichiara i dati gratuiti e senza registrazione; non e' stata trovata una licenza esplicita su uso commerciale o attribuzione. Per prudenza si cita la fonte."),
    "euvd": dict(status=_U, terms="https://euvd.enisa.europa.eu/", attribution="Dati: ENISA European Vulnerability Database (EUVD)",
                 note="Legal notice ENISA (404) e sito EUVD non disponibili alla lettura: termini di riuso da verificare."),
    "osv_enrich": dict(status=_V, terms="https://google.github.io/osv.dev/data/", attribution="Dati: OSV.dev e GitHub Advisory Database (CC BY 4.0)",
                       note="Licenza per singola fonte: GHSA, Red Hat, Debian CC BY 4.0; Ubuntu e Alpine CC BY-SA 4.0; Chainguard/Wolfi CC BY-NC-ND 4.0 (non commerciale). La piattaforma non filtra per fonte: verificare."),
    "osv_inventory": dict(status=_V, terms="https://google.github.io/osv.dev/data/", attribution="Dati: OSV.dev e GitHub Advisory Database (CC BY 4.0)", note="Come la fonte OSV precedente: licenza per singola fonte, vedi sopra."),
    "feed_cert_eu": dict(status=_V, terms="https://cert.europa.eu/legal-notice", attribution="Fonte: CERT-EU (CC BY 4.0)",
                         note="CC BY 4.0 salvo diversa indicazione; esclusi marchi e loghi. Indicare le modifiche."),
    "feed_cert_agid": dict(status=_V, terms="https://cert-agid.gov.it/note-legali/", attribution="Fonte: CERT-AgID (CC BY 4.0)",
                           note="CC BY 4.0 salvo diversa indicazione; citare la fonte e, ove possibile, l'indirizzo della pagina originale."),
    "feed_ncsc_uk": dict(status=_U, terms="https://www.ncsc.gov.uk/", attribution="Fonte: NCSC UK",
                         note="Pagina copyright non leggibile (404): la Open Government Licence non e' stata confermata."),
    "ransomlook": dict(status=_V, terms="https://ransomlook.io/about", attribution="Dati: RansomLook (CC BY 4.0), ransomlook.io",
                       note="CC BY 4.0 per contenuti e API di ransomlook.io; le fonti esterne che aggrega possono avere condizioni proprie. Si conservano solo nomi dei gruppi e conteggi."),
    "attack": dict(status=_V, terms="https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt",
                   attribution="© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
                   note="Licenza MITRE royalty-free anche per uso commerciale, con obbligo di riprodurre copyright e testo della licenza."),
    "osint_unit42": dict(status=_R, terms="https://www.paloaltonetworks.com/legal-notices/terms-of-use", attribution="Fonte: Unit 42, Palo Alto Networks",
                         note="Termini letti: uso personale e non commerciale, riproduzione non consentita senza autorizzazione scritta. " + _BLOG_NOTE),
    "osint_microsoft": dict(status=_R, terms="https://www.microsoft.com/en-us/legal/terms-of-use", attribution="Fonte: Microsoft Security Blog",
                            note="Termini generali Microsoft: servizi 'per uso personale e non commerciale'. " + _BLOG_NOTE),
    "osint_dfir": dict(status=_R, terms="https://thedfirreport.com/", attribution="Fonte: The DFIR Report",
                       note="Nessuna licenza aperta trovata: '(c) The DFIR Report. All Rights Reserved.' " + _BLOG_NOTE),
    "osint_talos": dict(status=_U, terms="https://blog.talosintelligence.com/", attribution="Fonte: Cisco Talos",
                        note="Termini non trovati; il sito riporta 'All rights reserved'. " + _BLOG_NOTE),
    "osint_socket": dict(status=_U, terms="https://socket.dev/terms-of-service", attribution="Fonte: Socket", note="Pagina dei termini non accessibile (403). " + _BLOG_NOTE),
    "osint_bleeping": dict(status=_U, terms="https://www.bleepingcomputer.com/terms-of-use/", attribution="Fonte: BleepingComputer",
                           note="Pagina dei termini non accessibile (403). " + _BLOG_NOTE),
    "osint_securelist": dict(status=_U, terms="https://securelist.com/", attribution="Fonte: Securelist (Kaspersky GReAT)", note="Sito non raggiungibile; collector disattivato. " + _BLOG_NOTE),
}

STATUS_LABEL = {_V: "verificata", _U: "non verificata", _R: "restrittiva"}


def info(source_id: str) -> dict | None:
    r = REGISTRY.get(source_id)
    return {**r, "status_label": STATUS_LABEL[r["status"]], "checked": CHECKED} if r else None
