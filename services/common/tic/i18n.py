"""Etichette italiane per severità e stati. I valori interni (CRITICAL, open, ...) restano quelli delle API."""

SEVERITY = {"CRITICAL": "Critica", "HIGH": "Alta", "MEDIUM": "Media", "LOW": "Bassa"}
ALERT_STATUS = {"open": "aperto", "acknowledged": "in carico", "resolved": "risolto", "false_positive": "falso positivo"}


def sev(s: str, upper: bool = True) -> str:
    t = SEVERITY.get(s, s)
    return t.upper() if upper else t


def status(s: str) -> str:
    return ALERT_STATUS.get(s, s)

CRITICALITY = {"critical": "critica", "high": "alta", "medium": "media", "low": "bassa"}
MATCH = {"cpe_exact": "CPE esatto", "vendor_product_version": "vendor + prodotto + versione", "osv_package_name": "pacchetto OSV (per nome)"}


def yesno(v) -> str:
    return "Sì" if v else "No"


def criticality(s: str) -> str:
    return CRITICALITY.get(s, s)


def match(s: str) -> str:
    return MATCH.get(s, s)

SLA_STATUS = {"ok": "nei tempi", "at_risk": "a rischio", "breached": "scaduto", "met": "rispettato", "missed": "non rispettato", "na": "n/d"}


def sla_status(s: str) -> str:
    return SLA_STATUS.get(s, s)
