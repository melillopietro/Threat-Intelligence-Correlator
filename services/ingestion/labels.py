"""Motore di labeling automatico: RCE / ZERO-DAY / POC. Funzioni pure (testabili)."""
import re

RCE_CWES = {"CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-416", "CWE-434", "CWE-502", "CWE-787"}
RCE_RE = re.compile(
    r"(remote|arbitrary)\s+(code|command)\s+execution|execute\s+arbitrary\s+(code|commands?)|"
    r"\bRCE\b|command\s+injection", re.I)
EXPLOITED_RE = re.compile(r"exploited\s+in\s+the\s+wild|actively\s+exploited|exploitation\s+(has\s+been|was)\s+observed", re.I)


def has_patch(refs: list[dict]) -> bool:
    return any("Patch" in (r.get("tags") or []) for r in refs)


def has_exploit_ref(refs: list[dict]) -> bool:
    return any("Exploit" in (r.get("tags") or []) or "exploit-db.com" in r.get("url", "") for r in refs)


def compute_labels(cve: dict) -> list[str]:
    labels = []
    desc = cve.get("description") or ""
    if set(cve.get("cwes") or []) & RCE_CWES or RCE_RE.search(desc):
        labels.append("RCE")
    exploited = cve.get("in_kev") or EXPLOITED_RE.search(desc)
    if exploited and not has_patch(cve.get("refs") or []):
        labels.append("ZERO-DAY")
    if cve.get("has_poc") or has_exploit_ref(cve.get("refs") or []):
        labels.append("POC")
    return labels
