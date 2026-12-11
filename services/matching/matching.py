"""Matching CVE <-> software. Modulo puro (nessuna dipendenza da DB/rete).

Livello 1 (deterministico): se il software ha un cpe_23 fornito, si confronta solo quello con i range CPE della CVE.
Livello 2 (fallback): senza cpe_23 si usano vendor+product normalizzati e confronto versione (PEP440 / segmenti numerici).
Si preferisce non generare alert quando il dato è ambiguo (obiettivo: pochi falsi positivi).
"""
import re

from packaging.version import InvalidVersion, Version

from tic.aliases import ALIASES, ECOSYSTEMS, norm, pkg_key, pkg_name  # noqa: F401  (condivisi con ingestion)


def parse_cpe(cpe: str) -> dict | None:
    p = [x.replace("\\:", ":") for x in re.split(r"(?<!\\):", cpe)]
    if len(p) < 6 or p[0] != "cpe" or p[1] != "2.3":
        return None
    return {"part": p[2], "vendor": norm(p[3]), "product": norm(p[4]), "version": p[5]}


def _nums(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v))


def vcmp(a: str, b: str) -> int:
    try:
        x, y = Version(a), Version(b)
    except InvalidVersion:
        n, m = _nums(a), _nums(b)
        L = max(len(n), len(m))
        x, y = n + (0,) * (L - len(n)), m + (0,) * (L - len(m))
    return (x > y) - (x < y)


def _in_range(ver: str, m: dict) -> bool:
    if "versionStartIncluding" in m and vcmp(ver, m["versionStartIncluding"]) < 0: return False
    if "versionStartExcluding" in m and vcmp(ver, m["versionStartExcluding"]) <= 0: return False
    if "versionEndIncluding" in m and vcmp(ver, m["versionEndIncluding"]) > 0: return False
    if "versionEndExcluding" in m and vcmp(ver, m["versionEndExcluding"]) >= 0: return False
    return True


RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")


def software_keys(sw: dict) -> list[str]:
    """Chiavi 'vendor:product' con cui cercare le CVE candidate (colonna cves.products)."""
    keys = set()
    p = parse_cpe(sw["cpe_23"]) if sw.get("cpe_23") else None
    if p:
        keys.add(f"{p['vendor']}:{p['product']}")
    if sw.get("cpe_source") != "provided":
        k = f"{norm(sw['vendor'])}:{norm(sw['product'])}"
        keys.add(ALIASES.get(k, k))
    if sw.get("product"):                                   # vulnerabilita' a livello pacchetto (OSV/GHSA): chiavi 'npm:express', 'pypi:django', ...
        keys.update(pkg_key(e, sw["product"]) for e in ECOSYSTEMS)
    return sorted(keys)


def match_software(cpe_matches: list[dict], sw: dict) -> dict | None:
    """Ritorna {confidence, fixed_version} se il software è impattato, altrimenti None."""
    p = parse_cpe(sw["cpe_23"]) if sw.get("cpe_23") else None
    if sw.get("cpe_source") == "provided" and p:
        vendor, product, version, conf = p["vendor"], p["product"], p["version"], "cpe_exact"
    else:
        k = f"{norm(sw['vendor'])}:{norm(sw['product'])}"
        vendor, product = ALIASES.get(k, k).split(":")
        version, conf = sw["version"], "vendor_product_version"
    version = version.strip().lstrip("vV")
    if version in ("", "*", "-"):
        return None   # versione ignota: non si genera alert (evita falsi positivi)
    for m in cpe_matches:
        if not m.get("vulnerable"):
            continue
        c = parse_cpe(m["criteria"])
        if not c or c["vendor"] != vendor or c["product"] != product:
            continue
        has_range = any(k in m for k in RANGE_KEYS)
        if c["version"] not in ("*", "-", ""):
            if vcmp(version, c["version"]) == 0:
                return {"confidence": conf, "fixed_version": None}
        elif c["version"] == "*" and has_range:
            if _in_range(version, m):
                return {"confidence": conf, "fixed_version": m.get("versionEndExcluding")}
        elif c["version"] == "*":
            return {"confidence": conf, "fixed_version": None}
    return None


def match_osv(affected: list[dict], sw: dict) -> dict | None:
    """Corrispondenza per nome pacchetto + versione con i range OSV (introduced/fixed/last_affected) o l'elenco di versioni.
    Confidenza piu' bassa del CPE: il nome del prodotto in inventario deve coincidere con quello del pacchetto."""
    v = (sw.get("version") or "").strip().lstrip("vV")
    if not v or v in ("*", "-"):
        return None
    target = pkg_name(sw.get("product", ""))
    for a in affected or []:
        if pkg_name((a.get("package") or {}).get("name", "")) != target:
            continue
        if any(vcmp(v, x.lstrip("vV")) == 0 for x in a.get("versions") or []):
            return {"confidence": "osv_package_name", "fixed_version": None}
        for r in a.get("ranges") or []:
            if r.get("type") == "GIT":
                continue
            intro = None
            for ev in r.get("events", []):
                if "introduced" in ev:
                    intro = ev["introduced"]
                elif intro is not None and "fixed" in ev:
                    if (intro == "0" or vcmp(v, intro) >= 0) and vcmp(v, ev["fixed"]) < 0:
                        return {"confidence": "osv_package_name", "fixed_version": ev["fixed"]}
                    intro = None
                elif intro is not None and "last_affected" in ev:
                    if (intro == "0" or vcmp(v, intro) >= 0) and vcmp(v, ev["last_affected"]) <= 0:
                        return {"confidence": "osv_package_name", "fixed_version": None}
                    intro = None
            if intro is not None and (intro == "0" or vcmp(v, intro) >= 0):      # intervallo aperto: nessun fix noto
                return {"confidence": "osv_package_name", "fixed_version": None}
    return None
