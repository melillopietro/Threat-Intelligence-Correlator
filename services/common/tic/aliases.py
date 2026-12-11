"""Normalizzazione e alias vendor:product condivisi tra ingestion (query NVD) e matching."""
import re

ALIASES = {  # (vendor:product dichiarato) -> (vendor:product usato da NVD)
    "nginx:nginx": "f5:nginx",
    "apache:httpd": "apache:http_server",
    "apache:log4j": "apache:log4j",
    "paloalto:pan-os": "paloaltonetworks:pan-os",
    "paloalto:pan_os": "paloaltonetworks:pan_os",
    "microsoft:windows_server": "microsoft:windows_server_2019",
}


def norm(s: str) -> str:
    return re.sub(r"[\s\-]+", "_", s.strip().lower())


def alias_key(vendor: str, product: str) -> str:
    k = f"{norm(vendor)}:{norm(product)}"
    return ALIASES.get(k, k)


def alias_cpe(cpe: str) -> str:
    """Riscrive vendor/product di un CPE 2.3 secondo gli alias (usato per i CPE generati)."""
    p = re.split(r"(?<!\\):", cpe)
    if len(p) < 6:
        return cpe
    v, pr = alias_key(p[3], p[4]).split(":")
    p[3], p[4] = v, pr
    return ":".join(p)


ECOSYSTEMS = ["npm", "PyPI", "Go", "Maven", "NuGet", "RubyGems", "crates.io", "Packagist"]


def pkg_name(name: str) -> str:
    """Nome pacchetto normalizzato per il confronto: ultimo segmento (npm @scope/pkg, Go path, Maven group:artifact), minuscolo, separatori unificati."""
    n = re.split(r"[/:]", (name or "").strip().lower())[-1]
    return re.sub(r"[-_.\s]+", "-", n)


def pkg_key(ecosystem: str, name: str) -> str:
    """Chiave di indice per le vulnerabilita' a livello pacchetto (colonna cves.products), es. 'npm:express'."""
    return f"{ecosystem.lower()}:{pkg_name(name)}"
