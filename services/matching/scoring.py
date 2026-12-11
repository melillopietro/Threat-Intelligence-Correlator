"""Formula di criticità custom (0-100). Pesi/soglie documentati in docs/SPEC.md.

raw (0-90)  = CVSS/10*40 + EPSS*15 + KEV*20 + RCE*5 + POC*5 + ZERO-DAY*5
context mult = criticità asset x zona rete x ambiente x esposizione Internet
score        = min(100, raw * mult);  se KEV e asset esposto a Internet -> almeno 80 (CRITICAL)
"""
import os

CRIT = {"critical": 1.20, "high": 1.10, "medium": 1.00, "low": 0.85}
ZONE = {"DMZ": 1.15, "CLOUD_PUBLIC": 1.15, "MANAGEMENT": 1.10, "OT_ICS": 1.10, "INTERNAL": 1.00, "CLOUD_PRIVATE": 1.00}
ENV = {"production": 1.00, "dr": 0.95, "staging": 0.85, "development": 0.70}
INTERNET = 1.15
RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def thresholds() -> tuple[float, float, float]:
    g = lambda k, d: float(os.environ.get(k, d))
    return g("SCORE_CRITICAL", 80), g("SCORE_HIGH", 60), g("SCORE_MEDIUM", 40)


def severity_of(score: float) -> str:
    c, h, m = thresholds()
    return "CRITICAL" if score >= c else "HIGH" if score >= h else "MEDIUM" if score >= m else "LOW"


def compute(cve: dict, asset: dict) -> dict:
    labels = set(cve.get("labels") or [])
    cvss, epss = cve.get("cvss_score") or 0.0, cve.get("epss") or 0.0
    parts = {
        "cvss": cvss / 10 * 40, "epss": epss * 15, "kev": 20 if cve.get("in_kev") else 0,
        "rce": 5 if "RCE" in labels else 0, "poc": 5 if "POC" in labels else 0, "zero_day": 5 if "ZERO-DAY" in labels else 0,
    }
    raw = sum(parts.values())
    exposed = bool(asset.get("internet_exposed"))
    mult = (CRIT.get(asset.get("business_criticality"), 1.0) * ZONE.get(asset.get("network_zone"), 1.0) *
            ENV.get(asset.get("environment"), 1.0) * (INTERNET if exposed else 1.0))
    score = min(100.0, raw * mult)
    floor = bool(cve.get("in_kev") and exposed)
    if floor:
        score = max(score, thresholds()[0])
    score = round(score, 1)
    return {"score": score, "severity": severity_of(score),
            "breakdown": {**{k: round(v, 1) for k, v in parts.items()}, "raw": round(raw, 1),
                          "context_multiplier": round(mult, 3), "kev_exposed_floor": floor}}
