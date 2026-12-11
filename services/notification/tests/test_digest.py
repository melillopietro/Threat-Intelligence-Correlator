import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'common'))
import types; sys.modules.setdefault('svc', types.ModuleType('svc'))
import report

ASSET = dict(hostname="web-01", ip_address="10.0.0.1", network_zone="DMZ", internet_exposed=True, business_criticality="high",
             environment="production", owner_team="WebOps", owner_email="w@x.it", os_name="Ubuntu", asset_type="server", data_classification="internal")
def item(cve, score, sev):
    a = dict(cve_id=cve, score=score, severity=sev, labels=["RCE"], flags=dict(kev=False, poc=False, zero_day=False), confidence="cpe_exact",
             fixed_version="3.0.19", context=dict(asset=ASSET, software=dict(vendor="openssl", product="openssl", version="3.0.11", install_path="/x", component_type="library")))
    c = dict(description="desc", refs=[], poc_urls=[], cvss4_score=None, cvss3_score=9.8, epss=0.1, epss_percentile=0.9, in_kev=False)
    return (a, c, None)

def test_digest_lists_all_and_details_top_only():
    items = [item(f"CVE-2026-{i:04d}", 90 - i, "CRITICAL" if i < 2 else "HIGH") for i in range(6)]
    body = report.build_digest(ASSET, items, 2, None, "http://d")
    assert all(f"CVE-2026-{i:04d}" in body for i in range(6))                    # elenco completo
    assert body.count("1. EXECUTIVE & RISK SUMMARY") == 2                          # dettaglio solo per i primi 2
    assert "Critica: 2 | Alta: 4" in body
    assert "PIÙ CRITICI" in body and "PIU'" not in body
    assert report.build_digest_subject(ASSET, items) == "[ALERT - CRITICA] 6 CVE su web-01 (DMZ | score max 90)"
