import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'common'))
from matching import match_osv, match_software, software_keys, vcmp
from scoring import compute


def sw(**k):
    base = dict(vendor="x", product="y", version="1.0", cpe_23=None, cpe_source="generated")
    return {**base, **k}


RANGE = [{"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
          "versionStartIncluding": "1.0.0", "versionEndExcluding": "1.25.3"}]


def test_level1_cpe_range_in_and_out():
    ok = sw(cpe_23="cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*", cpe_source="provided")
    assert match_software(RANGE, ok) == {"confidence": "cpe_exact", "fixed_version": "1.25.3"}
    fixed = sw(cpe_23="cpe:2.3:a:f5:nginx:1.25.3:*:*:*:*:*:*:*", cpe_source="provided")
    assert match_software(RANGE, fixed) is None


def test_level2_alias_and_versioning():
    s = sw(vendor="nginx", product="nginx", version="1.24.0")
    assert "f5:nginx" in software_keys(s)
    assert match_software(RANGE, s)["confidence"] == "vendor_product_version"
    assert match_software(RANGE, sw(vendor="nginx", product="nginx", version="1.26.0")) is None


def test_exact_version_and_unknown_version():
    m = [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}]
    assert match_software(m, sw(vendor="apache", product="log4j", version="2.14.1"))
    assert match_software(m, sw(vendor="apache", product="log4j", version="2.17.0")) is None
    assert match_software(m, sw(vendor="apache", product="log4j", version="*")) is None


def test_non_vulnerable_and_other_product_ignored():
    m = [{"vulnerable": False, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}]
    assert match_software(m, sw(vendor="nginx", product="nginx")) is None


def test_version_compare_fallback():
    assert vcmp("9.6p1", "9.7") < 0 and vcmp("2.0", "2.0.0") == 0 and vcmp("10.0", "9.9") > 0


CVE = dict(cvss_score=9.8, epss=0.5, in_kev=True, labels=["RCE", "ZERO-DAY", "POC"])
EDGE = dict(business_criticality="critical", network_zone="DMZ", environment="production", internet_exposed=True)
DEV = dict(business_criticality="low", network_zone="INTERNAL", environment="development", internet_exposed=False)


def test_scoring_tiers():
    assert compute(CVE, EDGE)["severity"] == "CRITICAL" and compute(CVE, EDGE)["score"] <= 100
    plain = dict(cvss_score=9.8, epss=0.01, in_kev=False, labels=["RCE"])
    assert compute(plain, DEV)["severity"] == "LOW"
    assert compute(plain, {**EDGE, "network_zone": "DMZ"})["severity"] == "HIGH"


def test_kev_internet_floor():
    weak = dict(cvss_score=3.0, epss=0.0, in_kev=True, labels=[])
    r = compute(weak, {**DEV, "internet_exposed": True})
    assert r["score"] >= 80 and r["breakdown"]["kev_exposed_floor"]


AFF = [{"package": {"name": "express", "ecosystem": "npm"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.20.0"}]}]}]


def test_osv_package_match_and_fix_version():
    assert match_osv(AFF, sw(product="express", version="4.17.1")) == {"confidence": "osv_package_name", "fixed_version": "4.20.0"}
    assert match_osv(AFF, sw(product="express", version="4.20.0")) is None          # versione corretta
    assert match_osv(AFF, sw(product="Express", version="v4.0.0"))                   # nome e prefisso 'v' normalizzati
    assert match_osv(AFF, sw(product="koa", version="1.0.0")) is None                # altro pacchetto


def test_osv_multiple_intervals_last_affected_and_open_range():
    multi = [{"package": {"name": "x", "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"fixed": "2.3"}]}]}]
    assert match_osv(multi, sw(product="x", version="1.2")) and not match_osv(multi, sw(product="x", version="1.7")) and match_osv(multi, sw(product="x", version="2.1"))
    last = [{"package": {"name": "y", "ecosystem": "Go"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "3.1.0"}]}]}]
    assert match_osv(last, sw(product="y", version="3.1.0")) and not match_osv(last, sw(product="y", version="3.1.1"))
    assert match_osv([{"package": {"name": "z", "ecosystem": "npm"}, "versions": ["1.2.3"]}], sw(product="z", version="1.2.3"))


def test_package_keys_in_software_keys():
    keys = software_keys(sw(vendor="acme", product="Express", version="4.0.0"))
    assert "npm:express" in keys and "pypi:express" in keys
