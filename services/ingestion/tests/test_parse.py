import os, sys, types
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(ROOT, "common"))
sys.path.insert(0, os.path.join(ROOT, "ingestion"))
sys.modules.setdefault("svc", types.ModuleType("svc"))
import importlib.util
def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "ingestion", name + ".py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
sources, labels = load("sources"), load("labels")

ITEM = {"cve": {"id": "CVE-2026-0001", "published": "2026-12-01T10:00:00.000", "lastModified": "2026-12-02T10:00:00.000",
  "descriptions": [{"lang": "en", "value": "Pre-auth remote code execution in Foo."}],
  "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/x", "baseSeverity": "CRITICAL"}}],
              "cvssMetricV40": [{"type": "Primary", "cvssData": {"baseScore": 9.3, "vectorString": "CVSS:4.0/x", "baseSeverity": "CRITICAL"}}]},
  "weaknesses": [{"description": [{"value": "CWE-78"}]}],
  "references": [{"url": "https://v/advisory", "tags": ["Vendor Advisory"]}],
  "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:foo:bar:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.0"}]}]}]}}

def test_parse_prefers_cvss4_and_extracts_products():
    p = sources.parse_nvd(ITEM)
    assert p["cvss_score"] == 9.3 and p["cvss3_score"] == 9.8 and p["products"] == ["foo:bar"]

def test_labels():
    p = sources.parse_nvd(ITEM)
    assert labels.compute_labels({**p, "in_kev": True, "has_poc": False}) == ["RCE", "ZERO-DAY"]   # nessun ref Patch
    p["refs"].append({"url": "u", "tags": ["Patch", "Exploit"]})
    assert labels.compute_labels({**p, "in_kev": True, "has_poc": False}) == ["RCE", "POC"]


collectors = None
def _load_collectors():
    global collectors
    if collectors is None:
        import importlib, sys, types
        pkg = types.ModuleType("svc"); pkg.__path__ = [os.path.join(ROOT, "ingestion")]; sys.modules["svc"] = pkg
        collectors = importlib.import_module("svc.collectors")
    return collectors


def test_euvd_parse_aliases_and_dates():
    c = _load_collectors()
    r = c.parse_euvd({"id": "EUVD-2026-1", "aliases": "GHSA-jrx5-4fv3-4mcq\nCVE-2026-114406\n", "datePublished": "Oct 21, 2026, 8:56:26 PM", "baseScore": "6.8", "epss": "0.31",
                      "enisaIdVendor": "[{'id': 'x', 'vendor': {'name': 'Red Hat'}}]", "enisaIdProduct": "[{'id': 'y', 'product': {'name': 'RHEL 9'}}]", "references": "https://a\nhttps://b"})
    assert r["cve_ids"] == ["CVE-2026-114406"] and r["ghsa_ids"] == ["GHSA-jrx5-4fv3-4mcq"] and r["published"].year == 2026 and r["vendors"] == ["Red Hat"] and r["products"] == ["RHEL 9"] and len(r["refs"]) == 2


def test_feed_parse_links_cves():
    c = _load_collectors()
    xml = b"""<rss><channel><item><title>Critical flaw in Foo (CVE-2026-1234)</title><link>https://x/1</link><guid>g1</guid><pubDate>Tue, 08 Dec 2026 10:00:00 GMT</pubDate>
      <description>&lt;p&gt;See cve-2026-5678 and CVE-2026-1234&lt;/p&gt;</description></item><item><title>Phishing campaign</title><link>https://x/2</link></item></channel></rss>"""
    a = c.parse_feed(xml, "test")
    assert a[0]["cves"] == ["CVE-2026-1234", "CVE-2026-5678"] and a[0]["published"].year == 2026 and "<p>" not in a[0]["summary"] and a[1]["cves"] == []


def test_s1_detection_rules():
    c = _load_collectors()
    assert c.detect_s1(0.55, 0.10, False)                 # salto netto, non in KEV
    assert not c.detect_s1(0.55, 0.10, True)              # gia' in KEV: nessun early warning
    assert not c.detect_s1(0.25, 0.01, False)             # sotto la soglia assoluta
    assert not c.detect_s1(0.60, 0.55, False)             # salita troppo piccola
    assert not c.detect_s1(None, 0.1, False)


def test_osv_to_cve_row_for_ghsa_only():
    c = _load_collectors()
    row = c.osv_to_cve_row({"id": "GHSA-aaaa-bbbb-cccc", "summary": "Remote code execution in foo", "details": "d", "published": "2026-01-01T00:00:00Z", "modified": "2026-01-02T00:00:00Z",
                            "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-94"]}, "affected": [{"package": {"name": "@scope/Foo_Bar", "ecosystem": "npm"}}], "references": [{"type": "FIX", "url": "https://f"}]})
    assert row["products"] == ["npm:foo-bar"] and row["cvss_score"] == 9.5 and "RCE" in row["labels"] and row["refs"][0]["tags"] == ["Patch"]
