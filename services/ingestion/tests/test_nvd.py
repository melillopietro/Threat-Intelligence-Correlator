import asyncio, importlib, os, sys, types
import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(ROOT, "common"))
os.environ.setdefault("SETTINGS_SECRET", "test-secret")
pkg = types.ModuleType("svc"); pkg.__path__ = [os.path.join(ROOT, "ingestion")]; sys.modules["svc"] = pkg
sources = importlib.import_module("svc.sources")
verify = importlib.import_module("svc.verify")
from tic import secrets
run = asyncio.run


def http(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_nvd_key_ok_vs_no_key_vs_rejected():
    def h(req):
        key = req.headers.get("apiKey")
        if key == "BAD-KEY-0000-0000-0000":
            return httpx.Response(404, headers={"message": "Invalid apiKey"})
        return httpx.Response(200, json={"totalResults": 250000, "vulnerabilities": [{}]})
    async def go():
        async with http(h) as c:
            return await verify.verify_nvd(c, "GOOD-KEY-0000-0000-0000"), await verify.verify_nvd(c, None), await verify.verify_nvd(c, "BAD-KEY-0000-0000-0000")
    ok, nokey, bad = run(go())
    assert ok["ok"] and ok["status"] == "ok_key" and ok["total_results"] == 250000 and ok["latency_ms"] is not None
    assert nokey["ok"] and nokey["status"] == "ok_nokey" and "lenta" in nokey["message"]
    assert not bad["ok"] and bad["status"] == "key_rejected" and "rifiutata" in bad["message"] and "senza chiave" in bad["message"] and bad["http_status"] == 404


def test_nvd_unreachable_rate_limited_and_malformed():
    def boom(req): raise httpx.ConnectTimeout("t")
    async def go(h, k=None):
        async with http(h) as c:
            return await verify.verify_nvd(c, k)
    assert run(go(boom))["status"] == "unreachable"
    assert run(go(lambda r: httpx.Response(429)))["status"] == "rate_limited"
    assert run(go(lambda r: httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})))["status"] == "unexpected"
    assert run(go(lambda r: httpx.Response(200, text="<html>")))["status"] == "unexpected"


def test_kev_and_epss():
    kev = lambda r: httpx.Response(200, content=b'{"title":"CISA","vulnerabilities":[]}', headers={"etag": "abc"})
    epss = lambda r: httpx.Response(200, json={"data": [{"cve": "CVE-2024-3400", "epss": "0.9"}]})
    async def go():
        async with http(kev) as c1, http(epss) as c2:
            return await verify.verify_kev(c1), await verify.verify_epss(c2)
    k, e = run(go())
    assert k["ok"] and k["etag"] == "abc" and e["ok"] and e["sample"]["cve"] == "CVE-2024-3400"
    async def down():
        async with http(lambda r: httpx.Response(503)) as c:
            return await verify.verify_kev(c), await verify.verify_epss(c)
    k2, e2 = run(down())
    assert not k2["ok"] and not e2["ok"]


def test_runtime_key_switch_changes_rate_limit():
    sources.set_nvd_key("", "none"); assert sources.nvd_delay() == 6.5 and sources.nvd_source() == "none"
    sources.set_nvd_key("K" * 20, "db"); assert sources.nvd_delay() == 0.7 and sources.nvd_source() == "db" and "50" in sources.nvd_rate_mode()
    sources.set_nvd_key("", "env"); assert sources.nvd_source() == "none"


def test_secret_helpers():
    assert secrets.hint("ABCDEFGH-1234-WXYZ") == "••••WXYZ" and secrets.hint("short") == "••••" and secrets.hint("") == ""
    enc = secrets.encrypt("segreto")
    assert enc != "segreto" and secrets.decrypt(enc) == "segreto"
    assert secrets.merge_secret(enc, None) == enc                 # None: mantieni
    assert secrets.merge_secret(enc, "") == ""                    # "": cancella
    assert secrets.decrypt(secrets.merge_secret(enc, "nuovo")) == "nuovo"
