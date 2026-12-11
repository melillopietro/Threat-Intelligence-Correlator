import asyncio, importlib, os, socket, sys, types
import httpx
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
sys.path.insert(0, os.path.join(ROOT, "common"))
os.environ.setdefault("SETTINGS_SECRET", "test-secret"); os.environ.setdefault("ASSET_SERVICE_URL", "http://asset"); os.environ.setdefault("SOFTWARE_SERVICE_URL", "http://sw")
os.environ.setdefault("INTERNAL_API_KEY", "k"); os.environ.setdefault("KEYCLOAK_ISSUER", "http://kc/realms/x"); os.environ.setdefault("KEYCLOAK_JWKS_URL", "http://kc/j"); os.environ.setdefault("KEYCLOAK_CLIENT_ID", "web")
os.environ.setdefault("WEB_PUBLIC_URL", "https://tic.example.com")
pkg = types.ModuleType("svc"); pkg.__path__ = [os.path.join(ROOT, "integrations")]; sys.modules["svc"] = pkg
glpi = importlib.import_module("svc.glpi")
main = importlib.import_module("svc.main")
run = asyncio.run


class FakeGlpi:
    """Mini GLPI: emula apirest.php (sessione, paginazione con Content-Range, software, ticket) e registra le chiamate."""
    def __init__(self, computers=250, app="APP", usr="USR", perms_denied=()):
        self.app, self.usr, self.calls, self.denied = app, usr, [], set(perms_denied)
        self.computers = [{"id": i, "name": f"pc{i}", "computertypes_id": "Server", "users_id": "mario", "groups_id": "IT", "is_deleted": 0, "is_template": 0} for i in range(1, computers + 1)]
        self.tickets = {}
        self.killed = 0

    def transport(self):
        return httpx.MockTransport(self.handle)

    def handle(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path.split("/apirest.php/", 1)[1] if "/apirest.php/" in req.url.path else req.url.path
        self.calls.append((req.method, path, dict(req.url.params)))
        if path == "initSession":
            if req.headers.get("App-Token") != self.app:
                return httpx.Response(400, json=["ERROR_WRONG_APP_TOKEN_PARAMETER", "parametro app_token errato"])
            if req.headers.get("Authorization") != f"user_token {self.usr}":
                return httpx.Response(401, json=["ERROR_GLPI_LOGIN_USER_TOKEN", "user_token errato"])
            return httpx.Response(200, json={"session_token": "S1"})
        if req.headers.get("Session-Token") != "S1":
            return httpx.Response(401, json=["ERROR_SESSION_TOKEN_INVALID", "x"])
        if path == "killSession":
            self.killed += 1; return httpx.Response(200)
        if path == "getActiveProfile":
            return httpx.Response(200, json={"active_profile": {"name": "Super-Admin"}})
        if path == "getGlpiConfig":
            return httpx.Response(200, json={"cfg_glpi": {"version": "10.0.15"}})
        first = path.split("/")[0]
        if first in self.denied:
            return httpx.Response(401, json=["ERROR_RIGHT_MISSING", "diritti mancanti"])
        if path in ("Computer", "NetworkEquipment", "Software", "SoftwareVersion", "Ticket") and req.method == "GET":
            items = self.computers if path == "Computer" else []
            a, b = [int(x) for x in req.url.params.get("range", "0-49").split("-")]
            chunk = items[a:b + 1]
            return httpx.Response(206 if len(items) > len(chunk) else 200, json=chunk, headers={"Content-Range": f"{a}-{a + max(len(chunk) - 1, 0)}/{len(items)}"})
        if path.startswith("Computer/") and path.endswith("/Item_SoftwareVersion"):
            cid = int(path.split("/")[1])
            return httpx.Response(200, json=[{"softwareversions_id": 10}, {"softwareversions_id": 11 if cid % 2 else 10}])
        if path.startswith("SoftwareVersion/"):
            sid = int(path.split("/")[1]); return httpx.Response(200, json={"id": sid, "name": "1.0" if sid == 10 else "2.4", "softwares_id": 5 if sid == 10 else 6})
        if path.startswith("Software/"):
            sid = int(path.split("/")[1]); return httpx.Response(200, json={"id": sid, "name": "OpenSSL" if sid == 5 else "Mozilla Firefox", "manufacturers_id": "OpenSSL Project" if sid == 5 else ""})
        if path == "Ticket" and req.method == "POST":
            tid = 77 + len(self.tickets); self.tickets[tid] = {"status": 1, "input": __import__("json").loads(req.content)["input"], "items": []}
            return httpx.Response(201, json={"id": tid, "message": ""})
        if path.endswith("/Item_Ticket") and req.method == "POST":
            tid = int(path.split("/")[1]); self.tickets[tid]["items"].append(__import__("json").loads(req.content)["input"]); return httpx.Response(201, json={"id": 1})
        if path.startswith("Ticket/") and req.method == "GET":
            tid = int(path.split("/")[1])
            return httpx.Response(200, json={"id": tid, "status": self.tickets[tid]["status"]}) if tid in self.tickets else httpx.Response(404, json=["ERROR_ITEM_NOT_FOUND", "x"])
        return httpx.Response(404, json=["ERROR_ITEM_NOT_FOUND", path])


def mk(fake, **kw):
    return glpi.GlpiClient("https://glpi.test", "APP", "USR", transport=fake.transport(), ssrf_check=False, **kw)


def test_normalize_url():
    assert glpi.normalize_base_url("https://glpi.esempio.it") == "https://glpi.esempio.it/apirest.php"
    assert glpi.normalize_base_url("https://glpi.esempio.it/") == "https://glpi.esempio.it/apirest.php"
    assert glpi.normalize_base_url("https://x/glpi/apirest.php/") == "https://x/glpi/apirest.php"
    assert glpi.glpi_root("https://x/glpi/apirest.php") == "https://x/glpi"
    for bad in ("", "ftp://x", "glpi.local"):
        with pytest.raises(glpi.GlpiError):
            glpi.normalize_base_url(bad)


def test_ssrf():
    fake_dns = lambda ip: (lambda host, port, proto=0: [(2, 1, 6, "", (ip, port))])
    for ip in ("169.254.169.254", "127.0.0.1", "0.0.0.0", "fe80::1"):
        with pytest.raises(glpi.GlpiError):
            glpi.check_ssrf("https://glpi.test", fake_dns(ip))
    glpi.check_ssrf("https://glpi.test", fake_dns("10.1.2.3"))          # rete privata: ammessa
    with pytest.raises(glpi.GlpiError):
        glpi.check_ssrf("file:///etc/passwd", fake_dns("10.1.2.3"))
    with pytest.raises(glpi.GlpiError):
        glpi.check_ssrf("http://metadata.google.internal/x", fake_dns("10.1.2.3"))


def test_session_always_killed_even_on_error():
    f = FakeGlpi()
    async def go():
        with pytest.raises(RuntimeError):
            async with mk(f) as g:
                await g.request("GET", "Computer", params={"range": "0-0"})
                raise RuntimeError("boom")
    run(go())
    assert f.killed == 1


def test_init_session_error_messages():
    async def go(app, usr):
        f = FakeGlpi(app="APP", usr="USR")
        with pytest.raises(glpi.GlpiError) as e:
            async with glpi.GlpiClient("https://glpi.test", app, usr, transport=f.transport(), ssrf_check=False):
                pass
        return e.value.message, f.killed
    m, k = run(go("WRONG", "USR")); assert "App-Token" in m and k == 0
    m, k = run(go("APP", "WRONG")); assert "User-Token" in m


def test_pagination_content_range():
    f = FakeGlpi(computers=250)
    async def go():
        async with mk(f) as g:
            return [x["id"] async for x in g.paginate("Computer", 100)]
    ids = run(go())
    assert ids == list(range(1, 251))
    ranges = [c[2]["range"] for c in f.calls if c[1] == "Computer"]
    assert ranges == ["0-99", "100-199", "200-299"]


def test_software_resolution_uses_cache():
    f = FakeGlpi(computers=4)
    async def go():
        cache = {}
        async with mk(f) as g:
            return [await g.computer_software(i, cache) for i in (1, 2, 3, 4)]
    res = run(go())
    assert {s["product"] for s in res[0]} == {"OpenSSL", "Mozilla Firefox"}
    assert next(s for s in res[0] if s["product"] == "OpenSSL") == {"sv_id": 10, "product": "OpenSSL", "version": "1.0", "vendor": "OpenSSL Project"}
    assert sum(1 for c in f.calls if c[1] == "Software/5") == 1 and sum(1 for c in f.calls if c[1] == "SoftwareVersion/10") == 1     # niente N+1


def test_verify_checklist_all_ok_and_denied():
    f = FakeGlpi(computers=3)
    r = run(glpi_verify(f))
    assert r["ok"] and r["assets_found"] == 3 and [s["step"] for s in r["steps"]][:3] == ["initSession", "getActiveProfile", "getGlpiConfig"]
    assert "10.0.15" in next(s["message"] for s in r["steps"] if s["step"] == "getGlpiConfig") and f.killed == 1
    f2 = FakeGlpi(perms_denied=("Ticket",))
    r2 = run(glpi_verify(f2))
    assert not r2["ok"] and not next(s for s in r2["steps"] if s["step"] == "Ticket")["ok"] and next(s for s in r2["steps"] if s["step"] == "Computer")["ok"] and f2.killed == 1
    r3 = run(main.verify_glpi("https://glpi.test", "BAD", "USR", True, transport=FakeGlpi().transport())) if False else None


async def glpi_verify(f):
    orig = glpi.check_ssrf; glpi.check_ssrf = lambda *a, **k: None
    try:
        return await main.verify_glpi("https://glpi.test", "APP", "USR", True, transport=f.transport())
    finally:
        glpi.check_ssrf = orig


def test_verify_wrong_token_skips_rest():
    r = run(_bad())
    assert not r["ok"] and r["steps"][0]["step"] == "initSession" and "App-Token" in r["steps"][0]["message"] and len(r["steps"]) == 6


async def _bad():
    orig = glpi.check_ssrf; glpi.check_ssrf = lambda *a, **k: None
    try:
        return await main.verify_glpi("https://glpi.test", "BAD", "USR", True, transport=FakeGlpi().transport())
    finally:
        glpi.check_ssrf = orig


def test_mapping():
    a = main.map_asset("Computer", {"id": 45, "name": "srv-db", "computertypes_id": "Server", "users_id": "mario", "groups_id": "IT"})
    assert a["asset_id"] == "glpi-computer-45" and a["external_id"] == "Computer:45" and a["asset_type"] == "server" and a["asset_owner"] == "mario"
    n = main.map_asset("NetworkEquipment", {"id": 3, "name": "", "networkequipmenttypes_id": 0})
    assert n["hostname"] == "networkequipment-3" and n["asset_type"] == "network_equipment"
    s = main.map_software("glpi-computer-45", {"sv_id": 10, "product": "Mozilla Firefox", "version": "2.4", "vendor": ""})
    assert s["software_id"] == "glpi-computer-45-sv10" and s["vendor"] == "mozilla" and s["product"] == "firefox"
    assert main.clean_vendor("Apache Software Foundation") == "apache" and main.clean_vendor("Microsoft Corporation") == "microsoft" and main.clean_vendor("OpenSSL Software Foundation") == "openssl"
    assert main.map_software("a", {"sv_id": 1, "product": "Apache HTTP Server", "version": "2.4.49", "vendor": "Apache Software Foundation"})["product"] == "http_server"
    assert main.map_software("a", {"sv_id": 2, "product": "OpenSSL", "version": "1.0.1f", "vendor": "OpenSSL Software Foundation"})["product"] == "openssl"
    assert main.clean_product("microsoft", "Microsoft Office Professional Plus 2019 (x64)") == "office_professional_plus_2019"
    assert main.item_for_asset("glpi-computer-45") == ("Computer", 45) and main.item_for_asset("glpi-networkequipment-3") == ("NetworkEquipment", 3) and main.item_for_asset("srv-manuale") is None


ALERT = {"id": 157, "tenant_id": "acme", "cve_id": "CVE-2025-0108", "severity": "CRITICAL", "score": 100, "status": "open", "asset_id": "glpi-computer-45", "fixed_version": "11.2.4",
         "ack_due": "2026-12-12", "resolve_due": "2026-12-14", "context": {"asset": {"hostname": "fw-edge", "ip_address": "10.0.0.1", "network_zone": "DMZ", "business_criticality": "critical", "internet_exposed": True, "asset_id": "glpi-computer-45"},
         "software": {"vendor": "paloaltonetworks", "product": "pan-os", "version": "11.2.3"}}, "breakdown": {"cvss": 40, "epss": 15, "kev": 20, "raw": 100, "context_multiplier": 1.2},
         "external_ticket_id": None, "external_ticket_url": None, "external_ticket_status": None}


class FakePool:
    def __init__(self, alert):
        self.alert, self.executed = dict(alert), []

    async def fetchrow(self, sql, *a):
        return dict(self.alert) if "FROM alerts WHERE id" in sql else None

    async def fetchval(self, sql, *a):
        if sql.startswith("UPDATE alerts SET external_ticket_system"):
            if self.alert["external_ticket_id"] is None and self.alert["external_ticket_status"] in (None, "errore"):
                self.alert["external_ticket_status"] = "creazione"; return a[0]
            return None
        return "Authentication bypass in PAN-OS"

    async def execute(self, sql, *a):
        self.executed.append(sql)
        if "external_ticket_id=$2" in sql:
            self.alert.update(external_ticket_id=a[1], external_ticket_url=a[2], external_ticket_status="nuovo")
        elif "external_ticket_status='errore'" in sql:
            self.alert["external_ticket_status"] = "errore"


class FakeRedis:
    async def publish(self, *a): pass


def test_ticket_creation_idempotent_and_linked():
    f = FakeGlpi(computers=1)
    pool = FakePool(ALERT)
    main.S["pool"], main.S["redis"] = pool, FakeRedis()
    async def conf(_): return {"enabled": True, "base_url": "https://glpi.test/apirest.php", "app_token_enc": main.secrets.encrypt("APP"), "user_token_enc": main.secrets.encrypt("USR"),
                              "ticket_urgency": 5, "ticket_entity_id": 2, "ticket_group_id": 9}
    main.load_conf = conf
    orig = glpi.check_ssrf; glpi.check_ssrf = lambda *a, **k: None
    try:
        r1 = run(main.create_ticket_for_alert(157, transport=f.transport()))
        r2 = run(main.create_ticket_for_alert(157, transport=f.transport()))
    finally:
        glpi.check_ssrf = orig
    assert r1["created"] and r1["ticket_id"] == "77" and r1["url"] == "https://glpi.test/front/ticket.form.php?id=77"
    assert not r2["created"] and r2["ticket_id"] == "77" and len(f.tickets) == 1          # idempotente: nessun doppione
    t = f.tickets[77]
    assert t["input"]["type"] == 1 and t["input"]["urgency"] == 5 and t["input"]["priority"] == 5 and t["input"]["entities_id"] == 2 and t["input"]["_groups_id_assign"] == 9
    assert "CVE-2025-0108" in t["input"]["content"] and "11.2.4" in t["input"]["content"] and "https://tic.example.com/alerts?open=157" in t["input"]["content"] and "esposto a Internet" in t["input"]["content"]
    assert t["items"] == [{"items_id": 45, "itemtype": "Computer", "tickets_id": 77}]       # collegato all'item GLPI
    assert f.killed == 1


def test_ticket_error_releases_claim_and_closes_session():
    f = FakeGlpi(computers=1, perms_denied=("Ticket",))
    pool = FakePool(ALERT)
    main.S["pool"], main.S["redis"] = pool, FakeRedis()
    async def conf(_): return {"enabled": True, "base_url": "https://glpi.test", "app_token_enc": main.secrets.encrypt("APP"), "user_token_enc": main.secrets.encrypt("USR")}
    main.load_conf = conf
    orig = glpi.check_ssrf; glpi.check_ssrf = lambda *a, **k: None
    try:
        with pytest.raises(glpi.GlpiError):
            run(main.create_ticket_for_alert(157, transport=f.transport()))
    finally:
        glpi.check_ssrf = orig
    assert pool.alert["external_ticket_status"] == "errore" and pool.alert["external_ticket_id"] is None and f.killed == 1     # ritentabile a mano


def test_run_sync_pages_assets_and_software_idempotent_payloads():
    f = FakeGlpi(computers=150)
    f.computers[3]["is_deleted"] = 1                                   # cancellato in GLPI: non importato
    posts = []
    async def fake_post(url, payload, tenant=None):
        posts.append((url, {**payload, "items": list(payload["items"])}, tenant))      # copia: il chiamante svuota la lista dopo l'invio
        if url.endswith("/internal/sync") and "asset" in url:
            return {"inserted": len(payload["items"]), "updated": 0, "skipped": 0}
        return {"inserted": len(payload["items"]), "updated": 0, "deactivated": 1}
    main.internal_post = fake_post
    main.S["redis"] = FakeRedis()
    conf = {"base_url": "https://glpi.test", "app_token_enc": main.secrets.encrypt("APP"), "user_token_enc": main.secrets.encrypt("USR"), "sync_types": ["Computer"]}
    orig = glpi.check_ssrf; glpi.check_ssrf = lambda *a, **k: None
    try:
        counts = run(main.run_sync("acme", conf, transport=f.transport()))
    finally:
        glpi.check_ssrf = orig
    asset_posts = [p for p in posts if p[0].startswith("http://asset")]
    sw_posts = [p for p in posts if p[0].startswith("http://sw")]
    assert counts["assets_found"] == 149 and counts["assets_inserted"] == 149 and [len(p[1]["items"]) for p in asset_posts] == [100, 49]
    assert len(sw_posts) == 149 and all(p[2] == "acme" and p[1]["source"] == "glpi" for p in posts)      # una chiamata per asset, sempre con il cliente
    assert counts["software_deactivated"] == 149 and counts["errors"] == 0 and f.killed == 1
    assert sum(1 for c in f.calls if c[1] == "Software/5") == 1                  # software risolto una volta sola per tutto il run


def test_status_sync_notes_solved_ticket():
    f = FakeGlpi(computers=1)
    f.tickets[88] = {"status": 5, "input": {}, "items": []}
    updates = []
    class P:
        async def fetch(self, sql, *a): return [{"id": 157, "external_ticket_id": "88", "external_ticket_status": "nuovo"}, {"id": 158, "external_ticket_id": "99", "external_ticket_status": "nuovo"}]
        async def execute(self, sql, *a): updates.append(a)
    main.S["pool"], main.S["redis"] = P(), FakeRedis()
    conf = {"base_url": "https://glpi.test", "app_token_enc": main.secrets.encrypt("APP"), "user_token_enc": main.secrets.encrypt("USR")}
    orig = glpi.check_ssrf; glpi.check_ssrf = lambda *a, **k: None
    try:
        n = run(main.sync_ticket_status("acme", conf, transport=f.transport()))
    finally:
        glpi.check_ssrf = orig
    assert n == 2 and updates[0][1] == "risolto" and "Ticket GLPI #88 risolto" in updates[0][2] and updates[1][1] == "eliminato"       # 404 -> eliminato


def test_auto_tickets_query_and_idempotent_creation():
    seen = {"args": None, "created": []}
    class P:
        async def fetch(self, sql, *a):
            seen["args"], seen["sql"] = a, sql
            return [{"id": 1}, {"id": 2}]
    main.S["pool"] = P()
    async def fake_create(aid, transport=None):
        seen["created"].append(aid)
        if aid == 2: raise main.HTTPException(409, "gia' in corso")        # un errore non ferma gli altri
    main.create_ticket_for_alert = fake_create
    run(main.auto_tickets("acme", {"auto_ticket_enabled": True, "auto_ticket_since": "2026-12-11T13:17:33+00:00", "auto_ticket_min_score": 70, "auto_ticket_kev_only": True}))
    import datetime as dt
    assert isinstance(seen["args"][1], dt.datetime) and seen["args"][2] == 70.0 and "flags->>'kev'" in seen["sql"] and seen["created"] == [1, 2]
    seen["created"].clear()
    run(main.auto_tickets("acme", {"auto_ticket_enabled": False, "auto_ticket_since": "2026-12-11T13:17:33+00:00"}))
    run(main.auto_tickets("acme", {"auto_ticket_enabled": True, "auto_ticket_since": None}))
    assert seen["created"] == []                                              # disattivata o senza data di attivazione: nessun ticket
