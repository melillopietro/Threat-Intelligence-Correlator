import asyncio
import json
import logging
import re
import time
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from tic import bus
from tic.auth import User, current_user, require
from tic.settings import env
from tic.tenancy import resolve

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("gateway")
TICK_SECONDS = 60

ROUTES = {  # prefisso pubblico -> servizio interno (il path è mantenuto: /api/assets/x -> /assets/x)
    "cves": "INGESTION_URL", "ai": "INGESTION_URL", "sources": "INGESTION_URL", "collectors": "INGESTION_URL", "signals": "INGESTION_URL", "advisories": "INGESTION_URL", "assets": "ASSET_SERVICE_URL", "software": "SOFTWARE_SERVICE_URL",
    "alerts": "MATCHING_URL", "keys": "MCP_URL", "integrations": "INTEGRATIONS_URL", "tenants": "MATCHING_URL", "notifications": "NOTIFICATION_URL", "settings": "NOTIFICATION_URL", "reports": "NOTIFICATION_URL",
}


@asynccontextmanager
async def lifespan(app):
    app.state.http = httpx.AsyncClient(timeout=60)
    yield
    await app.state.http.aclose()


app = FastAPI(title="api-gateway", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(CORSMiddleware, allow_origins=[env("CORS_ORIGIN", required=True)],
                   allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"], allow_headers=["Authorization", "Content-Type", "X-Tenant"],
                   expose_headers=["Content-Disposition"])


@app.middleware("http")
async def sec_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.get("/api/me")
async def me(user: User = Depends(current_user)):
    return {"username": user.username, "email": user.email, "roles": user.roles, "tenants": user.tenants, "mssp": user.mssp}


@app.get("/api/dashboard")
async def dashboard(request: Request, user: User = Depends(require("viewer"))):
    h = {"Authorization": request.headers["authorization"]} | ({"X-Tenant": request.headers["x-tenant"]} if request.headers.get("x-tenant") else {})
    c: httpx.AsyncClient = request.app.state.http
    a, b = await asyncio.gather(c.get(env("INGESTION_URL") + "/stats", headers=h), c.get(env("MATCHING_URL") + "/alerts/summary", headers=h),
                                return_exceptions=True)
    ok = lambda r: r.json() if isinstance(r, httpx.Response) and r.status_code == 200 else None
    return {"cves": ok(a), "alerts": ok(b)}


@app.get("/api/stream")
async def stream(request: Request, user: User = Depends(require("viewer"))):
    """SSE: 'update' appena qualcosa cambia, 'tick' ogni 60s (la UI si aggiorna senza ricaricare la pagina)."""
    scope = resolve(user, request.headers.get("x-tenant"))      # l'utente riceve solo gli eventi dei propri clienti

    async def gen():
        r = bus.client()
        ps = r.pubsub()
        await ps.subscribe("cve.updated", "alert.created", "alert.updated", "inventory.changed", "matching.done")
        last_tick, last_update = time.time(), 0.0      # niente 'tick' immediato alla connessione (evita una doppia fetch iniziale)
        yield "retry: 5000\n\n"
        try:
            while True:
                m = await ps.get_message(ignore_subscribe_messages=True, timeout=1.0)
                now = time.time()
                if m:
                    try:
                        t = json.loads(m["data"]).get("tenant")
                    except Exception:
                        t = None
                    if t and scope.tenants is not None and t not in scope.tenants:
                        m = None                      # evento di un altro cliente
                if m and now - last_update > 1.0:       # al più 1 evento/s
                    last_update = now
                    yield f"event: update\ndata: {json.dumps({'channel': m['channel']})}\n\n"
                if now - last_tick >= TICK_SECONDS:
                    last_tick = now
                    yield f"event: tick\ndata: {json.dumps({'ts': int(now)})}\n\n"
        finally:
            await ps.aclose()
            await r.aclose()
    return StreamingResponse(gen(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})


@app.api_route("/mcp", methods=["GET", "POST", "DELETE"])
async def mcp_proxy(request: Request):
    """Endpoint MCP (Streamable HTTP) esposto verso gli agenti: l'autenticazione con chiave API la fa il server MCP."""
    headers = {k: v for k, v in request.headers.items() if k in ("authorization", "x-api-key", "content-type", "accept", "mcp-protocol-version", "origin")}
    try:
        up = await request.app.state.http.request(request.method, env("MCP_URL", required=True) + "/mcp", headers=headers, content=await request.body())
    except httpx.HTTPError:
        raise HTTPException(502, "Server MCP non raggiungibile")
    return Response(up.content, up.status_code, {k: v for k, v in up.headers.items() if k in ("content-type", "www-authenticate", "allow", "retry-after")})


@app.api_route("/api/{svc}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
@app.api_route("/api/{svc}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def proxy(svc: str, request: Request, path: str = ""):
    if svc not in ROUTES:
        raise HTTPException(404, "Risorsa sconosciuta")
    if "authorization" not in request.headers:
        raise HTTPException(401, "Token mancante")
    target = ROUTES[svc]
    # percorsi che appartengono a un servizio diverso da quello del prefisso
    if svc == "settings" and path.split("/")[0] == "nvd":
        target = "INGESTION_URL"
    elif svc == "settings" and path.split("/")[0] == "glpi":
        target = "INTEGRATIONS_URL"
    elif svc == "alerts" and re.fullmatch(r"\d+/glpi-ticket", path):
        target = "INTEGRATIONS_URL"
    base = env(target, required=True)
    url = f"{base}/{svc}" + (f"/{path}" if path else "")
    headers = {k: v for k, v in request.headers.items() if k in ("authorization", "content-type", "accept", "x-tenant")}
    try:
        up = await request.app.state.http.request(request.method, url, params=request.query_params, headers=headers,
                                                  content=await request.body())
    except httpx.HTTPError:
        raise HTTPException(502, f"Servizio '{svc}' non raggiungibile")
    out = {k: v for k, v in up.headers.items() if k in ("content-type", "content-disposition")}
    return Response(up.content, up.status_code, out)
