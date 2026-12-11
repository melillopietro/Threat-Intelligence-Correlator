"""Server MCP (Model Context Protocol, trasporto Streamable HTTP, risposte JSON senza sessioni) + gestione delle chiavi API.
Autenticazione MCP: 'Authorization: Bearer tic_...' (o X-API-Key). Gestione chiavi: JWT Keycloak come il resto della piattaforma."""
import json
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from tic.auth import RANK, require
from tic.db import make_pool
from tic.settings import env
from tic.tenancy import SLUG_RE, ALL, scope_ctx

from . import keys, tools

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("mcp")
S: dict = {}
PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"]
RATE = int(env("MCP_RATE_PER_MINUTE", "120"))
_hits: dict[int, list[float]] = {}


@asynccontextmanager
async def lifespan(app):
    S["pool"] = await make_pool("CVE_DB", keys.SCHEMA)
    scope_ctx.set(ALL)
    yield
    await S["pool"].close()


app = FastAPI(title="mcp-server", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/healthz")
async def healthz():
    return {"ok": True}


# ----------------------------------------------------------------------------- gestione chiavi (JWT)
class KeyIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    tenant: str | None = None                      # slug del cliente; vuoto/'all' = tutti i clienti (solo mssp_admin)
    role: Literal["viewer", "analyst"] = "viewer"
    expires_days: int | None = Field(default=90, ge=1, le=730)


@app.post("/keys", status_code=201)
async def create_key(b: KeyIn, user=Depends(require("analyst"))):
    scope_ctx.set(ALL)
    t = (b.tenant or "").strip().lower()
    if t in ("", "all", "*"):
        if not (user.mssp and user.rank() >= RANK["admin"]):
            raise HTTPException(403, "Una chiave per tutti i clienti richiede il ruolo mssp_admin")
        t = None
    else:
        if not SLUG_RE.match(t):
            raise HTTPException(422, "Cliente non valido")
        if not user.mssp and t not in user.tenants:
            raise HTTPException(403, "Cliente non consentito")
    if RANK[b.role] > user.rank():
        raise HTTPException(403, "Non puoi creare una chiave con un ruolo superiore al tuo")
    k = keys.new_key()
    exp = datetime.now(timezone.utc) + timedelta(days=b.expires_days) if b.expires_days else None
    rid = await S["pool"].fetchval("INSERT INTO api_keys (name,key_prefix,key_hash,role,tenant,created_by,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
                                   b.name, keys.prefix(k), keys.hash_key(k), b.role, t, user.username, exp)
    log.info("chiave API %s creata da %s (cliente=%s, ruolo=%s)", rid, user.username, t or "tutti", b.role)
    return {"id": rid, "key": k, "prefix": keys.prefix(k), "tenant": t, "role": b.role, "expires_at": exp,
            "warning": "Copia la chiave ora: non sara' piu' visibile (nel database resta solo l'hash SHA-256)."}


@app.get("/keys")
async def list_keys(user=Depends(require("analyst"))):
    q = "SELECT id,name,key_prefix,role,tenant,created_by,created_at,expires_at,last_used_at,uses,revoked_at FROM api_keys"
    rows = await S["pool"].fetch(q + (" ORDER BY id DESC" if user.rank() >= RANK["admin"] else " WHERE created_by=$1 ORDER BY id DESC"), *([] if user.rank() >= RANK["admin"] else [user.username]))
    return [dict(r) for r in rows]


@app.delete("/keys/{kid}", status_code=204)
async def revoke_key(kid: int, user=Depends(require("analyst"))):
    row = await S["pool"].fetchrow("SELECT created_by FROM api_keys WHERE id=$1 AND revoked_at IS NULL", kid)
    if not row:
        raise HTTPException(404, "Chiave non trovata")
    if row["created_by"] != user.username and user.rank() < RANK["admin"]:
        raise HTTPException(403, "Puoi revocare solo le tue chiavi")
    await S["pool"].execute("UPDATE api_keys SET revoked_at=now() WHERE id=$1", kid)
    log.info("chiave API %s revocata da %s", kid, user.username)


# ----------------------------------------------------------------------------- endpoint MCP
def _rpc(id_, result=None, error=None):
    return {"jsonrpc": "2.0", "id": id_, **({"error": error} if error else {"result": result})}


async def _auth(request: Request) -> dict:
    raw = request.headers.get("x-api-key") or ""
    a = request.headers.get("authorization") or ""
    if a.lower().startswith("bearer "):
        raw = a.split(" ", 1)[1]
    if not raw.startswith("tic_"):
        raise HTTPException(401, "Chiave API mancante o non valida", headers={"WWW-Authenticate": 'Bearer realm="mcp"'})
    row = await S["pool"].fetchrow("SELECT id, role, tenant, name FROM api_keys WHERE key_hash=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())", keys.hash_key(raw))
    if not row:
        raise HTTPException(401, "Chiave API non valida, scaduta o revocata", headers={"WWW-Authenticate": 'Bearer realm="mcp"'})
    now = time.time()
    h = [t for t in _hits.get(row["id"], []) if now - t < 60]
    if len(h) >= RATE:
        raise HTTPException(429, "Limite di richieste al minuto superato", headers={"Retry-After": "30"})
    _hits[row["id"]] = h + [now]
    await S["pool"].execute("UPDATE api_keys SET last_used_at=now(), uses=uses+1 WHERE id=$1", row["id"])
    return dict(row)


@app.get("/mcp")
@app.delete("/mcp")
async def mcp_not_allowed():
    return Response(status_code=405, headers={"Allow": "POST"})         # nessuno stream server->client e nessuna sessione


@app.post("/mcp")
async def mcp(request: Request):
    origin = request.headers.get("origin")
    if origin and origin not in [o.strip() for o in env("MCP_ALLOWED_ORIGINS", "").split(",") if o.strip()]:
        raise HTTPException(403, "Origin non consentita")          # protezione da DNS rebinding / richieste da browser non autorizzate
    key = await _auth(request)
    ver = request.headers.get("mcp-protocol-version")
    if ver and ver not in PROTOCOLS:
        raise HTTPException(400, f"Versione di protocollo non supportata: {ver}")
    try:
        body = await request.json()
    except Exception:
        return Response(json.dumps(_rpc(None, error={"code": -32700, "message": "JSON non valido"})), media_type="application/json", status_code=400)
    batch = isinstance(body, list)
    out = []
    for m in (body if batch else [body]):
        r = await _handle(m, key)
        if r is not None:
            out.append(r)
    if not out:
        return Response(status_code=202)                       # solo notifiche/risposte
    return Response(json.dumps(out if batch else out[0], ensure_ascii=False, default=str), media_type="application/json")


async def _handle(m: dict, key: dict):
    if not isinstance(m, dict) or m.get("jsonrpc") != "2.0" or "method" not in m:
        return _rpc(m.get("id") if isinstance(m, dict) else None, error={"code": -32600, "message": "Richiesta JSON-RPC non valida"}) if isinstance(m, dict) and "id" in m else None
    mid, method, p = m.get("id"), m["method"], m.get("params") or {}
    if "id" not in m:                                          # notifica
        return None
    if method == "initialize":
        want = p.get("protocolVersion")
        return _rpc(mid, {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0], "capabilities": {"tools": {"listChanged": False}},
                          "serverInfo": {"name": "threat-intel-correlator", "title": "Threat Intel Correlator", "version": "1.0.0"},
                          "instructions": "Read-only tools over a vulnerability-correlation platform: alerts on the client's inventory, enriched CVE intelligence, patch priorities and STIX export. "
                                          "Threat-actor links are co-mentions in public articles, not attribution. AI summaries are generated from public data and must be verified."})
    if method == "ping":
        return _rpc(mid, {})
    if method == "tools/list":
        return _rpc(mid, {"tools": tools.TOOLS})
    if method == "tools/call":
        name, args = p.get("name"), p.get("arguments") or {}
        if name not in {t["name"] for t in tools.TOOLS}:
            return _rpc(mid, error={"code": -32602, "message": f"Strumento sconosciuto: {name}"})
        if not isinstance(args, dict):
            return _rpc(mid, error={"code": -32602, "message": "arguments deve essere un oggetto"})
        log.info("tool %s da chiave %s (%s)", name, key["id"], key["name"])
        try:
            data = await tools.call(name, args, key)
            return _rpc(mid, {"content": [{"type": "text", "text": tools._cap(data)}], "structuredContent": data if isinstance(data, dict) else {"result": data}, "isError": False})
        except tools.ToolError as e:
            return _rpc(mid, {"content": [{"type": "text", "text": str(e)}], "isError": True})
        except (ValueError, TypeError) as e:
            return _rpc(mid, {"content": [{"type": "text", "text": f"Argomenti non validi: {e}"}], "isError": True})
        except Exception as e:
            log.exception("errore nello strumento %s", name)
            return _rpc(mid, {"content": [{"type": "text", "text": "Errore interno dello strumento"}], "isError": True})
    return _rpc(mid, error={"code": -32601, "message": f"Metodo non supportato: {method}"})
