import csv
import io
import logging
import re
from contextlib import asynccontextmanager
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, ValidationError

from tic import bus, tenancy
from tic.auth import internal_only, require
from tic.db import make_pool
from tic.http import internal_get
from tic.settings import env

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("software")
S: dict = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS software (
  tenant_id text NOT NULL, software_id text NOT NULL, asset_id text NOT NULL, vendor text NOT NULL, product text NOT NULL,
  version text NOT NULL, cpe_23 text NOT NULL, cpe_source text NOT NULL DEFAULT 'provided',
  component_type text NOT NULL, install_path text, is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now(), PRIMARY KEY (tenant_id, software_id));
ALTER TABLE software ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
ALTER TABLE software ALTER COLUMN tenant_id DROP DEFAULT;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
                 WHERE i.indrelid = 'software'::regclass AND i.indisprimary AND a.attname = 'tenant_id') THEN
    ALTER TABLE software DROP CONSTRAINT IF EXISTS software_pkey;
    ALTER TABLE software ADD PRIMARY KEY (tenant_id, software_id);
  END IF;
END $$;
DROP INDEX IF EXISTS software_asset;
CREATE INDEX IF NOT EXISTS software_asset_t ON software (tenant_id, asset_id);
ALTER TABLE software ADD COLUMN IF NOT EXISTS external_source text;
ALTER TABLE software ADD COLUMN IF NOT EXISTS external_id text;
CREATE INDEX IF NOT EXISTS software_external ON software (tenant_id, external_source, asset_id) WHERE external_source IS NOT NULL;
CREATE INDEX IF NOT EXISTS software_vp ON software (lower(vendor), lower(product));
SELECT tic_rls('software');
"""
Comp = Literal["application", "library", "firmware", "os", "database", "container", "other"]
FIELDS = ["tenant_id", "software_id", "asset_id", "vendor", "product", "version", "cpe_23", "cpe_source", "component_type", "install_path", "is_active"]
CPE_PART = {"os": "o", "firmware": "o"}   # tutto il resto -> 'a'


class SoftwareIn(BaseModel):
    software_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    asset_id: str = Field(min_length=1, max_length=64)
    vendor: str = Field(min_length=1)
    product: str = Field(min_length=1)
    version: str = Field(min_length=1)
    cpe_23: str | None = None
    component_type: Comp = "application"
    install_path: str | None = None
    is_active: bool = True


def _esc(s: str) -> str:
    return re.sub(r"([:*?\\])", r"\\\1", s.strip().lower().replace(" ", "_"))


def resolve_cpe(s: SoftwareIn) -> tuple[str, str]:
    """cpe_23 opzionale: se assente viene generato da vendor/product/version (livello 2 di matching)."""
    if s.cpe_23:
        if not s.cpe_23.startswith("cpe:2.3:") or len(re.split(r"(?<!\\):", s.cpe_23)) != 13:
            raise ValueError("cpe_23 non valido (atteso formato CPE 2.3 a 13 campi)")
        return s.cpe_23, "provided"
    return f"cpe:2.3:{CPE_PART.get(s.component_type, 'a')}:{_esc(s.vendor)}:{_esc(s.product)}:{_esc(s.version)}:*:*:*:*:*:*:*", "generated"


def row_values(s: SoftwareIn) -> list:
    cpe, src = resolve_cpe(s)
    return [tenancy.current().single(), s.software_id, s.asset_id, s.vendor, s.product, s.version, cpe, src, s.component_type, s.install_path, s.is_active]


UPSERT = (f"INSERT INTO software ({','.join(FIELDS)}) VALUES ({','.join(f'${i+1}' for i in range(len(FIELDS)))}) "
          f"ON CONFLICT (tenant_id, software_id) DO UPDATE SET " + ",".join(f"{c}=EXCLUDED.{c}" for c in FIELDS[2:]) +
          ", updated_at=now() RETURNING (xmax = 0) AS inserted")


@asynccontextmanager
async def lifespan(app):
    S["pool"] = await make_pool("SOFTWARE_DB", SCHEMA)
    S["redis"] = bus.client()
    yield
    await S["pool"].close()


app = FastAPI(title="software-service", lifespan=lifespan)


async def asset_ids() -> set[str]:
    try:
        data = await internal_get(env("ASSET_SERVICE_URL", required=True) + "/internal/assets", tenant=tenancy.current().single())
    except httpx.HTTPError:
        raise HTTPException(503, "asset-service non raggiungibile: impossibile validare asset_id")
    return {a["asset_id"] for a in data}


async def changed(op: str, ids: list[str]):
    await bus.publish(S["redis"], "inventory.changed", {"kind": "software", "op": op, "ids": ids[:200], "tenant": tenancy.current().single()})


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.get("/software")
async def list_software(q: str | None = None, vendor: str | None = None, asset_id: str | None = None, limit: int = Query(50, le=500),
                        offset: int = 0, _=Depends(require("viewer"))):
    where, args = ["true"], []
    if q:
        args.append(f"%{q}%"); where.append(f"(vendor ILIKE ${len(args)} OR product ILIKE ${len(args)} OR software_id ILIKE ${len(args)} OR cpe_23 ILIKE ${len(args)})")
    if vendor:
        args.append(vendor.lower()); where.append(f"lower(vendor)=${len(args)}")
    if asset_id:
        args.append(asset_id); where.append(f"asset_id=${len(args)}")
    w = " AND ".join(where)
    rows = await S["pool"].fetch(f"SELECT * FROM software WHERE {w} ORDER BY tenant_id, software_id LIMIT {limit} OFFSET {offset}", *args)
    return {"items": [dict(r) for r in rows], "total": await S["pool"].fetchval(f"SELECT count(*) FROM software WHERE {w}", *args)}


@app.get("/software/facets/vendors")
async def vendor_facets(_=Depends(require("viewer"))):
    return [dict(r) for r in await S["pool"].fetch("SELECT lower(vendor) AS vendor, count(*) AS software FROM software GROUP BY 1 ORDER BY 2 DESC")]


@app.get("/software/template.csv", response_class=PlainTextResponse)
async def template(_=Depends(require("viewer"))):
    return "software_id,asset_id,vendor,product,version,cpe_23,component_type,install_path,is_active\n"


@app.post("/software/import")
async def import_csv(file: UploadFile = File(...), user=Depends(require("analyst"))):
    raw = (await file.read()).decode("utf-8-sig")
    if len(raw) > 5_000_000:
        raise HTTPException(413, "File troppo grande (max 5MB)")
    known = await asset_ids()
    vals, errors = [], []
    for n, row in enumerate(csv.DictReader(io.StringIO(raw)), start=2):
        clean = {k.strip(): v.strip() for k, v in row.items() if k and v is not None and v.strip() != ""}
        try:
            s = SoftwareIn(**{k: v for k, v in clean.items() if k in SoftwareIn.model_fields})
            if s.asset_id not in known:
                raise ValueError(f"asset_id '{s.asset_id}' inesistente")
            vals.append(row_values(s))
        except (ValidationError, ValueError) as e:
            msg = "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()) if isinstance(e, ValidationError) else str(e)
            errors.append({"line": n, "software_id": clean.get("software_id"), "error": msg})
    ins = upd = 0
    async with S["pool"].acquire() as c, c.transaction():
        for v in vals:
            if await c.fetchval(UPSERT, *v): ins += 1
            else: upd += 1
    log.info("import software by %s: +%d ~%d !%d", user.username, ins, upd, len(errors))
    if vals:
        await changed("import", [v[0] for v in vals])
    return {"inserted": ins, "updated": upd, "errors": errors}


@app.get("/software/{software_id}")
async def get_software(software_id: str, _=Depends(require("viewer"))):
    r = await S["pool"].fetchrow("SELECT * FROM software WHERE tenant_id=$1 AND software_id=$2", tenancy.current().single(), software_id)
    if not r:
        raise HTTPException(404, "Software non trovato")
    return dict(r)


async def _save(s: SoftwareIn, must_exist: bool | None):
    if s.asset_id not in await asset_ids():
        raise HTTPException(422, f"asset_id '{s.asset_id}' inesistente")
    exists = bool(await S["pool"].fetchval("SELECT 1 FROM software WHERE tenant_id=$1 AND software_id=$2", tenancy.current().single(), s.software_id))
    if must_exist is False and exists: raise HTTPException(409, "software_id già esistente")
    if must_exist is True and not exists: raise HTTPException(404, "Software non trovato")
    try:
        vals = row_values(s)
    except ValueError as e:
        raise HTTPException(422, str(e))
    await S["pool"].fetchval(UPSERT, *vals)
    await changed("update" if exists else "create", [s.software_id])
    return dict(zip(FIELDS, vals))


@app.post("/software", status_code=201)
async def create_software(s: SoftwareIn, _=Depends(require("analyst"))):
    return await _save(s, False)


@app.put("/software/{software_id}")
async def update_software(software_id: str, s: SoftwareIn, _=Depends(require("analyst"))):
    if s.software_id != software_id:
        raise HTTPException(400, "software_id non modificabile")
    return await _save(s, True)


@app.delete("/software/{software_id}", status_code=204)
async def delete_software(software_id: str, user=Depends(require("admin"))):
    if await S["pool"].execute("DELETE FROM software WHERE tenant_id=$1 AND software_id=$2", tenancy.current().single(), software_id) == "DELETE 0":
        raise HTTPException(404, "Software non trovato")
    log.info("software %s eliminato da %s", software_id, user.username)
    await changed("delete", [software_id])


@app.get("/internal/software", dependencies=[Depends(internal_only)])
async def internal_software():
    return [dict(r) for r in await S["pool"].fetch("SELECT * FROM software WHERE is_active")]


class ExtSoftware(BaseModel):
    software_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    external_id: str = Field(min_length=1, max_length=64)
    vendor: str = Field(min_length=1)
    product: str = Field(min_length=1)
    version: str = Field(min_length=1)


class ExtSync(BaseModel):
    source: Literal["glpi"]
    asset_id: str = Field(min_length=1, max_length=64)
    items: list[ExtSoftware] = Field(max_length=5000)


EXT_UPSERT = """
INSERT INTO software (tenant_id, software_id, asset_id, vendor, product, version, cpe_23, cpe_source, component_type, is_active, external_source, external_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'application',true,$9,$10)
ON CONFLICT (tenant_id, software_id) DO UPDATE SET vendor=EXCLUDED.vendor, product=EXCLUDED.product, version=EXCLUDED.version, cpe_23=EXCLUDED.cpe_23,
  cpe_source=EXCLUDED.cpe_source, is_active=true, updated_at=now()
WHERE software.external_source = EXCLUDED.external_source
RETURNING (xmax = 0) AS inserted"""


@app.post("/internal/sync", dependencies=[Depends(internal_only)])
async def internal_sync(body: ExtSync):
    """Software di UN asset da un sistema esterno: upsert idempotente + disattivazione (is_active=false) di quelli importati dalla stessa origine
    e non piu' presenti. I software inseriti a mano o da CSV non vengono mai toccati."""
    tenant = tenancy.current().single()
    ins = upd = skipped = 0
    keep = [x.software_id for x in body.items]
    async with S["pool"].acquire() as c, c.transaction():
        for x in body.items:
            cpe, src = resolve_cpe(SoftwareIn(software_id=x.software_id, asset_id=body.asset_id, vendor=x.vendor, product=x.product, version=x.version))
            r = await c.fetchrow(EXT_UPSERT, tenant, x.software_id, body.asset_id, x.vendor, x.product, x.version, cpe, src, body.source, x.external_id)
            if r is None:
                skipped += 1
            elif r["inserted"]:
                ins += 1
            else:
                upd += 1
        deact = await c.execute("UPDATE software SET is_active=false, updated_at=now() WHERE tenant_id=$1 AND asset_id=$2 AND external_source=$3 AND is_active AND software_id <> ALL($4::text[])",
                                tenant, body.asset_id, body.source, keep)
    return {"inserted": ins, "updated": upd, "skipped": skipped, "deactivated": int(deact.split()[-1])}
