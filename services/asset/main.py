import csv
import io
import logging
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, ValidationError, field_validator

from tic import bus, tenancy
from tic.auth import internal_only, require
from tic.db import make_pool

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("asset")
S: dict = {}

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
  tenant_id text NOT NULL, asset_id text NOT NULL, hostname text NOT NULL, ip_address text, asset_type text NOT NULL,
  environment text NOT NULL, network_zone text NOT NULL, internet_exposed boolean NOT NULL DEFAULT false,
  business_criticality text NOT NULL, data_classification text NOT NULL DEFAULT 'internal',
  owner_team text, asset_owner text, owner_email text, os_name text, os_version text, notes text,
  created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now(), PRIMARY KEY (tenant_id, asset_id));
-- migrazione dalle versioni mono-cliente: i dati esistenti vanno nel cliente 'default'
ALTER TABLE assets ADD COLUMN IF NOT EXISTS asset_owner text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT 'default';
ALTER TABLE assets ALTER COLUMN tenant_id DROP DEFAULT;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
                 WHERE i.indrelid = 'assets'::regclass AND i.indisprimary AND a.attname = 'tenant_id') THEN
    ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_pkey;
    ALTER TABLE assets ADD PRIMARY KEY (tenant_id, asset_id);
  END IF;
END $$;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS external_source text;
ALTER TABLE assets ADD COLUMN IF NOT EXISTS external_id text;
CREATE UNIQUE INDEX IF NOT EXISTS assets_external ON assets (tenant_id, external_source, external_id) WHERE external_source IS NOT NULL;
CREATE INDEX IF NOT EXISTS assets_host ON assets (lower(hostname));
SELECT tic_rls('assets');
"""

Zone = Literal["DMZ", "INTERNAL", "CLOUD_PUBLIC", "CLOUD_PRIVATE", "OT_ICS", "MANAGEMENT"]
Crit = Literal["critical", "high", "medium", "low"]
Env = Literal["production", "staging", "development", "dr"]
FIELDS = ["tenant_id", "asset_id", "hostname", "ip_address", "asset_type", "environment", "network_zone", "internet_exposed",
          "business_criticality", "data_classification", "owner_team", "asset_owner", "owner_email", "os_name", "os_version", "notes"]


class Asset(BaseModel):
    asset_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    hostname: str = Field(min_length=1, max_length=255)
    ip_address: str | None = None
    asset_type: str = Field(min_length=1, max_length=64)
    environment: Env
    network_zone: Zone
    internet_exposed: bool = False
    business_criticality: Crit
    data_classification: Literal["public", "internal", "confidential", "restricted"] = "internal"
    owner_team: str | None = None
    asset_owner: str | None = None        # persona proprietaria dell'asset
    owner_email: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    notes: str | None = None

    @field_validator("owner_email")
    @classmethod
    def _email(cls, v):
        if v and not ("@" in v and "." in v.split("@")[-1] and " " not in v):
            raise ValueError("owner_email non valida")
        return v


@asynccontextmanager
async def lifespan(app):
    S["pool"] = await make_pool("ASSET_DB", SCHEMA)
    S["redis"] = bus.client()
    yield
    await S["pool"].close()


app = FastAPI(title="asset-service", lifespan=lifespan)


async def changed(kind: str, ids: list[str], tenant: str | None = None):
    await bus.publish(S["redis"], "inventory.changed", {"kind": "asset", "op": kind, "ids": ids[:200], "tenant": tenant})


UPSERT = (f"INSERT INTO assets ({','.join(FIELDS)}) VALUES ({','.join(f'${i+1}' for i in range(len(FIELDS)))}) "
          f"ON CONFLICT (tenant_id, asset_id) DO UPDATE SET " + ",".join(f"{c}=EXCLUDED.{c}" for c in FIELDS[2:]) +
          ", updated_at=now() RETURNING (xmax = 0) AS inserted")


def vals(a: "Asset") -> list:
    return [tenancy.current().single()] + [getattr(a, f) for f in FIELDS[1:]]


@app.get("/healthz")
async def healthz():
    return {"ok": True}


@app.get("/assets")
async def list_assets(q: str | None = None, zone: str | None = None, exposed: bool | None = None,
                      limit: int = Query(50, le=500), offset: int = 0, _=Depends(require("viewer"))):
    where, args = ["true"], []
    if q:
        args.append(f"%{q}%"); where.append(f"(hostname ILIKE ${len(args)} OR asset_id ILIKE ${len(args)} OR ip_address ILIKE ${len(args)} OR owner_team ILIKE ${len(args)})")
    if zone:
        args.append(zone); where.append(f"network_zone=${len(args)}")
    if exposed is not None:
        args.append(exposed); where.append(f"internet_exposed=${len(args)}")
    w = " AND ".join(where)
    rows = await S["pool"].fetch(f"SELECT * FROM assets WHERE {w} ORDER BY tenant_id, asset_id LIMIT {limit} OFFSET {offset}", *args)
    return {"items": [dict(r) for r in rows], "total": await S["pool"].fetchval(f"SELECT count(*) FROM assets WHERE {w}", *args)}


@app.get("/assets/template.csv", response_class=PlainTextResponse)
async def template(_=Depends(require("viewer"))):
    return ",".join(FIELDS[1:]) + "\n"


@app.post("/assets/import")
async def import_csv(file: UploadFile = File(...), user=Depends(require("analyst"))):
    raw = (await file.read()).decode("utf-8-sig")
    if len(raw) > 5_000_000:
        raise HTTPException(413, "File troppo grande (max 5MB)")
    rows, errors = [], []
    for n, row in enumerate(csv.DictReader(io.StringIO(raw)), start=2):
        clean = {k.strip(): v.strip() for k, v in row.items() if k and v is not None and v.strip() != ""}
        try:
            rows.append(Asset(**{k: v for k, v in clean.items() if k in FIELDS[1:]}))
        except ValidationError as e:
            errors.append({"line": n, "asset_id": clean.get("asset_id"), "error": "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors())})
    ins = upd = 0
    async with S["pool"].acquire() as c, c.transaction():
        for a in rows:
            if await c.fetchval(UPSERT, *vals(a)):
                ins += 1
            else:
                upd += 1
    log.info("import assets by %s: +%d ~%d !%d", user.username, ins, upd, len(errors))
    if rows:
        await changed("import", [a.asset_id for a in rows], tenancy.current().single())
    return {"inserted": ins, "updated": upd, "errors": errors}


@app.get("/assets/{asset_id}")
async def get_asset(asset_id: str, _=Depends(require("viewer"))):
    r = await S["pool"].fetchrow("SELECT * FROM assets WHERE tenant_id=$1 AND asset_id=$2", tenancy.current().single(), asset_id)
    if not r:
        raise HTTPException(404, "Asset non trovato")
    return dict(r)


@app.post("/assets", status_code=201)
async def create_asset(a: Asset, user=Depends(require("analyst"))):
    if await S["pool"].fetchval("SELECT 1 FROM assets WHERE tenant_id=$1 AND asset_id=$2", tenancy.current().single(), a.asset_id):
        raise HTTPException(409, "asset_id già esistente")
    await S["pool"].fetchval(UPSERT, *vals(a))
    await changed("create", [a.asset_id], tenancy.current().single())
    return a


@app.put("/assets/{asset_id}")
async def update_asset(asset_id: str, a: Asset, user=Depends(require("analyst"))):
    if a.asset_id != asset_id:
        raise HTTPException(400, "asset_id non modificabile")
    if not await S["pool"].fetchval("SELECT 1 FROM assets WHERE tenant_id=$1 AND asset_id=$2", tenancy.current().single(), asset_id):
        raise HTTPException(404, "Asset non trovato")
    await S["pool"].fetchval(UPSERT, *vals(a))
    await changed("update", [asset_id], tenancy.current().single())
    return a


@app.delete("/assets/{asset_id}", status_code=204)
async def delete_asset(asset_id: str, user=Depends(require("admin"))):
    if await S["pool"].execute("DELETE FROM assets WHERE tenant_id=$1 AND asset_id=$2", tenancy.current().single(), asset_id) == "DELETE 0":
        raise HTTPException(404, "Asset non trovato")
    log.info("asset %s eliminato da %s", asset_id, user.username)
    await changed("delete", [asset_id], tenancy.current().single())


@app.get("/internal/assets", dependencies=[Depends(internal_only)])
async def internal_assets():
    return [dict(r) for r in await S["pool"].fetch("SELECT * FROM assets")]


class ExtAsset(BaseModel):
    asset_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    external_id: str = Field(min_length=1, max_length=64)
    hostname: str = Field(min_length=1, max_length=255)
    asset_type: str = Field(min_length=1, max_length=64)
    ip_address: str | None = None
    owner_team: str | None = None
    asset_owner: str | None = None
    notes: str | None = None


class ExtSync(BaseModel):
    source: Literal["glpi"]
    items: list[ExtAsset] = Field(max_length=5000)


# Upsert idempotente per origine esterna. Gli asset manuali/CSV con lo stesso asset_id NON vengono toccati (WHERE external_source = origine).
# Dell'asset importato si aggiornano solo i campi che GLPI conosce: ambiente, zona, criticita' ed esposizione restano quelli decisi in piattaforma.
EXT_UPSERT = """
INSERT INTO assets (tenant_id, asset_id, hostname, ip_address, asset_type, environment, network_zone, internet_exposed, business_criticality,
                    owner_team, asset_owner, notes, external_source, external_id)
VALUES ($1,$2,$3,$4,$5,'production','INTERNAL',false,'medium',$6,$7,$8,$9,$10)
ON CONFLICT (tenant_id, asset_id) DO UPDATE SET hostname=EXCLUDED.hostname, asset_type=EXCLUDED.asset_type,
  ip_address=coalesce(EXCLUDED.ip_address, assets.ip_address), owner_team=coalesce(EXCLUDED.owner_team, assets.owner_team),
  asset_owner=coalesce(EXCLUDED.asset_owner, assets.asset_owner), updated_at=now()
WHERE assets.external_source = EXCLUDED.external_source
RETURNING (xmax = 0) AS inserted"""


@app.post("/internal/sync", dependencies=[Depends(internal_only)])
async def internal_sync(body: ExtSync):
    """Sincronizzazione da un sistema esterno (GLPI). Non pubblica inventory.changed: lo fa il chiamante una volta sola a fine run."""
    tenant = tenancy.current().single()
    ins = upd = skipped = 0
    async with S["pool"].acquire() as c, c.transaction():
        for a in body.items:
            r = await c.fetchrow(EXT_UPSERT, tenant, a.asset_id, a.hostname, a.ip_address, a.asset_type, a.owner_team, a.asset_owner, a.notes or f"Importato da {body.source}",
                                 body.source, a.external_id)
            if r is None:
                skipped += 1
            elif r["inserted"]:
                ins += 1
            else:
                upd += 1
    return {"inserted": ins, "updated": upd, "skipped": skipped}
