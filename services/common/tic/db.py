import asyncio
import json
from contextlib import asynccontextmanager

import asyncpg

from .settings import env
from .tenancy import scope_ctx

# Bootstrap eseguito come utente proprietario (superuser del container): funzioni RLS, ruolo applicativo, schema, privilegi.
# A runtime le connessioni usano il ruolo 'tic_app' (non superuser, non proprietario): le policy RLS valgono davvero.
BOOTSTRAP = """
DO $$ BEGIN CREATE ROLE tic_app NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
CREATE OR REPLACE FUNCTION app_tenant_ok(t text) RETURNS boolean LANGUAGE sql STABLE AS $f$
  SELECT coalesce(current_setting('app.tenants', true), '') = '*'
      OR t = ANY (string_to_array(coalesce(current_setting('app.tenants', true), ''), ','))
$f$;
CREATE OR REPLACE FUNCTION tic_rls(tbl regclass, col text DEFAULT 'tenant_id') RETURNS void LANGUAGE plpgsql AS $f$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', tbl);
  EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %s', tbl);
  EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (app_tenant_ok(%I)) WITH CHECK (app_tenant_ok(%I))', tbl, col, col);
END $f$;
"""
GRANTS = """
GRANT USAGE ON SCHEMA public TO tic_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO tic_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO tic_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO tic_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO tic_app;
"""


async def _init(conn):
    await conn.set_type_codec("jsonb", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")
    await conn.set_type_codec("json", encoder=json.dumps, decoder=json.loads, schema="pg_catalog")
    await conn.execute("SET ROLE tic_app")


class ScopedPool:
    """Pool che applica a ogni connessione lo scope cliente corrente (app.tenants) e lo azzera al rilascio.
    Senza scope impostato il DB non restituisce nulla (fail-safe): i worker impostano esplicitamente ALL."""

    def __init__(self, pool: asyncpg.Pool):
        self._p = pool

    @asynccontextmanager
    async def acquire(self):
        s = scope_ctx.get()
        async with self._p.acquire() as c:
            await c.execute("SELECT set_config('app.tenants', $1, false)", s.csv() if s else "")
            try:
                yield c
            finally:
                await c.execute("RESET app.tenants")

    async def fetch(self, *a, **k):
        async with self.acquire() as c:
            return await c.fetch(*a, **k)

    async def fetchrow(self, *a, **k):
        async with self.acquire() as c:
            return await c.fetchrow(*a, **k)

    async def fetchval(self, *a, **k):
        async with self.acquire() as c:
            return await c.fetchval(*a, **k)

    async def execute(self, *a, **k):
        async with self.acquire() as c:
            return await c.execute(*a, **k)

    async def close(self):
        await self._p.close()


async def make_pool(prefix: str, schema_sql: str | None = None, min_size=1, max_size=8) -> ScopedPool:
    """Pool asyncpg da variabili {PREFIX}_HOST/PORT/NAME/USER/PASSWORD (nessun DSN con segreti hardcoded)."""
    kw = dict(
        host=env(f"{prefix}_HOST", required=True), port=int(env(f"{prefix}_PORT", "5432")),
        database=env(f"{prefix}_NAME", required=True), user=env(f"{prefix}_USER", required=True),
        password=env(f"{prefix}_PASSWORD", required=True),
    )
    last = None
    for _ in range(40):
        try:
            boot = await asyncpg.connect(**kw)
            try:
                await boot.execute("SELECT pg_advisory_lock(727001)")       # piu' servizi condividono lo stesso DB
                await boot.execute(BOOTSTRAP)
                if schema_sql:
                    await boot.execute(schema_sql)
                await boot.execute(GRANTS)
                await boot.execute("SELECT pg_advisory_unlock(727001)")
            finally:
                await boot.close()
            return ScopedPool(await asyncpg.create_pool(**kw, init=_init, min_size=min_size, max_size=max_size))
        except (OSError, asyncpg.PostgresError) as e:
            last = e
            await asyncio.sleep(2)
    raise RuntimeError(f"Database {prefix} non raggiungibile: {last}")
