SCHEMA_V2 = """
ALTER TABLE cves ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'nvd';
ALTER TABLE cves ADD COLUMN IF NOT EXISTS euvd_id text;
ALTER TABLE cves ADD COLUMN IF NOT EXISTS osv jsonb;
ALTER TABLE cves ADD COLUMN IF NOT EXISTS osv_affected jsonb;
ALTER TABLE cves ADD COLUMN IF NOT EXISTS osv_checked boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS collector_sources (id text PRIMARY KEY, enabled boolean NOT NULL DEFAULT true, interval_seconds int, updated_at timestamptz DEFAULT now());
ALTER TABLE collector_sources ADD COLUMN IF NOT EXISTS interval_seconds int;
CREATE TABLE IF NOT EXISTS collector_runs (id bigserial PRIMARY KEY, source_id text NOT NULL, trigger text, status text NOT NULL,
  started_at timestamptz DEFAULT now(), finished_at timestamptz, items int DEFAULT 0, error_message text);
CREATE INDEX IF NOT EXISTS collector_runs_src ON collector_runs (source_id, id DESC);
CREATE TABLE IF NOT EXISTS euvd_records (euvd_id text PRIMARY KEY, cve_ids text[] DEFAULT '{}', ghsa_ids text[] DEFAULT '{}', description text,
  published timestamptz, updated timestamptz, base_score double precision, score_version text, vector text, assigner text, epss double precision,
  vendors text[] DEFAULT '{}', products text[] DEFAULT '{}', refs text[] DEFAULT '{}', exploited boolean NOT NULL DEFAULT false, fetched_at timestamptz DEFAULT now());
CREATE INDEX IF NOT EXISTS euvd_cves ON euvd_records USING gin (cve_ids);
CREATE TABLE IF NOT EXISTS advisories (id bigserial PRIMARY KEY, source text NOT NULL, guid text NOT NULL, title text, url text, published timestamptz,
  summary text, cves text[] DEFAULT '{}', fetched_at timestamptz DEFAULT now(), UNIQUE (source, guid));
CREATE INDEX IF NOT EXISTS advisories_cves ON advisories USING gin (cves);
CREATE INDEX IF NOT EXISTS advisories_pub ON advisories (published DESC);
CREATE TABLE IF NOT EXISTS epss_history (cve_id text NOT NULL, day date NOT NULL, epss double precision, percentile double precision, PRIMARY KEY (cve_id, day));
CREATE TABLE IF NOT EXISTS signals (id bigserial PRIMARY KEY, cve_id text NOT NULL, kind text NOT NULL, detected_at timestamptz DEFAULT now(), detail jsonb,
  resolved_at timestamptz, outcome text, UNIQUE (cve_id, kind));
CREATE TABLE IF NOT EXISTS osv_records (osv_id text PRIMARY KEY, aliases text[] DEFAULT '{}', summary text, published timestamptz, modified timestamptz,
  severity text, ecosystems text[] DEFAULT '{}', packages text[] DEFAULT '{}', fetched_at timestamptz DEFAULT now());
"""

SCHEMA_V3 = """
CREATE TABLE IF NOT EXISTS threat_articles (id bigserial PRIMARY KEY, source text NOT NULL, guid text NOT NULL, title text, url text, published timestamptz,
  summary text, cves text[] DEFAULT '{}', techniques text[] DEFAULT '{}', groups text[] DEFAULT '{}', actors text[] DEFAULT '{}', fetched_at timestamptz DEFAULT now(),
  UNIQUE (source, guid));
CREATE INDEX IF NOT EXISTS threat_articles_cves ON threat_articles USING gin (cves);
CREATE INDEX IF NOT EXISTS threat_articles_pub ON threat_articles (published DESC);
CREATE TABLE IF NOT EXISTS attack_techniques (id text PRIMARY KEY, name text NOT NULL, tactics text[] DEFAULT '{}', url text);
CREATE TABLE IF NOT EXISTS attack_actors (id text PRIMARY KEY, name text NOT NULL, aliases text[] DEFAULT '{}', url text);
CREATE TABLE IF NOT EXISTS ransom_groups (name text PRIMARY KEY, posts_seen int DEFAULT 0, last_post timestamptz, updated_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS cve_ai (cve_id text PRIMARY KEY, result jsonb NOT NULL, provider text, model text, generated_at timestamptz DEFAULT now(), generated_by text, auto boolean DEFAULT false);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
  cve_id text PRIMARY KEY, published timestamptz, last_modified timestamptz, vuln_status text,
  description text, cvss4_score double precision, cvss4_vector text, cvss3_score double precision, cvss3_vector text,
  cvss_score double precision, severity text, cwes text[] DEFAULT '{}', refs jsonb DEFAULT '[]', cpe_matches jsonb DEFAULT '[]',
  products text[] DEFAULT '{}', in_kev boolean DEFAULT false, kev_date_added date, kev_ransomware text,
  epss double precision, epss_percentile double precision, has_poc boolean DEFAULT false, poc_urls jsonb DEFAULT '[]',
  poc_checked boolean DEFAULT false, labels text[] DEFAULT '{}', updated_at timestamptz DEFAULT now(),
  created_at timestamptz DEFAULT now());
ALTER TABLE cves ADD COLUMN IF NOT EXISTS advisory jsonb;
ALTER TABLE cves ADD COLUMN IF NOT EXISTS advisory_checked boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS cves_products_gin ON cves USING gin (products);
CREATE INDEX IF NOT EXISTS cves_modified ON cves (last_modified DESC);
CREATE TABLE IF NOT EXISTS kev (
  cve_id text PRIMARY KEY, vendor_project text, product text, vulnerability_name text, date_added date,
  required_action text, due_date date, ransomware_use text, notes text);
CREATE TABLE IF NOT EXISTS sync_state (key text PRIMARY KEY, value text, updated_at timestamptz DEFAULT now());
"""

COLS = ["cve_id", "published", "last_modified", "vuln_status", "description", "cvss4_score", "cvss4_vector",
        "cvss3_score", "cvss3_vector", "cvss_score", "severity", "cwes", "refs", "cpe_matches", "products",
        "in_kev", "kev_date_added", "kev_ransomware", "epss", "epss_percentile", "has_poc", "poc_urls",
        "poc_checked", "labels"]

UPSERT = (
    f"INSERT INTO cves ({','.join(COLS)}) VALUES ({','.join(f'${i+1}' for i in range(len(COLS)))}) "
    f"ON CONFLICT (cve_id) DO UPDATE SET "
    + ",".join(f"{c}=EXCLUDED.{c}" for c in COLS[1:]) + ",updated_at=now()"
)


async def get_state(pool, key):
    return await pool.fetchval("SELECT value FROM sync_state WHERE key=$1", key)


async def set_state(pool, key, value):
    await pool.execute("INSERT INTO sync_state(key,value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE "
                       "SET value=EXCLUDED.value, updated_at=now()", key, value)
