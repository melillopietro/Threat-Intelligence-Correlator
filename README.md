# Threat Intel Correlator

Piattaforma **multi-tenant MSSP** a microservizi (database-per-service + **PostgreSQL Row-Level Security**) che correla in tempo reale vulnerabilità (**NVD, CISA KEV, FIRST EPSS, ENISA EUVD, OSV/GHSA, PoC pubblici**) e contesto **Threat Intelligence** (**advisory istituzionali, blog CTI, RansomLook, MITRE ATT&CK**) con l'inventario di asset e software di ciascun cliente, calcolando un punteggio di criticità contestuale (`0–100`), gestendo **SLA, report esecutivi NIS2/DORA, export STIX 2.1, AI selettiva e un server MCP** per agenti AI.

---

## Architettura

```mermaid
flowchart TB
    Browser["Web UI (Next.js + IBM Carbon g100)\n:3000"]
    KC["Keycloak OIDC PKCE\n:8080 · RBAC & Gruppi Tenant"]
    MCP_C["Agenti AI (Claude / Copilot)\nAuthorization: Bearer tic_..."]

    GW["api-gateway (:8000)\nJWT Zero-Trust · /api/dashboard · SSE /api/stream"]
    MCP["mcp-service (/mcp)\nJSON-RPC 2.0 · 6 tool RO · API Keys SHA-256"]

    ING["ingestion-service\n23 Collector · Telemetria · Quality Gate · S1"]
    AST["asset-service\nCRUD + CSV Import"]
    SW["software-service\nCRUD + CSV + CPE L1/L2"]
    MAT["matching-engine\nCPE/OSV Matching · Scoring 0-100 · SLA"]
    NOT["notification-service\nDigest SMTP · Report NIS2/DORA · AI Selettiva"]
    INT["integrations-service\nGLPI CMDB + Ticket bidirezionali"]

    BUS[("Redis\nPub/Sub eventi live")]
    DB_CVE[("cve_intel_db\nCVE · KEV · EPSS · EUVD · OSV\nAlerts · SLA · Notifications (RLS)")]
    DB_AST[("asset_db\nAssets (RLS)")]
    DB_SW[("software_db\nSoftware (RLS)")]
    SMTP["SMTP / MailHog (:8025)"]
    GLPI["GLPI (apirest.php)\nCMDB & Ticketing"]

    Browser -->|PKCE OIDC| KC
    Browser -->|Bearer JWT + SSE| GW
    MCP_C -->|Streamable HTTP| MCP

    GW --> ING
    GW --> AST
    GW --> SW
    GW --> MAT
    GW --> NOT
    GW --> INT
    MCP --> ING
    MCP --> MAT

    ING --> DB_CVE
    AST --> DB_AST
    SW --> DB_SW
    MAT --> DB_CVE
    NOT --> DB_CVE
    NOT --> SMTP
    INT --> AST
    INT --> SW
    INT --> DB_CVE
    INT <--> GLPI

    ING <--> BUS
    AST <--> BUS
    SW <--> BUS
    MAT <--> BUS
    NOT <--> BUS
    INT <--> BUS
    GW <--> BUS
```

> **Zero-trust interno:** ogni microservizio rivalida il JWT di Keycloak (il gateway non è l'unico punto di controllo) e comunica con gli altri servizi tramite `INTERNAL_API_KEY`.

---

## Funzionalità Principali

- **Correlazione Inventario & Scoring Trasparente (`0–100`):**
  - Matching su **Livello 1** (CPE 2.3 esatto), **Livello 2** (vendor/prodotto normalizzati + alias + versione) e **pacchetti OSV/GHSA** (npm, PyPI, Go, Maven, NuGet, RubyGems, crates.io, Packagist — incluse vulnerabilità *GHSA-only* non ancora in NVD).
  - Formula spiegabile (`CVSS v4/v3 + EPSS + CISA KEV + RCE + PoC + 0-day × moltiplicatore criticità/zona/ambiente/esposizione Internet`, con floor `≥ 80` per KEV su asset esposto a Internet).
- **Multi-Tenant MSSP & Row-Level Security (PostgreSQL):**
  - Isolamento a livello di database tramite ruolo non-superuser `tic_app` e policy **RLS** su `assets`, `software`, `alerts`, `notifications`, `report_schedules` e `report_runs`.
  - Ruoli Keycloak `mssp_admin` / `mssp_analyst` (selettore cliente in topbar + panoramica aggregata MSSP) e `client_viewer` (sola lettura vincolata al gruppo del cliente).
- **Copertura Fonti, Telemetria & Governance Licenze (`/fonti`):**
  - Collector configurabili da UI (intervallo dinamico da `30s` a `7 giorni`), storico esecuzioni (`collector_runs`), sync manuale *"Esegui sync ora"* e **Quality Gate** (`copertura EPSS`, freschezza, KEV).
  - **Fonti integrate:** NVD, CISA KEV, FIRST EPSS (+ storico giornaliero & **Early-Warning `S1`**), CVE.org, ENISA EUVD, OSV.dev/GHSA, PoC GitHub, advisory istituzionali (CISA ICS, CERT-EU, CERT-AgID, NCSC UK), feed CTI RSS, RansomLook e MITRE ATT&CK®.
  - Pagina dedicata **Fonti e licenze (`/fonti`)** e registro in [docs/LICENSES.md](docs/LICENSES.md).
- **SLA, Digest SMTP & Reportistica NIS2/DORA:**
  - Soglie SLA configurabili per severità (globali o override per cliente) per presa in carico e gestione, con filtri, ordinamento e KPI mensili (backlog, MTTR, conformità SLA).
  - Digest email per asset (`30s` urgenti KEV+Internet / `300s` regolari), deduplica per `state_hash`, retry e log in `/admin`.
  - Report schedulabili e on-demand (stato generale, KPI mensili, esposizione KEV, piano di patch, rischio vendor, **relazione esecutiva NIS2/DORA**) + allegato CSV.
- **Scheda CVE Arricchita, STIX 2.1, Mappa Concettuale & AI Selettiva:**
  - CVSS v4/v3, EPSS, KEV, **CISA SSVC**, remediation e guida tecnica contestuale (verifica, mitigazioni, detection, post-patch), **mappa concettuale interattiva** e **bundle STIX 2.1 validato**.
  - **AI provider-agnostic** (`none` | `anthropic` | `openai` | `gemini` | `ollama`) **strettamente isolata**: riceve *solo* dati pubblici della CVE (mai inventario né dati cliente), con cache e limiti giornalieri/orari.
- **Dashboard Interattiva & Filtri Sincronizzati via URL:**
  - Tutti i KPI, i segmenti del Risk Banner, gli spicchi del Donut severità, le barre Vendor, la panoramica MSSP clienti e i tag (`KEV`, `RCE`, `POC`, `ZERO-DAY`, `S1`, `INTERNET`) sono cliccabili e aprono `/alerts` o `/cves` pre-filtrati con chip attivi, `Azzera filtri` e URL condivisibili.
- **Integrazione GLPI (CMDB & Ticketing) e Gestione API Key da GUI (`/admin`):**
  - **Chiave NVD da GUI:** configurabile e cifrata a riposo in DB (priorità su `.env`, effetto immediato sul rate limiter `0,7 s` vs `6,5 s`) con verifica live verso **NVD API 2.0, CISA KEV e FIRST EPSS**.
  - **GLPI multi-tenant (`apirest.php`):** sincronizzazione CMDB idempotente (`Computer`, `NetworkEquipment`, software installati), checklist di verifica live a 8 passaggi, apertura ticket manuale/automatica collegata all'asset e sincronizzazione stato chiusura ticket sull'alert.
- **Chiavi API (`tic_...`) & Server MCP (`/mcp`):**
  - Chiavi salvate solo come hash **SHA-256**, vincolabili a un singolo cliente o a livello MSSP, con scadenza e revoca da `/admin`.

---

## Server MCP (`/mcp`)

Endpoint Streamable HTTP (JSON-RPC 2.0, `Authorization: Bearer tic_...`, rate limit `120 req/min`, sola lettura):

| Tool | Descrizione |
|---|---|
| `list_alerts` | Elenca gli alert del cliente filtrabili per stato, severità, vendor o ricerca testuale |
| `get_cve_details` | Dettaglio arricchito CVE/GHSA (CVSS, EPSS, KEV, EUVD, OSV, guida tecnica, contesto CTI, AI summary) |
| `get_client_posture` | Sintesi della postura di sicurezza (o panoramica multi-cliente con chiave MSSP) + qualità dati |
| `search_cves_by_vendor` | Ricerca nel catalogo globale CVE per vendor normalizzato, CVSS minimo e flag KEV |
| `get_patch_priorities` | Piano di patching aggregato per asset/software con versione target e CVE chiuse |
| `export_stix_bundle` | Esporta il bundle **STIX 2.1** validato per una CVE |

---

## Avvio Rapido (Docker Compose)

```bash
./scripts/gen-env.sh                              # crea .env con segreti casuali (chmod 600). Mai committare .env
# facoltativo: inserisci NVD_API_KEY (gratuita), parametri SMTP e LLM_PROVIDER in .env
docker compose --profile dev up -d --build        # --profile dev avvia anche MailHog (http://localhost:8025)
```

| URL | Servizio |
|---|---|
| `http://localhost:3000` | Web UI (Next.js + login Keycloak PKCE) |
| `http://localhost:8000` | API Gateway & Server MCP (`/mcp`) |
| `http://localhost:8080` | Keycloak Admin Console (`KC_BOOTSTRAP_ADMIN_USERNAME`) |
| `http://localhost:8025` | MailHog (solo con `--profile dev`) |

1. **Primo accesso:** utente `admin`, password in `.env` (`KC_APP_ADMIN_PASSWORD`), da cambiare al primo login.
2. **Dati demo:** importa [samples/assets_import.csv](samples/assets_import.csv) in **Asset → Importa CSV** e [samples/software_import.csv](samples/software_import.csv) in **Software → Importa CSV**.
3. **Gestione tenant/utenti Keycloak:** `./scripts/keycloak-tenants.sh setup | group <slug> | user <utente> <slug> [ruolo]`.
4. **Produzione (HTTPS, Caddy, backup):** `./scripts/gen-env.sh --domain example.com --email ops@example.com`, poi vedi [docs/PRODUZIONE.md](docs/PRODUZIONE.md).

---

## Sicurezza

- Nessun segreto nel codice o nel Compose: tutto in `.env` (`.env.example` contiene solo placeholder).
- Isolamento DB con **PostgreSQL Row-Level Security** + ruolo applicativo non-superuser `tic_app`; database e Redis non espongono porte all'host.
- Password SMTP salvata in DB cifrata tramite chiave derivata da `SETTINGS_SECRET`; chiavi MCP salvate solo come hash **SHA-256**.
- Container Python non-root; upload CSV limitati a 5 MB e validati riga per riga; CORS ristretto all'origin della UI; header di sicurezza HTTP sulle API.
- **Checklist pre-produzione:** Keycloak in modalità `start` con TLS/hostname reale (`sslRequired=all`), reverse proxy HTTPS (Caddy/Nginx) con header CSP/HSTS anche davanti alla Web UI `:3000`, backup periodici dei volumi PostgreSQL e verifica legale delle fonti in [docs/LICENSES.md](docs/LICENSES.md) prima dell'uso commerciale MSSP.

---

## Test e Documentazione

- **Test unitari (`pytest`):** `services/matching/tests`, `services/ingestion/tests`, `services/notification/tests`, `services/mcp/tests`.
- **Specifica tecnica completa:** [docs/SPEC.md](docs/SPEC.md)
- **Registro fonti e licenze:** [docs/LICENSES.md](docs/LICENSES.md)

---

## Licenza

Copyright (C) 2026 Pietro Melillo.  
Questo progetto è distribuito sotto licenza **GNU Affero General Public License v3.0 (`AGPL-3.0`)** — vedi il file [LICENSE](LICENSE) per i dettagli.
