# Threat Intel Correlator

Piattaforma a microservizi (database-per-service) che correla in tempo reale le CVE (NVD, CISA KEV, EPSS, PoC pubblici)
con l'inventario di asset e software, calcola un punteggio di criticita' contestuale e invia mail tecniche SMTP.

```
Browser ──► web-ui (Next.js + IBM Carbon g100) ──login PKCE──► Keycloak (RBAC: admin/analyst/viewer)
   │ Bearer JWT
   ▼
api-gateway ──► ingestion-service  ─► cve_intel_db ◄─ matching-engine ─► notification-service ─► SMTP
   │  (SSE live)  asset-service     ─► asset_db           ▲  Redis pub/sub (cve.updated, inventory.changed, alert.created)
   └────────────► software-service  ─► software_db
```

Ogni servizio rivalida il JWT di Keycloak (zero trust): il gateway non e' l'unico punto di controllo.

## Avvio

```bash
./scripts/gen-env.sh                              # crea .env con segreti casuali (chmod 600). Mai committare .env
# facoltativo: inserisci NVD_API_KEY (gratuita) e i parametri SMTP in .env
docker compose --profile dev up -d --build        # --profile dev avvia anche MailHog (http://localhost:8025)
```

| URL | Cosa |
|---|---|
| http://localhost:3000 | Web UI (login Keycloak) |
| http://localhost:8080 | Keycloak (admin console: utente `KC_BOOTSTRAP_ADMIN_USERNAME`) |
| http://localhost:8025 | MailHog (mail di test) |

Primo accesso: utente `admin`, password in `.env` (`KC_APP_ADMIN_PASSWORD`), da cambiare al primo login.
Poi: **Asset → Importa CSV** (`samples/assets_import.csv`), **Software → Importa CSV** (`samples/software_import.csv`).

## Sicurezza
- Nessun segreto nel codice o nel compose: tutto da `.env` (`.env.example` contiene solo `CHANGE_ME`).
- RBAC: `viewer` lettura · `analyst` + gestione alert/inventario/import · `admin` + cancellazioni, utenti, test SMTP.
- Chiave `INTERNAL_API_KEY` per le chiamate service-to-service; i DB e Redis non espongono porte all'host.
- Container Python non-root; upload CSV limitati a 5MB e validati riga per riga; CORS ristretto alla sola origin della UI.
- **Prima della produzione**: Keycloak in modalita' `start` con TLS e hostname reale, HTTPS su UI/API, `sslRequired=all`,
  reverse proxy, backup dei volumi Postgres, rotazione dei segreti.

## Test
`services/matching/tests` (matching CPE/versioni, scoring) e `services/ingestion/tests` (parser NVD, labeling): `pytest`.

Dettagli di formula, soglie, matching e roadmap: [docs/SPEC.md](docs/SPEC.md).

## Licenza

Copyright (C) 2026 Pietro Melillo.  
Questo progetto è distribuito sotto licenza **GNU Affero General Public License v3.0 (AGPL-3.0)** — vedi il file [LICENSE](LICENSE) per i dettagli.

