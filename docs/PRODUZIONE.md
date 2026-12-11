# Messa in produzione

Variante di produzione: **un solo punto d'ingresso HTTPS** (reverse proxy Caddy con certificati Let's Encrypt automatici), Keycloak in modalità `start`, nessuna porta applicativa esposta, backup dei database.
Provata end-to-end (login PKCE, SSE, header, blocco console admin, backup e ripristino) il 2026-12-11 con certificati autofirmati; il rilascio dei certificati reali dipende dal vostro DNS e non è stato provato.

## Requisiti
- Un server Linux con Docker e **Docker Compose ≥ 2.24**, porte **80 e 443** raggiungibili da Internet.
- Tre nomi DNS che puntano al server: `app.<dominio>`, `api.<dominio>`, `auth.<dominio>`.
- Un server SMTP (configurabile anche da Amministrazione → SMTP) e, consigliata, una chiave NVD.

## Installazione
```bash
git clone <repo> && cd DashBoard
./scripts/gen-env.sh --domain example.com --email ops@example.com   # .env con segreti casuali, URL https, COMPOSE_FILE prod
$EDITOR .env                                                         # NVD_API_KEY, SMTP_*, eventuale LLM_*
./scripts/prod-check.sh                                              # deve finire con 0 errori
docker compose up -d --build                                         # usa COMPOSE_FILE del .env (variante prod)
./scripts/keycloak-tenants.sh setup                                  # ruoli MSSP e claim "tenants" (usa KEYCLOAK_ADMIN_URL)
```
Primo accesso: `https://app.<dominio>`, utente `admin`, password in `KC_APP_ADMIN_PASSWORD`; poi creare clienti e utenti (`./scripts/keycloak-tenants.sh group|user ...`).
Keycloak a freddo impiega 1-2 minuti per il primo avvio. Per reti interne senza DNS pubblico: `gen-env.sh --domain intranet.local --tls-internal` (certificati autofirmati della CA interna di Caddy: i browser mostrano un avviso finché non si installa quella CA).

## Cosa cambia rispetto allo sviluppo
| Aspetto | Sviluppo | Produzione |
|---|---|---|
| Ingresso | porte 3000 / 8000 / 8080 | solo 80 e 443 (Caddy), HTTP → HTTPS automatico |
| Keycloak | `start-dev`, console su :8080 | `start`; `/admin`, `/realms/master`, `/metrics`, `/health` bloccati dal proxy (403) |
| Console Keycloak | pubblica | solo `127.0.0.1:8080` sul server (tunnel SSH: `ssh -L 8080:127.0.0.1:8080 server`) |
| Header | CSP/XFO da app | in più HSTS dal proxy; CSP costruita dagli URL del `.env` |
| Log | illimitati | rotazione json-file 10 MB × 5 |
| MailHog | profilo dev | non usato |

## Backup e ripristino
```bash
./scripts/backup.sh                    # ./backups/<data>/{cve,asset,software,keycloak}.dump + SHA256SUMS (permessi 600)
BACKUP_GPG_RECIPIENT=<chiave> ./scripts/backup.sh     # facoltativo: cifra i dump con GPG
./scripts/restore.sh backups/<data> --yes [cve asset software keycloak]   # DISTRUTTIVO: ferma i servizi, ripristina, riavvia
```
- Ogni dump viene verificato (`pg_restore -l`) e protetto da checksum; il ripristino rifiuta backup con checksum errati.
- Pianificazione di esempio (cron, ogni notte): `30 2 * * *  cd /percorso/DashBoard && ./scripts/backup.sh >> backups/backup.log 2>&1`. Retention: `BACKUP_KEEP_DAYS` (default 14).
- **Copiare i backup fuori dal server** (contengono dati dei clienti e, nel dump Keycloak, gli hash delle password). Provare un ripristino su un ambiente di prova a intervalli regolari.
- Il `.env` **non** è nel backup: conservarlo in un gestore di segreti. Senza `.env` i dump non bastano a riavviare lo stack.

## Aggiornamenti
`git pull && docker compose up -d --build` ricostruisce solo ciò che è cambiato; le migrazioni dello schema sono idempotenti all'avvio. Fare un backup prima.

## Cosa resta fuori da questo pacchetto
- **Alta disponibilità**: un solo server, un solo Postgres per database; nessun failover.
- **Monitoraggio/alerting esterno**: stato dei collector e quality gate sono in piattaforma, ma non c'è Prometheus né allarmi sull'host.
- **Hardening del server** (firewall, aggiornamenti del sistema, accesso SSH), gestione dei segreti fuori dal `.env`, WAF/rate limiting a livello di rete.
- **Licenze delle fonti dati**: vedi [LICENSES.md](LICENSES.md) prima di un uso commerciale.
- **Certificati reali**: il rilascio Let's Encrypt non è stato provato qui (serve DNS pubblico); se fallisce controllare `docker compose logs caddy`.
