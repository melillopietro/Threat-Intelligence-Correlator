# Specifica funzionale

## Servizi e dati
| Servizio | DB | Note |
|---|---|---|
| ingestion-service | cve_intel_db (`cves`, `kev`, `sync_state`) | NVD ogni 60s (`lastModStartDate`), KEV ogni 15 min con ETag, EPSS ogni 24h (+on-demand per CVE nuove), PoC da nomi-sec/PoC-in-GitHub |
| asset-service | asset_db | CRUD + import CSV (upsert, validazione per riga) |
| software-service | software_db | CRUD + import CSV; `cpe_23` generato se assente (`cpe_source=generated`) |
| matching-engine | cve_intel_db (`alerts`) | Ascolta `cve.updated` / `inventory.changed`; rematch completo all'avvio |
| notification-service | cve_intel_db (`notifications`) | Dedup, retry (5 tentativi, backoff 2 min), log consultabile in UI |
| api-gateway | — | Proxy autenticato, `/api/dashboard`, SSE `/api/stream` (evento a ogni cambio + tick 60s) |
| keycloak (+db dedicato) | keycloak_db | Quarto DB: serve a Keycloak, non e' un dato applicativo |

## Formula di criticita' (0–100) — valori di default, modificabili in `services/matching/scoring.py` e `.env`
```
raw   = CVSS/10·40 + EPSS·15 + KEV·20 + RCE·5 + POC·5 + ZERO-DAY·5          (max 90)
mult  = criticita' asset × zona di rete × ambiente × esposizione Internet
score = min(100, raw × mult)      se KEV e asset esposto a Internet → score ≥ 80
```
CVSS: v4 se presente, altrimenti v3.1/v3.0. Moltiplicatori:

| criticita' | × | zona | × | ambiente | × | Internet | × |
|---|---|---|---|---|---|---|---|
| critical | 1.20 | DMZ, CLOUD_PUBLIC | 1.15 | production | 1.00 | esposto | 1.15 |
| high | 1.10 | MANAGEMENT, OT_ICS | 1.10 | dr | 0.95 | | |
| medium | 1.00 | INTERNAL, CLOUD_PRIVATE | 1.00 | staging | 0.85 | | |
| low | 0.85 | | | development | 0.70 | | |

Severita': **CRITICAL ≥ 80 · HIGH ≥ 60 · MEDIUM ≥ 40 · LOW < 40** (`SCORE_*`).
Esempio: CVSS 9.8 + RCE, EPSS 5%, asset DMZ/critical/prod/Internet → ~71 (HIGH); se la CVE entra in KEV → 100 (CRITICAL).

## Notifiche (digest per asset)
- Idonei: `score >= NOTIFY_MIN_SCORE` (60) **oppure** KEV + asset esposto a Internet. Destinatari: `owner_email` dell'asset + `NOTIFY_EXTRA_RECIPIENTS`.
- Gli alert idonei vengono **accodati per asset** e inviati in una sola mail quando il piu' vecchio supera la finestra:
  `DIGEST_WINDOW_SECONDS` (300) per i normali, `DIGEST_URGENT_WINDOW_SECONDS` (30) se almeno uno e' urgente (KEV + Internet).
  Un alert isolato viene inviato come mail singola (template a 5 sezioni); con piu' alert: riepilogo ordinato per score di tutti
  + dettaglio completo dei primi `DIGEST_DETAIL_TOP` (3). L'eventuale blocco AI riguarda solo il primo alert ed e' sempre marcato.
- Dedup per `(alert, state_hash)`; nuova mail solo se la severita' sale o compaiono KEV / PoC / zero-day. Cali di severita',
  alert chiusi o `false_positive` e alert modificati dopo l'accodamento non vengono inviati.
- Retry: 5 tentativi con backoff di 2 min per l'intero digest, poi stato `dead` (visibile in Amministrazione).
- Sezioni: 1 Summary, 2 Impatto, 3 Remediation (fix dal range CPE), 4 Threat hunting (IOC solo da feed/PoC/KEV; checklist generica;
  blocco AI opzionale marcato), 5 Riferimenti.

## Matching
1. **Livello 1** (cpe_23 fornito): vendor/product/versione del CPE confrontati con i `cpeMatch` vulnerabili (range start/end inclusi/esclusi).
2. **Livello 2** (cpe_23 assente): vendor+product normalizzati (+ alias, es. nginx→f5:nginx) e versione (PEP 440, fallback numerico).
3. Versione ignota (`*`/vuota) → nessun alert. Software `is_active=false` ignorato. Alert auto-risolti se il software viene aggiornato/rimosso.

## Labeling
RCE: CWE {77,78,94,95,416,434,502,787} o regex nella descrizione · POC: tag `Exploit` NVD, Exploit-DB, nomi-sec PoC-in-GitHub ·
ZERO-DAY: in KEV (o "exploited in the wild") **e** nessun riferimento con tag `Patch` — l'etichetta cade quando compare la patch.

## Limiti noti / roadmap
- Le configurazioni NVD con operatore AND (software + piattaforma) sono trattate come OR sui soli `vulnerable=true` (puo' sovrastimare).
- Backfill: alla prima esecuzione si caricano le CVE modificate negli ultimi `NVD_INITIAL_LOOKBACK_DAYS`, lo storico KEV e, per ogni CPE
  dell'inventario, tutte le CVE che lo riguardano (query NVD `cpeName`, range di versione valutati da NVD). Si rilancia a ogni modifica
  dell'inventario e ogni `INVENTORY_RESYNC_HOURS`; l'avanzamento e' in `/api/cves/../stats` (`inventory_sync`). Un unico rate limiter
  condiviso rispetta il limite NVD (0,7s/richiesta con chiave, 6,5s senza).
- Software con versione ignota o CPE senza versione non vengono interrogati ne' matchati.
- Non ancora implementati: feed CVEListV5 (CVE.org), OSV.dev, GHSA, Alembic per le migrazioni (schema oggi `CREATE IF NOT EXISTS`).
- Realm Keycloak creato da `infra/keycloak/realm.json`: gli utenti nuovi vanno assegnati a un ruolo (senza ruolo → 403).

## Report, SMTP e guida in piattaforma
- **SMTP da UI** (Amministrazione): host, porta, sicurezza (STARTTLS / SSL / nessuna), utente, password, mittente, mail di prova. La password e' cifrata nel DB
  con una chiave derivata da `SETTINGS_SECRET` (non cambiarla dopo il primo salvataggio, o la password va reinserita). I valori in `.env` sono i default.
  Anche soglie, destinatari extra e finestre del digest sono modificabili da UI.
- **Report automatici** (pagina Report): pianificazioni giornaliere/settimanali/mensili nel fuso `REPORT_TZ`, filtri per severita', vendor, solo KEV;
  contenuto: riepilogo, variazioni dall'ultimo report, azioni prioritarie (un aggiornamento che chiude piu' CVE), asset e vendor a rischio, top alert
  + CSV completo allegato. Storico sempre consultabile e scaricabile; generazione on-demand.
- **Informazioni senza uscire dalla piattaforma**: il dettaglio CVE mostra remediation (versioni corrette dai range NVD, soluzioni del vendor),
  mitigazione/workaround (vendor + linee guida interne per CWE e tag), stato di sfruttamento (KEV, SSVC CISA, dichiarazioni del vendor, PoC), prodotti
  affetti e asset impattati. Fonti: NVD, CISA KEV, EPSS, CVE Record su CVE.org (soluzioni/workaround/exploit compilati dal CNA: non tutti i vendor li forniscono;
  in assenza valgono le linee guida interne). Ogni alert ha il report tecnico completo (come la mail).
- **Filtro vendor**: CVE, alert e software, con ricerca nell'elenco dei vendor.

## Multi-tenant MSSP (Fase 1)
- **Chiave cliente = slug** (immutabile, es. `acme`): `tenant_id` su assets, software, alerts, notifications, report_schedules e report_runs. Le chiavi diventano
  composite (`tenant_id` + id): due clienti possono avere lo stesso `asset_id`. Il cliente `default` raccoglie i dati preesistenti (migrazione automatica all'avvio).
  I cataloghi CTI (`cves`, `kev`, EPSS, advisory) restano globali e condivisi.
- **Isolamento in profondità**: ogni query passa per un pool che imposta lo scope del cliente (`app.tenants`) e le tabelle hanno **Row-Level Security** attiva.
  A runtime i servizi usano il ruolo Postgres `tic_app` (non superuser, non proprietario), quindi le policy valgono davvero; senza scope il database non restituisce nulla.
  I processi di sistema (matching, notifiche, scheduler, ingestion) dichiarano esplicitamente lo scope «tutti».
- **Ruoli** (Keycloak): `mssp_admin` / `mssp_analyst` (tutti i clienti, con selettore in alto, scrittura su un cliente alla volta), `client_viewer` (sola lettura,
  limitato ai gruppi Keycloak del proprio cliente: gruppo = slug). I ruoli storici admin/analyst/viewer restano validi (admin/analyst = MSSP).
  Setup: `scripts/keycloak-tenants.sh setup | group <slug> | user <utente> <slug> [ruolo]`.
- **SMTP globale**; soglie, destinatari extra e finestre di notifica sono globali con sovrascrittura per cliente (selezionando un cliente in Amministrazione).
- **UI**: selettore cliente, panoramica MSSP per cliente nella dashboard (alert, critici, KEV esposte, score max), gestione clienti (settore NIS2, paese, DORA),
  inventario in sola lettura su «Tutti i clienti», eventi live filtrati per cliente.
- Non incluso nella Fase 1: eliminazione di un cliente, creazione automatica del gruppo Keycloak dalla UI, fatturazione/quote per cliente.

## Report e guida tecnica
- **Categorie predefinite**: stato generale, **CVE gestite nel mese (KPI)**, esposizione KEV, piano di patch, rischio per vendor, relazione esecutiva NIS2/DORA.
  KPI mensili: backlog iniziale/finale, nuove, gestite (risolte, falsi positivi, prese in carico), tasso di gestione, MTTR, conformità SLA (obiettivi 7/30/90/180 giorni per
  Critica/Alta/Media/Bassa, configurabili con `SLA_*_DAYS`), aperte oltre SLA. Le pianificazioni mensili riportano il mese appena concluso.
- **Guida tecnica per CVE e alert**: come verificare se l'asset è affetto (comandi per Linux/Windows/network, confronto versione con attenzione ai backport),
  mitigazioni e workaround operativi (specifici per prodotto noto e per tipo di debolezza CWE), query di rilevamento e verifica post-patch. Se l'inventario ha asset impattati
  i comandi sono specifici per quell'asset; altrimenti sono generici per i prodotti citati. I comandi sono esempi da adattare e validare prima dell'uso.

## Fase 2: collector europei, OSV/GHSA, early warning
- **Telemetria**: ogni collector registra le esecuzioni (`collector_runs`: esito, origine automatica/manuale, elementi, errore; conservate 30 giorni).
  Amministrazione > Fonti dati: stato live, prossima esecuzione, errori 24 h, storico, **Esegui sync ora** e abilita/disabilita (solo admin).
- **Quality gate**: copertura EPSS (soglia `QUALITY_EPSS_MIN`), attualità di ogni fonte (ultimo successo entro 3 intervalli), errori ripetuti, completezza KEV.
  Lo stato globale compare nel pannello e nella dashboard.
- **ENISA EUVD**: record con alias CVE/GHSA, vendor e prodotti, flag «sfruttata» (ENISA); ID EUVD collegato alle CVE; ricerca on-demand nel dettaglio.
- **OSV.dev / GHSA**: (1) alias GHSA, severità e versioni corrette per le CVE con alert o in KEV; (2) interrogazione per **nome pacchetto e versione** (npm, PyPI, Go, Maven,
  NuGet, RubyGems, crates.io, Packagist) dei software in inventario: le vulnerabilità **solo-GHSA** (non in NVD) entrano nel catalogo e generano alert con confidenza
  «pacchetto OSV (per nome)». Il punteggio è stimato dalla severità GHSA. Il nome del software in inventario deve coincidere con quello del pacchetto.
- **Advisory istituzionali (RSS)**: CISA ICS, CERT-EU, CERT-AgID, NCSC UK. Si conservano titolo, link e breve estratto e si collegano alle CVE citate (regex).
  CERT-AgID pubblica soprattutto campagne di phishing: raramente cita CVE.
- **EPSS storico e S1**: snapshot giornaliero in `epss_history`; segnale S1 quando l'EPSS sale di almeno `S1_MIN_DELTA` entro 7 giorni fino a `S1_MIN_EPSS` su una CVE non
  ancora in KEV. Il segnale viene «confermato» se la CVE entra poi in KEV. Visibile in dashboard, lista e dettaglio CVE.
- **Licenze/termini**: indicati per fonte nel pannello. CISA e NIST pubblici; NCSC UK OGL v3; OSV CC-BY 4.0/CC0; CERT-AgID CC BY 4.0 (da confermare sul sito);
  per ENISA EUVD e CERT-EU verificare i termini di riuso prima di ridistribuire i dati.

## SLA per categoria di severità
- Valori per severità (presa in carico / gestione, in ore, calcolati da `first_seen`): default CRITICAL 24/72, HIGH 72/168, MEDIUM 168/720, LOW 336/2160.
- Configurabili da Admin → SLA (globali) e per singolo cliente (override); salvati in `app_settings` (`sla`, `sla:<tenant>`). Validazione: gestione ≥ presa in carico.
- Ogni alert ha `ack_due`, `resolve_due`, `acknowledged_at` (impostato al passaggio a "in carico", azzerato alla riapertura). Stato SLA: ok / a rischio / fuori SLA / rispettato / non rispettato / n.d.
- Al salvataggio viene pubblicato `sla.changed` e le scadenze vengono ricalcolate. Filtro e ordinamento per SLA in Alert, banner in Dashboard, colonne in CSV, riga SLA nelle email e nei KPI dei report.

## Fase 3: contesto OSINT, AI selettiva, chiavi API e MCP
- **Contesto OSINT**: feed RSS/Atom di vendor/CERT, RansomLook (gruppi ransomware) e MITRE ATT&CK (ijson streaming), correlati alle CVE con lessico e regola di adiacenza. Ogni collector appare nel pannello telemetria con abilitazione e sync manuale. Licenze e termini verificati in `docs/LICENSES.md` (e in piattaforma, pagina Fonti e licenze): diverse fonti risultano non verificate o restrittive.
- **AI selettiva e provider-agnostic** (`LLM_PROVIDER` = none | anthropic | openai (anche compatibili) | gemini | ollama; chiave solo da `.env`): riceve esclusivamente dati pubblici della CVE, mai inventario o dati cliente. Output validato e marcato "generato da AI"; cache, limiti `AI_MAX_PER_DAY` / `AI_MAX_PER_USER_HOUR`; modalità automatica opzionale `AI_AUTO_ENABLED`.
- **STIX 2.1 e mappa concettuale**: generati in modo deterministico (bundle validato con `stix2`), esportabili dalla scheda CVE.
- **Chiavi API e server MCP**: chiavi `tic_…` mostrate una sola volta, nel DB solo l'hash SHA-256; legate a un cliente, con scadenza e revoca. Il server MCP (JSON-RPC 2.0, `/mcp`) espone 6 strumenti di sola lettura, rate limit 120/min, controllo Origin.

## Frequenza di aggiornamento delle fonti
- Tutte le fonti sono interrogate ogni **60 secondi** di default. L'intervallo si modifica per fonte (o per tutte insieme) da Admin → Fonti dati e collector; minimo 30 s, massimo 7 giorni. Il valore è salvato in `collector_sources.interval_seconds`; le vecchie variabili `*_POLL_SECONDS` e `EPSS_REFRESH_HOURS` non esistono più.
- Il cambio di intervallo ha effetto subito (la fonte esegue un ciclo e riparte con la nuova cadenza). I backfill mantengono la corsa accelerata finché hanno lavoro arretrato.

## Chiavi API esterne e integrazione GLPI
- **Segreti da GUI** (`tic/secrets.py`): salvati cifrati (Fernet, chiave derivata da `SETTINGS_SECRET`) in `app_settings`; le API non li restituiscono mai (solo `configured`, `source` e `••••ultimi4`). `PUT`: `None` mantiene il valore, `""` lo cancella.
- **Chiave NVD** (Admin → API esterne): priorità DB cifrato → `.env`; vale subito (rate limiter 0,7 s con chiave / 6,5 s senza) senza riavvii. Modifica riservata agli admin MSSP (è globale). `POST /api/settings/nvd/verify` prova NVD (200 + `totalResults`, distingue chiave valida / rifiutata (404 `Invalid apiKey`) / assente / irraggiungibile / rate limit), CISA KEV e FIRST EPSS; con una chiave nel body la prova in anteprima senza salvarla.
- **GLPI** (servizio `integrations`, per cliente, chiave `glpi:<slug>`): URL normalizzato (`/apirest.php`), SSRF di base (solo http/https, niente link-local/metadata/loopback, redirect disattivati), `verify_ssl` configurabile, sessione sempre chiusa con `killSession`. Verifica a checklist: initSession (con diagnosi App-Token / User-Token / API disabilitate), getActiveProfile, getGlpiConfig, Computer, NetworkEquipment, Software, SoftwareVersion, Ticket.
- **Inventario (CMDB → piattaforma)**: Computer e NetworkEquipment paginati con `range` / `Content-Range`; software da `Item_SoftwareVersion` → `SoftwareVersion` → `Software` con cache per run (niente N+1); vendor ripulito dai suffissi societari ('Apache Software Foundation' → `apache`) per il matching CPE. Idempotente: id deterministici (`glpi-computer-<id>`), `external_source`/`external_id` con indice univoco; gli asset manuali/CSV non vengono toccati; della sync GLPI si aggiornano solo i campi che GLPI conosce (ambiente, zona, criticità, esposizione restano quelli decisi in piattaforma). I software non più presenti in GLPI passano a `is_active=false`. A fine run `inventory.changed` → il matching ricalcola.
- **Ticket**: `POST /api/alerts/{id}/glpi-ticket` (analyst) idempotente (prenotazione atomica), contenuto con CVE, formula, asset/software, fix, SLA e link all'alert, collegamento `Item_Ticket` agli asset GLPI. Apertura automatica solo per gli alert **nuovi** dall'attivazione, con soglia di score (o solo KEV), massimo 10 per ciclo. Lo stato dei ticket collegati torna sull'alert (badge `GLPI #id`, nota quando risolto/chiuso); l'alert non viene chiuso in automatico.
- **Limiti noti**: provato end-to-end solo contro un GLPI simulato (nessun GLPI reale disponibile); IP e sistema operativo degli asset non sono importati; gli asset cancellati in GLPI restano nell'inventario; la qualità del matching dipende dai nomi vendor/prodotto presenti in GLPI.
