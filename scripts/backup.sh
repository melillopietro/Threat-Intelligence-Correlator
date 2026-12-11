#!/usr/bin/env bash
# Backup dei 4 database (cve, asset, software, keycloak) in formato custom di pg_dump, con checksum e retention.
#   ./scripts/backup.sh [cartella]        default: ./backups  (variabili: BACKUP_KEEP_DAYS=14, BACKUP_GPG_RECIPIENT=<chiave> per cifrare)
# Cron di esempio (ogni notte alle 02:30):   30 2 * * *  cd /percorso/DashBoard && ./scripts/backup.sh >> backups/backup.log 2>&1
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="${1:-./backups}"; KEEP="${BACKUP_KEEP_DAYS:-14}"; GPG="${BACKUP_GPG_RECIPIENT:-}"
DIR="$ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$DIR"; chmod 700 "$ROOT" "$DIR"
for svc in cve-db asset-db software-db keycloak-db; do
  out="$DIR/${svc%-db}.dump"
  docker compose exec -T "$svc" sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$out"
  docker compose exec -T "$svc" sh -c 'pg_restore -l >/dev/null' < "$out" || { echo "ERRORE: dump di $svc non valido" >&2; rm -rf "$DIR"; exit 1; }
  if [ -n "$GPG" ]; then gpg --batch --yes -r "$GPG" -o "$out.gpg" -e "$out" && rm "$out"; fi
  echo "ok $svc ($(du -h "$out"* | cut -f1))"
done
( cd "$DIR" && shasum -a 256 * > SHA256SUMS )
chmod 600 "$DIR"/*
# retention
find "$ROOT" -mindepth 1 -maxdepth 1 -type d -mtime +"$KEEP" -exec rm -rf {} + 2>/dev/null || true
echo "Backup completato: $DIR (conservazione: $KEEP giorni)"
echo "Nota: copialo anche fuori da questo server; contiene dati dei clienti."
