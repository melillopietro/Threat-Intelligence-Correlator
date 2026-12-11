#!/usr/bin/env bash
# Ripristino da un backup creato da backup.sh. DISTRUTTIVO: sostituisce il contenuto dei database indicati.
#   ./scripts/restore.sh <cartella-backup> --yes [cve asset software keycloak]     (default: tutti)
set -euo pipefail
cd "$(dirname "$0")/.."
DIR="${1:-}"; shift || true
[ -d "$DIR" ] || { echo "uso: $0 <cartella-backup> --yes [cve|asset|software|keycloak ...]"; exit 2; }
[ "${1:-}" = "--yes" ] || { echo "Operazione distruttiva: aggiungi --yes per confermare."; exit 2; }
shift
DBS=("$@"); [ ${#DBS[@]} -gt 0 ] || DBS=(cve asset software keycloak)
( cd "$DIR" && shasum -a 256 -c SHA256SUMS >/dev/null ) || { echo "ERRORE: checksum non corrispondenti"; exit 1; }
echo "Ferma i servizi applicativi..."
docker compose stop api-gateway web-ui mcp-server ingestion-service matching-engine notification-service asset-service software-service >/dev/null
[ "${DBS[*]}" = "${DBS[*]/keycloak/}" ] || docker compose stop keycloak >/dev/null
for d in "${DBS[@]}"; do
  f="$DIR/$d.dump"; [ -f "$f" ] || { echo "manca $f (se cifrato: gpg -d $f.gpg > $f)"; exit 1; }
  # --clean --if-exists: rimuove gli oggetti esistenti prima di ricrearli (inclusi i ruoli/policy RLS dichiarati nel dump)
  docker compose exec -T "$d-db" sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner' < "$f" && echo "ripristinato $d"
done
echo "Riavvio..."
docker compose up -d >/dev/null
echo "Fatto. Controlla: docker compose ps  e Amministrazione > Fonti dati e collector."
