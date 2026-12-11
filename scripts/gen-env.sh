#!/usr/bin/env bash
# Genera .env da .env.example sostituendo ogni CHANGE_ME con un segreto casuale.
#   ./scripts/gen-env.sh                                   sviluppo (http://localhost)
#   ./scripts/gen-env.sh --domain example.com --email ops@example.com
#        produzione: host app./api./auth.<dominio> in HTTPS, reverse proxy Caddy, COMPOSE_FILE con la variante prod
#   opzioni: --env-file <percorso> (default .env)  --tls-internal (certificati autofirmati, per test/reti interne)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=.env; DOMAIN=""; EMAIL=""; INTERNAL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="$2"; shift 2 ;;
    --email) EMAIL="$2"; shift 2 ;;
    --env-file) OUT="$2"; shift 2 ;;
    --tls-internal) INTERNAL=1; shift ;;
    *) echo "opzione sconosciuta: $1" >&2; exit 2 ;;
  esac
done
if [ -f "$OUT" ]; then echo "$OUT esiste gia': non lo sovrascrivo." >&2; exit 1; fi
if [ -n "$DOMAIN" ] && [ -z "$EMAIL" ] && [ "$INTERNAL" = 0 ]; then echo "--email e' obbligatoria in produzione (avvisi di scadenza dei certificati)" >&2; exit 2; fi
while IFS= read -r line || [ -n "$line" ]; do
  if [[ "$line" == *CHANGE_ME* ]]; then line="${line//CHANGE_ME/$(openssl rand -hex 24)}"; fi
  if [ -n "$DOMAIN" ]; then
    case "$line" in
      WEB_PUBLIC_URL=*) line="WEB_PUBLIC_URL=https://app.$DOMAIN" ;;
      API_PUBLIC_URL=*) line="API_PUBLIC_URL=https://api.$DOMAIN" ;;
      KEYCLOAK_PUBLIC_URL=*) line="KEYCLOAK_PUBLIC_URL=https://auth.$DOMAIN" ;;
    esac
  fi
  printf '%s\n' "$line"
done < .env.example > "$OUT"
if [ -n "$DOMAIN" ]; then
  {
    echo ""
    echo "# --- PRODUZIONE (generato da gen-env.sh --domain $DOMAIN) ---"
    echo "COMPOSE_FILE=docker-compose.yml:docker-compose.prod.yml"
    echo "WEB_HOST=app.$DOMAIN"
    echo "API_HOST=api.$DOMAIN"
    echo "AUTH_HOST=auth.$DOMAIN"
    echo "ACME_EMAIL=${EMAIL:-admin@$DOMAIN}"
    [ "$INTERNAL" = 1 ] && echo "CADDYFILE=Caddyfile.internal-tls"
    echo "# Amministrazione Keycloak da script (solo dalla macchina stessa)"
    echo "KEYCLOAK_ADMIN_URL=http://127.0.0.1:8080"
  } >> "$OUT"
fi
chmod 600 "$OUT"
echo "$OUT creato (permessi 600). Password admin applicativo: grep KC_APP_ADMIN_PASSWORD $OUT"
[ -n "$DOMAIN" ] && echo "Prossimi passi: DNS di app/api/auth.$DOMAIN -> questo server, poi ./scripts/prod-check.sh e docker compose up -d --build"
exit 0
