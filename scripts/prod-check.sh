#!/usr/bin/env bash
# Controlli pre-produzione sul .env (o sul file indicato). Esce con codice 1 se c'e' almeno un errore.
#   ./scripts/prod-check.sh [file-env]
set -uo pipefail
cd "$(dirname "$0")/.."
F="${1:-.env}"; ERR=0; WARN=0
[ -f "$F" ] || { echo "ERRORE: $F non trovato"; exit 1; }
get() { grep -E "^$1=" "$F" | tail -1 | cut -d= -f2-; }
err()  { echo "ERRORE   $*"; ERR=$((ERR+1)); }
warn() { echo "ATTENZIONE $*"; WARN=$((WARN+1)); }
ok()   { echo "ok       $*"; }

perm=$(stat -f '%Lp' "$F" 2>/dev/null || stat -c '%a' "$F"); [ "$perm" = "600" ] && ok "permessi $F = 600" || err "permessi $F = $perm (usa chmod 600)"
grep -q CHANGE_ME "$F" && err "restano valori CHANGE_ME in $F" || ok "nessun CHANGE_ME"
git ls-files --error-unmatch "$F" >/dev/null 2>&1 && err "$F e' tracciato da git: rimuovilo (git rm --cached)" || ok "$F non e' versionato"

for v in WEB_PUBLIC_URL API_PUBLIC_URL KEYCLOAK_PUBLIC_URL; do
  u=$(get $v)
  case "$u" in https://*) ok "$v=$u" ;; *) err "$v deve iniziare con https:// (valore: ${u:-vuoto})" ;; esac
  case "$u" in *localhost*|*127.0.0.1*) err "$v punta a localhost" ;; esac
done
for h in WEB_HOST API_HOST AUTH_HOST ACME_EMAIL; do [ -n "$(get $h)" ] && ok "$h impostato" || err "$h mancante"; done
[ "https://$(get WEB_HOST)" = "$(get WEB_PUBLIC_URL)" ] && [ "https://$(get API_HOST)" = "$(get API_PUBLIC_URL)" ] && [ "https://$(get AUTH_HOST)" = "$(get KEYCLOAK_PUBLIC_URL)" ] \
  && ok "host e URL pubblici coerenti" || err "WEB_HOST/API_HOST/AUTH_HOST non coincidono con gli URL pubblici"
case "$(get COMPOSE_FILE)" in *docker-compose.prod.yml*) ok "COMPOSE_FILE include la variante prod" ;; *) err "COMPOSE_FILE non include docker-compose.prod.yml" ;; esac
[ "$(get CADDYFILE)" = "Caddyfile.internal-tls" ] && warn "CADDYFILE usa certificati autofirmati (solo test/rete interna)"

# DNS
for h in $(get WEB_HOST) $(get API_HOST) $(get AUTH_HOST); do
  python3 -c "import socket,sys;print(socket.gethostbyname(sys.argv[1]))" "$h" >/dev/null 2>&1 && ok "DNS di $h risolve" || warn "DNS di $h non risolve da questa macchina"
done

[ -n "$(get NVD_API_KEY)" ] && ok "NVD_API_KEY impostata" || warn "NVD_API_KEY vuota: con polling a 60 s il rate limit NVD (5 richieste/30 s) rallenta i backfill"
case "$(get SMTP_HOST)" in ""|mailhog|localhost) warn "SMTP_HOST non e' un server reale (si puo' configurare anche da Amministrazione > SMTP)" ;; *) ok "SMTP_HOST=$(get SMTP_HOST)" ;; esac
[ "$(get LLM_PROVIDER)" = "none" ] || [ -z "$(get LLM_PROVIDER)" ] && ok "AI disattivata" || { [ -n "$(get LLM_API_KEY)" ] || [ "$(get LLM_PROVIDER)" = ollama ] && ok "AI: provider $(get LLM_PROVIDER)" || err "LLM_PROVIDER=$(get LLM_PROVIDER) senza LLM_API_KEY"; }
[ -n "$(get MCP_ALLOWED_ORIGINS)" ] && warn "MCP_ALLOWED_ORIGINS impostato: verifica che siano origini fidate"

if docker compose --env-file "$F" config -q 2>/tmp/prodcheck.err; then ok "docker compose config valido"; else err "docker compose config non valido: $(head -2 /tmp/prodcheck.err)"; fi
echo; echo "Esito: $ERR errori, $WARN avvisi"
[ "$ERR" = 0 ]
