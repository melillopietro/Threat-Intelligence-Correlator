#!/usr/bin/env bash
# Configura Keycloak per il multi-tenant MSSP (idempotente). Uso:
#   scripts/keycloak-tenants.sh setup                    ruoli mssp_admin / mssp_analyst / client_viewer + claim 'tenants' nel token
#   scripts/keycloak-tenants.sh group <slug>             crea il gruppo del cliente (il nome del gruppo = slug del cliente)
#   scripts/keycloak-tenants.sh user <username> <slug> [ruolo]   aggiunge l'utente al gruppo del cliente (ruolo default: client_viewer)
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . "${ENV_FILE:-./.env}"; set +a
# In produzione la console admin non e' esposta: KEYCLOAK_ADMIN_URL (es. http://127.0.0.1:8080) la raggiunge dalla macchina stessa
K="${KEYCLOAK_ADMIN_URL:-${KEYCLOAK_PUBLIC_URL}}"; R="${KEYCLOAK_REALM}"
TOKEN=$(curl -s -d client_id=admin-cli -d "username=${KC_BOOTSTRAP_ADMIN_USERNAME}" --data-urlencode "password=${KC_BOOTSTRAP_ADMIN_PASSWORD}" -d grant_type=password \
  "$K/realms/master/protocol/openid-connect/token" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
H=(-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")
api() { curl -s "${H[@]}" "$@"; }
uid() { api "$K/admin/realms/$R/users?username=$1&exact=true" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d[0]["id"] if d else "")'; }

case "${1:-}" in
  setup)
    for role in mssp_admin mssp_analyst client_viewer; do
      api -X POST "$K/admin/realms/$R/roles" -d "{\"name\":\"$role\"}" -o /dev/null -w "ruolo $role: %{http_code} (201 creato, 409 esiste)\n"
    done
    CID=$(api "$K/admin/realms/$R/clients?clientId=${KEYCLOAK_CLIENT_ID}" | python3 -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
    has=$(api "$K/admin/realms/$R/clients/$CID/protocol-mappers/models" | python3 -c 'import sys,json;print(any(m["name"]=="tenants-claim" for m in json.load(sys.stdin)))')
    if [ "$has" = "False" ]; then
      api -X POST "$K/admin/realms/$R/clients/$CID/protocol-mappers/models" -d '{"name":"tenants-claim","protocol":"openid-connect","protocolMapper":"oidc-group-membership-mapper","config":{"claim.name":"tenants","full.path":"false","id.token.claim":"true","access.token.claim":"true","userinfo.token.claim":"true"}}' -o /dev/null -w "mapper tenants: %{http_code}\n"
    else echo "mapper tenants: gia' presente"; fi
    for u in admin; do id=$(uid "$u"); [ -n "$id" ] && api -X POST "$K/admin/realms/$R/users/$id/role-mappings/realm" -d "[$(api "$K/admin/realms/$R/roles/mssp_admin")]" -o /dev/null -w "utente $u -> mssp_admin: %{http_code}\n"; done ;;
  group)
    api -X POST "$K/admin/realms/$R/groups" -d "{\"name\":\"$2\"}" -o /dev/null -w "gruppo $2: %{http_code} (201 creato, 409 esiste)\n" ;;
  user)
    user="$2"; slug="$3"; role="${4:-client_viewer}"; id=$(uid "$user"); [ -n "$id" ] || { echo "utente non trovato"; exit 1; }
    gid=$(api "$K/admin/realms/$R/groups?search=$slug&exact=true" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d[0]["id"] if d else "")'); [ -n "$gid" ] || { echo "gruppo '$slug' inesistente: crealo con '$0 group $slug'"; exit 1; }
    api -X PUT "$K/admin/realms/$R/users/$id/groups/$gid" -o /dev/null -w "utente $user nel gruppo $slug: %{http_code}\n"
    api -X POST "$K/admin/realms/$R/users/$id/role-mappings/realm" -d "[$(api "$K/admin/realms/$R/roles/$role")]" -o /dev/null -w "ruolo $role: %{http_code}\n" ;;
  *) sed -n '2,6p' "$0"; exit 1 ;;
esac
