#!/usr/bin/env bash
# Genera .env da .env.example sostituendo ogni CHANGE_ME con un segreto casuale.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -f .env ]; then echo ".env esiste gia': non lo sovrascrivo." >&2; exit 1; fi
while IFS= read -r line || [ -n "$line" ]; do
  if [[ "$line" == *CHANGE_ME* ]]; then line="${line//CHANGE_ME/$(openssl rand -hex 24)}"; fi
  printf '%s\n' "$line"
done < .env.example > .env
chmod 600 .env
echo ".env creato (permessi 600). Password admin applicativo: grep KC_APP_ADMIN_PASSWORD .env"
