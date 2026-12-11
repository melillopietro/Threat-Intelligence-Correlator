"""Chiavi API: formato 'tic_<segreto>', salvate SOLO come hash SHA-256 (il segreto e' mostrato una volta alla creazione)."""
import hashlib
import secrets

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (id bigserial PRIMARY KEY, name text NOT NULL, key_prefix text NOT NULL, key_hash text NOT NULL UNIQUE, role text NOT NULL DEFAULT 'viewer',
  tenant text, created_by text, created_at timestamptz DEFAULT now(), expires_at timestamptz, last_used_at timestamptz, uses bigint NOT NULL DEFAULT 0, revoked_at timestamptz);
"""


def new_key() -> str:
    return "tic_" + secrets.token_urlsafe(32)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def prefix(key: str) -> str:
    return key[:8]          # 'tic_' + 4 caratteri: abbastanza per riconoscerla in elenco, non per ricostruirla
