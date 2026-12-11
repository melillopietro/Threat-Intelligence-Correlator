"""Impostazioni e segreti salvati in DB (tabella app_settings), con cifratura Fernet derivata da SETTINGS_SECRET.
Condiviso da notification (SMTP), ingestion (chiave NVD) e integrations (GLPI). Regola: i segreti non escono mai in chiaro dalle API."""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from .settings import env

SCHEMA = """
CREATE TABLE IF NOT EXISTS app_settings (
  key text PRIMARY KEY, value jsonb NOT NULL, updated_at timestamptz DEFAULT now(), updated_by text);
"""


def _fernet() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(env("SETTINGS_SECRET", required=True).encode()).digest()))


def encrypt(s: str) -> str:
    return _fernet().encrypt(s.encode()).decode()


def decrypt(s: str) -> str:
    try:
        return _fernet().decrypt(s.encode()).decode()
    except InvalidToken:
        return ""        # SETTINGS_SECRET cambiato: il segreto va reinserito


def hint(secret: str) -> str:
    """Maschera per la UI: mai il valore, solo gli ultimi 4 caratteri se la chiave e' abbastanza lunga."""
    return "" if not secret else ("••••" + secret[-4:] if len(secret) >= 12 else "••••")


async def load(pool, key: str) -> dict | None:
    return await pool.fetchval("SELECT value FROM app_settings WHERE key=$1", key)


async def save(pool, key: str, value: dict, user: str):
    await pool.execute("INSERT INTO app_settings(key,value,updated_by) VALUES($1,$2,$3) ON CONFLICT (key) DO UPDATE "
                       "SET value=EXCLUDED.value, updated_at=now(), updated_by=EXCLUDED.updated_by", key, value, user)


def merge_secret(current_enc: str, new: str | None) -> str:
    """PUT: None = mantieni il segreto cifrato attuale, "" = cancellalo, altro = nuovo valore (cifrato)."""
    if new is None:
        return current_enc
    return encrypt(new) if new else ""
