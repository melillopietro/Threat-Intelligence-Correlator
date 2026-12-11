"""Connettore LLM provider-agnostic (Anthropic, OpenAI e compatibili, Gemini, Ollama). Configurazione solo da .env.
Principio di minimizzazione: al provider si inviano esclusivamente dati pubblici sulle vulnerabilita' (mai inventario o dati dei clienti)."""
import json
import re

import httpx

from .settings import env

DEFAULT_MODEL = {"anthropic": "claude-sonnet-5-5", "openai": "gpt-4o-mini", "gemini": "gemini-2.0-flash", "ollama": "llama3.1"}


class LLMError(Exception):
    pass


def provider() -> str:
    p = (env("LLM_PROVIDER", "") or "").strip().lower()
    if not p and env("ANTHROPIC_API_KEY"):
        p = "anthropic"                    # compatibilita' con la sola ANTHROPIC_API_KEY gia' usata per le mail
    return p if p in DEFAULT_MODEL else "none"


def model() -> str:
    return env("LLM_MODEL") or DEFAULT_MODEL.get(provider(), "")


def api_key() -> str | None:
    return env("LLM_API_KEY") or (env("ANTHROPIC_API_KEY") if provider() == "anthropic" else None)


def configured() -> bool:
    p = provider()
    return p == "ollama" or (p != "none" and bool(api_key()))


def info() -> dict:
    return {"provider": provider(), "model": model(), "configured": configured(), "base_url": env("LLM_BASE_URL") or None}


def parse_json_text(text: str) -> dict:
    """Estrae un oggetto JSON da una risposta che puo' contenere recinti ```json o testo intorno."""
    t = (text or "").strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t, flags=re.I)
    try:
        return json.loads(t)
    except json.JSONDecodeError:
        a, b = t.find("{"), t.rfind("}")
        if a >= 0 and b > a:
            try:
                return json.loads(t[a:b + 1])
            except json.JSONDecodeError:
                pass
    raise LLMError("La risposta del modello non e' JSON valido")


async def complete_json(system: str, user: str, max_tokens: int = 2200, timeout: float = 120) -> dict:
    p = provider()
    if not configured():
        raise LLMError("Provider LLM non configurato (imposta LLM_PROVIDER e LLM_API_KEY in .env)")
    m, key, base = model(), api_key(), (env("LLM_BASE_URL") or "").rstrip("/")
    async with httpx.AsyncClient(timeout=timeout) as c:
        try:
            if p == "anthropic":
                r = await c.post((base or "https://api.anthropic.com") + "/v1/messages", headers={"x-api-key": key, "anthropic-version": "2023-06-01"},
                                 json={"model": m, "max_tokens": max_tokens, "system": system, "messages": [{"role": "user", "content": user}]})
                r.raise_for_status()
                text = "".join(b.get("text", "") for b in r.json()["content"])
            elif p == "openai":
                r = await c.post((base or "https://api.openai.com") + "/v1/chat/completions", headers={"Authorization": f"Bearer {key}"},
                                 json={"model": m, "temperature": 0.2, "max_tokens": max_tokens, "response_format": {"type": "json_object"},
                                       "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
                r.raise_for_status()
                text = r.json()["choices"][0]["message"]["content"]
            elif p == "gemini":
                r = await c.post((base or "https://generativelanguage.googleapis.com") + f"/v1beta/models/{m}:generateContent", params={"key": key},
                                 json={"systemInstruction": {"parts": [{"text": system}]}, "contents": [{"role": "user", "parts": [{"text": user}]}],
                                       "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2, "maxOutputTokens": max_tokens}})
                r.raise_for_status()
                text = "".join(x.get("text", "") for x in r.json()["candidates"][0]["content"]["parts"])
            else:   # ollama
                r = await c.post((base or "http://host.docker.internal:11434") + "/api/chat",
                                 json={"model": m, "stream": False, "format": "json", "options": {"temperature": 0.2},
                                       "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
                r.raise_for_status()
                text = r.json()["message"]["content"]
        except httpx.HTTPStatusError as e:
            raise LLMError(f"{p}: HTTP {e.response.status_code}")
        except (httpx.HTTPError, KeyError, IndexError) as e:
            raise LLMError(f"{p}: {type(e).__name__}")
    return parse_json_text(text)
