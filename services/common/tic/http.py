import httpx

from .settings import env


def internal_headers() -> dict:
    return {"X-Internal-Key": env("INTERNAL_API_KEY", required=True)}


async def internal_get(url: str, tenant: str | None = None, **params):
    headers = internal_headers() | ({"X-Tenant": tenant} if tenant else {})
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.get(url, headers=headers, params=params)
        r.raise_for_status()
        return r.json()


async def internal_post(url: str, json: dict, tenant: str | None = None):
    headers = internal_headers() | ({"X-Tenant": tenant} if tenant else {})
    async with httpx.AsyncClient(timeout=120) as c:
        r = await c.post(url, headers=headers, json=json)
        r.raise_for_status()
        return r.json()
