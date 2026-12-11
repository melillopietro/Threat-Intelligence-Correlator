import json

import redis.asyncio as aioredis

from .settings import env


def client():
    return aioredis.from_url(env("REDIS_URL", required=True), decode_responses=True)


async def publish(r, channel: str, payload: dict) -> None:
    await r.publish(channel, json.dumps(payload, default=str))


async def listen(r, *channels: str):
    ps = r.pubsub()
    await ps.subscribe(*channels)
    async for m in ps.listen():
        if m["type"] == "message":
            yield m["channel"], json.loads(m["data"])
