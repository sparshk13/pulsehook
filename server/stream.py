import json
import logging
import uuid
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect
from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = logging.getLogger("pulsehook.stream")


def stream_channel(endpoint_id: uuid.UUID) -> str:
    return f"stream:{endpoint_id}"


async def publish_event(
    redis: Redis, endpoint_id: uuid.UUID, envelope: dict[str, Any]
) -> None:
    """Publish a webhook event envelope to Redis Pub/Sub for live listeners."""
    await redis.publish(stream_channel(endpoint_id), json.dumps(envelope))


async def stream_endpoint_events(
    websocket: WebSocket,
    redis: Redis,
    endpoint_id: uuid.UUID,
) -> None:
    """Subscribe to Redis Pub/Sub and forward event envelopes over WebSocket."""
    await websocket.accept()
    pubsub = redis.pubsub()
    channel = stream_channel(endpoint_id)
    await pubsub.subscribe(channel)

    try:
        async for message in pubsub.listen():
            if message.get("type") != "message":
                continue
            data = message.get("data")
            if isinstance(data, bytes):
                data = data.decode("utf-8")
            await websocket.send_text(str(data))
    except WebSocketDisconnect:
        logger.info("ws_client_disconnected", extra={"endpoint_id": str(endpoint_id)})
    except RedisError as exc:
        logger.error(
            "ws_redis_error",
            extra={"endpoint_id": str(endpoint_id), "error": str(exc)},
        )
    finally:
        await pubsub.unsubscribe(channel)
        await pubsub.aclose()
