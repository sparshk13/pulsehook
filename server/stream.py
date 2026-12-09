import json
import logging
import uuid
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect
from redis.asyncio import Redis
from redis.exceptions import RedisError

from server.config import settings

logger = logging.getLogger("pulsehook.stream")


def stream_channel(endpoint_id: uuid.UUID) -> str:
    return f"stream:{endpoint_id}"


async def publish_event(
    redis: Redis, endpoint_id: uuid.UUID, envelope: dict[str, Any]
) -> str:
    """Publish a webhook event envelope to a durable Redis Stream."""
    msg_id = await redis.xadd(
        stream_channel(endpoint_id),
        {"data": json.dumps(envelope)},
        maxlen=settings.STREAM_MAXLEN,
        approximate=True,
    )
    return str(msg_id)


async def stream_endpoint_events(
    websocket: WebSocket,
    redis: Redis,
    endpoint_id: uuid.UUID,
    last_id: str = "$",
) -> None:
    """Stream events from Redis Streams over WebSocket, resuming from `last_id`."""
    await websocket.accept()
    channel = stream_channel(endpoint_id)
    cursor = last_id or "$"

    try:
        while True:
            entries = await redis.xread({channel: cursor}, block=1000, count=50)
            if not entries:
                continue
            for _stream_name, messages in entries:
                for msg_id, fields in messages:
                    raw_data = fields.get("data", "{}")
                    envelope = json.loads(raw_data)
                    envelope["stream_id"] = msg_id
                    await websocket.send_text(json.dumps(envelope))
                    cursor = msg_id
    except WebSocketDisconnect:
        logger.info("ws_client_disconnected", extra={"endpoint_id": str(endpoint_id)})
    except RedisError as exc:
        logger.error(
            "ws_redis_error",
            extra={"endpoint_id": str(endpoint_id), "error": str(exc)},
        )
