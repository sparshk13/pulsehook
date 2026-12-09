import asyncio
import json
import logging
import random
import time
from datetime import datetime, timedelta, timezone

import httpx
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from server.circuit_breaker import CircuitBreaker
from server.config import settings
from server.db import async_session_factory
from server.models import DeliveryAttempt, Endpoint, EventStatus, WebhookEvent
from server.security import sign_payload

logger = logging.getLogger("pulsehook.worker")

HTTP_TIMEOUT = httpx.Timeout(10.0, connect=3.0, read=10.0)


async def process_batch(
    session_factory: async_sessionmaker[AsyncSession],
    http_client: httpx.AsyncClient,
    breaker: CircuitBreaker,
) -> int:
    """Poll up to 25 due events with SKIP LOCKED and dispatch them."""
    async with session_factory() as session:
        async with session.begin():
            stmt = (
                select(WebhookEvent)
                .where(
                    WebhookEvent.status == EventStatus.PENDING,
                    WebhookEvent.next_attempt_at <= func.now(),
                )
                .order_by(WebhookEvent.next_attempt_at.asc())
                .limit(25)
                .with_for_update(skip_locked=True)
            )
            result = await session.execute(stmt)
            events = list(result.scalars().all())
            if not events:
                return 0

            endpoints_cache: dict[str, Endpoint | None] = {}
            now = datetime.now(timezone.utc)

            for event in events:
                ep_id_str = str(event.endpoint_id)
                if ep_id_str not in endpoints_cache:
                    endpoints_cache[ep_id_str] = await session.get(
                        Endpoint, event.endpoint_id
                    )
                endpoint = endpoints_cache[ep_id_str]
                if endpoint is None or not endpoint.is_active:
                    event.status = EventStatus.DEAD
                    continue

                if not await breaker.allow_request(ep_id_str):
                    event.next_attempt_at = now + timedelta(seconds=15)
                    logger.info(
                        "circuit_open_deferred",
                        extra={"event_id": str(event.id), "endpoint_id": ep_id_str},
                    )
                    continue

                if endpoint.rate_limit_rps is not None and endpoint.rate_limit_rps > 0:
                    rl_key = f"rl:{ep_id_str}:{int(now.timestamp())}"
                    current_rate = await breaker.redis.incr(rl_key)
                    if current_rate == 1:
                        await breaker.redis.expire(rl_key, 2)
                    if current_rate > endpoint.rate_limit_rps:
                        event.next_attempt_at = now + timedelta(seconds=1)
                        logger.info(
                            "rate_limit_deferred",
                            extra={
                                "event_id": str(event.id),
                                "endpoint_id": ep_id_str,
                                "limit_rps": endpoint.rate_limit_rps,
                            },
                        )
                        continue

                body_bytes = json.dumps(
                    event.payload, separators=(",", ":"), sort_keys=True
                ).encode("utf-8")
                signature = sign_payload(body_bytes, endpoint.signing_secret)
                headers = {
                    "Content-Type": "application/json",
                    "X-PulseHook-Signature": signature,
                    "X-PulseHook-Event-Id": str(event.id),
                }

                start = time.perf_counter()
                response_status: int | None = None
                response_body: str | None = None
                error_message: str | None = None
                succeeded = False

                try:
                    resp = await http_client.post(
                        endpoint.target_url,
                        content=body_bytes,
                        headers=headers,
                    )
                    response_status = resp.status_code
                    response_body = resp.text[:1000]
                    succeeded = 200 <= resp.status_code < 300
                    if not succeeded:
                        error_message = f"HTTP {resp.status_code}"
                except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPError) as exc:
                    error_message = f"{type(exc).__name__}: {exc}"[:1024]
                    logger.warning(
                        "delivery_http_error",
                        extra={
                            "event_id": str(event.id),
                            "endpoint_id": ep_id_str,
                            "error": error_message,
                        },
                    )

                latency_ms = (time.perf_counter() - start) * 1000.0
                attempt_number = event.attempt_count + 1

                session.add(
                    DeliveryAttempt(
                        event_id=event.id,
                        attempt_number=attempt_number,
                        response_status=response_status,
                        response_body=response_body,
                        latency_ms=latency_ms,
                        error_message=error_message,
                    )
                )

                if succeeded:
                    event.status = EventStatus.DELIVERED
                    await breaker.record_success(ep_id_str)
                else:
                    await breaker.record_failure(ep_id_str)
                    event.attempt_count = attempt_number
                    if event.attempt_count >= settings.MAX_RETRIES:
                        event.status = EventStatus.DEAD
                    else:
                        backoff = min(
                            300.0,
                            (2**event.attempt_count) + random.uniform(0.0, 1.0),
                        )
                        event.next_attempt_at = now + timedelta(seconds=backoff)

            return len(events)


async def run_worker() -> None:
    """Continuously poll PostgreSQL and deliver pending webhooks."""
    redis = Redis.from_url(settings.REDIS_URL, decode_responses=True)
    breaker = CircuitBreaker(redis)

    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as http_client:
        try:
            while True:
                try:
                    processed = await process_batch(
                        async_session_factory, http_client, breaker
                    )
                except (SQLAlchemyError, RedisError, httpx.HTTPError) as exc:
                    logger.error(
                        "worker_batch_error",
                        extra={"error": f"{type(exc).__name__}: {exc}"},
                    )
                    processed = 0

                if processed == 0:
                    await asyncio.sleep(settings.WORKER_POLL_INTERVAL)
        finally:
            await redis.aclose()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    asyncio.run(run_worker())
