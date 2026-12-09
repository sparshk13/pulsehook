import asyncio
import json
import logging
import os
import random
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from server.circuit_breaker import CircuitBreaker
from server.config import settings
from server.db import async_session_factory
from server.models import DeliveryAttempt, Endpoint, EventStatus, StreamOutbox, WebhookEvent
from server.security import SSRFValidationError, build_pinned_target, sign_payload
from server.stream import publish_event

logger = logging.getLogger("pulsehook.worker")

HTTP_TIMEOUT = httpx.Timeout(10.0, connect=3.0, read=10.0)
DEFAULT_WORKER_ID = f"{socket.gethostname()}-{os.getpid()}"


@dataclass
class _ClaimedJob:
    event_id: Any
    endpoint_id: Any
    payload: Any
    attempt_count: int
    target_url: str | None
    signing_secret: str | None
    is_active: bool
    rate_limit_rps: int | None


@dataclass
class _JobOutcome:
    event_id: Any
    status: EventStatus
    attempt_count: int
    next_attempt_at: datetime
    record_attempt: bool = False
    attempt_number: int = 0
    response_status: int | None = None
    response_body: str | None = None
    latency_ms: float = 0.0
    error_message: str | None = None


async def process_batch(
    session_factory: async_sessionmaker[AsyncSession],
    http_client: httpx.AsyncClient,
    breaker: CircuitBreaker,
    worker_id: str = DEFAULT_WORKER_ID,
) -> int:
    """Claim up to 25 due/expired-lease events, deliver outside DB tx, then persist."""
    now = datetime.now(timezone.utc)
    lease_until = now + timedelta(seconds=settings.WORKER_LEASE_SECONDS)
    claimed: list[_ClaimedJob] = []

    # Phase 1: Short transaction to claim events with SKIP LOCKED
    async with session_factory() as session:
        async with session.begin():
            stmt = (
                select(WebhookEvent)
                .where(
                    or_(
                        (WebhookEvent.status == EventStatus.PENDING)
                        & (WebhookEvent.next_attempt_at <= func.now()),
                        (WebhookEvent.status == EventStatus.PROCESSING)
                        & (WebhookEvent.locked_until <= func.now()),
                    )
                )
                .order_by(WebhookEvent.next_attempt_at.asc())
                .limit(settings.WORKER_CONCURRENCY)
                .with_for_update(skip_locked=True)
            )
            events = list((await session.scalars(stmt)).all())
            if not events:
                return 0

            endpoints_cache: dict[str, Endpoint | None] = {}
            for event in events:
                ep_key = str(event.endpoint_id)
                if ep_key not in endpoints_cache:
                    endpoints_cache[ep_key] = await session.get(Endpoint, event.endpoint_id)
                ep = endpoints_cache[ep_key]

                event.status = EventStatus.PROCESSING
                event.locked_until = lease_until
                event.worker_id = worker_id

                claimed.append(
                    _ClaimedJob(
                        event_id=event.id,
                        endpoint_id=event.endpoint_id,
                        payload=event.payload,
                        attempt_count=event.attempt_count,
                        target_url=ep.target_url if ep else None,
                        signing_secret=ep.signing_secret if ep else None,
                        is_active=ep.is_active if ep else False,
                        rate_limit_rps=ep.rate_limit_rps if ep else None,
                    )
                )

    # Phase 2: Deliver concurrently outside any database transaction
    outcomes = list(
        await asyncio.gather(
            *[_deliver_one(job, http_client, breaker, worker_id, now) for job in claimed]
        )
    )

    # Phase 3: Short transaction to persist outcomes only if still owned by this worker
    async with session_factory() as session:
        async with session.begin():
            for out in outcomes:
                ev = await session.get(WebhookEvent, out.event_id)
                if ev is None or ev.status != EventStatus.PROCESSING or ev.worker_id != worker_id:
                    logger.warning(
                        "stale_worker_outcome_skipped",
                        extra={"event_id": str(out.event_id), "worker_id": worker_id},
                    )
                    continue
                ev.status = out.status
                ev.attempt_count = out.attempt_count
                ev.next_attempt_at = out.next_attempt_at
                ev.locked_until = None
                ev.worker_id = None
                if out.record_attempt:
                    session.add(
                        DeliveryAttempt(
                            event_id=out.event_id,
                            attempt_number=out.attempt_number,
                            response_status=out.response_status,
                            response_body=out.response_body,
                            latency_ms=out.latency_ms,
                            error_message=out.error_message,
                        )
                    )

    return len(claimed)


async def _deliver_one(
    job: _ClaimedJob,
    http_client: httpx.AsyncClient,
    breaker: CircuitBreaker,
    worker_id: str,
    now: datetime,
) -> _JobOutcome:
    ep_id_str = str(job.endpoint_id)
    if not job.target_url or not job.signing_secret or not job.is_active:
        return _JobOutcome(
            event_id=job.event_id,
            status=EventStatus.DEAD,
            attempt_count=job.attempt_count,
            next_attempt_at=now,
        )

    if not await breaker.allow_request(ep_id_str):
        logger.info(
            "circuit_open_deferred",
            extra={"event_id": str(job.event_id), "endpoint_id": ep_id_str, "worker_id": worker_id},
        )
        return _JobOutcome(
            event_id=job.event_id,
            status=EventStatus.PENDING,
            attempt_count=job.attempt_count,
            next_attempt_at=now + timedelta(seconds=15),
        )

    if job.rate_limit_rps is not None and job.rate_limit_rps > 0:
        rl_key = f"rl:{ep_id_str}:{int(now.timestamp())}"
        current_rate = await breaker.redis.incr(rl_key)
        if current_rate == 1:
            await breaker.redis.expire(rl_key, 2)
        if current_rate > job.rate_limit_rps:
            logger.info(
                "rate_limit_deferred",
                extra={"event_id": str(job.event_id), "endpoint_id": ep_id_str, "worker_id": worker_id},
            )
            return _JobOutcome(
                event_id=job.event_id,
                status=EventStatus.PENDING,
                attempt_count=job.attempt_count,
                next_attempt_at=now + timedelta(seconds=1),
            )

    try:
        pinned_url, host_header, sni_hostname = build_pinned_target(job.target_url)
    except SSRFValidationError as exc:
        logger.warning(
            "ssrf_blocked",
            extra={
                "event_id": str(job.event_id),
                "endpoint_id": ep_id_str,
                "worker_id": worker_id,
                "error_category": "ssrf_blocked",
                "error": str(exc),
            },
        )
        return _JobOutcome(
            event_id=job.event_id,
            status=EventStatus.DEAD,
            attempt_count=job.attempt_count + 1,
            next_attempt_at=now,
            record_attempt=True,
            attempt_number=job.attempt_count + 1,
            error_message=f"ssrf_blocked: {exc}"[:1024],
        )

    body_bytes = json.dumps(job.payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = sign_payload(body_bytes, job.signing_secret)
    headers = {
        "Content-Type": "application/json",
        "X-PulseHook-Signature": signature,
        "X-PulseHook-Event-Id": str(job.event_id),
    }
    if host_header:
        headers["Host"] = host_header
    extensions = {"sni_hostname": sni_hostname} if sni_hostname else None

    start = time.perf_counter()
    response_status: int | None = None
    response_body: str | None = None
    error_message: str | None = None
    succeeded = False

    try:
        resp = await http_client.post(
            pinned_url,
            content=body_bytes,
            headers=headers,
            extensions=extensions,
            follow_redirects=False,
        )
        response_status = resp.status_code
        response_body = resp.text[:1000]
        succeeded = 200 <= resp.status_code < 300
        if not succeeded:
            error_message = f"http_error: HTTP {resp.status_code}"
    except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPError) as exc:
        error_message = f"network_error: {type(exc).__name__}: {exc}"[:1024]
        logger.warning(
            "delivery_http_error",
            extra={
                "event_id": str(job.event_id),
                "endpoint_id": ep_id_str,
                "worker_id": worker_id,
                "error_category": "network_error",
                "error": error_message,
            },
        )

    latency_ms = (time.perf_counter() - start) * 1000.0
    attempt_number = job.attempt_count + 1

    if succeeded:
        await breaker.record_success(ep_id_str)
        return _JobOutcome(
            event_id=job.event_id,
            status=EventStatus.DELIVERED,
            attempt_count=attempt_number,
            next_attempt_at=now,
            record_attempt=True,
            attempt_number=attempt_number,
            response_status=response_status,
            response_body=response_body,
            latency_ms=latency_ms,
        )

    await breaker.record_failure(ep_id_str)
    if attempt_number >= settings.MAX_RETRIES:
        next_status = EventStatus.DEAD
        next_at = now
    else:
        next_status = EventStatus.PENDING
        backoff = min(300.0, (2**attempt_number) + random.uniform(0.0, 1.0))
        next_at = now + timedelta(seconds=backoff)

    return _JobOutcome(
        event_id=job.event_id,
        status=next_status,
        attempt_count=attempt_number,
        next_attempt_at=next_at,
        record_attempt=True,
        attempt_number=attempt_number,
        response_status=response_status,
        response_body=response_body,
        latency_ms=latency_ms,
        error_message=error_message,
    )


async def flush_outbox(
    session_factory: async_sessionmaker[AsyncSession],
    redis: Redis,
    limit: int = 50,
) -> int:
    """Publish pending StreamOutbox records to Redis Streams."""
    published = 0
    async with session_factory() as session:
        async with session.begin():
            stmt = (
                select(StreamOutbox)
                .where(StreamOutbox.published_at.is_(None))
                .order_by(StreamOutbox.created_at.asc())
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
            records = list((await session.scalars(stmt)).all())
            for rec in records:
                await publish_event(redis, rec.endpoint_id, rec.envelope)
                rec.published_at = datetime.now(timezone.utc)
                published += 1
    return published


async def run_worker() -> None:
    """Continuously poll PostgreSQL and deliver pending webhooks."""
    redis = Redis.from_url(settings.REDIS_URL, decode_responses=True)
    breaker = CircuitBreaker(redis)

    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=False) as http_client:
        try:
            while True:
                try:
                    await flush_outbox(async_session_factory, redis)
                    processed = await process_batch(
                        async_session_factory, http_client, breaker
                    )
                except (SQLAlchemyError, RedisError, httpx.HTTPError) as exc:
                    logger.error(
                        "worker_batch_error",
                        extra={
                            "worker_id": DEFAULT_WORKER_ID,
                            "error_category": "internal_error",
                            "error": f"{type(exc).__name__}: {exc}",
                        },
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
