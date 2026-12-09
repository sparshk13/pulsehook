import json
import logging
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from server.circuit_breaker import CircuitBreaker
from server.config import settings
from server.db import Base, engine, get_db
from server.models import DeliveryAttempt, Endpoint, EventStatus, StreamOutbox, WebhookEvent
from server.security import (
    SSRFValidationError,
    authenticate_api_key,
    sanitize_headers,
    sign_payload,
    validate_target_url,
    verify_inbound_signature,
)
from server.stream import publish_event, stream_endpoint_events


class EndpointCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    target_url: HttpUrl
    inbound_secret: str | None = Field(default=None, max_length=128)
    rate_limit_rps: int | None = Field(default=None, ge=1)


class EndpointUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    target_url: HttpUrl | None = None
    is_active: bool | None = None
    inbound_secret: str | None = Field(default=None, max_length=128)
    rate_limit_rps: int | None = Field(default=None, ge=1)


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    target_url: str
    rate_limit_rps: int | None
    is_active: bool
    created_at: datetime


class EndpointCreateOut(EndpointOut):
    signing_secret: str


class DeliveryAttemptOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    attempt_number: int
    response_status: int | None
    response_body: str | None
    latency_ms: float
    error_message: str | None
    created_at: datetime


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    idempotency_key: str | None
    status: EventStatus
    attempt_count: int
    next_attempt_at: datetime
    created_at: datetime


class EventDetailOut(EventOut):
    payload: dict[str, Any] | list[Any]
    attempts: list[DeliveryAttemptOut]


class EndpointStatsOut(BaseModel):
    endpoint_id: uuid.UUID
    pending_count: int
    processing_count: int
    delivered_count: int
    dead_count: int
    avg_latency_ms: float | None
    circuit_state: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.ENV.lower() != "production":
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    app.state.redis = Redis.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        yield
    finally:
        await app.state.redis.aclose()
        await engine.dispose()


app = FastAPI(
    title="PulseHook Gateway",
    version="0.2.0",
    lifespan=lifespan,
)


def get_redis(request: Request) -> Redis:
    return request.app.state.redis


def _extract_token(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> str | None:
    if x_api_key:
        return x_api_key.strip()
    if authorization and authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def require_owner(
    token: str | None = Depends(_extract_token),
) -> str:
    owner_id = authenticate_api_key(token)
    if owner_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
        )
    return owner_id


async def _get_owned_endpoint(
    endpoint_id: uuid.UUID,
    owner_id: str,
    db: AsyncSession,
) -> Endpoint:
    endpoint = await db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")
    if endpoint.owner_id != owner_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
    return endpoint


@app.get("/health")
async def health() -> dict[str, str]:
    """Lightweight liveness probe."""
    return {"status": "ok"}


@app.get("/ready")
async def ready(
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> JSONResponse:
    """Readiness probe verifying PostgreSQL and Redis connectivity."""
    try:
        await db.execute(text("SELECT 1"))
        await redis.ping()
    except (SQLAlchemyError, RedisError):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "unavailable"},
        )
    return JSONResponse(status_code=status.HTTP_200_OK, content={"status": "ready"})


@app.post("/endpoints", response_model=EndpointCreateOut, status_code=status.HTTP_201_CREATED)
async def create_endpoint(
    body: EndpointCreate,
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> Endpoint:
    try:
        validate_target_url(str(body.target_url))
    except SSRFValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    endpoint = Endpoint(
        owner_id=owner_id,
        name=body.name,
        target_url=str(body.target_url),
        inbound_secret=body.inbound_secret,
        rate_limit_rps=body.rate_limit_rps,
    )
    db.add(endpoint)
    await db.commit()
    await db.refresh(endpoint)
    return endpoint


@app.get("/endpoints", response_model=list[EndpointOut])
async def list_endpoints(
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> list[Endpoint]:
    result = await db.execute(
        select(Endpoint)
        .where(Endpoint.owner_id == owner_id)
        .order_by(Endpoint.created_at.desc())
    )
    return list(result.scalars().all())


@app.patch("/endpoints/{endpoint_id}", response_model=EndpointOut)
async def update_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointUpdate,
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> Endpoint:
    endpoint = await _get_owned_endpoint(endpoint_id, owner_id, db)

    updates = body.model_dump(exclude_unset=True)
    if "target_url" in updates and updates["target_url"] is not None:
        target_str = str(updates["target_url"])
        try:
            validate_target_url(target_str)
        except SSRFValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        updates["target_url"] = target_str

    for field, value in updates.items():
        setattr(endpoint, field, value)

    await db.commit()
    await db.refresh(endpoint)
    return endpoint


@app.get("/endpoints/{endpoint_id}/stats", response_model=EndpointStatsOut)
async def get_endpoint_stats(
    endpoint_id: uuid.UUID,
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> EndpointStatsOut:
    await _get_owned_endpoint(endpoint_id, owner_id, db)

    counts_stmt = (
        select(WebhookEvent.status, func.count(WebhookEvent.id))
        .where(WebhookEvent.endpoint_id == endpoint_id)
        .group_by(WebhookEvent.status)
    )
    counts = {row[0]: row[1] for row in (await db.execute(counts_stmt)).all()}

    avg_latency_stmt = (
        select(func.avg(DeliveryAttempt.latency_ms))
        .join(WebhookEvent, DeliveryAttempt.event_id == WebhookEvent.id)
        .where(WebhookEvent.endpoint_id == endpoint_id)
    )
    avg_latency = await db.scalar(avg_latency_stmt)

    circuit_state = await CircuitBreaker(redis).get_state(str(endpoint_id))
    return EndpointStatsOut(
        endpoint_id=endpoint_id,
        pending_count=counts.get(EventStatus.PENDING, 0),
        processing_count=counts.get(EventStatus.PROCESSING, 0),
        delivered_count=counts.get(EventStatus.DELIVERED, 0),
        dead_count=counts.get(EventStatus.DEAD, 0),
        avg_latency_ms=round(float(avg_latency), 2) if avg_latency is not None else None,
        circuit_state=circuit_state.value,
    )


@app.post("/endpoints/{endpoint_id}/replay-dead")
async def replay_dead_events(
    endpoint_id: uuid.UUID,
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    await _get_owned_endpoint(endpoint_id, owner_id, db)

    stmt = (
        update(WebhookEvent)
        .where(
            WebhookEvent.endpoint_id == endpoint_id,
            WebhookEvent.status == EventStatus.DEAD,
        )
        .values(
            status=EventStatus.PENDING,
            attempt_count=0,
            next_attempt_at=datetime.now(timezone.utc),
            locked_until=None,
            worker_id=None,
        )
    )
    result = await db.execute(stmt)
    await db.commit()
    return {"endpoint_id": str(endpoint_id), "replayed_count": result.rowcount or 0}


@app.post("/ingest/{endpoint_id}")
async def ingest_webhook(
    endpoint_id: uuid.UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
    x_idempotency_key: str | None = Header(default=None, alias="X-Idempotency-Key"),
):
    endpoint = await db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")
    if not endpoint.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Endpoint is inactive")

    if settings.INBOUND_RATE_LIMIT_RPS is not None and settings.INBOUND_RATE_LIMIT_RPS > 0:
        rl_key = f"rl_in:{endpoint_id}:{int(datetime.now(timezone.utc).timestamp())}"
        current_rate = await redis.incr(rl_key)
        if current_rate == 1:
            await redis.expire(rl_key, 2)
        if current_rate > settings.INBOUND_RATE_LIMIT_RPS:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Inbound rate limit exceeded",
            )

    # Stream body with strict incremental size enforcement
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > settings.MAX_PAYLOAD_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Payload exceeds maximum size of {settings.MAX_PAYLOAD_BYTES} bytes",
            )
    raw_body = bytes(buf)

    if endpoint.inbound_secret and not verify_inbound_signature(
        raw_body, request.headers, endpoint.inbound_secret
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid inbound webhook signature",
        )

    try:
        payload: dict[str, Any] = json.loads(raw_body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc

    if x_idempotency_key:
        idem_redis_key = f"idem:{endpoint_id}:{x_idempotency_key}"
        try:
            acquired = await redis.set(idem_redis_key, "1", nx=True, ex=86400)
        except RedisError:
            acquired = True
        if not acquired:
            existing = await db.scalar(
                select(WebhookEvent).where(
                    WebhookEvent.endpoint_id == endpoint_id,
                    WebhookEvent.idempotency_key == x_idempotency_key,
                )
            )
            if existing is not None:
                return JSONResponse(
                    status_code=status.HTTP_200_OK,
                    content={"event_id": str(existing.id), "status": "duplicate"},
                )

    now = datetime.now(timezone.utc)
    event_id = uuid.uuid4()
    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = sign_payload(body_bytes, endpoint.signing_secret)
    envelope = {
        "event_id": str(event_id),
        "endpoint_id": str(endpoint.id),
        "payload": payload,
        "headers": {
            "Content-Type": "application/json",
            "X-PulseHook-Signature": signature,
            "X-PulseHook-Event-Id": str(event_id),
        },
    }

    event = WebhookEvent(
        id=event_id,
        endpoint_id=endpoint.id,
        idempotency_key=x_idempotency_key,
        headers=sanitize_headers(request.headers),
        payload=payload,
        status=EventStatus.PENDING,
        next_attempt_at=now,
    )
    outbox = StreamOutbox(
        endpoint_id=endpoint.id,
        event_id=event_id,
        envelope=envelope,
    )
    db.add(event)
    try:
        await db.flush()
        db.add(outbox)
        await db.commit()
    except IntegrityError:
        await db.rollback()
        existing = await db.scalar(
            select(WebhookEvent).where(
                WebhookEvent.endpoint_id == endpoint_id,
                WebhookEvent.idempotency_key == x_idempotency_key,
            )
        )
        if existing is not None:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"event_id": str(existing.id), "status": "duplicate"},
            )
        raise

    # Best-effort immediate publish; worker outbox flushes if Redis is unavailable.
    try:
        await publish_event(redis, endpoint.id, envelope)
        outbox.published_at = datetime.now(timezone.utc)
        await db.commit()
    except RedisError as exc:
        logging.getLogger("pulsehook.ingest").warning(
            "outbox_publish_deferred",
            extra={"event_id": str(event_id), "endpoint_id": str(endpoint.id), "error": str(exc)},
        )

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={"event_id": str(event_id)},
    )


@app.get("/events", response_model=list[EventOut])
async def list_events(
    endpoint_id: uuid.UUID | None = None,
    limit: int = 50,
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> list[WebhookEvent]:
    stmt = (
        select(WebhookEvent)
        .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
        .where(Endpoint.owner_id == owner_id)
        .order_by(WebhookEvent.created_at.desc())
        .limit(limit)
    )
    if endpoint_id is not None:
        await _get_owned_endpoint(endpoint_id, owner_id, db)
        stmt = stmt.where(WebhookEvent.endpoint_id == endpoint_id)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@app.get("/events/{event_id}", response_model=EventDetailOut)
async def get_event_detail(
    event_id: uuid.UUID,
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> EventDetailOut:
    event = await db.get(WebhookEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    await _get_owned_endpoint(event.endpoint_id, owner_id, db)

    attempts_stmt = (
        select(DeliveryAttempt)
        .where(DeliveryAttempt.event_id == event_id)
        .order_by(DeliveryAttempt.attempt_number.asc())
    )
    attempts = list((await db.scalars(attempts_stmt)).all())
    return EventDetailOut(
        id=event.id,
        endpoint_id=event.endpoint_id,
        idempotency_key=event.idempotency_key,
        status=event.status,
        attempt_count=event.attempt_count,
        next_attempt_at=event.next_attempt_at,
        created_at=event.created_at,
        payload=event.payload,
        attempts=[DeliveryAttemptOut.model_validate(a) for a in attempts],
    )


@app.post("/events/{event_id}/replay")
async def replay_event(
    event_id: uuid.UUID,
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    event = await db.get(WebhookEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    await _get_owned_endpoint(event.endpoint_id, owner_id, db)

    event.status = EventStatus.PENDING
    event.attempt_count = 0
    event.next_attempt_at = datetime.now(timezone.utc)
    event.locked_until = None
    event.worker_id = None
    await db.commit()

    return {"event_id": str(event.id), "status": event.status.value}


@app.get("/metrics")
async def get_metrics(
    owner_id: str = Depends(require_owner),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Return aggregate delivery metrics for the authenticated owner."""
    counts_stmt = (
        select(WebhookEvent.status, func.count(WebhookEvent.id))
        .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
        .where(Endpoint.owner_id == owner_id)
        .group_by(WebhookEvent.status)
    )
    counts = {row[0]: row[1] for row in (await db.execute(counts_stmt)).all()}

    attempts_stmt = (
        select(func.count(DeliveryAttempt.id), func.avg(DeliveryAttempt.latency_ms))
        .join(WebhookEvent, DeliveryAttempt.event_id == WebhookEvent.id)
        .join(Endpoint, WebhookEvent.endpoint_id == Endpoint.id)
        .where(Endpoint.owner_id == owner_id)
    )
    total_attempts, avg_latency = (await db.execute(attempts_stmt)).one()

    return {
        "queue_depth": counts.get(EventStatus.PENDING, 0) + counts.get(EventStatus.PROCESSING, 0),
        "pending_events": counts.get(EventStatus.PENDING, 0),
        "processing_events": counts.get(EventStatus.PROCESSING, 0),
        "delivered_events": counts.get(EventStatus.DELIVERED, 0),
        "dead_events": counts.get(EventStatus.DEAD, 0),
        "total_delivery_attempts": int(total_attempts or 0),
        "avg_latency_ms": round(float(avg_latency), 2) if avg_latency is not None else None,
    }


@app.websocket("/ws/listen/{endpoint_id}")
async def ws_listen(
    websocket: WebSocket,
    endpoint_id: uuid.UUID,
    last_id: str = Query(default="$"),
    db: AsyncSession = Depends(get_db),
) -> None:
    raw_token = websocket.headers.get("x-api-key")
    if not raw_token:
        auth = websocket.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            raw_token = auth[7:].strip()

    owner_id = authenticate_api_key(raw_token)
    if owner_id is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    endpoint = await db.get(Endpoint, endpoint_id)
    if endpoint is None or endpoint.owner_id != owner_id:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    redis: Redis = websocket.app.state.redis
    await stream_endpoint_events(websocket, redis, endpoint_id, last_id=last_id)
