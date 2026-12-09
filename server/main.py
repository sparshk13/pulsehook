import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, HttpUrl
from redis.asyncio import Redis
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from server.circuit_breaker import CircuitBreaker
from server.config import settings
from server.db import Base, engine, get_db
from server.models import DeliveryAttempt, Endpoint, EventStatus, WebhookEvent
from server.security import sign_payload, verify_inbound_signature
from server.stream import publish_event, stream_endpoint_events


class EndpointCreate(BaseModel):
    name: str
    target_url: HttpUrl
    inbound_secret: str | None = None
    rate_limit_rps: int | None = Field(default=None, ge=1)


class EndpointUpdate(BaseModel):
    name: str | None = None
    target_url: HttpUrl | None = None
    is_active: bool | None = None
    inbound_secret: str | None = None
    rate_limit_rps: int | None = Field(default=None, ge=1)


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    target_url: str
    signing_secret: str
    inbound_secret: str | None
    rate_limit_rps: int | None
    is_active: bool
    created_at: datetime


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
    delivered_count: int
    dead_count: int
    avg_latency_ms: float | None
    circuit_state: str


class IngestAccepted(BaseModel):
    event_id: uuid.UUID
    status: str = "accepted"


@asynccontextmanager
async def lifespan(app: FastAPI):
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
    version="0.1.0",
    lifespan=lifespan,
)


def get_redis(request: Request) -> Redis:
    return request.app.state.redis


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/endpoints", response_model=EndpointOut, status_code=status.HTTP_201_CREATED)
async def create_endpoint(
    body: EndpointCreate,
    db: AsyncSession = Depends(get_db),
) -> Endpoint:
    endpoint = Endpoint(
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
async def list_endpoints(db: AsyncSession = Depends(get_db)) -> list[Endpoint]:
    result = await db.execute(select(Endpoint).order_by(Endpoint.created_at.desc()))
    return list(result.scalars().all())


@app.patch("/endpoints/{endpoint_id}", response_model=EndpointOut)
async def update_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointUpdate,
    db: AsyncSession = Depends(get_db),
) -> Endpoint:
    endpoint = await db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")

    updates = body.model_dump(exclude_unset=True)
    if "target_url" in updates and updates["target_url"] is not None:
        updates["target_url"] = str(updates["target_url"])
    for field, value in updates.items():
        setattr(endpoint, field, value)

    await db.commit()
    await db.refresh(endpoint)
    return endpoint


@app.get("/endpoints/{endpoint_id}/stats", response_model=EndpointStatsOut)
async def get_endpoint_stats(
    endpoint_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> EndpointStatsOut:
    endpoint = await db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")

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
        delivered_count=counts.get(EventStatus.DELIVERED, 0),
        dead_count=counts.get(EventStatus.DEAD, 0),
        avg_latency_ms=round(float(avg_latency), 2) if avg_latency is not None else None,
        circuit_state=circuit_state.value,
    )


@app.post("/endpoints/{endpoint_id}/replay-dead")
async def replay_dead_events(
    endpoint_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    endpoint = await db.get(Endpoint, endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Endpoint not found")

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

    raw_body = await request.body()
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
        acquired = await redis.set(idem_redis_key, "1", nx=True, ex=86400)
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
    event = WebhookEvent(
        endpoint_id=endpoint.id,
        idempotency_key=x_idempotency_key,
        headers=dict(request.headers),
        payload=payload,
        status=EventStatus.PENDING,
        next_attempt_at=now,
    )
    db.add(event)

    try:
        await db.commit()
        await db.refresh(event)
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

    body_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = sign_payload(body_bytes, endpoint.signing_secret)
    envelope = {
        "event_id": str(event.id),
        "endpoint_id": str(endpoint.id),
        "payload": payload,
        "headers": {
            "Content-Type": "application/json",
            "X-PulseHook-Signature": signature,
            "X-PulseHook-Event-Id": str(event.id),
        },
    }
    await publish_event(redis, endpoint.id, envelope)

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={"event_id": str(event.id)},
    )


@app.get("/events", response_model=list[EventOut])
async def list_events(
    endpoint_id: uuid.UUID | None = None,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
) -> list[WebhookEvent]:
    stmt = select(WebhookEvent).order_by(WebhookEvent.created_at.desc()).limit(limit)
    if endpoint_id is not None:
        stmt = stmt.where(WebhookEvent.endpoint_id == endpoint_id)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@app.get("/events/{event_id}", response_model=EventDetailOut)
async def get_event_detail(
    event_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
) -> EventDetailOut:
    event = await db.get(WebhookEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")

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
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    event = await db.get(WebhookEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")

    event.status = EventStatus.PENDING
    event.attempt_count = 0
    event.next_attempt_at = datetime.now(timezone.utc)
    await db.commit()

    return {"event_id": str(event.id), "status": event.status.value}


@app.websocket("/ws/listen/{endpoint_id}")
async def ws_listen(websocket: WebSocket, endpoint_id: uuid.UUID) -> None:
    redis: Redis = websocket.app.state.redis
    await stream_endpoint_events(websocket, redis, endpoint_id)
