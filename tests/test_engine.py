import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from server.circuit_breaker import CircuitBreaker, CircuitState
from server.config import settings
from server.models import DeliveryAttempt, EventStatus, StreamOutbox, WebhookEvent
from server.security import sign_payload
from server.worker import flush_outbox, process_batch


async def _create_endpoint(api_client: httpx.AsyncClient, target_url: str = "https://93.184.216.34/hook") -> dict:
    resp = await api_client.post(
        "/endpoints",
        json={"name": "test-endpoint", "target_url": target_url},
    )
    assert resp.status_code == 201
    return resp.json()


@pytest.mark.asyncio
async def test_idempotent_duplicate_ingest(
    api_client: httpx.AsyncClient,
    redis_client: Redis,
) -> None:
    ep = await _create_endpoint(api_client)
    ep_id = ep["id"]

    headers = {"X-Idempotency-Key": "order-123"}
    payload = {"event": "order.created", "id": 123}

    first = await api_client.post(f"/ingest/{ep_id}", json=payload, headers=headers)
    assert first.status_code == 202
    first_id = first.json()["event_id"]

    # Second request hits Redis idempotency cache -> 200 duplicate
    second = await api_client.post(f"/ingest/{ep_id}", json=payload, headers=headers)
    assert second.status_code == 200
    assert second.json() == {"event_id": first_id, "status": "duplicate"}

    # Even if Redis key is evicted, Postgres unique index catches duplicate -> 200 duplicate
    await redis_client.delete(f"idem:{ep_id}:order-123")
    third = await api_client.post(f"/ingest/{ep_id}", json=payload, headers=headers)
    assert third.status_code == 200
    assert third.json() == {"event_id": first_id, "status": "duplicate"}


@pytest.mark.asyncio
async def test_worker_delivery_success_and_dlq_retries(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
) -> None:
    ep = await _create_endpoint(api_client, target_url="https://93.184.216.34/webhook")
    ep_id = ep["id"]

    ingest_ok = await api_client.post(f"/ingest/{ep_id}", json={"type": "ok"})
    assert ingest_ok.status_code == 202
    ok_event_id = uuid.UUID(ingest_ok.json()["event_id"])

    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert "X-PulseHook-Signature" in request.headers
        return httpx.Response(200, json={"ack": True})

    breaker = CircuitBreaker(redis_client)
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as mock_http:
        processed = await process_batch(db_session_factory, mock_http, breaker)
        assert processed == 1

    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ok_event_id)
        assert ev is not None
        assert ev.status == EventStatus.DELIVERED
        attempts = list(
            (await session.scalars(select(DeliveryAttempt).where(DeliveryAttempt.event_id == ok_event_id))).all()
        )
        assert len(attempts) == 1
        assert attempts[0].response_status == 200

    # Now test retries -> DEAD (DLQ) after MAX_RETRIES=5 failures
    ingest_fail = await api_client.post(f"/ingest/{ep_id}", json={"type": "fail"})
    assert ingest_fail.status_code == 202
    fail_event_id = uuid.UUID(ingest_fail.json()["event_id"])

    def fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="internal server error")

    # Use high threshold breaker here so we isolate retry->DLQ from circuit trip
    high_threshold_breaker = CircuitBreaker(redis_client, threshold=100)
    async with httpx.AsyncClient(transport=httpx.MockTransport(fail_handler)) as mock_http:
        for expected_attempt in range(1, settings.MAX_RETRIES + 1):
            processed = await process_batch(db_session_factory, mock_http, high_threshold_breaker)
            assert processed == 1

            async with db_session_factory() as session:
                ev = await session.get(WebhookEvent, fail_event_id)
                assert ev is not None
                assert ev.attempt_count == expected_attempt
                if expected_attempt < settings.MAX_RETRIES:
                    assert ev.status == EventStatus.PENDING
                    # Rewind next_attempt_at so next retry iteration runs immediately
                    ev.next_attempt_at = datetime.now(timezone.utc) - timedelta(seconds=1)
                    await session.commit()
                else:
                    assert ev.status == EventStatus.DEAD


@pytest.mark.asyncio
async def test_circuit_breaker_state_machine_and_worker_deferral(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
) -> None:
    breaker = CircuitBreaker(redis_client, threshold=5, ttl=60)
    ep_id = str(uuid.uuid4())

    assert await breaker.get_state(ep_id) == CircuitState.CLOSED
    assert await breaker.allow_request(ep_id) is True

    # 4 failures keep circuit CLOSED
    for _ in range(4):
        state = await breaker.record_failure(ep_id)
        assert state == CircuitState.CLOSED
    assert await breaker.allow_request(ep_id) is True

    # 5th failure trips OPEN with 60s TTL
    state = await breaker.record_failure(ep_id)
    assert state == CircuitState.OPEN
    assert await breaker.get_state(ep_id) == CircuitState.OPEN
    assert await breaker.allow_request(ep_id) is False
    ttl = await redis_client.ttl(f"cb:{ep_id}:state")
    assert 0 < ttl <= 60

    # Simulate 60s expiry of state key -> transitions to HALF_OPEN with 1 probe
    await redis_client.delete(f"cb:{ep_id}:state")
    assert await breaker.get_state(ep_id) == CircuitState.HALF_OPEN
    assert await breaker.allow_request(ep_id) is True
    # Second concurrent probe is blocked while HALF_OPEN probe is in flight
    assert await breaker.allow_request(ep_id) is False

    # Probe failure re-trips OPEN
    assert await breaker.record_failure(ep_id) == CircuitState.OPEN
    assert await breaker.allow_request(ep_id) is False

    # Expire again, probe succeeds -> resets to CLOSED
    await redis_client.delete(f"cb:{ep_id}:state")
    assert await breaker.allow_request(ep_id) is True
    await breaker.record_success(ep_id)
    assert await breaker.get_state(ep_id) == CircuitState.CLOSED

    # Verify worker defers OPEN endpoint event by 15s without incrementing attempt_count
    ep = await _create_endpoint(api_client)
    real_ep_id = ep["id"]
    for _ in range(5):
        await breaker.record_failure(real_ep_id)

    ingest = await api_client.post(f"/ingest/{real_ep_id}", json={"hello": "world"})
    ev_id = uuid.UUID(ingest.json()["event_id"])

    called = False

    def should_not_be_called(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(should_not_be_called)) as mock_http:
        processed = await process_batch(db_session_factory, mock_http, breaker)
        assert processed == 1
        assert called is False

    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ev_id)
        assert ev is not None
        assert ev.status == EventStatus.PENDING
        assert ev.attempt_count == 0
        assert ev.next_attempt_at > datetime.now(timezone.utc)


@pytest.mark.asyncio
async def test_inbound_signature_and_patch_endpoint(
    api_client: httpx.AsyncClient,
) -> None:
    ep_resp = await api_client.post(
        "/endpoints",
        json={
            "name": "secured-ep",
            "target_url": "https://93.184.216.34/hook",
            "inbound_secret": "whsec_inbound_test",
        },
    )
    assert ep_resp.status_code == 201
    ep_id = ep_resp.json()["id"]

    body = b'{"event":"payment.succeeded"}'
    # Missing signature -> 401
    bad = await api_client.post(
        f"/ingest/{ep_id}",
        content=body,
        headers={"Content-Type": "application/json"},
    )
    assert bad.status_code == 401

    # Valid signature -> 202
    sig = sign_payload(body, "whsec_inbound_test")
    ok = await api_client.post(
        f"/ingest/{ep_id}",
        content=body,
        headers={"Content-Type": "application/json", "X-PulseHook-Signature": sig},
    )
    assert ok.status_code == 202

    # PATCH endpoint rate limit and active flag
    patch_resp = await api_client.patch(
        f"/endpoints/{ep_id}",
        json={"rate_limit_rps": 10, "is_active": False},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["rate_limit_rps"] == 10
    assert patch_resp.json()["is_active"] is False

    # Inactive endpoint rejects ingest with 403
    rejected = await api_client.post(
        f"/ingest/{ep_id}",
        content=body,
        headers={"Content-Type": "application/json", "X-PulseHook-Signature": sig},
    )
    assert rejected.status_code == 403


@pytest.mark.asyncio
async def test_rate_limit_stats_event_detail_and_bulk_replay(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
) -> None:
    ep_resp = await api_client.post(
        "/endpoints",
        json={
            "name": "rate-limited",
            "target_url": "https://93.184.216.34/hook",
            "rate_limit_rps": 2,
        },
    )
    assert ep_resp.status_code == 201
    ep_id = ep_resp.json()["id"]

    event_ids: list[uuid.UUID] = []
    for i in range(5):
        r = await api_client.post(f"/ingest/{ep_id}", json={"seq": i})
        assert r.status_code == 202
        event_ids.append(uuid.UUID(r.json()["event_id"]))

    delivered_count = 0

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal delivered_count
        delivered_count += 1
        return httpx.Response(200, text="ok")

    breaker = CircuitBreaker(redis_client)
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as mock_http:
        processed = await process_batch(db_session_factory, mock_http, breaker)
        assert processed == 5
        assert delivered_count == 2  # Only 2 allowed in current 1s window; 3 deferred

    # Mark remaining 3 as DEAD to test stats, event detail, and bulk replay-dead
    async with db_session_factory() as session:
        for ev_id in event_ids:
            ev = await session.get(WebhookEvent, ev_id)
            assert ev is not None
            if ev.status == EventStatus.PENDING:
                ev.status = EventStatus.DEAD
                ev.attempt_count = 5
        await session.commit()

    stats_resp = await api_client.get(f"/endpoints/{ep_id}/stats")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["delivered_count"] == 2
    assert stats["dead_count"] == 3
    assert stats["pending_count"] == 0
    assert stats["avg_latency_ms"] is not None
    assert stats["circuit_state"] == "CLOSED"

    detail_resp = await api_client.get(f"/events/{event_ids[0]}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert len(detail["attempts"]) == 1
    assert detail["attempts"][0]["response_status"] == 200

    bulk_resp = await api_client.post(f"/endpoints/{ep_id}/replay-dead")
    assert bulk_resp.status_code == 200
    assert bulk_resp.json()["replayed_count"] == 3

    stats_after = (await api_client.get(f"/endpoints/{ep_id}/stats")).json()
    assert stats_after["dead_count"] == 0
    assert stats_after["pending_count"] == 3
    assert stats_after["delivered_count"] == 2


@pytest.mark.asyncio
async def test_auth_and_secret_redaction(
    api_client: httpx.AsyncClient,
) -> None:
    # Unauthenticated request -> 401
    unauth = await api_client.get("/endpoints", headers={"X-API-Key": ""})
    assert unauth.status_code == 401

    # Invalid API key -> 401
    bad_auth = await api_client.get("/endpoints", headers={"X-API-Key": "wrong_key"})
    assert bad_auth.status_code == 401

    # Create endpoint as team-a: signing_secret returned on creation ONLY
    created = await api_client.post(
        "/endpoints",
        json={
            "name": "team-a-ep",
            "target_url": "https://93.184.216.34/hook",
            "inbound_secret": "whsec_secret_inbound",
        },
    )
    assert created.status_code == 201
    created_data = created.json()
    assert "signing_secret" in created_data
    assert "inbound_secret" not in created_data
    ep_id = created_data["id"]

    # GET /endpoints and PATCH /endpoints/{id} must NOT expose secrets
    listed = (await api_client.get("/endpoints")).json()
    assert len(listed) == 1
    assert "signing_secret" not in listed[0]
    assert "inbound_secret" not in listed[0]

    patched = (
        await api_client.patch(f"/endpoints/{ep_id}", json={"name": "renamed"})
    ).json()
    assert "signing_secret" not in patched
    assert "inbound_secret" not in patched

    # Cross-tenant access as team-b -> 403 Forbidden
    for method, path in [
        ("GET", f"/endpoints/{ep_id}/stats"),
        ("PATCH", f"/endpoints/{ep_id}"),
        ("POST", f"/endpoints/{ep_id}/replay-dead"),
    ]:
        resp = await api_client.request(
            method,
            path,
            json={"name": "hijack"} if method == "PATCH" else None,
            headers={"X-API-Key": "test_key_b"},
        )
        assert resp.status_code == 403


@pytest.mark.asyncio
async def test_payload_size_limit_health_ready_and_metrics(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ep = await _create_endpoint(api_client)
    ep_id = ep["id"]

    # Health & readiness
    assert (await api_client.get("/health")).status_code == 200
    ready = await api_client.get("/ready")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready"}

    # Payload size limit (413)
    monkeypatch.setattr(settings, "MAX_PAYLOAD_BYTES", 64)
    oversized = await api_client.post(
        f"/ingest/{ep_id}",
        json={"data": "x" * 100},
    )
    assert oversized.status_code == 413

    # Metrics endpoint
    metrics = await api_client.get("/metrics")
    assert metrics.status_code == 200
    assert "queue_depth" in metrics.json()
    assert "total_delivery_attempts" in metrics.json()


@pytest.mark.asyncio
async def test_worker_lease_recovery_and_stream_durability(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
) -> None:
    ep = await _create_endpoint(api_client)
    ep_id = ep["id"]

    ingest = await api_client.post(f"/ingest/{ep_id}", json={"lease": "recover"})
    assert ingest.status_code == 202
    ev_id = uuid.UUID(ingest.json()["event_id"])

    # Simulate a crashed worker leaving event in PROCESSING with expired lease
    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ev_id)
        assert ev is not None
        ev.status = EventStatus.PROCESSING
        ev.worker_id = "dead-worker-1"
        ev.locked_until = datetime.now(timezone.utc) - timedelta(seconds=5)
        await session.commit()

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="recovered")

    breaker = CircuitBreaker(redis_client)
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as mock_http:
        processed = await process_batch(db_session_factory, mock_http, breaker, worker_id="worker-2")
        assert processed == 1

    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ev_id)
        assert ev is not None
        assert ev.status == EventStatus.DELIVERED
        assert ev.locked_until is None

    # Verify Redis Stream durability: event published while no WS was connected is readable from 0-0
    entries = await redis_client.xread({f"stream:{ep_id}": "0-0"}, count=10)
    assert len(entries) == 1
    assert len(entries[0][1]) == 1


@pytest.mark.asyncio
async def test_outbox_resilience_when_redis_is_down(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    ep = await _create_endpoint(api_client)
    ep_id = ep["id"]

    async def broken_xadd(*args, **kwargs):
        raise RedisConnectionError("Redis down")

    monkeypatch.setattr(redis_client, "xadd", broken_xadd)

    # Ingestion still succeeds (202) and persists StreamOutbox with published_at=None
    resp = await api_client.post(f"/ingest/{ep_id}", json={"outbox": True})
    assert resp.status_code == 202
    ev_id = uuid.UUID(resp.json()["event_id"])

    async with db_session_factory() as session:
        ob = await session.scalar(select(StreamOutbox).where(StreamOutbox.event_id == ev_id))
        assert ob is not None
        assert ob.published_at is None

    # Restore Redis and flush outbox
    monkeypatch.undo()
    flushed = await flush_outbox(db_session_factory, redis_client)
    assert flushed == 1

    entries = await redis_client.xread({f"stream:{ep_id}": "0-0"}, count=10)
    assert len(entries) == 1
    assert len(entries[0][1]) == 1


@pytest.mark.asyncio
async def test_replay_api_resets_dead_event(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    ep = await _create_endpoint(api_client)
    ingest = await api_client.post(f"/ingest/{ep['id']}", json={"replay": True})
    ev_id = uuid.UUID(ingest.json()["event_id"])

    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ev_id)
        assert ev is not None
        ev.status = EventStatus.DEAD
        ev.attempt_count = 5
        await session.commit()

    replay_resp = await api_client.post(f"/events/{ev_id}/replay")
    assert replay_resp.status_code == 200
    assert replay_resp.json() == {"event_id": str(ev_id), "status": "PENDING"}

    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ev_id)
        assert ev is not None
        assert ev.status == EventStatus.PENDING
        assert ev.attempt_count == 0
        assert ev.next_attempt_at <= datetime.now(timezone.utc)


@pytest.mark.asyncio
async def test_inbound_signature_and_patch_endpoint(
    api_client: httpx.AsyncClient,
) -> None:
    ep_resp = await api_client.post(
        "/endpoints",
        json={
            "name": "secured-ep",
            "target_url": "https://93.184.216.34/hook",
            "inbound_secret": "whsec_inbound_test",
        },
    )
    assert ep_resp.status_code == 201
    ep_id = ep_resp.json()["id"]

    body = b'{"event":"payment.succeeded"}'
    # Missing signature -> 401
    bad = await api_client.post(
        f"/ingest/{ep_id}",
        content=body,
        headers={"Content-Type": "application/json"},
    )
    assert bad.status_code == 401

    # Valid signature -> 202
    sig = sign_payload(body, "whsec_inbound_test")
    ok = await api_client.post(
        f"/ingest/{ep_id}",
        content=body,
        headers={"Content-Type": "application/json", "X-PulseHook-Signature": sig},
    )
    assert ok.status_code == 202

    # PATCH endpoint rate limit and active flag
    patch_resp = await api_client.patch(
        f"/endpoints/{ep_id}",
        json={"rate_limit_rps": 10, "is_active": False},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["rate_limit_rps"] == 10
    assert patch_resp.json()["is_active"] is False

    # Inactive endpoint rejects ingest with 403
    rejected = await api_client.post(
        f"/ingest/{ep_id}",
        content=body,
        headers={"Content-Type": "application/json", "X-PulseHook-Signature": sig},
    )
    assert rejected.status_code == 403


@pytest.mark.asyncio
async def test_rate_limit_stats_event_detail_and_bulk_replay(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
) -> None:
    ep_resp = await api_client.post(
        "/endpoints",
        json={
            "name": "rate-limited",
            "target_url": "https://93.184.216.34/hook",
            "rate_limit_rps": 2,
        },
    )
    assert ep_resp.status_code == 201
    ep_id = ep_resp.json()["id"]

    event_ids: list[uuid.UUID] = []
    for i in range(5):
        r = await api_client.post(f"/ingest/{ep_id}", json={"seq": i})
        assert r.status_code == 202
        event_ids.append(uuid.UUID(r.json()["event_id"]))

    delivered_count = 0

    def ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal delivered_count
        delivered_count += 1
        return httpx.Response(200, text="ok")

    breaker = CircuitBreaker(redis_client)
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as mock_http:
        processed = await process_batch(db_session_factory, mock_http, breaker)
        assert processed == 5
        assert delivered_count == 2  # Only 2 allowed in current 1s window; 3 deferred

    # Mark remaining 3 as DEAD to test stats, event detail, and bulk replay-dead
    async with db_session_factory() as session:
        for ev_id in event_ids:
            ev = await session.get(WebhookEvent, ev_id)
            assert ev is not None
            if ev.status == EventStatus.PENDING:
                ev.status = EventStatus.DEAD
                ev.attempt_count = 5
        await session.commit()

    stats_resp = await api_client.get(f"/endpoints/{ep_id}/stats")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["delivered_count"] == 2
    assert stats["dead_count"] == 3
    assert stats["pending_count"] == 0
    assert stats["avg_latency_ms"] is not None
    assert stats["circuit_state"] == "CLOSED"

    detail_resp = await api_client.get(f"/events/{event_ids[0]}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert len(detail["attempts"]) == 1
    assert detail["attempts"][0]["response_status"] == 200

    bulk_resp = await api_client.post(f"/endpoints/{ep_id}/replay-dead")
    assert bulk_resp.status_code == 200
    assert bulk_resp.json()["replayed_count"] == 3

    stats_after = (await api_client.get(f"/endpoints/{ep_id}/stats")).json()
    assert stats_after["dead_count"] == 0
    assert stats_after["pending_count"] == 3
    assert stats_after["delivered_count"] == 2


@pytest.mark.asyncio
async def test_auth_and_secret_redaction(
    api_client: httpx.AsyncClient,
) -> None:
    # Unauthenticated request -> 401
    unauth = await api_client.get("/endpoints", headers={"X-API-Key": ""})
    assert unauth.status_code == 401

    # Invalid API key -> 401
    bad_auth = await api_client.get("/endpoints", headers={"X-API-Key": "wrong_key"})
    assert bad_auth.status_code == 401

    # Create endpoint as team-a: signing_secret returned on creation ONLY
    created = await api_client.post(
        "/endpoints",
        json={
            "name": "team-a-ep",
            "target_url": "https://93.184.216.34/hook",
            "inbound_secret": "whsec_secret_inbound",
        },
    )
    assert created.status_code == 201
    created_data = created.json()
    assert "signing_secret" in created_data
    assert "inbound_secret" not in created_data
    ep_id = created_data["id"]

    # GET /endpoints and PATCH /endpoints/{id} must NOT expose secrets
    listed = (await api_client.get("/endpoints")).json()
    assert len(listed) == 1
    assert "signing_secret" not in listed[0]
    assert "inbound_secret" not in listed[0]

    patched = (
        await api_client.patch(f"/endpoints/{ep_id}", json={"name": "renamed"})
    ).json()
    assert "signing_secret" not in patched
    assert "inbound_secret" not in patched

    # Cross-tenant access as team-b -> 403 Forbidden
    for method, path in [
        ("GET", f"/endpoints/{ep_id}/stats"),
        ("PATCH", f"/endpoints/{ep_id}"),
        ("POST", f"/endpoints/{ep_id}/replay-dead"),
    ]:
        resp = await api_client.request(
            method,
            path,
            json={"name": "hijack"} if method == "PATCH" else None,
            headers={"X-API-Key": "test_key_b"},
        )
        assert resp.status_code == 403


@pytest.mark.asyncio
async def test_payload_size_limit_health_ready_and_metrics(
    api_client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ep = await _create_endpoint(api_client)
    ep_id = ep["id"]

    # Health & readiness
    assert (await api_client.get("/health")).status_code == 200
    ready = await api_client.get("/ready")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready"}

    # Payload size limit (413)
    monkeypatch.setattr(settings, "MAX_PAYLOAD_BYTES", 64)
    oversized = await api_client.post(
        f"/ingest/{ep_id}",
        json={"data": "x" * 100},
    )
    assert oversized.status_code == 413

    # Metrics endpoint
    metrics = await api_client.get("/metrics")
    assert metrics.status_code == 200
    assert "queue_depth" in metrics.json()
    assert "total_delivery_attempts" in metrics.json()


@pytest.mark.asyncio
async def test_worker_lease_recovery_and_stream_durability(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
) -> None:
    ep = await _create_endpoint(api_client)
    ep_id = ep["id"]

    ingest = await api_client.post(f"/ingest/{ep_id}", json={"lease": "recover"})
    assert ingest.status_code == 202
    ev_id = uuid.UUID(ingest.json()["event_id"])

    # Simulate a crashed worker leaving event in PROCESSING with expired lease
    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ev_id)
        assert ev is not None
        ev.status = EventStatus.PROCESSING
        ev.worker_id = "dead-worker-1"
        ev.locked_until = datetime.now(timezone.utc) - timedelta(seconds=5)
        await session.commit()

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="recovered")

    breaker = CircuitBreaker(redis_client)
    async with httpx.AsyncClient(transport=httpx.MockTransport(ok_handler)) as mock_http:
        processed = await process_batch(db_session_factory, mock_http, breaker, worker_id="worker-2")
        assert processed == 1

    async with db_session_factory() as session:
        ev = await session.get(WebhookEvent, ev_id)
        assert ev is not None
        assert ev.status == EventStatus.DELIVERED
        assert ev.locked_until is None

    # Verify Redis Stream durability: event published while no WS was connected is readable from 0-0
    entries = await redis_client.xread({f"stream:{ep_id}": "0-0"}, count=10)
    assert len(entries) == 1
    assert len(entries[0][1]) == 1


@pytest.mark.asyncio
async def test_outbox_resilience_when_redis_is_down(
    api_client: httpx.AsyncClient,
    db_session_factory: async_sessionmaker[AsyncSession],
    redis_client: Redis,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    ep = await _create_endpoint(api_client)
    ep_id = ep["id"]

    async def broken_xadd(*args, **kwargs):
        raise RedisConnectionError("Redis down")

    monkeypatch.setattr(redis_client, "xadd", broken_xadd)

    # Ingestion still succeeds (202) and persists StreamOutbox with published_at=None
    resp = await api_client.post(f"/ingest/{ep_id}", json={"outbox": True})
    assert resp.status_code == 202
    ev_id = uuid.UUID(resp.json()["event_id"])

    async with db_session_factory() as session:
        ob = await session.scalar(select(StreamOutbox).where(StreamOutbox.event_id == ev_id))
        assert ob is not None
        assert ob.published_at is None

    # Restore Redis and flush outbox
    monkeypatch.undo()
    flushed = await flush_outbox(db_session_factory, redis_client)
    assert flushed == 1

    entries = await redis_client.xread({f"stream:{ep_id}": "0-0"}, count=10)
    assert len(entries) == 1
    assert len(entries[0][1]) == 1
