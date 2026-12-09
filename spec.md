PulseHook — Distributed Webhook Gateway, Local Tunnel & PyPI SDK

1. System Overview

PulseHook consists of two components inside one repository:

Self-Hosted Backend Engine (server/): FastAPI + PostgreSQL + Redis service that ingests webhooks idempotently, guarantees at-least-once delivery via PostgreSQL SKIP LOCKED workers, protects downstream targets with a Redis circuit breaker, and streams events over WebSockets.

Publishable PyPI Package (pulsehook/): Lightweight SDK + CLI (pip install pulsehook) providing @verify_signature middleware for FastAPI/ASGI apps and pulsehook listen for tunneling live webhooks to localhost.

2. Exact Repository Tree

pulsehook/
├── .antigravity/rules.md
├── SPEC.md
├── docker-compose.yml          # Services: api (port 8000), worker, postgres:16-alpine, redis:7-alpine
├── Dockerfile                  # Multi-stage python:3.12-slim build
├── pyproject.toml              # Hatchling build config for `pulsehook` PyPI package + `[project.scripts] pulsehook = "pulsehook.cli:app"`
├── README.md                   # ASCII architecture diagram, Docker quickstart, PyPI SDK usage, CLI tunnel examples
├── server/
│   ├── __init__.py
│   ├── config.py               # BaseSettings: DATABASE_URL, REDIS_URL, WORKER_POLL_INTERVAL, MAX_RETRIES=5, BREAKER_THRESHOLD=5
│   ├── db.py                   # Async engine (pool_size=20, max_overflow=10, pool_pre_ping=True), async_sessionmaker, Base
│   ├── models.py               # Endpoint, WebhookEvent, DeliveryAttempt with composite indexes
│   ├── security.py             # HMAC-SHA256 signing (`t=<ts>,v1=<hex>`) + constant-time verification + 300s replay window
│   ├── circuit_breaker.py      # Redis state machine per endpoint_id: CLOSED -> OPEN (60s TTL) -> HALF_OPEN (1 probe)
│   ├── worker.py               # Async loop polling `FOR UPDATE SKIP LOCKED`, jittered exponential backoff, DLQ (`DEAD`)
│   ├── stream.py               # Redis Pub/Sub (`stream:{endpoint_id}`) to WebSocket manager
│   └── main.py                 # FastAPI lifespan (table init + Redis pool), routes: /endpoints, /ingest/{endpoint_id}, /events/{id}/replay, /ws/listen/{endpoint_id}, /health
├── pulsehook/
│   ├── __init__.py             # Exports `verify_signature`, `PulseHookClient`
│   ├── verifier.py             # Standalone FastAPI dependency/decorator verifying `X-PulseHook-Signature`
│   ├── client.py               # Async & Sync httpx client (`create_endpoint`, `replay_event`, `list_events`)
│   └── cli.py                  # Typer CLI: `pulsehook listen --endpoint <id> --forward http://localhost:8000/webhook` & `pulsehook replay <event_id>`
└── tests/
    ├── conftest.py             # Test DB/Redis fixtures & FastAPI AsyncClient
    ├── test_security.py        # Valid HMAC, tampered body, expired timestamp (>300s)
    └── test_engine.py          # Idempotent duplicate ingest, SKIP LOCKED worker retry/DLQ, circuit breaker trip, replay API


3. Core Engineering Specifications

A. Database Schema (server/models.py)

endpoints: id (UUID PK), name (str), target_url (str), signing_secret (str, generated whsec_<32-hex>), is_active (bool), created_at (TIMESTAMPTZ).

webhook_events: id (UUID PK), endpoint_id (FK -> endpoints.id), idempotency_key (str, nullable), headers (JSONB), payload (JSONB), status (Enum: PENDING, DELIVERED, DEAD), attempt_count (int, default 0), next_attempt_at (TIMESTAMPTZ, indexed), created_at (TIMESTAMPTZ).

Constraints & Indexes: Unique index on (endpoint_id, idempotency_key) WHERE idempotency_key IS NOT NULL. Composite index on (status, next_attempt_at) for fast queue polling.

delivery_attempts: id (UUID PK), event_id (FK -> webhook_events.id), attempt_number (int), response_status (int, nullable), response_body (text, truncated to 1000 chars), latency_ms (float), error_message (str, nullable), created_at (TIMESTAMPTZ).

B. Idempotent Ingestion (POST /ingest/{endpoint_id})

Validate endpoint_id exists and is_active=True.

If X-Idempotency-Key header is present:

Check Redis SET nx=True, ex=86400 on key idem:{endpoint_id}:{idempotency_key}. If false, query existing event_id and return 200 OK ({"event_id": ..., "status": "duplicate"}).

Also catch Postgres IntegrityError as fallback guarantee.

Insert WebhookEvent(status=PENDING, next_attempt_at=now()), publish JSON envelope to Redis channel stream:{endpoint_id} for live CLI listeners, and return 202 Accepted ({"event_id": ...}).

C. Durable Worker & Jittered Backoff (server/worker.py)

Poll batch of 25 due events inside an explicit transaction:

SELECT * FROM webhook_events
WHERE status = 'PENDING' AND next_attempt_at <= NOW()
ORDER BY next_attempt_at ASC
LIMIT 25
FOR UPDATE SKIP LOCKED;


Before dispatching HTTP POST to target_url, check CircuitBreaker.allow_request(endpoint_id). If OPEN, defer next_attempt_at by 15s without incrementing attempt_count.

Sign raw JSON payload with endpoint's signing_secret (X-PulseHook-Signature: t=<unix>,v1=<hmac>), send POST with httpx.AsyncClient.

Record DeliveryAttempt with measured latency_ms.

2xx Response: Mark event DELIVERED, call CircuitBreaker.record_success(endpoint_id).

Non-2xx or Network/Timeout Error: Call CircuitBreaker.record_failure(endpoint_id). Increment attempt_count. If attempt_count >= MAX_RETRIES, set status DEAD (DLQ). Otherwise set next_attempt_at = now() + min(300, (2 ** attempt_count) + random.uniform(0, 1)).

D. Redis Circuit Breaker (server/circuit_breaker.py)

Keys: cb:{endpoint_id}:state (CLOSED | OPEN | HALF_OPEN), cb:{endpoint_id}:failures (int).

5 consecutive failures -> set state OPEN with 60s expiry.

Once 60s expires -> transition to HALF_OPEN and allow 1 probe request. Success resets to CLOSED; failure re-trips OPEN for 60s.

E. PyPI Package (pulsehook/)

pulsehook/verifier.py: Zero-server-dependency verification helper using stdlib hmac + hashlib + time so users only need pip install pulsehook in their FastAPI/Flask services.

pulsehook/cli.py:

pulsehook listen --server http://localhost:8000 --endpoint <uuid> --forward http://localhost:8001/webhook: Connects via websockets to /ws/listen/{endpoint_id}, forwards received payload + signature headers to --forward via httpx, and logs [200 OK] 14ms | event_id=... cleanly in terminal.

pulsehook replay --server http://localhost:8000 --event <uuid>: Calls POST /events/{event_id}/replay to reset a DEAD event back to PENDING.