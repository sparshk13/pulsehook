# PulseHook

Distributed webhook gateway, local tunnel CLI, and signature verification SDK.

## Architecture

```
                         +----------------------+
  Webhook Producer  ---> |  FastAPI Gateway     |
  (POST /ingest/:id)     |  - Redis Idempotency |
                         |  - Postgres Event    |
                         +----------+-----------+
                                    |
                 +------------------+------------------+
                 |                                     |
                 v                                     v
     +-----------------------+             +-----------------------+
     | Redis Pub/Sub         |             | Postgres Queue        |
     | stream:{endpoint_id}  |             | FOR UPDATE SKIP LOCKED|
     +-----------+-----------+             +-----------+-----------+
                 |                                     |
                 v                                     v
     +-----------------------+             +-----------------------+
     | WebSocket Tunnel      |             | Async Worker          |
     | /ws/listen/:id        |             | - HMAC-SHA256 Sign    |
     +-----------+-----------+             | - Redis CircuitBreak  |
                 |                         | - Jittered Backoff    |
                 v                         +-----------+-----------+
     +-----------------------+                         |
     | pulsehook listen      |                         v
     | -> localhost:8001     |             +-----------------------+
     +-----------------------+             | Downstream Target URL |
                                           +-----------------------+
```

## Docker Quickstart

```bash
docker-compose up --build
```

Services started:
- `api` on `http://localhost:8000` (OpenAPI docs at `/docs`)
- `worker` polling PostgreSQL `FOR UPDATE SKIP LOCKED`
- `postgres` (`postgres:16-alpine`)
- `redis` (`redis:7-alpine`)

## PyPI SDK (`pip install pulsehook`)

### Verify Incoming Webhooks in FastAPI

```python
from fastapi import Depends, FastAPI
from pulsehook import verify_signature

app = FastAPI()

@app.post("/webhook")
async def handle_webhook(body: bytes = Depends(verify_signature("whsec_..."))):
    return {"ok": True, "bytes": len(body)}
```

### Manage Endpoints & Replay Events

```python
from pulsehook import PulseHookClient

with PulseHookClient("http://localhost:8000") as client:
    endpoint = client.create_endpoint("orders", "https://api.example.com/webhooks")
    events = client.list_events(endpoint_id=endpoint["id"])
    client.replay_event(events[0]["id"])
```

## CLI Tunnel, Stats & Replay

Stream live webhooks from the gateway to your local development server (with auto-reconnect and optional payload filtering):

```bash
pulsehook listen \
  --server http://localhost:8000 \
  --endpoint <endpoint-uuid> \
  --forward http://localhost:8001/webhook \
  --filter event=invoice.paid
```

Inspect live delivery stats and Redis circuit breaker state:

```bash
pulsehook stats --server http://localhost:8000 --endpoint <endpoint-uuid>
```

Replay a single `DEAD` event or bulk-replay all `DEAD` events for an endpoint:

```bash
pulsehook replay --server http://localhost:8000 --event <event-uuid>
pulsehook replay-dead --server http://localhost:8000 --endpoint <endpoint-uuid>
```

## Key Production Capabilities

- **Two-Layer Idempotency:** Redis `SET NX` (24h TTL) backed by a PostgreSQL partial unique index on `(endpoint_id, idempotency_key)`.
- **Inbound Signature Verification:** Optional `inbound_secret` per endpoint validates `X-PulseHook-Signature` or `X-Hub-Signature-256` at ingestion before queuing.
- **Per-Endpoint Rate Limiting:** Optional `rate_limit_rps` enforces a Redis per-second cap in the worker, deferring excess events cleanly without tripping the circuit breaker.
- **Circuit Breaker + Jittered Backoff:** Redis `CLOSED -> OPEN (60s) -> HALF_OPEN (1 probe)` state machine with exponential backoff and `DEAD` DLQ.
- **Delivery Observability:** `GET /events/{event_id}` returns full `DeliveryAttempt` history (HTTP status, truncated body, latency_ms, error) and `GET /endpoints/{id}/stats` reports live queue counts, average latency, and circuit state.
