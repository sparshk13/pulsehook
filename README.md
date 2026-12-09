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

Copy `.env.example` to `.env` and set a strong `API_KEYS` value, then run:

```bash
cp .env.example .env
docker-compose up --build
```

For production databases, run Alembic migrations before starting the API/worker:

```bash
alembic upgrade head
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

- **API Key Authentication & Tenant Isolation:** Management, event, metrics, and WebSocket routes require `X-API-Key` or `Authorization: Bearer <key>` (configured via `API_KEYS` env var as `key:owner_id` pairs).
- **Secret Redaction:** `signing_secret` is returned **only** on `POST /endpoints` creation and never exposed in `GET` or `PATCH` responses; `inbound_secret` is never returned.
- **SSRF Protection:** Blocks non-HTTP(S) schemes, `localhost`, `.local`/`.internal`, private/loopback/link-local/reserved IPv4 & IPv6 addresses, revalidates DNS at delivery time, and disables automatic redirects.
- **At-Least-Once Delivery & Lease Recovery:** Workers claim events with `FOR UPDATE SKIP LOCKED` using short transactions (`PROCESSING` + `locked_until` lease), perform HTTP delivery outside DB transactions, and recover expired leases automatically if a worker crashes. `attempt_count` tracks total delivery attempts.
- **Recoverable WebSocket Tunneling:** Backed by Redis Streams (`stream:{endpoint_id}`); `pulsehook listen` tracks `stream_id` and resumes from `last_id` on reconnect without losing events.
- **Payload & Header Hardening:** Streaming `MAX_PAYLOAD_BYTES` enforcement (`413 Content Too Large`), header allowlisting/redaction, `GET /health` (liveness), `GET /ready` (Postgres + Redis readiness), and `GET /metrics`.
