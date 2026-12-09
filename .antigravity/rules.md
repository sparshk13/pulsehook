PulseHook Engineering & Anti-Bloat Rules

Zero Frontend / Zero UI: Never create HTML, CSS, JavaScript, React, or Jinja templates. Interfaces are strictly FastAPI OpenAPI (/docs), REST/WebSocket endpoints, and the Typer CLI.

No Boilerplate Abstractions: Do NOT create generic BaseRepository, AbstractService, factory patterns, or wrapper classes around single SQLAlchemy queries. Write direct, readable async functions.

No Dead Code or Placeholders: Never leave # TODO, pass stubs, or unused helper files. Every file in the tree must be imported and executed at runtime.

Strict Tech Stack: Python 3.12+, FastAPI, async SQLAlchemy 2.0 (asyncpg), PostgreSQL 16, Redis 7 (redis.asyncio), Pydantic v2 (pydantic-settings), httpx, typer, websockets, pytest + pytest-asyncio.

Production Concurrency & Timeouts:

Every outbound httpx request must enforce explicit connect/read timeouts (httpx.Timeout(connect=3.0, read=10.0)).

Never use except Exception: pass. Catch specific exceptions (httpx.TimeoutException, httpx.ConnectError, SQLAlchemyError), log structured context, and transition state explicitly.

File Boundary Lock: Only create the exact files listed in SPEC.md. Do not invent extra folders or utility modules.