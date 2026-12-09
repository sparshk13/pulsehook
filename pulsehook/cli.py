import asyncio
import json
import time
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
import typer
import websockets

from pulsehook.client import PulseHookClient

app = typer.Typer(help="PulseHook CLI — local webhook tunnel, stats, and event replay")

FORWARD_TIMEOUT = httpx.Timeout(10.0, connect=3.0, read=10.0)


def _to_ws_url(
    server_url: str,
    endpoint_id: str,
    last_id: str = "$",
) -> str:
    parsed = urlparse(server_url.rstrip("/"))
    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    query = f"last_id={last_id}"
    return urlunparse((ws_scheme, parsed.netloc, f"/ws/listen/{endpoint_id}", "", query, ""))


async def _forward_with_retry(
    client: httpx.AsyncClient,
    forward: str,
    body_bytes: bytes,
    headers: dict[str, str],
    event_id: str,
    max_attempts: int = 5,
) -> bool:
    """Forward a webhook locally with bounded exponential backoff. Returns True on success."""
    delay = 0.5
    for attempt in range(1, max_attempts + 1):
        start = time.perf_counter()
        try:
            resp = await client.post(forward, content=body_bytes, headers=headers)
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            typer.echo(
                f"[{resp.status_code} {resp.reason_phrase}] {elapsed_ms}ms | event_id={event_id}"
            )
            if resp.status_code < 500:
                return True
        except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPError) as exc:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            typer.echo(
                f"[ERR {type(exc).__name__}] {elapsed_ms}ms | event_id={event_id} (attempt {attempt}/{max_attempts})",
                err=True,
            )
        if attempt < max_attempts:
            await asyncio.sleep(delay)
            delay = min(15.0, delay * 2)
    return False


def _matches_filter(payload: Any, filter_expr: str | None) -> bool:
    if not filter_expr:
        return True
    if not isinstance(payload, dict):
        return False
    key, sep, expected = filter_expr.partition("=")
    if not sep:
        return key in payload
    return str(payload.get(key)) == expected


async def _listen_loop(
    server: str,
    endpoint: str,
    forward: str,
    api_key: str | None = None,
    event_filter: str | None = None,
) -> None:
    backoff = 1.0
    last_stream_id = "$"
    ws_headers = {"X-API-Key": api_key} if api_key else {}

    async with httpx.AsyncClient(timeout=FORWARD_TIMEOUT) as client:
        while True:
            ws_url = _to_ws_url(server, endpoint, last_id=last_stream_id)
            try:
                typer.echo(f"Connecting to {ws_url} -> forwarding to {forward}")
                async with websockets.connect(ws_url, additional_headers=ws_headers) as ws:
                    backoff = 1.0
                    typer.echo("Connected. Waiting for webhooks...")
                    async for raw_msg in ws:
                        envelope = json.loads(raw_msg)
                        event_id = envelope.get("event_id", "unknown")
                        payload = envelope.get("payload", {})

                        if not _matches_filter(payload, event_filter):
                            if "stream_id" in envelope:
                                last_stream_id = envelope["stream_id"]
                            continue

                        headers = envelope.get("headers", {})
                        body_bytes = json.dumps(
                            payload, separators=(",", ":"), sort_keys=True
                        ).encode("utf-8")

                        delivered = await _forward_with_retry(
                            client, forward, body_bytes, headers, event_id
                        )
                        if delivered and "stream_id" in envelope:
                            last_stream_id = envelope["stream_id"]
            except (websockets.WebSocketException, OSError) as exc:
                typer.echo(
                    f"Disconnected ({type(exc).__name__}). Reconnecting in {backoff:.0f}s...",
                    err=True,
                )
                await asyncio.sleep(backoff)
                backoff = min(30.0, backoff * 2)


@app.command()
def listen(
    endpoint: str = typer.Option(..., "--endpoint", help="Endpoint UUID to listen to"),
    forward: str = typer.Option(..., "--forward", help="Local URL to forward webhooks to"),
    server: str = typer.Option("http://localhost:8000", "--server", help="PulseHook server URL"),
    api_key: str | None = typer.Option(
        None, "--api-key", envvar="PULSEHOOK_API_KEY", help="PulseHook API key"
    ),
    filter_expr: str | None = typer.Option(
        None, "--filter", help="Filter payloads by key=value (e.g. event=invoice.paid)"
    ),
) -> None:
    """Stream live webhooks from PulseHook to a local HTTP server with auto-reconnect."""
    try:
        asyncio.run(
            _listen_loop(
                server,
                endpoint,
                forward,
                api_key=api_key,
                event_filter=filter_expr,
            )
        )
    except KeyboardInterrupt:
        typer.echo("Stopped listening.")


@app.command()
def replay(
    event: str = typer.Option(..., "--event", help="Event UUID to replay"),
    server: str = typer.Option("http://localhost:8000", "--server", help="PulseHook server URL"),
    api_key: str | None = typer.Option(
        None, "--api-key", envvar="PULSEHOOK_API_KEY", help="PulseHook API key"
    ),
) -> None:
    """Replay a DEAD or failed webhook event."""
    with PulseHookClient(base_url=server, api_key=api_key) as client:
        result = client.replay_event(event)
        typer.echo(f"Replayed event_id={result['event_id']} status={result['status']}")


@app.command("replay-dead")
def replay_dead(
    endpoint: str = typer.Option(..., "--endpoint", help="Endpoint UUID to replay all DEAD events for"),
    server: str = typer.Option("http://localhost:8000", "--server", help="PulseHook server URL"),
    api_key: str | None = typer.Option(
        None, "--api-key", envvar="PULSEHOOK_API_KEY", help="PulseHook API key"
    ),
) -> None:
    """Bulk-replay all DEAD events for an endpoint."""
    with PulseHookClient(base_url=server, api_key=api_key) as client:
        result = client.replay_dead_events(endpoint)
        typer.echo(
            f"Replayed {result['replayed_count']} DEAD events for endpoint_id={result['endpoint_id']}"
        )


@app.command()
def stats(
    endpoint: str = typer.Option(..., "--endpoint", help="Endpoint UUID to inspect"),
    server: str = typer.Option("http://localhost:8000", "--server", help="PulseHook server URL"),
    api_key: str | None = typer.Option(
        None, "--api-key", envvar="PULSEHOOK_API_KEY", help="PulseHook API key"
    ),
) -> None:
    """Show delivery stats and circuit breaker state for an endpoint."""
    with PulseHookClient(base_url=server, api_key=api_key) as client:
        data = client.get_endpoint_stats(endpoint)
        avg = f"{data['avg_latency_ms']}ms" if data["avg_latency_ms"] is not None else "n/a"
        typer.echo(
            f"endpoint={data['endpoint_id']} circuit={data['circuit_state']} "
            f"pending={data['pending_count']} delivered={data['delivered_count']} "
            f"dead={data['dead_count']} avg_latency={avg}"
        )


if __name__ == "__main__":
    app()
