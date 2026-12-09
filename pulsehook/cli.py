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


def _to_ws_url(server_url: str, endpoint_id: str) -> str:
    parsed = urlparse(server_url.rstrip("/"))
    ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    return urlunparse((ws_scheme, parsed.netloc, f"/ws/listen/{endpoint_id}", "", "", ""))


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
    event_filter: str | None = None,
) -> None:
    ws_url = _to_ws_url(server, endpoint)
    backoff = 1.0

    async with httpx.AsyncClient(timeout=FORWARD_TIMEOUT) as client:
        while True:
            try:
                typer.echo(f"Connecting to {ws_url} -> forwarding to {forward}")
                async with websockets.connect(ws_url) as ws:
                    backoff = 1.0
                    typer.echo("Connected. Waiting for webhooks...")
                    async for raw_msg in ws:
                        envelope = json.loads(raw_msg)
                        event_id = envelope.get("event_id", "unknown")
                        payload = envelope.get("payload", {})

                        if not _matches_filter(payload, event_filter):
                            continue

                        headers = envelope.get("headers", {})
                        body_bytes = json.dumps(
                            payload, separators=(",", ":"), sort_keys=True
                        ).encode("utf-8")

                        start = time.perf_counter()
                        try:
                            resp = await client.post(
                                forward,
                                content=body_bytes,
                                headers=headers,
                            )
                            elapsed_ms = int((time.perf_counter() - start) * 1000)
                            typer.echo(
                                f"[{resp.status_code} {resp.reason_phrase}] {elapsed_ms}ms | event_id={event_id}"
                            )
                        except (httpx.TimeoutException, httpx.ConnectError, httpx.HTTPError) as exc:
                            elapsed_ms = int((time.perf_counter() - start) * 1000)
                            typer.echo(
                                f"[ERR {type(exc).__name__}] {elapsed_ms}ms | event_id={event_id}",
                                err=True,
                            )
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
    filter_expr: str | None = typer.Option(
        None, "--filter", help="Filter payloads by key=value (e.g. event=invoice.paid)"
    ),
) -> None:
    """Stream live webhooks from PulseHook to a local HTTP server with auto-reconnect."""
    try:
        asyncio.run(_listen_loop(server, endpoint, forward, event_filter=filter_expr))
    except KeyboardInterrupt:
        typer.echo("Stopped listening.")


@app.command()
def replay(
    event: str = typer.Option(..., "--event", help="Event UUID to replay"),
    server: str = typer.Option("http://localhost:8000", "--server", help="PulseHook server URL"),
) -> None:
    """Replay a DEAD or failed webhook event."""
    with PulseHookClient(base_url=server) as client:
        result = client.replay_event(event)
        typer.echo(f"Replayed event_id={result['event_id']} status={result['status']}")


@app.command("replay-dead")
def replay_dead(
    endpoint: str = typer.Option(..., "--endpoint", help="Endpoint UUID to replay all DEAD events for"),
    server: str = typer.Option("http://localhost:8000", "--server", help="PulseHook server URL"),
) -> None:
    """Bulk-replay all DEAD events for an endpoint."""
    with PulseHookClient(base_url=server) as client:
        result = client.replay_dead_events(endpoint)
        typer.echo(
            f"Replayed {result['replayed_count']} DEAD events for endpoint_id={result['endpoint_id']}"
        )


@app.command()
def stats(
    endpoint: str = typer.Option(..., "--endpoint", help="Endpoint UUID to inspect"),
    server: str = typer.Option("http://localhost:8000", "--server", help="PulseHook server URL"),
) -> None:
    """Show delivery stats and circuit breaker state for an endpoint."""
    with PulseHookClient(base_url=server) as client:
        data = client.get_endpoint_stats(endpoint)
        avg = f"{data['avg_latency_ms']}ms" if data["avg_latency_ms"] is not None else "n/a"
        typer.echo(
            f"endpoint={data['endpoint_id']} circuit={data['circuit_state']} "
            f"pending={data['pending_count']} delivered={data['delivered_count']} "
            f"dead={data['dead_count']} avg_latency={avg}"
        )


if __name__ == "__main__":
    app()
