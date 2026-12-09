import os
from typing import Any

import httpx

DEFAULT_TIMEOUT = httpx.Timeout(10.0, connect=3.0, read=10.0)


class PulseHookClient:
    """Synchronous HTTP client for the PulseHook gateway API."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: str | None = None,
        timeout: httpx.Timeout = DEFAULT_TIMEOUT,
    ) -> None:
        key = api_key or os.getenv("PULSEHOOK_API_KEY")
        headers = {"X-API-Key": key} if key else {}
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
        )

    def __enter__(self) -> "PulseHookClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def create_endpoint(
        self,
        name: str,
        target_url: str,
        inbound_secret: str | None = None,
        rate_limit_rps: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"name": name, "target_url": target_url}
        if inbound_secret is not None:
            payload["inbound_secret"] = inbound_secret
        if rate_limit_rps is not None:
            payload["rate_limit_rps"] = rate_limit_rps
        resp = self._client.post("/endpoints", json=payload)
        resp.raise_for_status()
        return resp.json()

    def update_endpoint(self, endpoint_id: str, **fields: Any) -> dict[str, Any]:
        resp = self._client.patch(f"/endpoints/{endpoint_id}", json=fields)
        resp.raise_for_status()
        return resp.json()

    def get_endpoint_stats(self, endpoint_id: str) -> dict[str, Any]:
        resp = self._client.get(f"/endpoints/{endpoint_id}/stats")
        resp.raise_for_status()
        return resp.json()

    def list_events(
        self, endpoint_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if endpoint_id is not None:
            params["endpoint_id"] = endpoint_id
        resp = self._client.get("/events", params=params)
        resp.raise_for_status()
        return resp.json()

    def get_event(self, event_id: str) -> dict[str, Any]:
        resp = self._client.get(f"/events/{event_id}")
        resp.raise_for_status()
        return resp.json()

    def replay_event(self, event_id: str) -> dict[str, Any]:
        resp = self._client.post(f"/events/{event_id}/replay")
        resp.raise_for_status()
        return resp.json()

    def replay_dead_events(self, endpoint_id: str) -> dict[str, Any]:
        resp = self._client.post(f"/endpoints/{endpoint_id}/replay-dead")
        resp.raise_for_status()
        return resp.json()


class AsyncPulseHookClient:
    """Asynchronous HTTP client for the PulseHook gateway API."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: str | None = None,
        timeout: httpx.Timeout = DEFAULT_TIMEOUT,
    ) -> None:
        key = api_key or os.getenv("PULSEHOOK_API_KEY")
        headers = {"X-API-Key": key} if key else {}
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
        )

    async def __aenter__(self) -> "AsyncPulseHookClient":
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def create_endpoint(
        self,
        name: str,
        target_url: str,
        inbound_secret: str | None = None,
        rate_limit_rps: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"name": name, "target_url": target_url}
        if inbound_secret is not None:
            payload["inbound_secret"] = inbound_secret
        if rate_limit_rps is not None:
            payload["rate_limit_rps"] = rate_limit_rps
        resp = await self._client.post("/endpoints", json=payload)
        resp.raise_for_status()
        return resp.json()

    async def update_endpoint(self, endpoint_id: str, **fields: Any) -> dict[str, Any]:
        resp = await self._client.patch(f"/endpoints/{endpoint_id}", json=fields)
        resp.raise_for_status()
        return resp.json()

    async def get_endpoint_stats(self, endpoint_id: str) -> dict[str, Any]:
        resp = await self._client.get(f"/endpoints/{endpoint_id}/stats")
        resp.raise_for_status()
        return resp.json()

    async def list_events(
        self, endpoint_id: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if endpoint_id is not None:
            params["endpoint_id"] = endpoint_id
        resp = await self._client.get("/events", params=params)
        resp.raise_for_status()
        return resp.json()

    async def get_event(self, event_id: str) -> dict[str, Any]:
        resp = await self._client.get(f"/events/{event_id}")
        resp.raise_for_status()
        return resp.json()

    async def replay_event(self, event_id: str) -> dict[str, Any]:
        resp = await self._client.post(f"/events/{event_id}/replay")
        resp.raise_for_status()
        return resp.json()

    async def replay_dead_events(self, endpoint_id: str) -> dict[str, Any]:
        resp = await self._client.post(f"/endpoints/{endpoint_id}/replay-dead")
        resp.raise_for_status()
        return resp.json()
