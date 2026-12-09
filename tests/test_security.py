import hashlib
import hmac
import time

import httpx
import pytest
from fastapi import Depends, FastAPI

from pulsehook.cli import _forward_with_retry, _matches_filter, _to_ws_url
from pulsehook.verifier import verify_hmac, verify_signature as sdk_verify_signature
from server.config import Settings
from server.security import (
    SSRFValidationError,
    build_pinned_target,
    sanitize_headers,
    sign_payload,
    validate_target_url,
    verify_inbound_signature,
    verify_signature,
)


def test_valid_hmac_signature() -> None:
    secret = "whsec_0123456789abcdef0123456789abcdef"
    payload = b'{"event":"invoice.paid","amount":4200}'
    now = int(time.time())
    header = sign_payload(payload, secret, timestamp=now)

    assert verify_signature(payload, header, secret, now=now) is True
    assert verify_hmac(payload, header, secret, now=now) is True


def test_tampered_body_fails_verification() -> None:
    secret = "whsec_0123456789abcdef0123456789abcdef"
    payload = b'{"event":"invoice.paid","amount":4200}'
    now = int(time.time())
    header = sign_payload(payload, secret, timestamp=now)

    tampered = b'{"event":"invoice.paid","amount":9999}'
    assert verify_signature(tampered, header, secret, now=now) is False
    assert verify_hmac(tampered, header, secret, now=now) is False


def test_expired_timestamp_fails_verification() -> None:
    secret = "whsec_0123456789abcdef0123456789abcdef"
    payload = b'{"event":"invoice.paid"}'
    now = 1_700_000_000
    old_ts = now - 301
    header = sign_payload(payload, secret, timestamp=old_ts)

    assert verify_signature(payload, header, secret, tolerance=300, now=now) is False
    assert verify_hmac(payload, header, secret, tolerance=300, now=now) is False


def test_malformed_header_or_wrong_secret_fails() -> None:
    secret = "whsec_0123456789abcdef0123456789abcdef"
    payload = b'{"ping":true}'
    now = int(time.time())
    header = sign_payload(payload, secret, timestamp=now)

    assert verify_signature(payload, "invalid-header", secret, now=now) is False
    assert verify_signature(payload, header, "whsec_wrong", now=now) is False


@pytest.mark.asyncio
async def test_sdk_fastapi_dependency() -> None:
    secret = "whsec_abcdefabcdefabcdefabcdefabcdefab"
    mini_app = FastAPI()

    @mini_app.post("/webhook")
    async def receive_webhook(body: bytes = Depends(sdk_verify_signature(secret))):
        return {"received_bytes": len(body)}

    payload = b'{"ok":true}'
    header = sign_payload(payload, secret)

    transport = httpx.ASGITransport(app=mini_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ok_resp = await client.post(
            "/webhook",
            content=payload,
            headers={"X-PulseHook-Signature": header},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json() == {"received_bytes": len(payload)}

        bad_resp = await client.post(
            "/webhook",
            content=b'{"ok":false}',
            headers={"X-PulseHook-Signature": header},
        )
        assert bad_resp.status_code == 401


def test_inbound_signature_pulsehook_and_github() -> None:
    secret = "inbound_secret_123"
    body = b'{"action":"opened"}'

    pulse_header = sign_payload(body, secret)
    assert verify_inbound_signature(body, {"X-PulseHook-Signature": pulse_header}, secret) is True

    gh_sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_inbound_signature(body, {"X-Hub-Signature-256": gh_sig}, secret) is True

    assert verify_inbound_signature(body, {"X-Hub-Signature-256": "sha256=deadbeef"}, secret) is False
    assert verify_inbound_signature(body, {}, secret) is False


def test_cli_payload_filter() -> None:
    payload = {"event": "invoice.paid", "amount": 100}
    assert _matches_filter(payload, None) is True
    assert _matches_filter(payload, "event=invoice.paid") is True
    assert _matches_filter(payload, "event=invoice.failed") is False
    assert _matches_filter(payload, "amount") is True
    assert _matches_filter(payload, "missing") is False


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://example.com/hook",
        "http://localhost:8000/hook",
        "http://127.0.0.1:8000/hook",
        "http://10.0.0.1/hook",
        "http://172.16.0.1/hook",
        "http://192.168.1.1/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8000/hook",
        "http://[fe80::1]/hook",
        "http://internal.local/hook",
    ],
)
def test_ssrf_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_target_url(bad_url, allow_private=False)


def test_ssrf_blocks_dns_rebinding_to_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFValidationError):
        validate_target_url("https://rebind.example.com/hook", allow_private=False)


def test_sanitize_headers_redacts_secrets() -> None:
    raw = {
        "Authorization": "Bearer super-secret",
        "Cookie": "session=xyz",
        "X-API-Key": "secret-key",
        "Content-Type": "application/json",
        "X-Request-Id": "req-123",
    }
    clean = sanitize_headers(raw)
    assert "authorization" not in clean
    assert "cookie" not in clean
    assert "x-api-key" not in clean
    assert clean == {"content-type": "application/json", "x-request-id": "req-123"}


def test_production_requires_explicit_api_keys() -> None:
    with pytest.raises(ValueError, match="API_KEYS"):
        Settings(ENV="production", API_KEYS="")


def test_ssrf_mixed_public_and_private_dns_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def fake_getaddrinfo(host, port, type=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFValidationError):
        build_pinned_target("https://mixed.example.com/hook", allow_private=False)


def test_build_pinned_target_preserves_host_and_sni(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    pinned_url, host_header, sni_host = build_pinned_target(
        "https://webhooks.example.com:8443/cb", allow_private=False
    )
    assert pinned_url == "https://93.184.216.34:8443/cb"
    assert host_header == "webhooks.example.com:8443"
    assert sni_host == "webhooks.example.com"


def test_ws_url_does_not_contain_token() -> None:
    url = _to_ws_url("http://localhost:8000", "ep-123", last_id="1700-0")
    assert "token" not in url
    assert "last_id=1700-0" in url


@pytest.mark.asyncio
async def test_cli_forward_retries_on_500_then_succeeds() -> None:
    attempts = 0

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            return httpx.Response(500, text="err")
        return httpx.Response(200, text="ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(flaky_handler)) as client:
        ok = await _forward_with_retry(
            client, "http://localhost:8001/hook", b"{}", {}, "ev-1", max_attempts=3
        )
        assert ok is True
        assert attempts == 2
