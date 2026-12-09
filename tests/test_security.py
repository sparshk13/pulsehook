import hashlib
import hmac
import time

import httpx
import pytest
from fastapi import Depends, FastAPI

from pulsehook.cli import _matches_filter
from pulsehook.verifier import verify_hmac, verify_signature as sdk_verify_signature
from server.security import sign_payload, verify_inbound_signature, verify_signature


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
