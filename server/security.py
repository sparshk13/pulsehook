import hashlib
import hmac
import time
from collections.abc import Mapping

from server.config import settings


def sign_payload(
    payload: bytes | str,
    secret: str,
    timestamp: int | None = None,
) -> str:
    """Sign a payload with HMAC-SHA256 in `t=<ts>,v1=<hex>` format."""
    ts = int(time.time()) if timestamp is None else timestamp
    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    signed_content = f"{ts}.".encode("utf-8") + body
    signature = hmac.new(
        secret.encode("utf-8"),
        signed_content,
        hashlib.sha256,
    ).hexdigest()
    return f"t={ts},v1={signature}"


def _parse_signature_header(header: str) -> tuple[int, str] | None:
    timestamp: int | None = None
    signature: str | None = None

    for part in header.split(","):
        key, sep, value = part.strip().partition("=")
        if not sep:
            continue
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError:
                return None
        elif key == "v1":
            signature = value

    if timestamp is None or not signature:
        return None
    return timestamp, signature


def verify_signature(
    payload: bytes | str,
    header: str,
    secret: str,
    tolerance: int = settings.REPLAY_WINDOW_SECONDS,
    now: int | None = None,
) -> bool:
    """Verify HMAC-SHA256 signature and enforce the replay timestamp window."""
    parsed = _parse_signature_header(header)
    if parsed is None:
        return False

    ts, provided_sig = parsed
    current_ts = int(time.time()) if now is None else now
    if abs(current_ts - ts) > tolerance:
        return False

    body = payload.encode("utf-8") if isinstance(payload, str) else payload
    signed_content = f"{ts}.".encode("utf-8") + body
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        signed_content,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected_sig, provided_sig)


def verify_inbound_signature(
    payload: bytes,
    headers: Mapping[str, str],
    secret: str,
    tolerance: int = settings.REPLAY_WINDOW_SECONDS,
) -> bool:
    """Verify inbound webhooks signed with X-PulseHook-Signature or X-Hub-Signature-256."""
    lowered = {k.lower(): v for k, v in headers.items()}

    pulse_sig = lowered.get("x-pulsehook-signature")
    if pulse_sig:
        return verify_signature(payload, pulse_sig, secret, tolerance=tolerance)

    hub_sig = lowered.get("x-hub-signature-256")
    if hub_sig and hub_sig.startswith("sha256="):
        provided = hub_sig[len("sha256="):]
        expected = hmac.new(
            secret.encode("utf-8"),
            payload,
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, provided)

    return False
