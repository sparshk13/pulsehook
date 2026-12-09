import hashlib
import hmac
import time
from collections.abc import Callable, Coroutine
from typing import Any


class SignatureVerificationError(ValueError):
    """Raised when a PulseHook webhook signature is missing, invalid, or expired."""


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


def verify_hmac(
    payload: bytes | str,
    signature_header: str,
    secret: str,
    tolerance: int = 300,
    now: int | None = None,
) -> bool:
    """Verify a PulseHook `t=<ts>,v1=<hex>` signature using stdlib hmac."""
    parsed = _parse_signature_header(signature_header)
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


def verify_signature(
    secret: str,
    tolerance: int = 300,
    header_name: str = "X-PulseHook-Signature",
) -> Callable[..., Coroutine[Any, Any, bytes]]:
    """Return a FastAPI dependency that verifies `X-PulseHook-Signature`."""
    try:
        from fastapi import HTTPException, Request, status
    except ImportError:
        Request = Any  # type: ignore[misc, assignment]
        HTTPException = None  # type: ignore[misc, assignment]
        status = None  # type: ignore[assignment]

    async def _dependency(request: Request) -> bytes:  # type: ignore[valid-type]
        body = await request.body()
        sig_header = request.headers.get(header_name, "")
        if not verify_hmac(body, sig_header, secret, tolerance=tolerance):
            if HTTPException is not None and status is not None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired PulseHook signature",
                )
            raise SignatureVerificationError("Invalid or expired PulseHook signature")
        return body

    return _dependency
