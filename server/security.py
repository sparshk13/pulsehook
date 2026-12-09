import hashlib
import hmac
import ipaddress
import socket
import time
from collections.abc import Mapping
from urllib.parse import urlparse, urlunparse

from server.config import settings

ALLOWED_HEADERS = frozenset({
    "content-type",
    "user-agent",
    "x-request-id",
    "x-idempotency-key",
    "x-github-event",
    "x-github-delivery",
    "stripe-signature",
    "x-pulsehook-event-id",
})


class SSRFValidationError(ValueError):
    """Raised when a target URL fails SSRF validation."""


def parse_api_keys(raw: str | None = None) -> dict[str, str]:
    """Parse comma-separated `api_key:owner_id` pairs into a lookup dict."""
    source = settings.API_KEYS if raw is None else raw
    mapping: dict[str, str] = {}
    for entry in source.split(","):
        entry = entry.strip()
        if not entry:
            continue
        key, sep, owner = entry.partition(":")
        if sep and key and owner:
            mapping[key.strip()] = owner.strip()
    return mapping


def authenticate_api_key(token: str | None, raw_keys: str | None = None) -> str | None:
    """Return owner_id if token matches a configured API key (constant-time), else None."""
    if not token:
        return None
    for configured_key, owner_id in parse_api_keys(raw_keys).items():
        if hmac.compare_digest(token, configured_key):
            return owner_id
    return None


def _is_ip_blocked(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_target_url(
    url: str,
    allow_private: bool = settings.ALLOW_PRIVATE_TARGETS,
) -> list[str]:
    """Validate target_url scheme, hostname, and resolved IPs against SSRF."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SSRFValidationError("Target URL must use http or https scheme")
    host = parsed.hostname
    if not host:
        raise SSRFValidationError("Target URL must include a valid hostname")

    if allow_private:
        return []

    lowered = host.lower()
    if lowered == "localhost" or lowered.endswith(".local") or lowered.endswith(".internal"):
        raise SSRFValidationError(f"Blocked internal hostname: {host}")

    # Direct IP literal check
    try:
        if _is_ip_blocked(lowered):
            raise SSRFValidationError(f"Blocked non-public IP address: {host}")
        return [lowered]
    except ValueError:
        pass

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFValidationError(f"DNS resolution failed for {host}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if _is_ip_blocked(ip_str):
            raise SSRFValidationError(f"Hostname {host} resolved to blocked IP: {ip_str}")
        resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SSRFValidationError(f"No IP addresses resolved for {host}")
    return resolved_ips


def build_pinned_target(
    url: str,
    allow_private: bool | None = None,
) -> tuple[str, str | None, str | None]:
    """Validate URL and return (pinned_url, host_header, sni_hostname) to prevent DNS rebinding."""
    use_allow_private = settings.ALLOW_PRIVATE_TARGETS if allow_private is None else allow_private
    resolved_ips = validate_target_url(url, allow_private=use_allow_private)
    if not resolved_ips:
        return url, None, None

    parsed = urlparse(url)
    ip = resolved_ips[0]
    ip_host = f"[{ip}]" if ":" in ip else ip
    netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urlunparse(
        (parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment)
    )
    host_header = parsed.netloc
    sni_hostname = parsed.hostname if parsed.scheme == "https" else None
    return pinned_url, host_header, sni_hostname


def sanitize_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Retain only allowlisted non-sensitive headers for storage/debugging."""
    return {
        k.lower(): v
        for k, v in headers.items()
        if k.lower() in ALLOWED_HEADERS
    }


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
