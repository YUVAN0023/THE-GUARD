"""Best-effort local research HTTP boundary.

This protects against common browser-origin/DNS-rebinding mistakes and
accidental request floods. It does NOT substitute for a firewall, production
authentication, trusted reverse-proxy configuration or multi-user RBAC.
Bind uvicorn to 127.0.0.1. Never trust X-Forwarded-For to identify callers.
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from urllib.parse import urlsplit

from fastapi import Request
from starlette.responses import JSONResponse

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "[::1]"})
PROTECTED_PREFIXES = ("/api/v1/soc/", "/api/v1/network/", "/api/v1/ingestion/", "/api/v1/intelligence/passages", "/api/v1/auth/")


def _parse_host(raw: str) -> tuple[str, int | None] | None:
    """Reject userinfo, whitespace, bare IPv6, invalid ports and confusing host syntax."""
    if not isinstance(raw, str) or not raw or any(c in raw for c in "/\\@?#\t\r\n "):
        return None
    host: str
    suffix: str
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return None
        host, suffix = raw[:end + 1].lower(), raw[end + 1:]
        if suffix and not suffix.startswith(":"):
            return None
        if suffix == ":":
            return None
        port_str = suffix[1:] if suffix else ""
    else:
        if raw.count(":") > 1:
            return None
        host, sep, port_str = raw.partition(":")
        host = host.lower()
        if sep and not port_str:
            return None
        if not sep:
            port_str = ""
    if not host or host.endswith(".") or host not in LOOPBACK_HOSTS | {"testserver"}:
        return None
    if port_str:
        if not port_str.isascii() or not port_str.isdecimal() or len(port_str) > 5:
            return None
        port = int(port_str)
        if not 1 <= port <= 65535:
            return None
    else:
        port = None
    return host, port


def _allowed_origin(origin: str, host_header: str, request_scheme: str = "http") -> bool:
    """Require exact browser origin (scheme, hostname, port).

    An HTTPS origin is not the same origin as an HTTP endpoint, even if
    the hostname and explicit port happen to match.
    """
    if not origin or origin == "null" or "," in origin:
        return False
    try:
        parsed = urlsplit(origin)
        original_host = _parse_host(host_header)
        origin_host = _parse_host(parsed.netloc)
        if not original_host or not origin_host:
            return False
        # Case-insensitive host names; ports must match (default HTTP 80,
        # default HTTPS 443) to prevent browser-origin confusion.
        if request_scheme not in ("http", "https"):
            return False
        request_port = original_host[1] if original_host[1] is not None else (443 if request_scheme == "https" else 80)
        source_port = origin_host[1] if origin_host[1] is not None else (443 if parsed.scheme == "https" else 80)
        return (
            parsed.scheme == request_scheme
            and parsed.username is None and parsed.password is None
            and not parsed.path and not parsed.query and not parsed.fragment
            and original_host[0] == origin_host[0] and request_port == source_port
        )
    except (ValueError, AttributeError):
        return False


class LocalRateLimiter:
    """Bounded-memory per-peer sliding window; purely in-process protection."""

    def __init__(self, *, limit: int = 240, window_seconds: int = 60,
                 clock=None, max_peers: int = 256):
        if limit < 1 or window_seconds < 1 or max_peers < 1:
            raise ValueError("Rate-limit parameters must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_peers = max_peers
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, peer: str) -> tuple[bool, int]:
        now = self._clock()
        with self._lock:
            timestamps = self._hits.setdefault(peer, deque())
            while timestamps and now - timestamps[0] >= self.window_seconds:
                timestamps.popleft()
            if len(timestamps) >= self.limit:
                wait = math.ceil(self.window_seconds - (now - timestamps[0]))
                return False, max(1, wait)
            timestamps.append(now)
            if len(self._hits) > self.max_peers:
                # Drop empty/old peers first; never trust forwarded addresses.
                for other in list(self._hits):
                    if other == peer:
                        continue
                    events = self._hits[other]
                    if not events or now - events[-1] >= self.window_seconds:
                        del self._hits[other]
                while len(self._hits) > self.max_peers:
                    victim = next((p for p in self._hits if p != peer), None)
                    if victim is None:
                        break
                    del self._hits[victim]
            return True, 0


rate_limiter = LocalRateLimiter()


def enforce_local_request(request: Request):
    """Return a rejection response, or None when local research request is allowed."""
    raw_host = request.headers.get("host", "")
    parsed = _parse_host(raw_host)
    if parsed is None or (
        parsed[0] == "testserver"
        and not (request.client is not None and request.client.host == "testclient")
    ):
        return JSONResponse({"detail": "This research service accepts local hostnames only"}, status_code=400)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin is not None and not _allowed_origin(origin, raw_host, request.url.scheme):
            return JSONResponse({"detail": "Cross-origin state changes are not permitted"}, status_code=403)
    if request.url.path.startswith(PROTECTED_PREFIXES):
        peer = request.client.host if request.client else "unknown"
        allowed, retry_after = rate_limiter.allow(peer)
        if not allowed:
            return JSONResponse(
                {"detail": "Local research API request limit reached"},
                status_code=429,
                headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
            )
    return None
