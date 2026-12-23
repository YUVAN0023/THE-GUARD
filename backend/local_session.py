"""Opt-in SAME-ORIGIN loopback browser sessions for local THE GUARD research.

Security boundary: exactly IPv4 127.0.0.1 on HTTP, actual loopback client
and bound server socket, browser fetch metadata, no proxy forwarding. This
is a convenience mode for one trusted local OS user, NOT user identity,
public deployment authentication or a protection from malicious local code.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Mapping

from fastapi import APIRouter, Request
from starlette.responses import JSONResponse

COOKIE = "guard_local_session"
CSRF_HEADER = "x-guard-local-csrf"
TTL_SECONDS = 60 * 60 * 8
MAX_SESSIONS = 16
TOKEN_RE = re.compile(r"^[0-9a-f]{64}$")
AUTO_PATHS = (
    "/api/v1/soc/", "/api/v1/network/", "/api/v1/ingestion/",
    "/api/v1/intelligence/passages",
)
router = APIRouter(tags=["local-research-session"])


@dataclass(frozen=True)
class LocalSession:
    csrf: str
    expires: float


class SessionStore:
    def __init__(self, clock=None):
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()
        self._sessions: dict[str, LocalSession] = {}

    def _prune(self, now: float) -> None:
        for key, session in list(self._sessions.items()):
            if session.expires <= now:
                del self._sessions[key]

    def issue(self) -> tuple[str, str]:
        token = secrets.token_hex(32)
        csrf = secrets.token_hex(32)
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._lock:
            self._prune(self._clock())
            if len(self._sessions) >= MAX_SESSIONS:
                # Fail closed rather than evicting an active operator session.
                raise OverflowError("Local session capacity exhausted")
            self._sessions[digest] = LocalSession(csrf=csrf, expires=self._clock() + TTL_SECONDS)
        return token, csrf

    def check(self, token: str | None, csrf: str | None) -> bool:
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            return False
        if not isinstance(csrf, str) or not TOKEN_RE.fullmatch(csrf):
            return False
        digest = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._lock:
            self._prune(self._clock())
            session = self._sessions.get(digest)
            return bool(session and secrets.compare_digest(session.csrf, csrf))

    def revoke(self, token: str | None) -> None:
        if isinstance(token, str) and TOKEN_RE.fullmatch(token):
            with self._lock:
                self._sessions.pop(hashlib.sha256(token.encode("ascii")).hexdigest(), None)


sessions = SessionStore()


def _enabled() -> bool:
    return os.getenv("GUARD_LOCAL_AUTO_AUTH", "") == "1"


def _host_is_ipv4_loopback(host: str) -> bool:
    if not isinstance(host, str):
        return False
    value, separator, port = host.partition(":")
    return (
        value == "127.0.0.1"
        and (not separator or (port.isascii() and port.isdigit()
                               and 1 <= int(port) <= 65535))
        and host.count(":") <= 1
    )


def _bound_to_loopback(request: Request) -> bool:
    server = request.scope.get("server")
    client = request.client
    return bool(
        request.url.scheme == "http"
        and request.headers.get("host", "") == (
            "127.0.0.1" if server and server[1] == 80 else
            f"127.0.0.1:{server[1]}" if server else ""
        )
        and _host_is_ipv4_loopback(request.headers.get("host", ""))
        and server and server[0] == "127.0.0.1"
        and client and client.host == "127.0.0.1"
        and not any(h in request.headers for h in (
            "forwarded", "x-forwarded-for", "x-forwarded-host",
            "x-forwarded-proto", "x-real-ip"
        ))
    )


def _same_origin_browser_fetch(request: Request) -> bool:
    return (
        request.headers.get("sec-fetch-site", "") == "same-origin"
        and request.headers.get("sec-fetch-mode", "") == "cors"
        and request.headers.get("sec-fetch-dest", "") == "empty"
        and request.headers.get("origin") in (None, request.base_url._url.rstrip("/"))
    )


def permitted(request: Request) -> bool:
    return (
        _enabled()
        and len(os.getenv("GUARD_DEMO_API_KEY", "")) >= 16
        and _bound_to_loopback(request)
        and _same_origin_browser_fetch(request)
    )


@router.get("/api/v1/auth/local-bootstrap")
def bootstrap(request: Request):
    """Browser-only bootstrap. Never export the server demo key to JS."""
    if not permitted(request):
        return JSONResponse(
            {"detail": "Automatic local session is unavailable; use a manual demo key"},
            status_code=403,
        )
    # Rebootstrap replaces the previous tab's browser cookie and revokes
    # that previous session; the new CSRF remains in this page's memory.
    sessions.revoke(request.cookies.get(COOKIE))
    try:
        token, csrf = sessions.issue()
    except OverflowError:
        return JSONResponse({"detail": "Too many local research sessions"}, status_code=429)
    response = JSONResponse({
        "mode": "local_browser_session",
        "csrf_token": csrf,
        "expires_in_seconds": TTL_SECONDS,
        "warning": "Trusted single-user loopback convenience, not production user authentication",
    })
    response.set_cookie(
        COOKIE, token, httponly=True, secure=False, samesite="strict",
        path="/api/v1", max_age=TTL_SECONDS,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/api/v1/auth/local-logout")
def logout(request: Request):
    if not permitted(request):
        return JSONResponse({"detail": "Local session mode not available"}, status_code=403)
    token = request.cookies.get(COOKIE)
    csrf = request.headers.get(CSRF_HEADER)
    if not sessions.check(token, csrf):
        return JSONResponse({"detail": "Invalid local session"}, status_code=401)
    sessions.revoke(token)
    response = JSONResponse({"signed_out": True})
    response.delete_cookie(COOKIE, path="/api/v1", httponly=True, samesite="strict")
    response.headers["Cache-Control"] = "no-store"
    return response


def authorize_downstream(request: Request) -> bool:
    """Allow cookie+CSRF only for protected API endpoints.

    The router's existing require_demo_key checks remain unchanged. A
    validated browser request receives a server-internal ASGI header
    containing the already configured key; it is never sent to the client.
    Explicit manual X-Guard-Demo-Key always retains precedence.
    """
    if not request.url.path.startswith(AUTO_PATHS):
        return False
    if request.headers.get("x-guard-demo-key") is not None:
        return False
    if not permitted(request):
        return False
    if not sessions.check(request.cookies.get(COOKIE),
                          request.headers.get(CSRF_HEADER)):
        return False
    configured = os.getenv("GUARD_DEMO_API_KEY", "")
    if len(configured) < 16:
        return False
    # Strictly inside the request ASGI scope, not a response header.
    request.scope["headers"] = list(request.scope["headers"]) + [
        (b"x-guard-demo-key", configured.encode("utf-8"))
    ]
    return True
