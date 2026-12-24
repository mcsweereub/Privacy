"""The backend contract every Orpheus module follows.

The original is shared/hubcontract.py in the Orpheus repository. Each Python module carries a copy, so it also
runs without Orpheus: change the original, then run scripts/sync-contract.ps1 there. Don't edit a copy.

A backend:
- listens on 127.0.0.1:<port> only (the port is given by whoever starts it);
- answers GET /health with {"status": "ok", "app": <id>, "version": <v>} and no token;
- requires the session token (env HUB_TOKEN) on every other request, sent as the X-Hub-Token
  header only (never in a URL, where it would end up in logs and history);
- rejects requests whose Host isn't loopback (blocks DNS rebinding from web pages);
- allows cross-origin calls only from the origins it was told about (env HUB_ORIGIN: the hub);
- sends security headers (CSP, nosniff, no referrer, no caching of API answers);
- exits when its process is terminated.

Any language can implement it; this module is the Python helper.
"""

from __future__ import annotations

import hmac
import json
import socket
from collections.abc import Awaitable, Callable, Iterable, MutableMapping
from typing import Any

TOKEN_ENV = "HUB_TOKEN"
ORIGIN_ENV = "HUB_ORIGIN"  # comma-separated origins allowed to call (and frame) the app
TOKEN_HEADER = b"x-hub-token"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
OPEN_PATHS = frozenset({"/health"})
MIN_TOKEN_LENGTH = 16

Scope = MutableMapping[str, Any]
ASGIApp = Callable[[Scope, Callable, Callable], Awaitable[None]]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def preferred_port(port: int) -> int:
    """`port` if it is free on 127.0.0.1, else any free port. A stable port keeps the UI on the
    same browser origin between launches, so its saved settings (localStorage) survive."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return port
        except OSError:
            return free_port()


def parse_origins(value: str | None) -> list[str]:
    """Allowed origins from a comma-separated list; only http(s) loopback origins are accepted."""
    out = []
    for o in (value or "").split(","):
        o = o.strip().rstrip("/")
        host = o.split("://", 1)[-1].rsplit(":", 1)[0]
        if o.startswith(("http://", "https://")) and host in LOOPBACK_HOSTS:
            out.append(o)
    return out


class HubGuard:
    """ASGI middleware: loopback Host check + session token check (header only).

    Static UI files listed in `open_paths` / `open_prefixes` are served without the token: the
    page shell holds no data, and it must load before it can send the token.
    """

    def __init__(
        self, app: ASGIApp, token: str, *, open_paths: Iterable[str] = (), open_prefixes: tuple[str, ...] = ()
    ):
        if not token or len(token) < MIN_TOKEN_LENGTH:
            raise ValueError(f"a session token of at least {MIN_TOKEN_LENGTH} characters is required")
        self.app = app
        self.token = token
        self.open_paths = OPEN_PATHS | frozenset(open_paths)
        self.open_prefixes = open_prefixes

    async def __call__(self, scope: Scope, receive: Callable, send: Callable) -> None:
        if scope["type"] == "websocket":  # not used by this contract: refuse rather than guard
            await send({"type": "websocket.close", "code": 1008})
            return
        if scope["type"] != "http":  # lifespan
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        host = headers.get(b"host", b"").decode("latin-1").rsplit(":", 1)[0]
        if host not in LOOPBACK_HOSTS:
            await _deny(send, 421, "host_not_allowed")
            return
        path = scope.get("path", "")
        if not self._is_open(path):
            given = headers.get(TOKEN_HEADER, b"").decode("latin-1")
            if not hmac.compare_digest(given.encode(), self.token.encode()):
                await _deny(send, 401, "bad_token")
                return
        await self.app(scope, receive, send)

    def _is_open(self, path: str) -> bool:
        return path in self.open_paths or any(path.startswith(p) for p in self.open_prefixes)


class SecurityHeaders:
    """ASGI middleware adding security headers to every HTTP response.

    The CSP allows only this origin (plus the given origins for API calls and framing): no
    third-party scripts, styles, fonts or images can load, and plugins are off. Inline style
    attributes stay allowed (React and the graph renderer set them).
    """

    def __init__(self, app: ASGIApp, *, origins: Iterable[str] = ()):
        self.app = app
        extra = " ".join(origins)
        csp = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self' data:; "
            f"connect-src 'self' {extra}".rstrip()
            + "; "
            "object-src 'none'; base-uri 'none'; form-action 'none'; "
            f"frame-ancestors 'self' {extra}".rstrip()
        )
        self.headers = [
            (b"content-security-policy", csp.encode()),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"no-referrer"),
            (b"cross-origin-opener-policy", b"same-origin"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
        ]

    async def __call__(self, scope: Scope, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        api = scope.get("path", "").startswith("/api/")

        async def wrapped(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                names = {k.lower() for k, _ in message.get("headers", [])}
                extra = [h for h in self.headers if h[0] not in names]
                if b"cache-control" not in names:
                    # The page itself may be kept, but only after asking whether it has changed:
                    # otherwise a hub that reuses the port goes on showing the old build.
                    extra.append((b"cache-control", b"no-store" if api else b"no-cache"))
                message = {**message, "headers": [*message.get("headers", []), *extra]}
            await send(message)

        await self.app(scope, receive, wrapped)


async def _deny(send: Callable, status: int, code: str) -> None:
    body = json.dumps({"ok": False, "error": {"code": code}}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})
