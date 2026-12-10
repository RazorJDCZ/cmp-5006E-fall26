"""Bound request size and rate in the single-worker lab deployment."""

from __future__ import annotations

import math
import time
from collections import deque
from threading import Lock

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

MAX_UPLOAD_BYTES = 1_048_576
MAX_JSON_BYTES = 32_768
CSP = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"


class RateLimiter:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = Lock()
        self._buckets: dict[tuple[str, str], deque[float]] = {}
        self._cleanup_at = 0.0

    def retry_after(self, operation: str, identity: str, maximum: int) -> int | None:
        with self._lock:
            now = self._clock()
            cutoff = now - 60
            if now >= self._cleanup_at:
                self._buckets = {key: bucket for key, bucket in self._buckets.items() if bucket[-1] > cutoff}
                self._cleanup_at = now + 60
            bucket = self._buckets.setdefault((operation, identity), deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= maximum:
                return max(1, math.ceil(bucket[0] + 60 - now))
            bucket.append(now)
            return None


class RequestLimits:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_protected(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = CSP
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
                if scope["path"].startswith("/api/"):
                    headers["Cache-Control"] = "no-store"
            await send(message)

        if scope["method"] not in {"POST", "PATCH", "PUT", "DELETE"}:
            await self.app(scope, receive, send_protected)
            return
        headers = Headers(scope=scope)
        origin = headers.get("origin")
        if origin is not None and origin != f"{scope['scheme']}://{headers.get('host')}":
            await JSONResponse({"detail": "This request origin is not allowed."}, 403)(scope, receive, send_protected)
            return
        limit = MAX_UPLOAD_BYTES + 65_536 if scope["path"] == "/api/upload" else MAX_JSON_BYTES
        try:
            declared = int(headers.get("content-length", "0"))
        except ValueError:
            await JSONResponse({"detail": "Invalid request size."}, 400)(scope, receive, send_protected)
            return
        too_large = JSONResponse({"detail": "The request exceeds the size limit."}, 413)
        if declared > limit:
            await too_large(scope, receive, send_protected)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > limit:
                await too_large(scope, receive, send_protected)
                return
            body.extend(chunk)
            if not message.get("more_body"):
                break

        async def receive_bounded():
            nonlocal body
            if body is None:
                return await receive()
            message = {"type": "http.request", "body": bytes(body), "more_body": False}
            body = None
            return message

        await self.app(scope, receive_bounded, send_protected)
