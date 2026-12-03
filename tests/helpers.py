"""Constants and helpers shared by the tests."""

import base64
import json
from typing import Any

import httpx
from starlette.datastructures import Headers

NOW = 1_800_000_000.0
NETWORK = "testnet"
RESOURCE_ID = "UmVzb3VyY2U6MQ"
KID = "k1"
DELETE = object()  # sentinel: remove the claim


class FakeClock:
    """Controllable clock for wall or monotonic time."""

    def __init__(self, start: float) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class JwksServer:
    """Configurable JWKS endpoint behind an httpx.MockTransport; records every request."""

    def __init__(self, doc: dict[str, Any]) -> None:
        self.doc = doc
        self.status = 200
        self.headers: dict[str, str] = {"Cache-Control": "public, max-age=18000"}
        self.body: bytes | None = None
        self.exc: Exception | None = None
        self.calls: list[str] = []
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(str(request.url))
        if self.exc is not None:
            raise self.exc
        content = self.body if self.body is not None else json.dumps(self.doc).encode()
        return httpx.Response(self.status, headers=self.headers, content=content)


def b64(obj: object) -> str:
    """base64url JSON segment, for hand-built tokens."""
    raw = json.dumps(obj).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def headers_of(**pairs: str) -> Headers:
    """Headers from kwargs; underscores become hyphens."""
    return Headers({k.replace("_", "-"): v for k, v in pairs.items()})
