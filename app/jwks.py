"""JWKS cache: config-derived URL, Cache-Control TTL, 60 s fetch floor, size cap, no redirects."""

import asyncio
import json
import re
import ssl
import time
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

import httpx
import structlog
from jwt import PyJWK
from pydantic import BaseModel

JWKS_TIMEOUT_S = 5.0
JWKS_MAX_BYTES = 64 * 1024
JWKS_MIN_FETCH_INTERVAL_S = 60
DEFAULT_TTL_S = 300
MAX_TTL_S = 86_400

_MAX_AGE_RE = re.compile(r"(?:^|[\s,])max-age=(\d+)(?:$|[\s,])", re.IGNORECASE)

log = structlog.get_logger("jwks")


class KeySource(StrEnum):
    """Where a `get_key` answer came from."""

    CACHE = "cache"
    FETCHED = "fetched"
    REFETCHED = "refetched"
    NOT_FOUND = "not_found"
    COOLDOWN = "cooldown"
    UNAVAILABLE = "unavailable"


class KeyLookup(BaseModel, frozen=True, arbitrary_types_allowed=True):
    """Result of a key lookup by `kid`."""

    key: PyJWK | None
    source: KeySource
    error: str | None = None


class KeyLoadReport(BaseModel, frozen=True):
    """Outcome of loading one element of the JWKS `keys` array."""

    index: int
    kid: str | None
    ok: bool
    reason: str | None


class JwksStatus(BaseModel, frozen=True):
    """Snapshot for `/healthz`."""

    ok: bool
    fetched_at: str | None
    keys: int
    error: str | None
    fetch_count: int
    rejected: list[KeyLoadReport]


class _FetchError(Exception):
    """A fetch failure with a fixed error code (never carries remote content)."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def parse_cache_control(value: str | None) -> int:
    """Return the cache TTL in seconds for a Cache-Control header value."""
    if not value:
        return DEFAULT_TTL_S
    lowered = value.lower()
    if re.search(r"(?:^|[\s,])(?:no-store|no-cache)(?:$|[\s,=])", lowered):
        return 0
    match = _MAX_AGE_RE.search(lowered)
    if match is None:
        return DEFAULT_TTL_S
    return min(int(match.group(1)), MAX_TTL_S)


def _load_key(index: int, raw: object, seen: set[str]) -> tuple[PyJWK | None, KeyLoadReport]:
    """Validate and load one JWK; the first failing rule decides the reason."""
    kid = raw.get("kid") if isinstance(raw, dict) else None
    kid_s = kid if isinstance(kid, str) and kid else None

    def bad(reason: str) -> tuple[None, KeyLoadReport]:
        return None, KeyLoadReport(index=index, kid=kid_s, ok=False, reason=reason)

    if not isinstance(raw, dict):
        return bad("not_an_object")
    if kid_s is None:
        return bad("missing_kid")
    if raw.get("kty") != "EC" or raw.get("crv") != "P-256":
        return bad("unsupported_key_type")
    if "alg" in raw and raw["alg"] != "ES256":
        return bad("alg_not_es256")
    if "use" in raw and raw["use"] != "sig":
        return bad("use_not_sig")
    try:
        key = PyJWK(raw, algorithm="ES256")
    except Exception:
        return bad("invalid_key_material")
    if kid_s in seen:
        return bad("duplicate_kid")
    seen.add(kid_s)
    return key, KeyLoadReport(index=index, kid=kid_s, ok=True, reason=None)


class JwksCache:
    """Async JWKS cache. All fetches are single-flight and share one 60 s floor."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        url: str,
        monotonic: Callable[[], float] = time.monotonic,
        wall: Callable[[], float] = time.time,
    ) -> None:
        self._client = client
        self._url = url
        self._monotonic = monotonic
        self._wall = wall
        self._lock = asyncio.Lock()
        self._keys: dict[str, PyJWK] = {}
        self._expires_at: float | None = None
        self._last_attempt: float | None = None
        self._last_error: str | None = None
        self._fetched_at: float | None = None
        self._rejected: list[KeyLoadReport] = []
        self.fetch_count = 0

    def status(self) -> JwksStatus:
        """Current state for `/healthz` (reads a snapshot, no lock)."""
        fetched = (
            datetime.fromtimestamp(self._fetched_at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            if self._fetched_at is not None
            else None
        )
        return JwksStatus(
            ok=self._last_attempt is not None and self._last_error is None,
            fetched_at=fetched,
            keys=len(self._keys),
            error=self._last_error,
            fetch_count=self.fetch_count,
            rejected=list(self._rejected),
        )

    async def warm(self) -> None:
        """One startup fetch; failure is logged and never fatal."""
        async with self._lock:
            await self._fetch()

    async def get_key(self, kid: str) -> KeyLookup:
        """Find the key for `kid`, fetching or refetching when allowed by the 60 s floor."""
        async with self._lock:
            fetched_now = False
            if self._is_stale() and self._may_fetch():
                await self._fetch()
                fetched_now = True
            if kid in self._keys:
                source = KeySource.FETCHED if fetched_now else KeySource.CACHE
                return KeyLookup(key=self._keys[kid], source=source)
            if not fetched_now and self._may_fetch():
                await self._fetch()
                if kid in self._keys:
                    return KeyLookup(key=self._keys[kid], source=KeySource.REFETCHED)
                fetched_now = True
            if self._last_error and (fetched_now or not self._keys):
                return KeyLookup(key=None, source=KeySource.UNAVAILABLE, error=self._last_error)
            source = KeySource.NOT_FOUND if fetched_now else KeySource.COOLDOWN
            return KeyLookup(key=None, source=source)

    def _is_stale(self) -> bool:
        return self._expires_at is None or self._monotonic() >= self._expires_at

    def _may_fetch(self) -> bool:
        if self._last_attempt is None:
            return True
        return self._monotonic() - self._last_attempt >= JWKS_MIN_FETCH_INTERVAL_S

    async def _fetch(self) -> bool:
        """One fetch attempt. On failure the previous keys are kept."""
        self._last_attempt = self._monotonic()
        self.fetch_count += 1
        try:
            body, ttl = await self._download()
            keys, reports = self._parse(body)
        except _FetchError as exc:
            return self._fail(exc.code)
        except httpx.TimeoutException:
            return self._fail("timeout")
        except httpx.ConnectError as exc:
            return self._fail(
                "tls_error" if isinstance(exc.__cause__, ssl.SSLError) else "connect_error"
            )
        except httpx.HTTPError:
            return self._fail("transport_error")

        rejected = [r for r in reports if not r.ok]
        log.info(
            "jwks_fetched",
            keys_ok=len(keys),
            keys_rejected=len(rejected),
            rejected=[{"kid": r.kid, "reason": r.reason} for r in rejected],
        )
        if not keys:
            return self._fail("no_usable_keys", rejected=rejected)
        self._keys = keys
        self._rejected = rejected
        self._expires_at = self._monotonic() + ttl
        self._fetched_at = self._wall()
        self._last_error = None
        return True

    def _fail(self, code: str, rejected: list[KeyLoadReport] | None = None) -> bool:
        self._last_error = code
        if rejected is not None:
            self._rejected = rejected
        log.warning("jwks_fetch_failed", error=code)
        return False

    async def _download(self) -> tuple[bytes, int]:
        async with self._client.stream(
            "GET", self._url, headers={"Accept": "application/json"}
        ) as resp:
            if 300 <= resp.status_code < 400:
                raise _FetchError("redirect_not_followed")
            if resp.status_code != 200:
                raise _FetchError(f"http_status_{resp.status_code}")
            declared = resp.headers.get("content-length", "")
            if declared.isdigit() and int(declared) > JWKS_MAX_BYTES:
                raise _FetchError("too_large")
            buf = bytearray()
            async for chunk in resp.aiter_bytes():
                buf += chunk
                if len(buf) > JWKS_MAX_BYTES:
                    raise _FetchError("too_large")
            return bytes(buf), parse_cache_control(resp.headers.get("cache-control"))

    @staticmethod
    def _parse(body: bytes) -> tuple[dict[str, PyJWK], list[KeyLoadReport]]:
        try:
            doc: Any = json.loads(body)
        except ValueError:
            raise _FetchError("invalid_json") from None
        if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
            raise _FetchError("no_keys_field")
        keys: dict[str, PyJWK] = {}
        reports: list[KeyLoadReport] = []
        seen: set[str] = set()
        for index, raw in enumerate(doc["keys"]):
            key, report = _load_key(index, raw, seen)
            reports.append(report)
            if key is not None and report.kid is not None:
                keys[report.kid] = key
        return keys, reports
