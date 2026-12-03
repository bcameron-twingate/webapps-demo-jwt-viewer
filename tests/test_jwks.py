import asyncio
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from app.jwks import JwksCache, KeySource, parse_cache_control
from tests.helpers import KID, FakeClock, JwksServer


@pytest.mark.parametrize(
    ("value", "ttl"),
    [
        ("public, max-age=18000", 18000),
        ("max-age=0", 0),
        ("no-store", 0),
        ("no-cache, max-age=600", 0),
        (None, 300),
        ("max-age=abc", 300),
        ("max-age=999999", 86400),
    ],
)
def test_parse_cache_control(value: str | None, ttl: int) -> None:
    assert parse_cache_control(value) == ttl


async def test_fetch_then_cache(jwks_cache: JwksCache, jwks_server: JwksServer) -> None:
    first = await jwks_cache.get_key(KID)
    second = await jwks_cache.get_key(KID)
    assert (first.source, second.source) == (KeySource.FETCHED, KeySource.CACHE)
    assert len(jwks_server.calls) == 1
    assert jwks_server.calls[0] == "https://testnet.twingate.com/api/v1/jwk/ec"
    assert jwks_cache.status().keys == 1


async def test_ttl_expiry_refetches(
    jwks_cache: JwksCache, jwks_server: JwksServer, mono: FakeClock
) -> None:
    jwks_server.headers = {"Cache-Control": "max-age=100"}
    await jwks_cache.get_key(KID)
    mono.advance(99)
    await jwks_cache.get_key(KID)
    assert len(jwks_server.calls) == 1
    mono.advance(2)
    await jwks_cache.get_key(KID)
    assert len(jwks_server.calls) == 2


async def test_unknown_kid_refetch_and_cooldown(
    jwks_cache: JwksCache, jwks_server: JwksServer, mono: FakeClock, jwks_doc: dict[str, Any]
) -> None:
    await jwks_cache.get_key(KID)
    mono.advance(61)
    new_key = {**jwks_doc["keys"][0], "kid": "k2"}
    jwks_server.doc = {"keys": [*jwks_doc["keys"], new_key]}
    found = await jwks_cache.get_key("k2")
    assert found.source is KeySource.REFETCHED
    assert len(jwks_server.calls) == 2

    missing = await jwks_cache.get_key("nope")
    assert missing.source is KeySource.COOLDOWN
    assert len(jwks_server.calls) == 2

    mono.advance(60)
    missing = await jwks_cache.get_key("nope")
    assert missing.source is KeySource.NOT_FOUND
    assert len(jwks_server.calls) == 3


async def test_timeout_is_reported(jwks_cache: JwksCache, jwks_server: JwksServer) -> None:
    jwks_server.exc = httpx.ReadTimeout("slow")
    lookup = await jwks_cache.get_key(KID)
    assert (lookup.source, lookup.error) == (KeySource.UNAVAILABLE, "timeout")
    assert jwks_cache.status().ok is False


async def test_app_client_has_5s_timeout_and_no_redirects(app: FastAPI) -> None:
    async with app.router.lifespan_context(app):
        client = app.state.jwks._client
        assert client.timeout == httpx.Timeout(5.0)
        assert client.follow_redirects is False


async def test_redirect_not_followed(jwks_cache: JwksCache, jwks_server: JwksServer) -> None:
    jwks_server.status = 302
    jwks_server.headers = {"Location": "https://evil.example/jwks"}
    lookup = await jwks_cache.get_key(KID)
    assert lookup.error == "redirect_not_followed"
    assert jwks_server.calls == ["https://testnet.twingate.com/api/v1/jwk/ec"]


async def test_http_error_status(jwks_cache: JwksCache, jwks_server: JwksServer) -> None:
    jwks_server.status = 500
    assert (await jwks_cache.get_key(KID)).error == "http_status_500"


async def test_oversize_with_content_length(jwks_cache: JwksCache, jwks_server: JwksServer) -> None:
    jwks_server.body = b" " * (64 * 1024 + 1)
    assert (await jwks_cache.get_key(KID)).error == "too_large"


async def test_oversize_without_content_length(settings: Any, mono: FakeClock) -> None:
    async def body() -> Any:
        yield b" " * (64 * 1024)
        yield b" "

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body())

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cache = JwksCache(client, settings.jwks_url, monotonic=mono)
    assert (await cache.get_key(KID)).error == "too_large"


@pytest.mark.parametrize(
    ("body", "code"),
    [(b"not json", "invalid_json"), (b"[]", "no_keys_field"), (b'{"keys": 1}', "no_keys_field")],
)
async def test_bad_documents(
    jwks_cache: JwksCache, jwks_server: JwksServer, body: bytes, code: str
) -> None:
    jwks_server.body = body
    assert (await jwks_cache.get_key(KID)).error == code


async def test_bad_keys_reported_while_good_key_stays_usable(
    jwks_cache: JwksCache, jwks_server: JwksServer, jwks_doc: dict[str, Any]
) -> None:
    good = jwks_doc["keys"][0]
    jwks_server.doc = {
        "keys": [
            good,
            "junk",
            {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"},
            {**good, "kid": "rsa", "kty": "RSA"},
            {**good, "kid": "hs", "alg": "HS256"},
            {**good, "kid": "enc", "use": "enc"},
            {**good, "kid": "bad", "x": "AAAA"},
            good,
        ]
    }
    assert (await jwks_cache.get_key(KID)).key is not None
    reasons = [r.reason for r in jwks_cache.status().rejected]
    assert reasons == [
        "not_an_object",
        "missing_kid",
        "unsupported_key_type",
        "alg_not_es256",
        "use_not_sig",
        "invalid_key_material",
        "duplicate_kid",
    ]


async def test_failed_refresh_keeps_previous_keys(
    jwks_cache: JwksCache, jwks_server: JwksServer, mono: FakeClock
) -> None:
    jwks_server.headers = {"Cache-Control": "max-age=10"}
    await jwks_cache.get_key(KID)
    mono.advance(61)
    jwks_server.status = 503
    lookup = await jwks_cache.get_key(KID)
    assert lookup.key is not None
    assert jwks_cache.status().error == "http_status_503"


async def test_single_flight(jwks_cache: JwksCache, jwks_server: JwksServer) -> None:
    results = await asyncio.gather(*(jwks_cache.get_key(KID) for _ in range(5)))
    assert all(r.key is not None for r in results)
    assert len(jwks_server.calls) == 1
    assert jwks_cache.fetch_count == 1


async def test_fetch_count_increments_per_attempt(
    jwks_cache: JwksCache, mono: FakeClock, jwks_server: JwksServer
) -> None:
    jwks_server.headers = {"Cache-Control": "no-store"}
    for expected in (1, 2, 3):
        await jwks_cache.get_key(KID)
        assert jwks_cache.fetch_count == expected
        mono.advance(61)
