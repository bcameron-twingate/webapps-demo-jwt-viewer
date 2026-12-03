import logging
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest

from app.checks import run_pipeline
from app.config import Settings
from app.jwks import JwksCache
from app.log import configure_logging
from app.main import create_app
from tests.helpers import NOW, FakeClock, JwksServer, headers_of


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    yield
    logging.getLogger().handlers = []


@pytest.mark.parametrize("forged", [False, True])
async def test_token_absent_everywhere(
    forged: bool,
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    other_key: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging("debug")
    token = make_token(key=other_key) if forged else make_token()
    h = {
        "Authorization": f"Bearer {token}",
        "Cookie": "sid=cookie-secret-value",
        "Proxy-Authorization": "Basic proxy-secret-value",
    }
    bodies = [
        (await client.get("/", headers=h)).text,
        (await client.get("/_fragment/verification", headers={**h, "HX-Request": "true"})).text,
        (await client.post("/x?t=1", headers=h)).text,
        (await client.get("/healthz")).text,
    ]
    logs = capsys.readouterr()
    haystack = "\n".join([*bodies, logs.out, logs.err])
    for secret in (token, token.split(".")[1], token.split(".")[2]):
        assert secret not in haystack
    for secret in ("cookie-secret-value", "proxy-secret-value"):
        assert secret not in haystack


async def test_token_absent_from_strict_401(
    make_settings: Callable[..., Settings],
    jwks_server: JwksServer,
    wall: FakeClock,
    mono: FakeClock,
    make_token: Callable[..., str],
    other_key: Any,
) -> None:
    app = create_app(
        make_settings(viewer_mode="strict"),
        transport=jwks_server.transport,
        now=wall,
        monotonic=mono,
    )
    token = make_token(key=other_key)
    async with app.router.lifespan_context(app):
        await app.state.warm_task
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.get("/", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401
    assert token not in r.text


async def test_token_absent_from_pipeline_result(
    make_token: Callable[..., str], settings: Settings, jwks_cache: JwksCache
) -> None:
    token = make_token()
    headers = headers_of(Authorization=f"Bearer {token}")
    result = await run_pipeline(headers, settings, jwks_cache, NOW)
    assert token not in result.model_dump_json()


async def test_alternate_jwt_header_and_copied_header_are_masked(
    make_settings: Callable[..., Settings],
    jwks_server: JwksServer,
    wall: FakeClock,
    mono: FakeClock,
    make_token: Callable[..., str],
) -> None:
    app = create_app(
        make_settings(jwt_header="X-JWT-Assertion"),
        transport=jwks_server.transport,
        now=wall,
        monotonic=mono,
    )
    token = make_token()
    async with app.router.lifespan_context(app):
        await app.state.warm_task
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            r = await c.get("/", headers={"X-JWT-Assertion": token, "X-Custom-Copy": f"v {token}"})
    assert token not in r.text
    assert "masked (" in r.text
    assert "x-custom-copy" in r.text
    assert 'class="verdict ok"' in r.text
