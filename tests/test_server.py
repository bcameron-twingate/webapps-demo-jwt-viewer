import asyncio
import json
from collections.abc import Callable

import httpx
import pytest
import uvicorn

from app.config import Settings
from app.main import create_app
from app.server import build_uvicorn_config, main
from tests.helpers import JwksServer


def test_config_flags(settings: Settings) -> None:
    cfg = build_uvicorn_config(settings, create_app(settings))
    assert cfg.proxy_headers is False
    assert cfg.ws == "none"
    assert cfg.access_log is False
    assert cfg.server_header is False
    assert cfg.log_config is None
    assert cfg.ssl_certfile is None
    assert cfg.ssl_keyfile is None
    assert cfg.port == 8080
    assert cfg.host == settings.bind


async def test_plain_http_healthz_smoke(
    make_settings: Callable[..., Settings], jwks_server: JwksServer
) -> None:
    settings = make_settings(bind="127.0.0.1")
    app = create_app(settings, transport=jwks_server.transport)
    server = uvicorn.Server(build_uvicorn_config(settings, app, port=0))
    task = asyncio.create_task(server.serve())
    try:
        for _ in range(200):
            if server.started:
                break
            await asyncio.sleep(0.05)
        assert server.started
        port = server.servers[0].sockets[0].getsockname()[1]
        async with httpx.AsyncClient() as c:
            r = await c.get(f"http://127.0.0.1:{port}/healthz")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert r.headers["x-content-type-options"] == "nosniff"
        assert "server" not in r.headers
    finally:
        server.should_exit = True
        await task


def test_main_exits_2_without_network(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("TWINGATE_NETWORK", raising=False)
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
    line = json.loads(capsys.readouterr().err.splitlines()[0])
    assert line["event"] == "startup_failed"
    assert line["field"] == "TWINGATE_NETWORK"
