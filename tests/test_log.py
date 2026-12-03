import json
import logging
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest

from app.log import configure_logging, jti_hash

EXPECTED_KEYS = {
    "event",
    "level",
    "timestamp",
    "user_id",
    "path",
    "method",
    "verdict",
    "first_failed_check",
    "jti_hash",
}


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    yield
    logging.getLogger().handlers = []


def request_lines(out: str) -> list[dict[str, Any]]:
    lines = [json.loads(line) for line in out.splitlines() if line.strip()]
    return [line for line in lines if line.get("event") == "request"]


async def test_one_access_line_with_exact_keys(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging("info")
    token = make_token()
    await client.get("/some/path?secret=1", headers={"Authorization": f"Bearer {token}"})
    lines = request_lines(capsys.readouterr().out)
    assert len(lines) == 1
    line = lines[0]
    assert set(line) == EXPECTED_KEYS
    assert line["path"] == "/some/path"
    assert line["user_id"] == "VXNlcjox"
    assert line["verdict"] == "VERIFIED"
    assert line["jti_hash"] == jti_hash("jti-abc-123")
    assert "jti-abc-123" not in json.dumps(line)


async def test_user_id_null_when_signature_fails(
    client: httpx.AsyncClient,
    make_token: Callable[..., str],
    other_key: Any,
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging("info")
    bad = make_token(key=other_key)
    await client.get("/", headers={"Authorization": f"Bearer {bad}"})
    (line,) = request_lines(capsys.readouterr().out)
    assert line["user_id"] is None
    assert line["verdict"] == "NOT VERIFIED"
    assert line["first_failed_check"] == "signature"


async def test_healthz_and_static_are_not_access_logged(
    client: httpx.AsyncClient, capsys: pytest.CaptureFixture[str]
) -> None:
    configure_logging("info")
    await client.get("/healthz")
    await client.get("/static/app.js")
    assert request_lines(capsys.readouterr().out) == []
