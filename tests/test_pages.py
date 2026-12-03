import base64
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest

from app.config import Settings
from app.main import create_app
from tests.helpers import DELETE, NOW, FakeClock, JwksServer

Maker = Callable[..., Any]
SECURITY = {
    "content-security-policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
}


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def assert_security_headers(r: httpx.Response) -> None:
    for name, value in SECURITY.items():
        assert r.headers[name] == value, name


async def client_for(
    settings: Settings, jwks_server: JwksServer, wall: FakeClock, mono: FakeClock
) -> AsyncIterator[httpx.AsyncClient]:
    """ASGI client for an app built from `settings`, lifespan entered, warm fetch done."""
    app = create_app(settings, transport=jwks_server.transport, now=wall, monotonic=mono)
    async with app.router.lifespan_context(app):
        await app.state.warm_task
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
            yield c


@pytest.fixture
async def strict(
    make_settings: Callable[..., Settings],
    jwks_server: JwksServer,
    wall: FakeClock,
    mono: FakeClock,
) -> AsyncIterator[httpx.AsyncClient]:
    async for c in client_for(make_settings(viewer_mode="strict"), jwks_server, wall, mono):
        yield c


async def test_valid_token_page(client: httpx.AsyncClient, make_token: Maker) -> None:
    r = await client.get("/", headers=auth(make_token()))
    assert r.status_code == 200
    html = r.text
    assert 'class="verdict ok"' in html
    assert html.count('<span class="badge s-') >= 17
    assert 'id="claims-json"' in html
    assert "UNVERIFIED" not in html
    assert "GAT_EXPECTED_RESOURCE_ID is not set" in html
    assert 'data-countdown data-exp="' in html
    assert "UTC" in html
    assert "alice" in html
    assert_security_headers(r)


async def test_bad_signature_page_marks_unverified(
    client: httpx.AsyncClient, make_token: Maker, other_key: Any
) -> None:
    r = await client.get("/", headers=auth(make_token(key=other_key)))
    assert r.status_code == 200
    assert "NOT VERIFIED at <code>signature</code>" in r.text
    assert "UNVERIFIED" in r.text
    assert "alice" in r.text


async def test_no_token_page(client: httpx.AsyncClient) -> None:
    r = await client.get("/")
    assert r.status_code == 200
    assert "NOT VERIFIED at <code>present</code>" in r.text
    assert "No decoded claims" in r.text


@pytest.mark.parametrize("path", ["/a/b/c", "/docs", "/openapi.json", "/redoc"])
async def test_any_path_renders_page(client: httpx.AsyncClient, path: str) -> None:
    r = await client.get(path)
    assert r.status_code == 200
    assert "JWT Viewer" in r.text
    assert f"<code>{path}</code>" in r.text


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def test_any_method_renders_page(client: httpx.AsyncClient, method: str) -> None:
    r = await client.request(method, "/x", content=b"body")
    assert r.status_code == 200
    assert f"<td>{method}</td>" in r.text


async def test_head_has_no_body(client: httpx.AsyncClient) -> None:
    r = await client.head("/")
    assert r.status_code == 200
    assert r.content == b""


async def test_timestamps_and_skew(client: httpx.AsyncClient, make_token: Maker) -> None:
    r = await client.get("/", headers=auth(make_token()))
    assert "in 59m 31s" in r.text  # exp - now = 3571
    assert "5s ago" in r.text
    assert "iat skew (now - iat): 5s" in r.text


async def test_identity_optional_fields(
    client: httpx.AsyncClient, make_token: Maker, make_claims: Maker
) -> None:
    claims = make_claims(
        user={"id": "VXNlcjox", "username": "alice", "email": "a@example.com", "groups": ["eng"]},
        device={"id": "dev-9", "location": {"country": "NZ", "city": "Wellington"}},
    )
    r = await client.get("/", headers={**auth(make_token(claims)), "X-Twingate-User": "alice"})
    for needle in ("a@example.com", "dev-9", "Wellington", "device.location.country"):
        assert needle in r.text
    plain = await client.get("/", headers=auth(make_token()))
    assert "user.email" not in plain.text
    assert "device.location" not in plain.text


async def test_groups_claim_vs_header(client: httpx.AsyncClient, make_token: Maker) -> None:
    r = await client.get("/", headers={**auth(make_token()), "X-Twingate-Groups": "eng,extra"})
    assert "only in claim" in r.text
    assert "only in header" in r.text
    assert "extra" in r.text


async def test_geo_and_echo(client: httpx.AsyncClient) -> None:
    r = await client.get(
        "/p/q?x=1", headers={"X-Twingate-Geo-Country": "NZ", "Host": "jwt.example.test"}
    )
    assert "<th>country</th><td>NZ</td>" in r.text
    assert "<code>/p/q</code>" in r.text
    assert "x=1" not in r.text
    assert "<code>jwt.example.test</code>" in r.text


async def test_xss_is_escaped(
    client: httpx.AsyncClient, make_token: Maker, make_claims: Maker
) -> None:
    claims = make_claims(user={"id": "<script>alert(1)</script>", "username": "<b>x</b>"})
    r = await client.get(
        "/<script>", headers={**auth(make_token(claims)), "X-Evil": '"><img src=x onerror=1>'}
    )
    assert "<script>alert(1)</script>" not in r.text
    assert '"><img' not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text
    assert "&lt;b&gt;x&lt;/b&gt;" in r.text


async def test_resource_id_configured_has_no_sibling_warning(
    make_settings: Callable[..., Settings],
    jwks_server: JwksServer,
    wall: FakeClock,
    mono: FakeClock,
    make_token: Maker,
) -> None:
    s = make_settings(gat_expected_resource_id="UmVzb3VyY2U6MQ")
    async for c in client_for(s, jwks_server, wall, mono):
        r = await c.get("/", headers=auth(make_token()))
    assert "GAT_EXPECTED_RESOURCE_ID is not set" not in r.text
    assert 'class="verdict ok"' in r.text


async def test_fragment_with_hx_request(client: httpx.AsyncClient, make_token: Maker) -> None:
    r = await client.get(
        "/_fragment/verification", headers={**auth(make_token()), "HX-Request": "true"}
    )
    assert r.status_code == 200
    assert "<html" not in r.text
    assert 'id="verification-inner"' in r.text
    assert r.headers["vary"] == "HX-Request"
    assert_security_headers(r)


async def test_fragment_without_hx_request_is_full_page(
    client: httpx.AsyncClient, make_token: Maker
) -> None:
    r = await client.get("/_fragment/verification", headers=auth(make_token()))
    assert "<html" in r.text


async def test_fragment_prev_handling(client: httpx.AsyncClient, make_token: Maker) -> None:
    h = {**auth(make_token()), "HX-Request": "true"}
    rotated = await client.get("/_fragment/verification", params={"prev": "0" * 16}, headers=h)
    assert "Token rotated since page load" in rotated.text
    same = await client.get("/_fragment/verification", headers=h)
    jti_hash = same.text.split('data-jti-hash="')[1].split('"')[0]
    unchanged = await client.get("/_fragment/verification", params={"prev": jti_hash}, headers=h)
    assert "Token rotated" not in unchanged.text
    junk = await client.get("/_fragment/verification", params={"prev": "<x>"}, headers=h)
    assert "Token rotated" not in junk.text
    assert "<x>" not in junk.text


async def test_healthz(client: httpx.AsyncClient) -> None:
    r = await client.get("/healthz")
    body = r.json()
    assert r.status_code == 200
    assert body["status"] == "ok"
    assert set(body["jwks"]) == {"ok", "fetched_at", "keys", "error", "fetch_count", "rejected"}
    assert body["jwks"]["ok"] is True
    assert body["jwks"]["keys"] == 1
    assert body["jwks"]["fetch_count"] == 1
    assert_security_headers(r)


async def test_healthz_reports_jwks_failure_with_200(
    make_settings: Callable[..., Settings],
    jwks_server: JwksServer,
    wall: FakeClock,
    mono: FakeClock,
) -> None:
    jwks_server.status = 500
    async for c in client_for(make_settings(), jwks_server, wall, mono):
        r = await c.get("/healthz")
    assert r.status_code == 200
    assert r.json()["jwks"]["ok"] is False
    assert r.json()["jwks"]["error"] == "http_status_500"


async def test_aud_mismatch_does_not_move_fetch_count(
    client: httpx.AsyncClient, make_token: Maker, make_claims: Maker
) -> None:
    before = (await client.get("/healthz")).json()["jwks"]["fetch_count"]
    await client.get("/", headers=auth(make_token(make_claims(aud="othernet"))))
    after = (await client.get("/healthz")).json()["jwks"]["fetch_count"]
    assert before == after


async def test_security_headers_on_static_and_404(client: httpx.AsyncClient) -> None:
    ok = await client.get("/static/app.js")
    assert ok.status_code == 200
    assert_security_headers(ok)
    missing = await client.get("/static/nope.js")
    assert missing.status_code == 404
    assert_security_headers(missing)


async def test_strict_verified_gets_page(strict: httpx.AsyncClient, make_token: Maker) -> None:
    r = await strict.get("/", headers=auth(make_token()))
    assert r.status_code == 200
    assert 'class="verdict ok"' in r.text


async def test_strict_denied_gets_fixed_401(
    strict: httpx.AsyncClient, make_token: Maker, other_key: Any
) -> None:
    r = await strict.get("/", headers=auth(make_token(key=other_key)))
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"
    assert r.text == "Unauthorized\n"
    assert "alice" not in r.text
    assert_security_headers(r)


async def test_strict_missing_token_and_fragment(strict: httpx.AsyncClient) -> None:
    assert (await strict.get("/anything")).status_code == 401
    frag = await strict.get("/_fragment/verification", headers={"HX-Request": "true"})
    assert frag.status_code == 401
    assert frag.text == "Unauthorized\n"
    assert (await strict.get("/healthz")).status_code == 200


async def test_strict_resource_id_mismatch_is_401(
    make_settings: Callable[..., Settings],
    jwks_server: JwksServer,
    wall: FakeClock,
    mono: FakeClock,
    make_token: Maker,
) -> None:
    s = make_settings(viewer_mode="strict", gat_expected_resource_id="someone-else")
    async for c in client_for(s, jwks_server, wall, mono):
        r = await c.get("/", headers=auth(make_token()))
    assert r.status_code == 401


async def test_service_account_renders(
    client: httpx.AsyncClient, make_token: Maker, make_claims: Maker
) -> None:
    uid = base64.b64encode(b"ServiceAccountKey:1").decode()
    claims = make_claims(user={"id": uid, "username": uid, "groups": ["svc", "id"]}, exp=NOW + 5)
    r = await client.get("/", headers=auth(make_token(claims)))
    assert "service_account" in r.text


async def test_missing_exp_has_no_countdown(
    client: httpx.AsyncClient, make_token: Maker, make_claims: Maker
) -> None:
    r = await client.get("/", headers=auth(make_token(make_claims(exp=DELETE))))
    assert "data-countdown" not in r.text
