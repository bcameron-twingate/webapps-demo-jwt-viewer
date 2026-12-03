"""Shared fixtures: P-256 keys, token factory, JWKS MockTransport, fake clocks."""

import json
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI

from app.config import Settings
from app.jwks import JwksCache
from app.main import create_app
from tests.helpers import DELETE, KID, NETWORK, NOW, RESOURCE_ID, FakeClock, JwksServer


def _ec_jwk(key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    jwk: dict[str, Any] = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    jwk.pop("alg", None)
    jwk.pop("use", None)
    jwk["kid"] = kid
    return jwk


@pytest.fixture(scope="session")
def signing_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="session")
def other_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def jwks_doc(signing_key: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    return {"keys": [_ec_jwk(signing_key, KID)]}


@pytest.fixture
def jwks_server(jwks_doc: dict[str, Any]) -> JwksServer:
    return JwksServer(jwks_doc)


@pytest.fixture
def wall() -> FakeClock:
    return FakeClock(NOW)


@pytest.fixture
def mono() -> FakeClock:
    return FakeClock(1000.0)


@pytest.fixture
def make_settings() -> Callable[..., Settings]:
    def factory(**overrides: Any) -> Settings:
        values: dict[str, Any] = {"twingate_network": NETWORK}
        values.update(overrides)
        return Settings(**values)

    return factory


@pytest.fixture
def settings(make_settings: Callable[..., Settings]) -> Settings:
    return make_settings()


@pytest.fixture
def make_claims() -> Callable[..., dict[str, Any]]:
    def factory(**overrides: Any) -> dict[str, Any]:
        claims: dict[str, Any] = {
            "iss": "twingate",
            "aud": NETWORK,
            "exp": NOW + 3571,
            "iat": NOW - 5,
            "jti": "jti-abc-123",
            "sub": "VXNlcjox",
            "typ": "GAT",
            "ver": "1",
            "rnw": NOW + 3571,
            "user": {"id": "VXNlcjox", "username": "alice", "groups": ["eng", "ops"]},
            "resource": {"id": RESOURCE_ID, "type": "WEB_APP", "address": "jwt.example:443"},
        }
        for key, value in overrides.items():
            if value is DELETE:
                claims.pop(key, None)
            else:
                claims[key] = value
        return claims

    return factory


@pytest.fixture
def make_token(
    signing_key: ec.EllipticCurvePrivateKey, make_claims: Callable[..., dict[str, Any]]
) -> Callable[..., str]:
    def factory(
        claims: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
        key: ec.EllipticCurvePrivateKey | None = None,
    ) -> str:
        jose: dict[str, Any] = {"typ": "GAT", "kid": KID}
        for name, value in (headers or {}).items():
            if value is DELETE:
                jose.pop(name, None)
            else:
                jose[name] = value
        return jwt.encode(
            claims if claims is not None else make_claims(),
            key or signing_key,
            algorithm="ES256",
            headers=jose,
        )

    return factory


@pytest.fixture
def jwks_cache(
    jwks_server: JwksServer, settings: Settings, mono: FakeClock, wall: FakeClock
) -> JwksCache:
    client = httpx.AsyncClient(transport=jwks_server.transport, timeout=5.0, follow_redirects=False)
    return JwksCache(client, settings.jwks_url, monotonic=mono, wall=wall)


@pytest.fixture
def app(settings: Settings, jwks_server: JwksServer, wall: FakeClock, mono: FakeClock) -> FastAPI:
    return create_app(settings, transport=jwks_server.transport, now=wall, monotonic=mono)


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """ASGI client with the lifespan entered and the warm fetch finished."""
    async with app.router.lifespan_context(app):
        await app.state.warm_task
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://viewer.test") as c:
            yield c
