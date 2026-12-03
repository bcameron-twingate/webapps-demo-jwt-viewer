import base64
import json
from collections.abc import Callable
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from app import checks
from app.checks import CheckId, PipelineResult, Principal, Status, Verdict, run_pipeline
from app.config import Settings
from app.jwks import JwksCache
from tests.helpers import DELETE, NOW, RESOURCE_ID, JwksServer, b64, headers_of

Maker = Callable[..., Any]


async def run(
    token: str | None,
    settings: Settings,
    cache: JwksCache,
    *,
    now: float = NOW,
    **extra_headers: str,
) -> PipelineResult:
    pairs = dict(extra_headers)
    if token is not None:
        pairs["Authorization"] = f"Bearer {token}"
    return await run_pipeline(headers_of(**pairs), settings, cache, now)


def statuses(result: PipelineResult) -> dict[str, str]:
    return {c.id.value: c.status.value for c in result.checks}


async def test_valid_token_verifies(
    make_token: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    r = await run(make_token(), settings, jwks_cache, X_Twingate_Groups="eng,ops")
    assert len(r.checks) == 17
    assert r.verdict is Verdict.VERIFIED
    assert r.first_failed is None
    assert r.signature_verified
    got = statuses(r)
    assert got["resource_id"] == "skip"
    assert r.resource_id_unset
    assert {v for k, v in got.items() if k != "resource_id"} == {"pass"}
    assert r.principal is Principal.HUMAN
    assert r.jti_hash is not None
    assert len(r.jti_hash) == 16


@pytest.mark.parametrize(
    ("headers", "detail"),
    [
        ({}, "header missing"),
        ({"Authorization": ""}, "header empty"),
        ({"Authorization": "Bearer "}, "header empty"),
    ],
)
async def test_present_fails(
    headers: dict[str, str], detail: str, settings: Settings, jwks_cache: JwksCache
) -> None:
    r = await run_pipeline(headers_of(**headers), settings, jwks_cache, NOW)
    assert r.checks[0].detail == detail
    assert r.first_failed is CheckId.PRESENT
    assert {c.status for c in r.checks[1:]} == {Status.NOT_RUN}


async def test_duplicate_header_fails(settings: Settings, jwks_cache: JwksCache) -> None:
    from starlette.datastructures import Headers

    dup = Headers(raw=[(b"authorization", b"Bearer a"), (b"authorization", b"Bearer b")])
    r = await run_pipeline(dup, settings, jwks_cache, NOW)
    assert r.checks[0].detail == "header present more than once"


async def test_lowercase_bearer_accepted(
    make_token: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    h = headers_of(Authorization=f"bearer {make_token()}")
    assert (await run_pipeline(h, settings, jwks_cache, NOW)).signature_verified


async def test_custom_jwt_header(
    make_token: Maker, make_settings: Callable[..., Settings], jwks_cache: JwksCache
) -> None:
    s = make_settings(jwt_header="X-JWT-Assertion")
    h = headers_of(X_JWT_Assertion=make_token())
    assert (await run_pipeline(h, s, jwks_cache, NOW)).signature_verified


async def test_size_fails(settings: Settings, jwks_cache: JwksCache) -> None:
    r = await run("a" * 16385, settings, jwks_cache)
    assert statuses(r)["size"] == "fail"
    assert statuses(r)["decode"] == "not_run"
    assert r.checks[2].detail == "not run: depends on size"


@pytest.mark.parametrize("token", ["abc.def.ghi", "onlyone", "a.b.c.d"])
async def test_decode_fails_and_everything_after_is_not_run(
    token: str, settings: Settings, jwks_cache: JwksCache
) -> None:
    r = await run(token, settings, jwks_cache)
    got = statuses(r)
    assert got["decode"] == "fail"
    assert list(got.values()).count("not_run") == 14
    assert r.claims is None


async def test_decode_rejects_non_object_payload(settings: Settings, jwks_cache: JwksCache) -> None:
    tok = f"{b64({'alg': 'ES256'})}.{b64([1])}.sig"
    r = await run(tok, settings, jwks_cache)
    assert r.checks[2].detail == "header or payload is not a JSON object"


async def test_hs256_rejected_without_jwks_fetch(
    settings: Settings, jwks_cache: JwksCache, jwks_server: JwksServer, make_claims: Maker
) -> None:
    tok = jwt.encode(make_claims(), "x" * 32, algorithm="HS256", headers={"kid": "k1"})
    r = await run(tok, settings, jwks_cache)
    assert statuses(r)["alg"] == "fail"
    assert statuses(r)["key"] == "not_run"
    assert jwks_server.calls == []
    with pytest.raises(jwt.InvalidAlgorithmError):
        jwt.decode(tok, "x" * 32, algorithms=["ES256"])


async def test_alg_none_rejected(
    settings: Settings, jwks_cache: JwksCache, make_claims: Maker
) -> None:
    tok = f"{b64({'alg': 'none', 'kid': 'k1'})}.{b64(make_claims())}."
    r = await run(tok, settings, jwks_cache)
    assert statuses(r)["alg"] == "fail"
    assert not r.signature_verified
    assert r.verdict is Verdict.NOT_VERIFIED


@pytest.mark.parametrize("kid", [DELETE, "", 5])
async def test_kid_fails(
    kid: Any, make_claims: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    jose = {"alg": "ES256", "typ": "GAT"} | ({} if kid is DELETE else {"kid": kid})
    token = f"{b64(jose)}.{b64(make_claims())}.AAAA"  # kid is checked before the signature
    r = await run(token, settings, jwks_cache)
    assert statuses(r)["kid"] == "fail"
    assert statuses(r)["key"] == "not_run"


async def test_iss_fail_means_no_fetch(
    make_token: Maker,
    make_claims: Maker,
    settings: Settings,
    jwks_cache: JwksCache,
    jwks_server: JwksServer,
) -> None:
    r = await run(make_token(make_claims(iss="evil")), settings, jwks_cache)
    got = statuses(r)
    assert (got["iss"], got["aud"], got["key"], got["signature"]) == (
        "fail",
        "pass",
        "not_run",
        "not_run",
    )
    assert jwks_server.calls == []
    assert jwks_cache.fetch_count == 0


@pytest.mark.parametrize("aud", ["othernet", ["othernet"]])
async def test_aud_fail_means_no_fetch(
    aud: Any,
    make_token: Maker,
    make_claims: Maker,
    settings: Settings,
    jwks_cache: JwksCache,
    jwks_server: JwksServer,
) -> None:
    r = await run(make_token(make_claims(aud=aud)), settings, jwks_cache)
    assert statuses(r)["aud"] == "fail"
    assert jwks_server.calls == []


async def test_iss_and_aud_both_fail_shown_together(
    make_token: Maker,
    make_claims: Maker,
    settings: Settings,
    jwks_cache: JwksCache,
    jwks_server: JwksServer,
) -> None:
    r = await run(make_token(make_claims(iss="x", aud="y")), settings, jwks_cache)
    got = statuses(r)
    assert (got["iss"], got["aud"], got["key"]) == ("fail", "fail", "not_run")
    assert r.first_failed is CheckId.ISS
    assert jwks_server.calls == []


async def test_aud_list_containing_network_passes(
    make_token: Maker, make_claims: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    r = await run(make_token(make_claims(aud=["x", "testnet"])), settings, jwks_cache)
    assert statuses(r)["aud"] == "pass"


async def test_unknown_kid_is_key_fail(
    make_token: Maker, settings: Settings, jwks_cache: JwksCache, jwks_server: JwksServer
) -> None:
    r = await run(make_token(headers={"kid": "nope"}), settings, jwks_cache)
    got = statuses(r)
    assert got["key"] == "fail"
    assert list(got.values()).count("not_run") == 9  # signature + its 8 dependents
    assert r.checks[7].detail == "kid not in JWKS"


async def test_jwks_outage_is_key_fail(
    make_token: Maker, settings: Settings, jwks_cache: JwksCache, jwks_server: JwksServer
) -> None:
    jwks_server.status = 500
    r = await run(make_token(), settings, jwks_cache)
    assert r.checks[7].detail == "JWKS unavailable: http_status_500"


async def test_forged_signature_fails(
    make_token: Maker,
    other_key: ec.EllipticCurvePrivateKey,
    settings: Settings,
    jwks_cache: JwksCache,
) -> None:
    r = await run(make_token(key=other_key), settings, jwks_cache)
    assert statuses(r)["signature"] == "fail"
    assert r.first_failed is CheckId.SIGNATURE
    assert not r.signature_verified
    assert r.claims is not None  # shown, but UNVERIFIED
    assert statuses(r)["exp"] == "not_run"


async def test_jku_header_is_ignored(
    make_token: Maker, settings: Settings, jwks_cache: JwksCache, jwks_server: JwksServer
) -> None:
    tok = make_token(headers={"jku": "https://evil.example/jwks", "x5u": "https://evil.example/x"})
    r = await run(tok, settings, jwks_cache)
    assert r.verdict is Verdict.VERIFIED
    assert jwks_server.calls == ["https://testnet.twingate.com/api/v1/jwk/ec"]


@pytest.mark.parametrize(
    ("exp_delta", "status"),
    [(DELETE, "fail"), ("string", "fail"), (-31, "fail"), (-29, "pass"), (60, "pass")],
)
async def test_exp(
    exp_delta: Any,
    status: str,
    make_token: Maker,
    make_claims: Maker,
    settings: Settings,
    jwks_cache: JwksCache,
) -> None:
    exp = exp_delta if exp_delta in (DELETE, "string") else NOW + exp_delta
    r = await run(make_token(make_claims(exp=exp)), settings, jwks_cache)
    assert statuses(r)["exp"] == status
    if exp_delta == -29:
        assert "within 30 s leeway" in r.checks[9].detail


@pytest.mark.parametrize(
    ("iat_delta", "status"),
    [(DELETE, "fail"), (31, "fail"), (1, "warn"), (-5, "pass")],
)
async def test_iat(
    iat_delta: Any,
    status: str,
    make_token: Maker,
    make_claims: Maker,
    settings: Settings,
    jwks_cache: JwksCache,
) -> None:
    iat = DELETE if iat_delta is DELETE else NOW + iat_delta
    r = await run(make_token(make_claims(iat=iat)), settings, jwks_cache)
    assert statuses(r)["iat"] == status
    if iat_delta == -5:
        assert r.checks[10].detail == "skew 5s"
        assert r.iat_skew_s == 5
    if iat_delta == 1:
        assert r.verdict is Verdict.VERIFIED  # warn does not fail the verdict


async def test_typ_uses_payload_not_jose(
    make_token: Maker, make_claims: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    bad = await run(make_token(make_claims(typ="JWT")), settings, jwks_cache)
    assert statuses(bad)["typ"] == "fail"
    good = await run(make_token(headers={"typ": "JWT"}), settings, jwks_cache)
    assert statuses(good)["typ"] == "pass"


async def test_ver_int_fails(
    make_token: Maker, make_claims: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    r = await run(make_token(make_claims(ver=1)), settings, jwks_cache)
    assert statuses(r)["ver"] == "fail"


@pytest.mark.parametrize("resource", [{"id": "x", "type": "NETWORK"}, DELETE, "str"])
async def test_resource_type_fails(
    resource: Any, make_token: Maker, make_claims: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    r = await run(make_token(make_claims(resource=resource)), settings, jwks_cache)
    assert statuses(r)["resource_type"] == "fail"


async def test_resource_id_match_and_mismatch(
    make_token: Maker,
    make_settings: Callable[..., Settings],
    jwks_cache: JwksCache,
) -> None:
    ok = await run(make_token(), make_settings(gat_expected_resource_id=RESOURCE_ID), jwks_cache)
    assert statuses(ok)["resource_id"] == "pass"
    assert not ok.resource_id_unset
    bad = await run(make_token(), make_settings(gat_expected_resource_id="other"), jwks_cache)
    assert statuses(bad)["resource_id"] == "fail"
    assert bad.first_failed is CheckId.RESOURCE_ID


async def test_groups_match_variants(
    make_token: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    tok = make_token()
    eq = await run(tok, settings, jwks_cache, X_Twingate_Groups="ops, eng")
    assert eq.checks[15].detail == "claim 2, header 2, equal"
    differ = await run(tok, settings, jwks_cache, X_Twingate_Groups="eng")
    assert statuses(differ)["groups_match"] == "warn"
    assert differ.verdict is Verdict.VERIFIED
    absent = await run(tok, settings, jwks_cache)
    assert absent.checks[15].detail == "groups header absent"


async def test_principal_service_account(
    make_token: Maker, make_claims: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    uid = base64.b64encode(b"ServiceAccountKey:123").decode()
    claims = make_claims(user={"id": uid, "username": uid, "groups": ["svc", "id"]})
    r = await run(make_token(claims), settings, jwks_cache)
    assert r.principal is Principal.SERVICE_ACCOUNT
    assert r.checks[16].detail == "service account"


async def test_principal_unknown_without_user_id(
    make_token: Maker, make_claims: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    r = await run(make_token(make_claims(user={})), settings, jwks_cache)
    assert r.principal is Principal.UNKNOWN


async def test_exception_in_a_check_has_fixed_detail(
    monkeypatch: pytest.MonkeyPatch,
    make_token: Maker,
    settings: Settings,
    jwks_cache: JwksCache,
) -> None:
    async def boom(ctx: Any) -> tuple[Status, str]:
        raise RuntimeError("secret-material")

    monkeypatch.setitem(checks.CHECKS, CheckId.TYP, boom)
    r = await run(make_token(), settings, jwks_cache)
    typ = next(c for c in r.checks if c.id is CheckId.TYP)
    assert typ.status is Status.FAIL
    assert typ.detail == "internal error while evaluating check"
    assert "secret-material" not in r.model_dump_json()


async def test_result_never_contains_token(
    make_token: Maker, settings: Settings, jwks_cache: JwksCache
) -> None:
    tok = make_token()
    r = await run(tok, settings, jwks_cache)
    dumped = r.model_dump_json()
    assert tok not in dumped
    assert tok.split(".")[2] not in dumped
    assert json.loads(dumped)["checks"]
