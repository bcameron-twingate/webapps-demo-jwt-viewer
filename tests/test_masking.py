import pytest

from app.masking import mask_headers


def raw(*pairs: tuple[str, str]) -> list[tuple[bytes, bytes]]:
    return [(n.encode("latin-1"), v.encode("latin-1")) for n, v in pairs]


@pytest.mark.parametrize(
    "name",
    [
        "Authorization",
        "authorization",
        "Cookie",
        "Proxy-Authorization",
        "X-Api-Key",
        "X-Session-Id",
        "X-Secret-Thing",
        "X-Auth-Token",
        "KEYCLOAK",
        "x-ApI-kEy",
    ],
)
def test_masked_names(name: str) -> None:
    (h,) = mask_headers(raw((name, "hunter2")), "Authorization", None)
    assert h.masked
    assert h.value is None
    assert h.length == 7


@pytest.mark.parametrize(
    "name", ["X-Twingate-User", "X-Twingate-Groups", "X-Twingate-Geo-Country", "Accept"]
)
def test_unmasked_names(name: str) -> None:
    (h,) = mask_headers(raw((name, "v")), "Authorization", None)
    assert not h.masked
    assert h.value == "v"


def test_configured_jwt_header_is_masked() -> None:
    (h,) = mask_headers(raw(("X-JWT-Assertion", "abc")), "x-jwt-assertion", None)
    assert h.masked


def test_value_containing_token_is_masked() -> None:
    hs = mask_headers(raw(("X-Copy", "prefix tok123 suffix"), ("X-Other", "fine")), "A", "tok123")
    assert [h.masked for h in hs] == [True, False]


def test_order_and_duplicates_preserved() -> None:
    hs = mask_headers(raw(("B", "1"), ("A", "2"), ("B", "3")), "Authorization", None)
    assert [(h.name, h.value) for h in hs] == [("B", "1"), ("A", "2"), ("B", "3")]


def test_length_is_bytes_and_truncation() -> None:
    (h,) = mask_headers(raw(("X-Long", "a" * 2000)), "Authorization", None)
    assert h.truncated
    assert h.value is not None
    assert len(h.value) == 1024
    assert h.length == 2000
