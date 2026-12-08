import json

import pytest
from pydantic import ValidationError

from app.config import ISSUERS, Settings, load_settings_or_exit


def test_missing_network_names_the_field(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TWINGATE_NETWORK", raising=False)
    with pytest.raises(ValidationError) as exc:
        Settings()
    assert exc.value.errors()[0]["loc"] == ("twingate_network",)


@pytest.mark.parametrize(("host", "iss"), list(ISSUERS.items()))
def test_issuer_map(host: str, iss: str) -> None:
    assert Settings(twingate_network="n", twingate_host=host).expected_issuer == iss


@pytest.mark.parametrize(
    ("host", "jwks_url"),
    [
        ("twingate.com", "https://acme.twingate.com/api/v1/jwk/ec"),
        ("us1.twingate.com", "https://acme.us1.twingate.com/api/v1/jwk/ec"),
        (" EU1.Twingate.com ", "https://acme.eu1.twingate.com/api/v1/jwk/ec"),
    ],
)
def test_accepted_host_builds_jwks_url_and_twingate_issuer(host: str, jwks_url: str) -> None:
    s = Settings(twingate_network="acme", twingate_host=host)

    assert s.jwks_url == jwks_url
    assert s.expected_issuer == "twingate"


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "twingate.com.evil.com",
        "eviltwingate.com",
        "a.b.twingate.com",
        "us1/x.twingate.com",
        ".twingate.com",
        "x" * 64 + ".twingate.com",
    ],
)
def test_host_outside_twingate_rejected(host: str) -> None:
    with pytest.raises(ValidationError, match="unknown host"):
        Settings(twingate_network="n", twingate_host=host)


@pytest.mark.parametrize("network", ["a/b", "a.b", "a@b", "a b", "", "x" * 64])
def test_network_must_be_dns_label(network: str) -> None:
    with pytest.raises(ValidationError):
        Settings(twingate_network=network)


def test_defaults_and_jwks_url() -> None:
    s = Settings(twingate_network="acme")
    assert s.port == 8080
    assert s.viewer_mode == "show"
    assert s.jwt_header == "Authorization"
    assert s.jwks_url == "https://acme.twingate.com/api/v1/jwk/ec"


@pytest.mark.parametrize("port", [0, 70000])
def test_port_range(port: int) -> None:
    with pytest.raises(ValidationError):
        Settings(twingate_network="n", port=port)


def test_empty_resource_id_is_unset() -> None:
    assert (
        Settings(twingate_network="n", gat_expected_resource_id="").gat_expected_resource_id is None
    )


def test_mode_and_level_case_insensitive() -> None:
    s = Settings(twingate_network="n", viewer_mode="STRICT", log_level="INFO")
    assert (s.viewer_mode, s.log_level) == ("strict", "info")


def test_load_or_exit_prints_json_without_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TWINGATE_NETWORK", "bad.value/secret")
    with pytest.raises(SystemExit) as exc:
        load_settings_or_exit()
    assert exc.value.code == 2
    err = capsys.readouterr().err
    line = json.loads(err.strip().splitlines()[0])
    assert line["event"] == "startup_failed"
    assert line["field"] == "TWINGATE_NETWORK"
    assert "secret" not in err
