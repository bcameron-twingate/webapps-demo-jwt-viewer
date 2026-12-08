"""Settings loaded from environment variables."""

import json
import re
import sys
from typing import Final, Literal

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Twingate base domain -> JWT `iss`. The issuer is not a URL. A regional shard host
# (`us1.twingate.com`) maps to the issuer of its base domain.
ISSUERS: Final[dict[str, str]] = {
    "twingate.com": "twingate",
}

_NETWORK_RE = re.compile(r"^[A-Za-z0-9-]{1,63}$")
_SHARD_RE = re.compile(r"^[a-z0-9-]{1,63}$")


def _base_domain(host: str) -> str | None:
    """Return the ISSUERS key `host` belongs to: the key itself or `<shard>.<key>`."""
    for base in ISSUERS:
        if host == base:
            return base
        shard, dot, rest = host.partition(".")
        if dot and rest == base and _SHARD_RE.fullmatch(shard):
            return base
    return None


class Settings(BaseSettings):
    """Application settings. Every field maps to the upper-case env var of the same name."""

    model_config = SettingsConfigDict(case_sensitive=False, env_file=None, extra="ignore")

    twingate_network: str = Field(..., description="Tenant network name: expected aud, JWKS host")
    twingate_host: str = "twingate.com"
    gat_expected_resource_id: str | None = None
    jwt_header: str = "Authorization"
    user_header: str = "X-Twingate-User"
    groups_header: str = "X-Twingate-Groups"
    geo_header_prefix: str = "X-Twingate-Geo-"
    viewer_mode: Literal["show", "strict"] = "show"
    port: int = Field(8080, ge=1, le=65535)
    bind: str = "0.0.0.0"  # noqa: S104 - container listener behind a reverse proxy
    log_level: Literal["debug", "info", "warning", "error"] = "info"

    @field_validator("twingate_network")
    @classmethod
    def _network_is_dns_label(cls, v: str) -> str:
        """Reject anything that could alter the JWKS URL."""
        if not _NETWORK_RE.fullmatch(v):
            raise ValueError("must be a DNS label (letters, digits, hyphen; 1-63 chars)")
        return v

    @field_validator("twingate_host")
    @classmethod
    def _host_is_known(cls, v: str) -> str:
        """Only a known base domain, or one shard label in front of it, is accepted."""
        v = v.strip().lower()
        if _base_domain(v) is None:
            allowed = ", ".join(f"{b} or <shard>.{b}" for b in ISSUERS)
            raise ValueError(f"unknown host; allowed: {allowed}")
        return v

    @field_validator("gat_expected_resource_id")
    @classmethod
    def _empty_is_unset(cls, v: str | None) -> str | None:
        """Treat an empty string as unset."""
        return v or None

    @field_validator("viewer_mode", "log_level", mode="before")
    @classmethod
    def _lower(cls, v: object) -> object:
        """Accept any letter case for the enum-like settings."""
        return v.lower() if isinstance(v, str) else v

    @property
    def expected_issuer(self) -> str:
        """The `iss` value the gateway uses for the configured host."""
        base = _base_domain(self.twingate_host)
        if base is None:  # unreachable: _host_is_known rejects such hosts
            raise ValueError("unknown host")
        return ISSUERS[base]

    @property
    def jwks_url(self) -> str:
        """JWKS endpoint, derived from configuration only (never from a token)."""
        return f"https://{self.twingate_network}.{self.twingate_host}/api/v1/jwk/ec"


def load_settings_or_exit() -> Settings:
    """Load settings; on invalid config print one JSON line per error to stderr and exit 2.

    Values are never echoed, only the field name and the validation message.
    """
    try:
        return Settings()
    except ValidationError as exc:
        for err in exc.errors():
            field = str(err["loc"][0]).upper() if err["loc"] else "SETTINGS"
            line = {"event": "startup_failed", "field": field, "error": err["msg"]}
            print(json.dumps(line), file=sys.stderr)
        sys.exit(2)
