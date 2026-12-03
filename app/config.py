"""Settings loaded from environment variables."""

import json
import re
import sys
from typing import Final, Literal

from pydantic import Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Twingate host -> JWT `iss`. The issuer is not a URL.
ISSUERS: Final[dict[str, str]] = {
    "twingate.com": "twingate",
}

_NETWORK_RE = re.compile(r"^[A-Za-z0-9-]{1,63}$")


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
        """Only hosts with a known issuer mapping are accepted."""
        if v not in ISSUERS:
            raise ValueError(f"unknown host; allowed: {', '.join(ISSUERS)}")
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
        return ISSUERS[self.twingate_host]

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
