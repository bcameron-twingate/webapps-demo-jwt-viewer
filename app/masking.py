"""Request-header masking for the headers table."""

import re
from typing import Final

from pydantic import BaseModel

FIXED_MASKED: Final = frozenset({"authorization", "cookie", "proxy-authorization"})
PATTERN: Final = re.compile(r"token|secret|key|session", re.IGNORECASE)
MAX_DISPLAY_CHARS: Final = 1024


class MaskedHeader(BaseModel, frozen=True):
    """One request header as shown on the page."""

    name: str
    value: str | None  # None when masked
    masked: bool
    length: int  # byte length of the original value
    truncated: bool


def mask_headers(
    raw: list[tuple[bytes, bytes]], jwt_header: str, token: str | None
) -> list[MaskedHeader]:
    """Mask sensitive headers, preserving received order and duplicates.

    Masked: fixed names, names matching `token|secret|key|session`, the configured JWT header,
    and any header whose value contains the token. Masked rows expose the length only.
    """
    jwt_name = jwt_header.lower()
    out: list[MaskedHeader] = []
    for raw_name, raw_value in raw:
        name = raw_name.decode("latin-1")
        value = raw_value.decode("latin-1")
        masked = (
            name.lower() in FIXED_MASKED
            or name.lower() == jwt_name
            or PATTERN.search(name) is not None
            or bool(token and token in value)
        )
        truncated = not masked and len(value) > MAX_DISPLAY_CHARS
        shown = None if masked else value[:MAX_DISPLAY_CHARS]
        out.append(
            MaskedHeader(
                name=name, value=shown, masked=masked, length=len(raw_value), truncated=truncated
            )
        )
    return out
