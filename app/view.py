"""Template context. Values are plain data; Jinja autoescape does the escaping."""

import json
import re
from datetime import UTC, datetime
from typing import Any

from starlette.requests import Request

from app.checks import PipelineResult, parse_groups_header
from app.config import Settings
from app.masking import MaskedHeader

_PREV_RE = re.compile(r"^[0-9a-f]{16}$")
_TS_CLAIMS = ("exp", "iat", "nbf", "rnw")
_USER_FIELDS = ("id", "username", "email", "first_name", "last_name")
_LOCATION_FIELDS = ("lat", "lon", "country", "region", "city")


def format_ts(value: float) -> str | None:
    """UTC timestamp, or None when the value is outside the representable range."""
    try:
        return datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def relative(delta_s: float) -> str:
    """`in 59m 12s` for the future, `3m 4s ago` for the past."""
    s = int(abs(delta_s))
    parts = [f"{s // 3600}h"] if s >= 3600 else []
    parts += [f"{s % 3600 // 60}m", f"{s % 60}s"]
    text = " ".join(parts)
    return f"in {text}" if delta_s >= 0 else f"{text} ago"


def _scalar(value: object) -> str | None:
    """Only flat string/number values are shown in the identity summary."""
    if isinstance(value, str | int | float) and not isinstance(value, bool):
        return str(value)
    return None


def _present(source: object, fields: tuple[str, ...]) -> list[tuple[str, str]]:
    if not isinstance(source, dict):
        return []
    pairs = ((f, _scalar(source.get(f))) for f in fields)
    return [(f, v) for f, v in pairs if v is not None]


def _pretty(obj: object) -> str | None:
    return None if obj is None else json.dumps(obj, indent=2, ensure_ascii=False)


def valid_prev(value: str | None) -> str | None:
    """Accept the `prev` query parameter only when it looks like a jti hash."""
    return value if value is not None and _PREV_RE.fullmatch(value) else None


def build_fragment_context(result: PipelineResult, now: float, prev: str | None) -> dict[str, Any]:
    """Context for `_verification.html`."""
    return {
        "verdict": result.verdict.value,
        "verified": result.verdict.value == "VERIFIED",
        "first_failed": result.first_failed.value if result.first_failed else None,
        "checks": result.checks,
        "resource_id_unset": result.resource_id_unset,
        "jti_hash": result.jti_hash,
        "rotated": bool(prev and result.jti_hash and prev != result.jti_hash),
        "countdown": {"exp": result.exp, "server_now": now} if result.exp is not None else None,
        "checked_at_utc": format_ts(result.checked_at),
        "iat_skew_s": None if result.iat_skew_s is None else int(result.iat_skew_s),
    }


def build_page_context(
    request: Request,
    result: PipelineResult,
    masked: list[MaskedHeader],
    settings: Settings,
    now: float,
    prev: str | None,
) -> dict[str, Any]:
    """Context for `page.html` (includes the fragment context)."""
    ctx = build_fragment_context(result, now, prev)
    claims = result.claims or {}
    device = claims.get("device")
    device = device if isinstance(device, dict) else {}
    timestamps = []
    for name in _TS_CLAIMS:
        raw = claims.get(name)
        if isinstance(raw, int | float) and not isinstance(raw, bool):
            timestamps.append(
                {"name": name, "raw": raw, "utc": format_ts(raw), "relative": relative(raw - now)}
            )
    header_groups = parse_groups_header(request.headers, settings.groups_header)
    claim_groups = result.groups_claim
    prefix = settings.geo_header_prefix.lower()
    ctx.update(
        unverified=not result.signature_verified,
        jose_header_json=_pretty(result.jose_header),
        claims_json=_pretty(result.claims),
        timestamps=timestamps,
        identity={
            "user": _present(claims.get("user"), _USER_FIELDS),
            "device": _present(device, ("id",)),
            "location": _present(device.get("location"), _LOCATION_FIELDS),
            "user_header": request.headers.get(settings.user_header),
            "principal": result.principal.value if result.principal else None,
        },
        groups={
            "claim": claim_groups,
            "header": header_groups,
            "only_in_claim": sorted(set(claim_groups or []) - set(header_groups or [])),
            "only_in_header": sorted(set(header_groups or []) - set(claim_groups or [])),
        },
        geo=[
            (k[len(prefix) :], v)
            for k, v in request.headers.items()
            if k.lower().startswith(prefix)
        ],
        headers=masked,
        echo={
            "method": request.method,
            "path": request.url.path,
            "host": request.headers.get("host"),
        },
    )
    return ctx
