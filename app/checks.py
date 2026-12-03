"""The 17-check verification pipeline.

Each check reports its own status. A check runs only when every dependency passed, warned or was
skipped; otherwise it is `not_run`. Details are fixed strings with numeric interpolation only:
claim values, header values, key material and exception text are never echoed.
"""

import base64
import binascii
import json
import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final

import jwt
import structlog
from pydantic import BaseModel
from starlette.datastructures import Headers

from app.config import Settings
from app.jwks import JwksCache, KeyLookup, KeySource
from app.log import jti_hash

LEEWAY_S: Final = 30
MAX_TOKEN_BYTES: Final = 16 * 1024

log = structlog.get_logger("checks")


class Status(StrEnum):
    """Outcome of one check."""

    PASS = "pass"
    FAIL = "fail"
    SKIP = "skip"
    WARN = "warn"
    NOT_RUN = "not_run"


class CheckId(StrEnum):
    """Check identifiers, in display order."""

    PRESENT = "present"
    SIZE = "size"
    DECODE = "decode"
    ALG = "alg"
    KID = "kid"
    ISS = "iss"
    AUD = "aud"
    KEY = "key"
    SIGNATURE = "signature"
    EXP = "exp"
    IAT = "iat"
    TYP = "typ"
    VER = "ver"
    RESOURCE_TYPE = "resource_type"
    RESOURCE_ID = "resource_id"
    GROUPS_MATCH = "groups_match"
    PRINCIPAL = "principal"


class Verdict(StrEnum):
    """Overall result."""

    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT VERIFIED"


class Principal(StrEnum):
    """Kind of identity named by `user.id`."""

    HUMAN = "human"
    SERVICE_ACCOUNT = "service_account"
    UNKNOWN = "unknown"


class CheckResult(BaseModel, frozen=True):
    """One row of the check table."""

    id: CheckId
    label: str
    status: Status
    detail: str


class PipelineResult(BaseModel, frozen=True):
    """Everything the views need. Never contains the raw token."""

    checks: list[CheckResult]
    verdict: Verdict
    first_failed: CheckId | None
    jose_header: dict[str, Any] | None
    claims: dict[str, Any] | None
    signature_verified: bool
    jti_hash: str | None
    exp: float | None
    iat_skew_s: float | None
    groups_claim: list[str] | None
    principal: Principal | None
    resource_id_unset: bool
    checked_at: float


C = CheckId
ORDER: Final[tuple[CheckId, ...]] = tuple(CheckId)
DEPENDS: Final[dict[CheckId, tuple[CheckId, ...]]] = {
    C.PRESENT: (),
    C.SIZE: (C.PRESENT,),
    C.DECODE: (C.SIZE,),
    C.ALG: (C.DECODE,),
    C.KID: (C.DECODE,),
    C.ISS: (C.DECODE,),
    C.AUD: (C.DECODE,),
    C.KEY: (C.ALG, C.KID, C.ISS, C.AUD),
    C.SIGNATURE: (C.KEY,),
    C.EXP: (C.SIGNATURE,),
    C.IAT: (C.SIGNATURE,),
    C.TYP: (C.SIGNATURE,),
    C.VER: (C.SIGNATURE,),
    C.RESOURCE_TYPE: (C.SIGNATURE,),
    C.RESOURCE_ID: (C.SIGNATURE,),
    C.GROUPS_MATCH: (C.SIGNATURE,),
    C.PRINCIPAL: (C.SIGNATURE,),
}
LABELS: Final[dict[CheckId, str]] = {
    C.PRESENT: "Token present",
    C.SIZE: "Token size",
    C.DECODE: "Decodes",
    C.ALG: "Algorithm is ES256",
    C.KID: "kid present",
    C.ISS: "Issuer (pre-check)",
    C.AUD: "Audience (pre-check)",
    C.KEY: "Signing key found",
    C.SIGNATURE: "Signature",
    C.EXP: "Expiry",
    C.IAT: "Issued-at",
    C.TYP: "Payload typ",
    C.VER: "Payload ver",
    C.RESOURCE_TYPE: "Resource type",
    C.RESOURCE_ID: "Resource id",
    C.GROUPS_MATCH: "Groups claim vs header",
    C.PRINCIPAL: "Principal",
}
_OK: Final = frozenset({Status.PASS, Status.WARN, Status.SKIP})

Outcome = tuple[Status, str]


def split_bearer(raw: str) -> str:
    """Strip a case-insensitive `Bearer ` prefix and surrounding whitespace."""
    value = raw.strip()
    if value.lower() == "bearer":
        return ""
    return value[7:].strip() if value[:7].lower() == "bearer " else value


def _extract(headers: Headers, name: str) -> tuple[str | None, str]:
    """Return (token, detail). Token is None when the header is unusable."""
    values = headers.getlist(name)
    if not values:
        return None, "header missing"
    if len(values) > 1:
        return None, "header present more than once"
    token = split_bearer(values[0])
    if not token:
        return None, "header empty"
    return token, f"token found in {name}"


def extract_token(headers: Headers, name: str) -> str | None:
    """Return the token from the configured header, or None. For masking only."""
    return _extract(headers, name)[0]


@dataclass
class _Ctx:
    """Per-run state. The token lives here and nowhere else."""

    settings: Settings
    jwks: JwksCache
    headers: Headers
    now: float
    token: str = ""
    jose: dict[str, Any] = field(default_factory=dict)
    claims: dict[str, Any] = field(default_factory=dict)
    lookup: KeyLookup | None = None
    principal: Principal | None = None


def _b64json(segment: str) -> Any:
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _num(value: object) -> float | None:
    """Return a finite number, rejecting bool, str and NaN/inf."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        return None
    return float(value)


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


async def _present(ctx: _Ctx) -> Outcome:
    token, detail = _extract(ctx.headers, ctx.settings.jwt_header)
    if token is None:
        return Status.FAIL, detail
    ctx.token = token
    return Status.PASS, detail


async def _size(ctx: _Ctx) -> Outcome:
    n = len(ctx.token.encode())
    if n > MAX_TOKEN_BYTES:
        return Status.FAIL, f"{n} bytes exceeds {MAX_TOKEN_BYTES}"
    return Status.PASS, f"{n} bytes"


async def _decode(ctx: _Ctx) -> Outcome:
    parts = ctx.token.split(".")
    if len(parts) != 3:
        return Status.FAIL, "malformed token"
    try:
        header, payload = _b64json(parts[0]), _b64json(parts[1])
    except (ValueError, binascii.Error):
        return Status.FAIL, "malformed token"
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return Status.FAIL, "header or payload is not a JSON object"
    ctx.jose, ctx.claims = header, payload
    return Status.PASS, "decoded"


async def _alg(ctx: _Ctx) -> Outcome:
    if ctx.jose.get("alg") == "ES256":
        return Status.PASS, "ES256"
    return Status.FAIL, "alg is not ES256"


async def _kid(ctx: _Ctx) -> Outcome:
    kid = ctx.jose.get("kid")
    if isinstance(kid, str) and kid:
        return Status.PASS, "kid present"
    return Status.FAIL, "kid missing or not a non-empty string"


async def _iss(ctx: _Ctx) -> Outcome:
    if ctx.claims.get("iss") == ctx.settings.expected_issuer:
        return Status.PASS, "matches expected issuer"
    return Status.FAIL, "does not match expected issuer"


async def _aud(ctx: _Ctx) -> Outcome:
    aud = ctx.claims.get("aud")
    network = ctx.settings.twingate_network
    if aud == network or (isinstance(aud, list) and network in aud):
        return Status.PASS, "contains network name"
    return Status.FAIL, "does not contain network name"


_KEY_DETAIL: Final[dict[KeySource, str]] = {
    KeySource.CACHE: "found in cache",
    KeySource.FETCHED: "found after fetch",
    KeySource.REFETCHED: "found after unknown-kid refetch",
    KeySource.NOT_FOUND: "kid not in JWKS",
    KeySource.COOLDOWN: "kid not in JWKS; refetch suppressed by 60 s cooldown",
}


async def _key(ctx: _Ctx) -> Outcome:
    lookup = await ctx.jwks.get_key(ctx.jose["kid"])
    ctx.lookup = lookup
    if lookup.key is not None:
        return Status.PASS, _KEY_DETAIL[lookup.source]
    if lookup.source is KeySource.UNAVAILABLE:
        return Status.FAIL, f"JWKS unavailable: {lookup.error}"
    return Status.FAIL, _KEY_DETAIL[lookup.source]


async def _signature(ctx: _Ctx) -> Outcome:
    jwk = ctx.lookup.key if ctx.lookup else None
    if jwk is None:
        return Status.FAIL, "token rejected by verifier"
    try:
        jwt.decode(
            ctx.token,
            key=jwk.key,
            algorithms=["ES256"],
            options={
                "verify_signature": True,
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
                "verify_aud": False,
                "verify_iss": False,
                "verify_sub": False,
                "verify_jti": False,
                "require": [],
            },
        )
    except jwt.InvalidSignatureError:
        return Status.FAIL, "invalid signature"
    except jwt.PyJWTError:
        return Status.FAIL, "token rejected by verifier"
    return Status.PASS, "valid ES256 signature"


async def _exp(ctx: _Ctx) -> Outcome:
    exp = _num(ctx.claims.get("exp"))
    if exp is None:
        return Status.FAIL, "missing or not numeric"
    left = exp - ctx.now
    if left >= 0:
        s = int(left)
        return Status.PASS, f"expires in {s // 3600}h {s % 3600 // 60}m {s % 60}s"
    ago = int(-left)
    if -left <= LEEWAY_S:
        return Status.PASS, f"expired {ago}s ago, within {LEEWAY_S} s leeway"
    return Status.FAIL, f"expired {ago}s ago"


async def _iat(ctx: _Ctx) -> Outcome:
    iat = _num(ctx.claims.get("iat"))
    if iat is None:
        return Status.FAIL, "missing or not numeric"
    skew = ctx.now - iat
    if skew >= 0:
        return Status.PASS, f"skew {int(skew)}s"
    ahead = int(-skew)
    if -skew <= LEEWAY_S:
        return Status.WARN, f"issued {ahead}s in the future (gateway allows no leeway)"
    return Status.FAIL, f"issued {ahead}s in the future, beyond {LEEWAY_S} s leeway"


async def _typ(ctx: _Ctx) -> Outcome:
    if ctx.claims.get("typ") == "GAT":
        return Status.PASS, "GAT"
    return Status.FAIL, "typ is not GAT"


async def _ver(ctx: _Ctx) -> Outcome:
    if ctx.claims.get("ver") == "1":
        return Status.PASS, "1"
    return Status.FAIL, 'ver is not "1"'


async def _resource_type(ctx: _Ctx) -> Outcome:
    if _dict(ctx.claims.get("resource")).get("type") == "WEB_APP":
        return Status.PASS, "WEB_APP"
    return Status.FAIL, "resource.type is not WEB_APP"


async def _resource_id(ctx: _Ctx) -> Outcome:
    expected = ctx.settings.gat_expected_resource_id
    if expected is None:
        return (
            Status.SKIP,
            "not configured: a token for any sibling app in the tenant would pass",
        )
    if _dict(ctx.claims.get("resource")).get("id") == expected:
        return Status.PASS, "matches this app's resource id"
    return Status.FAIL, "does not match this app's resource id"


def _claim_groups(claims: dict[str, Any]) -> list[str] | None:
    groups = _dict(claims.get("user")).get("groups")
    if isinstance(groups, list) and all(isinstance(g, str) for g in groups):
        return groups
    return None


def parse_groups_header(headers: Headers, name: str) -> list[str] | None:
    """Parse the comma-joined groups header; None when the header is absent."""
    raw = headers.getlist(name)
    if not raw:
        return None
    return [g.strip() for g in ",".join(raw).split(",") if g.strip()]


async def _groups_match(ctx: _Ctx) -> Outcome:
    claim = _claim_groups(ctx.claims)
    header = parse_groups_header(ctx.headers, ctx.settings.groups_header)
    if claim is None:
        return Status.WARN, "user.groups missing or not a list of strings"
    if header is None:
        return Status.WARN, "groups header absent"
    equal = set(claim) == set(header)
    word = "equal" if equal else "differ"
    detail = f"claim {len(claim)}, header {len(header)}, {word}"
    return (Status.PASS if equal else Status.WARN), detail


async def _principal(ctx: _Ctx) -> Outcome:
    uid = _dict(ctx.claims.get("user")).get("id")
    if not isinstance(uid, str):
        ctx.principal = Principal.UNKNOWN
        return Status.PASS, "unknown (no user.id)"
    try:
        decoded = base64.b64decode(uid + "=" * (-len(uid) % 4)).decode("utf-8")
    except (ValueError, binascii.Error):
        decoded = ""
    if decoded.startswith("ServiceAccountKey:"):
        ctx.principal = Principal.SERVICE_ACCOUNT
        return Status.PASS, "service account"
    ctx.principal = Principal.HUMAN
    return Status.PASS, "human user"


CHECKS: Final[dict[CheckId, Callable[[_Ctx], Awaitable[Outcome]]]] = {
    C.PRESENT: _present,
    C.SIZE: _size,
    C.DECODE: _decode,
    C.ALG: _alg,
    C.KID: _kid,
    C.ISS: _iss,
    C.AUD: _aud,
    C.KEY: _key,
    C.SIGNATURE: _signature,
    C.EXP: _exp,
    C.IAT: _iat,
    C.TYP: _typ,
    C.VER: _ver,
    C.RESOURCE_TYPE: _resource_type,
    C.RESOURCE_ID: _resource_id,
    C.GROUPS_MATCH: _groups_match,
    C.PRINCIPAL: _principal,
}


async def run_pipeline(
    headers: Headers, settings: Settings, jwks: JwksCache, now: float
) -> PipelineResult:
    """Run all checks in table order and build the result. The token never leaves this module."""
    ctx = _Ctx(settings=settings, jwks=jwks, headers=headers, now=now)
    results: dict[CheckId, CheckResult] = {}
    for check_id in ORDER:
        blocker = next((d for d in DEPENDS[check_id] if results[d].status not in _OK), None)
        if blocker is not None:
            status, detail = Status.NOT_RUN, f"not run: depends on {blocker.value}"
        else:
            try:
                status, detail = await CHECKS[check_id](ctx)
            except Exception:
                log.warning("check_error", check=check_id.value)
                status, detail = Status.FAIL, "internal error while evaluating check"
        results[check_id] = CheckResult(
            id=check_id, label=LABELS[check_id], status=status, detail=detail
        )
    return _build_result(ctx, [results[i] for i in ORDER])


def _build_result(ctx: _Ctx, checks: list[CheckResult]) -> PipelineResult:
    by_id = {c.id: c for c in checks}
    decoded = by_id[C.DECODE].status is Status.PASS
    failed = next((c.id for c in checks if c.status is Status.FAIL), None)
    iat = _num(ctx.claims.get("iat")) if decoded else None
    jti = ctx.claims.get("jti") if decoded else None
    return PipelineResult(
        checks=checks,
        verdict=Verdict.VERIFIED if failed is None else Verdict.NOT_VERIFIED,
        first_failed=failed,
        jose_header=ctx.jose if decoded else None,
        claims=ctx.claims if decoded else None,
        signature_verified=by_id[C.SIGNATURE].status is Status.PASS,
        jti_hash=jti_hash(jti) if isinstance(jti, str) else None,
        exp=_num(ctx.claims.get("exp")) if decoded else None,
        iat_skew_s=ctx.now - iat if iat is not None else None,
        groups_claim=_claim_groups(ctx.claims) if decoded else None,
        principal=ctx.principal,
        resource_id_unset=ctx.settings.gat_expected_resource_id is None,
        checked_at=ctx.now,
    )
