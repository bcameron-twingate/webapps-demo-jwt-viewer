"""structlog JSON logging to stdout, and the single per-request access line."""

import hashlib
import logging
import sys

import structlog


def configure_logging(level: str) -> None:
    """Route structlog and stdlib (uvicorn) logging through one JSON renderer on stdout."""
    shared: list[structlog.typing.Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    structlog.configure(
        processors=[*shared, structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
    )
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                structlog.processors.JSONRenderer(),
            ],
            foreign_pre_chain=shared,
        )
    )
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level.upper())
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def jti_hash(jti: str) -> str:
    """Non-reversible 16-hex-char identifier for a `jti`; the `jti` itself is never logged."""
    return hashlib.sha256(jti.encode()).hexdigest()[:16]


def log_request(
    *,
    user_id: str | None,
    path: str,
    method: str,
    verdict: str,
    first_failed_check: str | None,
    jti_hash: str | None,
) -> None:
    """Emit the access line: exactly these six fields, no query string, no token."""
    structlog.get_logger("access").info(
        "request",
        user_id=user_id,
        path=path,
        method=method,
        verdict=verdict,
        first_failed_check=first_failed_check,
        jti_hash=jti_hash,
    )
