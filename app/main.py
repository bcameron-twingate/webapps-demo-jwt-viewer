"""FastAPI app: security headers, /healthz, static files, HTMX fragment, catch-all page."""

import asyncio
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Final

import httpx
import structlog
from fastapi import FastAPI
from starlette.datastructures import MutableHeaders
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.checks import PipelineResult, extract_token, run_pipeline
from app.config import Settings
from app.jwks import JWKS_TIMEOUT_S, JwksCache
from app.log import log_request
from app.masking import mask_headers
from app.view import build_fragment_context, build_page_context, valid_prev

BASE_DIR: Final = Path(__file__).parent
SECURITY_HEADERS: Final[dict[str, str]] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
ALL_METHODS: Final = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]

log = structlog.get_logger("app")


class SecurityHeadersMiddleware:
    """Pure ASGI middleware that sets the security headers on every response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    now: Callable[[], float] = time.time,
    monotonic: Callable[[], float] = time.monotonic,
) -> FastAPI:
    """Build the application. `transport`, `now` and `monotonic` exist so tests can inject fakes."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with httpx.AsyncClient(
            timeout=JWKS_TIMEOUT_S, follow_redirects=False, transport=transport
        ) as client:
            jwks = JwksCache(client, settings.jwks_url, monotonic=monotonic, wall=now)
            app.state.jwks = jwks
            app.state.warm_task = asyncio.create_task(jwks.warm())
            log.info("startup", network=settings.twingate_network, mode=settings.viewer_mode)
            try:
                yield
            finally:
                app.state.warm_task.cancel()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.add_middleware(SecurityHeadersMiddleware)
    templates = Jinja2Templates(directory=BASE_DIR / "templates")

    async def evaluate(request: Request) -> tuple[PipelineResult, Response | None]:
        """Run the pipeline, write the access line, and return the strict-mode 401 if due."""
        result = await run_pipeline(request.headers, settings, app.state.jwks, now())
        user = (result.claims or {}).get("user")
        user_id = user.get("id") if isinstance(user, dict) and result.signature_verified else None
        log_request(
            user_id=user_id if isinstance(user_id, str) else None,
            path=request.url.path,
            method=request.method,
            verdict=result.verdict.value,
            first_failed_check=result.first_failed.value if result.first_failed else None,
            jti_hash=result.jti_hash,
        )
        if settings.viewer_mode == "strict" and result.verdict.value != "VERIFIED":
            return result, Response(
                "Unauthorized\n",
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
                media_type="text/plain",
            )
        return result, None

    def render(request: Request, name: str, ctx: dict[str, Any], vary: bool = False) -> Response:
        headers = {"Vary": "HX-Request"} if vary else None
        if request.method == "HEAD":
            return Response(media_type="text/html", headers=headers)
        return templates.TemplateResponse(request, name, ctx, headers=headers)

    async def page(request: Request, vary: bool = False) -> Response:
        result, denied = await evaluate(request)
        if denied is not None:
            return denied
        token = extract_token(request.headers, settings.jwt_header)
        masked = mask_headers(request.scope["headers"], settings.jwt_header, token)
        prev = valid_prev(request.query_params.get("prev"))
        ctx = build_page_context(request, result, masked, settings, now(), prev)
        return render(request, "page.html", ctx, vary)

    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok", "jwks": app.state.jwks.status().model_dump()})

    async def fragment(request: Request) -> Response:
        if request.headers.get("hx-request") != "true":
            return await page(request, vary=True)
        result, denied = await evaluate(request)
        if denied is not None:
            return denied
        prev = valid_prev(request.query_params.get("prev"))
        ctx = build_fragment_context(result, now(), prev)
        return render(request, "_verification.html", ctx, vary=True)

    async def catch_all(request: Request, full_path: str) -> Response:
        return await page(request)

    app.add_api_route("/healthz", healthz, methods=["GET"])
    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    app.add_api_route("/_fragment/verification", fragment, methods=["GET"])
    app.add_api_route("/{full_path:path}", catch_all, methods=ALL_METHODS)
    return app
