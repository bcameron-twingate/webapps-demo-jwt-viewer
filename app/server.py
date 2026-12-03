"""Entrypoint: `python -m app.server`. Plain HTTP; a reverse proxy terminates TLS."""

import uvicorn
from starlette.types import ASGIApp

from app.config import Settings, load_settings_or_exit
from app.log import configure_logging
from app.main import create_app


def build_uvicorn_config(
    settings: Settings, app: ASGIApp, *, port: int | None = None
) -> uvicorn.Config:
    """Plain-HTTP uvicorn config with every flag set explicitly."""
    return uvicorn.Config(
        app,
        host=settings.bind,
        port=settings.port if port is None else port,
        proxy_headers=False,
        server_header=False,
        access_log=False,
        log_config=None,
        ws="none",
        lifespan="on",
    )


def main() -> None:
    """Load settings (exit 2 on invalid config), configure logging, serve."""
    settings = load_settings_or_exit()
    configure_logging(settings.log_level)
    uvicorn.Server(build_uvicorn_config(settings, create_app(settings))).run()


if __name__ == "__main__":
    main()
