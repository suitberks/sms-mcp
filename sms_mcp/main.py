"""Entrypoint for the sms-mcp HTTP server."""

from __future__ import annotations

import logging
import sys

import uvicorn

from sms_mcp.config import Config
from sms_mcp.http_app import create_app


def main() -> None:
    try:
        config = Config.from_env()
    except ValueError as exc:
        print(f"sms-mcp: {exc}", file=sys.stderr)
        raise SystemExit(1) from None

    logging.basicConfig(
        level=getattr(logging, config.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    app = create_app(config)

    # Disable uvicorn's default access log so URL paths/headers are never logged.
    uvicorn.run(
        app,
        host=config.host,
        port=config.port,
        log_level=config.log_level.lower(),
        access_log=False,
    )


if __name__ == "__main__":
    main()
