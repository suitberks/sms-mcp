"""ASGI application combining authenticated /mcp, /webhook, and /healthz routes."""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import AsyncIterator

import anyio
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.types import ASGIApp, Receive, Scope, Send

from sms_mcp.auth import verify_bearer_token, verify_webhook_request
from sms_mcp.config import Config
from sms_mcp.store import MessageStore
from sms_mcp.tools import create_mcp_server

logger = logging.getLogger("sms_mcp")


class _MCPBearerAuthMiddleware:
    """Enforces static Bearer token auth on the mounted FastMCP endpoint."""

    def __init__(self, app: ASGIApp, expected_token: str) -> None:
        self.app = app
        self.expected_token = expected_token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if scope.get("method") == "OPTIONS":
            await self.app(scope, receive, send)
            return

        auth_header: str | None = None
        for key, value in scope.get("headers", ()):
            if key.lower() == b"authorization":
                auth_header = value.decode("latin-1")
                break

        if not verify_bearer_token(auth_header, self.expected_token):
            response = JSONResponse(
                {"error": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise _PayloadTooLargeError
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise _PayloadTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


class _PayloadTooLargeError(Exception):
    pass


def create_app(config: Config, store: MessageStore | None = None) -> Starlette:
    """Build the Starlette ASGI app with /webhook, /healthz, and /mcp."""
    owns_store = store is None
    active_store = store or MessageStore(
        config.db_path,
        redact_secrets=config.redact_secrets,
        dedup_window_seconds=config.dedup_window_seconds,
        max_message_chars=config.max_message_chars,
    )
    mcp = create_mcp_server(active_store, config)
    mcp_starlette = mcp.streamable_http_app()
    protected_mcp = _MCPBearerAuthMiddleware(mcp_starlette, config.mcp_token)

    async def webhook_endpoint(request: Request) -> Response:
        if not verify_webhook_request(request, config.webhook_token):
            logger.warning("webhook rejected: unauthorized")
            return JSONResponse({"error": "Unauthorized"}, status_code=401)

        try:
            raw_body = await _read_bounded_body(request, config.max_webhook_body_bytes)
        except _PayloadTooLargeError:
            logger.warning("webhook rejected: payload too large")
            return JSONResponse({"error": "Payload too large"}, status_code=413)

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            logger.warning("webhook rejected: invalid json")
            return JSONResponse({"error": "Invalid JSON payload"}, status_code=400)

        if not isinstance(payload, dict):
            logger.warning("webhook rejected: payload is not a JSON object")
            return JSONResponse({"error": "Payload must be a JSON object"}, status_code=400)

        content = payload.get("content")
        text = payload.get("text")
        if content is not None and not isinstance(content, str):
            return JSONResponse({"error": "'content' must be a string"}, status_code=400)
        if text is not None and not isinstance(text, str):
            return JSONResponse({"error": "'text' must be a string"}, status_code=400)

        raw_text = content if (content and content.strip()) else text
        if not raw_text or not raw_text.strip():
            logger.warning("webhook rejected: missing message text")
            return JSONResponse(
                {"error": "Payload must include non-empty 'content' or 'text'"},
                status_code=400,
            )

        raw_sender = payload.get("sender")
        if raw_sender is not None and not isinstance(raw_sender, str):
            return JSONResponse({"error": "'sender' must be a string or null"}, status_code=400)

        idempotency_key = request.headers.get("idempotency-key")
        try:
            result = await anyio.to_thread.run_sync(
                lambda: active_store.ingest(
                    raw_text=raw_text,
                    raw_sender=raw_sender,
                    idempotency_key=idempotency_key,
                    source="webhook",
                )
            )
        except ValueError:
            logger.warning("webhook rejected: empty text after sanitization")
            return JSONResponse({"error": "Message text is empty"}, status_code=400)

        status_code = 200 if result.duplicate else 201
        status_label = "duplicate" if result.duplicate else "stored"
        logger.info(
            "webhook %s id=%d redacted=%s",
            status_label,
            result.id,
            result.redacted,
        )
        return JSONResponse(
            {
                "status": status_label,
                "id": result.id,
                "received_at": result.received_at,
            },
            status_code=status_code,
        )

    async def healthz_endpoint(_request: Request) -> Response:
        ok = await anyio.to_thread.run_sync(active_store.ping)
        if not ok:
            return JSONResponse({"status": "error"}, status_code=503)
        return JSONResponse({"status": "ok"}, status_code=200)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with mcp.session_manager.run():
            try:
                yield
            finally:
                if owns_store:
                    active_store.close()

    app = Starlette(
        routes=[
            Route("/webhook", webhook_endpoint, methods=["POST"]),
            Route("/healthz", healthz_endpoint, methods=["GET"]),
            Mount("/", app=protected_mcp),
        ],
        lifespan=lifespan,
    )
    app.state.store = active_store
    app.state.config = config
    return app
