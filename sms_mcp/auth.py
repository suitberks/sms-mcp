"""Constant-time bearer token verification for MCP and webhook endpoints."""

from __future__ import annotations

import hmac

from starlette.requests import Request


def verify_bearer_token(header_value: str | None, expected_token: str) -> bool:
    """Return True when ``Authorization: Bearer <token>`` matches ``expected_token``."""
    if not header_value:
        return False
    scheme, _, token = header_value.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return False
    return hmac.compare_digest(token.encode("utf-8"), expected_token.encode("utf-8"))


def verify_webhook_request(request: Request, expected_token: str) -> bool:
    """Validate webhook authentication via Authorization Bearer or X-Webhook-Token."""
    if verify_bearer_token(request.headers.get("authorization"), expected_token):
        return True
    header_token = request.headers.get("x-webhook-token")
    if header_token:
        return hmac.compare_digest(header_token.encode("utf-8"), expected_token.encode("utf-8"))
    return False
