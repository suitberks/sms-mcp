"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

_LOCAL_ALLOWED_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*")
_LOCAL_ALLOWED_ORIGINS = ("http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*")
_MIN_TOKEN_LEN = 32


def _validate_secret(name: str, value: str) -> str:
    if len(value) < _MIN_TOKEN_LEN or any(not 33 <= ord(c) <= 126 for c in value):
        raise ValueError(
            f"{name} must contain at least {_MIN_TOKEN_LEN} printable ASCII characters"
        )
    return value


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    lowered = raw.strip().lower()
    if lowered in ("1", "true", "yes", "on"):
        return True
    if lowered in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean value: {raw!r}")


def _parse_int(name: str, raw: str | None, default: int, *, minimum: int = 0) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def _parse_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Config:
    mcp_token: str
    webhook_token: str
    db_path: str = "/app/data/sms.db"
    host: str = "0.0.0.0"
    port: int = 8765
    allowed_hosts: tuple[str, ...] = _LOCAL_ALLOWED_HOSTS
    allowed_origins: tuple[str, ...] = _LOCAL_ALLOWED_ORIGINS
    redact_secrets: bool = True
    dedup_window_seconds: int = 120
    max_webhook_body_bytes: int = 65536
    max_message_chars: int = 4096
    max_page_limit: int = 100
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Config:
        source = os.environ if env is None else env
        mcp_token = _validate_secret("SMS_MCP_HTTP_TOKEN", source.get("SMS_MCP_HTTP_TOKEN", ""))
        webhook_token = _validate_secret("SMS_WEBHOOK_TOKEN", source.get("SMS_WEBHOOK_TOKEN", ""))
        if mcp_token == webhook_token:
            raise ValueError("SMS_WEBHOOK_TOKEN must differ from SMS_MCP_HTTP_TOKEN")

        allowed_hosts = _parse_csv(source.get("MCP_ALLOWED_HOSTS"))
        allowed_origins = _parse_csv(source.get("MCP_ALLOWED_ORIGINS"))
        if not allowed_hosts:
            allowed_hosts = _LOCAL_ALLOWED_HOSTS
            if not allowed_origins:
                allowed_origins = _LOCAL_ALLOWED_ORIGINS

        return cls(
            mcp_token=mcp_token,
            webhook_token=webhook_token,
            db_path=source.get("SMS_DB_PATH", "/app/data/sms.db").strip() or "/app/data/sms.db",
            host=source.get("MCP_HOST", "0.0.0.0").strip() or "0.0.0.0",
            port=_parse_int("MCP_PORT", source.get("MCP_PORT"), 8765, minimum=1),
            allowed_hosts=allowed_hosts,
            allowed_origins=allowed_origins,
            redact_secrets=_parse_bool(source.get("SMS_REDACT_SECRETS"), True),
            dedup_window_seconds=_parse_int(
                "SMS_DEDUP_WINDOW_SECONDS", source.get("SMS_DEDUP_WINDOW_SECONDS"), 120, minimum=0
            ),
            max_webhook_body_bytes=_parse_int(
                "SMS_MAX_WEBHOOK_BODY_BYTES",
                source.get("SMS_MAX_WEBHOOK_BODY_BYTES"),
                65536,
                minimum=256,
            ),
            max_message_chars=_parse_int(
                "SMS_MAX_MESSAGE_CHARS", source.get("SMS_MAX_MESSAGE_CHARS"), 4096, minimum=64
            ),
            max_page_limit=_parse_int(
                "SMS_MAX_PAGE_LIMIT", source.get("SMS_MAX_PAGE_LIMIT"), 100, minimum=1
            ),
            log_level=(source.get("SMS_LOG_LEVEL", "INFO").strip() or "INFO").upper(),
        )
