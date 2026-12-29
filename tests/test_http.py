"""End-to-end ASGI tests for auth isolation, webhook ingestion, logging hygiene, and MCP tools."""

import json
import logging
from pathlib import Path

import httpx
import pytest

from sms_mcp.config import Config
from sms_mcp.http_app import create_app

MCP_TOKEN = "mcp-token-0123456789abcdef0123456789"
WEBHOOK_TOKEN = "whk-token-fedcba9876543210fedcba9876"


def _make_config(tmp_path: Path) -> Config:
    return Config(
        mcp_token=MCP_TOKEN,
        webhook_token=WEBHOOK_TOKEN,
        db_path=str(tmp_path / "sms.db"),
        allowed_hosts=("testserver", "127.0.0.1:*", "localhost:*"),
        allowed_origins=("http://testserver", "http://127.0.0.1:*"),
    )


def _parse_mcp_response(resp: httpx.Response) -> dict:
    content_type = resp.headers.get("content-type", "")
    if "application/json" in content_type:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            data = line[len("data: ") :].strip()
            if data:
                return json.loads(data)
    raise AssertionError(f"Could not parse MCP response: {resp.status_code} {resp.text}")


async def _mcp_call(
    client: httpx.AsyncClient,
    method: str,
    params: dict | None = None,
    *,
    token: str = MCP_TOKEN,
    req_id: int = 1,
) -> httpx.Response:
    return await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}},
    )


def test_config_rejects_missing_short_or_identical_tokens() -> None:
    with pytest.raises(ValueError):
        Config.from_env({"SMS_MCP_HTTP_TOKEN": "short", "SMS_WEBHOOK_TOKEN": WEBHOOK_TOKEN})
    with pytest.raises(ValueError):
        Config.from_env({"SMS_MCP_HTTP_TOKEN": MCP_TOKEN, "SMS_WEBHOOK_TOKEN": MCP_TOKEN})


@pytest.mark.asyncio
async def test_webhook_auth_payload_compat_dedup_and_log_hygiene(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    app = create_app(_make_config(tmp_path))
    caplog.set_level(logging.INFO, logger="sms_mcp")

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Health check
            health = await client.get("/healthz")
            assert health.status_code == 200
            assert health.json() == {"status": "ok"}

            # Missing or wrong token, or MCP token on webhook -> 401
            assert (await client.post("/webhook", json={"content": "x", "text": "x"})).status_code == 401
            assert (
                await client.post(
                    "/webhook",
                    headers={"Authorization": f"Bearer {MCP_TOKEN}"},
                    json={"content": "x", "text": "x"},
                )
            ).status_code == 401

            # Invalid payloads -> 400 / 413
            assert (
                await client.post(
                    "/webhook",
                    headers={"Authorization": f"Bearer {WEBHOOK_TOKEN}"},
                    content=b"not-json",
                )
            ).status_code == 400
            assert (
                await client.post(
                    "/webhook",
                    headers={"Authorization": f"Bearer {WEBHOOK_TOKEN}"},
                    json={"content": "   ", "text": ""},
                )
            ).status_code == 400
            assert (
                await client.post(
                    "/webhook",
                    headers={"Authorization": f"Bearer {WEBHOOK_TOKEN}"},
                    json={"content": "A" * 70000, "text": "A" * 70000},
                )
            ).status_code == 413

            # Webhook payload with Idempotency-Key and optional sender
            secret_sms = "Your verification code is 918273. Do not share."
            r1 = await client.post(
                "/webhook",
                headers={
                    "Authorization": f"Bearer {WEBHOOK_TOKEN}",
                    "Idempotency-Key": "msg-001",
                },
                json={"content": secret_sms, "text": secret_sms, "sender": "AuthBank"},
            )
            assert r1.status_code == 201
            body1 = r1.json()
            assert body1["status"] == "stored"

            # Duplicate retry with same Idempotency-Key -> 200 duplicate, same id
            r2 = await client.post(
                "/webhook",
                headers={
                    "Authorization": f"Bearer {WEBHOOK_TOKEN}",
                    "Idempotency-Key": "msg-001",
                },
                json={"content": secret_sms, "text": secret_sms, "sender": "AuthBank"},
            )
            assert r2.status_code == 200
            assert r2.json()["status"] == "duplicate"
            assert r2.json()["id"] == body1["id"]

            # Apple Shortcuts payload (text + sender, no content, no Idempotency-Key)
            r3 = await client.post(
                "/webhook",
                headers={"X-Webhook-Token": WEBHOOK_TOKEN},
                json={
                    "text": "Courier arrives at 15:00",
                    "sender": "Delivery",
                },
            )
            assert r3.status_code == 201
            r3_dup = await client.post(
                "/webhook",
                headers={"X-Webhook-Token": WEBHOOK_TOKEN},
                json={
                    "text": "Courier arrives at 15:00",
                    "sender": "Delivery",
                },
            )
            assert r3_dup.status_code == 200
            assert r3_dup.json()["status"] == "duplicate"

    # Technical logs must never contain SMS text, senders, or auth secrets
    logs = caplog.text
    assert "918273" not in logs
    assert "AuthBank" not in logs
    assert "Courier arrives" not in logs
    assert WEBHOOK_TOKEN not in logs
    assert MCP_TOKEN not in logs


@pytest.mark.asyncio
async def test_mcp_auth_and_read_only_tools(tmp_path: Path) -> None:
    app = create_app(_make_config(tmp_path))

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Seed messages via webhook
            wh = {"Authorization": f"Bearer {WEBHOOK_TOKEN}"}
            await client.post(
                "/webhook",
                headers={**wh, "Idempotency-Key": "m1"},
                json={
                    "content": "Покупка 1200 RUB в Кофемании",
                    "text": "Покупка 1200 RUB в Кофемании",
                    "sender": "T-Bank",
                },
            )
            await client.post(
                "/webhook",
                headers={**wh, "Idempotency-Key": "m2"},
                json={
                    "content": "Ваш код подтверждения: 552198. Никому не сообщайте.",
                    "text": "Ваш код подтверждения: 552198. Никому не сообщайте.",
                    "sender": "T-Bank",
                },
            )
            await client.post(
                "/webhook",
                headers={**wh, "Idempotency-Key": "m3"},
                json={
                    "content": "Your parcel is ready for pickup",
                    "text": "Your parcel is ready for pickup",
                    "sender": "+7 (999) 555-12-34",
                },
            )

            # Webhook token MUST NOT authenticate /mcp
            bad = await _mcp_call(client, "tools/list", token=WEBHOOK_TOKEN)
            assert bad.status_code == 401

            # tools/list returns strictly read-only tools
            listed_resp = await _mcp_call(client, "tools/list")
            assert listed_resp.status_code == 200
            tools = _parse_mcp_response(listed_resp)["result"]["tools"]
            names = {t["name"] for t in tools}
            assert names == {
                "list_messages",
                "search_messages",
                "list_senders",
                "get_sender_history",
                "get_messages_after",
                "get_message",
            }
            for tool in tools:
                assert tool["annotations"]["readOnlyHint"] is True
                assert tool["annotations"]["destructiveHint"] is False

            # list_messages: newest first, OTP redacted, untrusted marker present
            res = await _mcp_call(client, "tools/call", {"name": "list_messages", "arguments": {"limit": 10}})
            data = json.loads(_parse_mcp_response(res)["result"]["content"][0]["text"])
            assert data["data_trust"] == "untrusted_sms_content"
            assert data["count"] == 3
            assert "552198" not in json.dumps(data)
            assert "[REDACTED_CODE]" in data["messages"][1]["text"]

            # search_messages: finds normal text, never leaks redacted OTP
            res_otp = await _mcp_call(client, "tools/call", {"name": "search_messages", "arguments": {"query": "552198"}})
            assert json.loads(_parse_mcp_response(res_otp)["result"]["content"][0]["text"])["count"] == 0

            res_coffee = await _mcp_call(client, "tools/call", {"name": "search_messages", "arguments": {"query": "Кофемании"}})
            coffee_data = json.loads(_parse_mcp_response(res_coffee)["result"]["content"][0]["text"])
            assert coffee_data["count"] == 1

            # list_senders
            res_senders = await _mcp_call(client, "tools/call", {"name": "list_senders", "arguments": {}})
            senders_data = json.loads(_parse_mcp_response(res_senders)["result"]["content"][0]["text"])
            assert senders_data["count"] == 2

            # get_sender_history (phone normalized)
            res_hist = await _mcp_call(
                client,
                "tools/call",
                {"name": "get_sender_history", "arguments": {"sender": "+79995551234"}},
            )
            hist_data = json.loads(_parse_mcp_response(res_hist)["result"]["content"][0]["text"])
            assert hist_data["count"] == 1
            assert "parcel" in hist_data["messages"][0]["text"]

            # get_messages_after (chronological cursor)
            res_after = await _mcp_call(
                client,
                "tools/call",
                {"name": "get_messages_after", "arguments": {"cursor_id": 1, "limit": 10}},
            )
            after_data = json.loads(_parse_mcp_response(res_after)["result"]["content"][0]["text"])
            assert [m["id"] for m in after_data["messages"]] == [2, 3]
            assert after_data["next_cursor_id"] == 3

            # get_message
            res_one = await _mcp_call(
                client,
                "tools/call",
                {"name": "get_message", "arguments": {"message_id": 1}},
            )
            one_data = json.loads(_parse_mcp_response(res_one)["result"]["content"][0]["text"])
            assert one_data["message"]["sender"] == "T-Bank"
