## sms-mcp

Read-only MCP server for incoming iPhone SMS/iMessage records forwarded via [Fwrd](https://www.fwrdsms.com/guides/webhook).
Designed to run behind [`mcp-gateway`](https://github.com/suitberks/mcp-gateway) on Dokploy with no public domain of its own.

---

### Endpoints

| Route | Auth | Purpose |
|---|---|---|
| `POST /webhook` | `Authorization: Bearer $SMS_WEBHOOK_TOKEN` (or `X-Webhook-Token`) | Receives Fwrd JSON POSTs (`content`, `text`, optional `sender`, optional `Idempotency-Key`) |
| `/mcp` | `Authorization: Bearer $SMS_MCP_HTTP_TOKEN` | Read-only MCP Streamable HTTP endpoint |
| `GET /healthz` | Internal only (not exposed by gateway) | SQLite liveness check |

`SMS_MCP_HTTP_TOKEN` and `SMS_WEBHOOK_TOKEN` must each be at least 32 printable ASCII characters and distinct.

### MCP tools (read-only)

| Tool | Purpose |
|---|---|
| `list_messages` | Recent messages (newest first) with period (`since`/`until`), `sender`, and cursor pagination |
| `search_messages` | Full-text (FTS5) + substring search with period, sender, and pagination |
| `list_senders` | Distinct senders ordered by most recent message with counts and timestamps |
| `get_sender_history` | Message history for a specific sender (case-insensitive and phone-format-normalized) |
| `get_messages_after` | Chronological feed strictly after `cursor_id` for periodic summaries |
| `get_message` | Fetch one message by numeric ID |

### Security

- Read-only MCP surface (`readOnlyHint=true`); webhook ingestion uses a separate token.
- One-time verification codes, passwords, PINs, and auth links are redacted before storage when `SMS_REDACT_SECRETS=true` (default), so neither reads nor FTS5 searches can expose them.
- Message text and sender labels are stripped of control/invisible Unicode characters and returned inside JSON marked as untrusted external data.
- Uvicorn access logging is disabled; message content, senders, and tokens are never written to logs.
- All data stays local in SQLite (`/app/data/sms.db`, WAL mode + versioned SQL migrations in `sms_mcp/migrations/`).

### Local development

```sh
uv venv && source .venv/bin/activate
uv pip install -e . --group dev
just test
```
