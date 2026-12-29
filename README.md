## sms-mcp

Read-only MCP server for incoming iPhone SMS and iMessage records posted via Apple Shortcuts webhook.
Deployed on Dokploy without a public domain; reachable only through `mcp-gateway`.

---

### Endpoints

| Route | Auth | What it does |
|---|---|---|
| `POST /webhook` | `Authorization: Bearer $SMS_WEBHOOK_TOKEN` or `X-Webhook-Token` | Accepts JSON (`text` or `content`, optional `sender`, optional `Idempotency-Key`) and stores it in SQLite |
| `/mcp` | `Authorization: Bearer $SMS_MCP_HTTP_TOKEN` | Read-only MCP Streamable HTTP endpoint |
| `GET /healthz` | Internal only | Checks SQLite connectivity; not exposed by the gateway |

Both tokens must be at least 32 printable ASCII characters and distinct; the server refuses to start otherwise.
Access logs are disabled, and message content, senders and tokens are never written to logs.

### Tools

| Tool | What it returns |
|---|---|
| `list_messages` | Recent messages (newest first) with `since`/`until`, `sender`, and `before_id`/`after_id` pagination |
| `search_messages` | Full-text (FTS5) and substring search with optional period, sender, and pagination |
| `list_senders` | Distinct senders ordered by latest message with counts and timestamps |
| `get_sender_history` | Message history for one sender (case-insensitive and phone-normalized) |
| `get_messages_after` | Chronological feed strictly after `cursor_id` for periodic summaries |
| `get_message` | Single message by ID |

All tools are read-only and return JSON tagged as untrusted external data with control and invisible Unicode characters stripped.
When `SMS_REDACT_SECRETS=true` (default), one-time codes, passwords, PINs and auth links are redacted before storage and indexing.

### Storage

Messages live in SQLite at `SMS_DB_PATH` (`/app/data/sms.db`, Dokploy volume `sms-mcp-data`) with WAL mode and FTS5.
Versioned SQL migrations in `sms_mcp/migrations/` run automatically on startup.

### Commands

```
just test       # run unit and end-to-end HTTP/MCP tests
just build      # build the production Docker image
```
