"""Tests for SQLite persistence, migrations, deduplication, and queries."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from sms_mcp.store import MessageStore


def test_migrations_are_idempotent_and_data_persists(tmp_path: Path) -> None:
    db = str(tmp_path / "sms.db")
    store = MessageStore(db)
    res = store.ingest(raw_text="Package arrived", raw_sender="CDEK", idempotency_key="k1")
    assert res.duplicate is False
    assert store.migrate() == []
    store.close()

    reopened = MessageStore(db)
    assert reopened.migrate() == []
    msg = reopened.get_message(res.id)
    assert msg is not None
    assert msg.sender == "CDEK"
    assert msg.text == "Package arrived"
    reopened.close()


def test_idempotency_key_and_fallback_dedup(tmp_path: Path) -> None:
    store = MessageStore(str(tmp_path / "sms.db"), dedup_window_seconds=120)
    t0 = datetime(2026, 12, 29, 10, 0, 0, tzinfo=timezone.utc)

    first = store.ingest(
        raw_text="Delivery today",
        raw_sender="Ozon",
        idempotency_key="fwrd-1",
        received_at=t0,
    )
    dup_key = store.ingest(
        raw_text="Delivery today",
        raw_sender="Ozon",
        idempotency_key="fwrd-1",
        received_at=t0 + timedelta(hours=1),
    )
    assert dup_key.duplicate is True
    assert dup_key.id == first.id

    # Without Idempotency-Key, identical message within dedup window is dropped
    a = store.ingest(raw_text="Hello there", raw_sender="+7 999 111-22-33", received_at=t0)
    b = store.ingest(
        raw_text="Hello there",
        raw_sender="+79991112233",
        received_at=t0 + timedelta(seconds=30),
    )
    assert b.duplicate is True
    assert b.id == a.id

    # After window expires, same text is stored as a new message
    c = store.ingest(
        raw_text="Hello there",
        raw_sender="+79991112233",
        received_at=t0 + timedelta(seconds=300),
    )
    assert c.duplicate is False
    assert c.id != a.id

    # Two distinct OTP codes within window must NOT collide even after redaction
    otp1 = store.ingest(
        raw_text="Your verification code is 111222",
        raw_sender="Bank",
        received_at=t0,
    )
    otp2 = store.ingest(
        raw_text="Your verification code is 333444",
        raw_sender="Bank",
        received_at=t0 + timedelta(seconds=5),
    )
    assert otp1.duplicate is False
    assert otp2.duplicate is False
    assert otp1.id != otp2.id
    store.close()


def test_redacted_otp_cannot_be_discovered_via_search(tmp_path: Path) -> None:
    store = MessageStore(str(tmp_path / "sms.db"), redact_secrets=True)
    res = store.ingest(
        raw_text="Ваш код подтверждения: 774921. Никому не сообщайте.",
        raw_sender="T-Bank",
    )
    assert res.redacted is True

    by_secret, _ = store.search_messages(query="774921")
    assert by_secret == []

    by_context, _ = store.search_messages(query="подтверждения")
    assert len(by_context) == 1
    assert "774921" not in by_context[0].text
    store.close()


def test_queries_pagination_senders_and_cursor(tmp_path: Path) -> None:
    store = MessageStore(str(tmp_path / "sms.db"))
    base = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)

    m1 = store.ingest(
        raw_text="Покупка 500 RUB в Пятерочке",
        raw_sender="T-Bank",
        idempotency_key="1",
        received_at=base,
    )
    m2 = store.ingest(
        raw_text="Заказ #42 в пути",
        raw_sender="+7 (999) 123-45-67",
        idempotency_key="2",
        received_at=base + timedelta(hours=1),
    )
    m3 = store.ingest(
        raw_text="Пополнение 10000 RUB",
        raw_sender="t-bank",
        idempotency_key="3",
        received_at=base + timedelta(days=1),
    )
    m4 = store.ingest(
        raw_text="Anonymous alert",
        raw_sender=None,
        idempotency_key="4",
        received_at=base + timedelta(days=1, hours=2),
    )

    # Newest-first pagination
    page1, has_more = store.list_messages(limit=2)
    assert [m.id for m in page1] == [m4.id, m3.id]
    assert has_more is True

    page2, has_more2 = store.list_messages(limit=2, before_id=page1[-1].id)
    assert [m.id for m in page2] == [m2.id, m1.id]
    assert has_more2 is False

    # Period filtering (date-only inclusive)
    day2, _ = store.list_messages(since="2026-12-29", until="2026-12-29")
    assert [m.id for m in day2] == [m4.id, m3.id]

    # Sender normalization
    phone_msgs, _ = store.list_messages(sender="+79991234567")
    assert [m.id for m in phone_msgs] == [m2.id]

    bank_msgs, _ = store.list_messages(sender="T-BANK")
    assert [m.id for m in bank_msgs] == [m3.id, m1.id]

    # Senders list ordered by most recent
    senders, _ = store.list_senders()
    assert len(senders) == 3
    assert senders[0].sender is None
    assert senders[1].message_count == 2
    assert senders[2].sender == "+7 (999) 123-45-67"

    # Chronological cursor polling
    batch1, more1 = store.get_messages_after(cursor_id=0, limit=2)
    assert [m.id for m in batch1] == [m1.id, m2.id]
    assert more1 is True

    batch2, more2 = store.get_messages_after(cursor_id=batch1[-1].id, limit=5)
    assert [m.id for m in batch2] == [m3.id, m4.id]
    assert more2 is False

    # Special-character search must not crash FTS5
    found, _ = store.search_messages(query="#42")
    assert [m.id for m in found] == [m2.id]

    store.close()
