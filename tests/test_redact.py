"""Tests for OTP/secret redaction and Unicode sanitization."""

import pytest

from sms_mcp.redact import REDACTED_AUTH_URL, REDACTED_CODE, REDACTED_SECRET, redact_auth_secrets
from sms_mcp.sanitize import normalize_sender, sanitize_text


@pytest.mark.parametrize(
    ("raw", "secret_fragment"),
    [
        ("Your verification code is 482913. Do not share it.", "482913"),
        ("Apple ID code: 123-456. Don't share this code with anyone.", "123-456"),
        ("G-849201 is your Google verification code.", "849201"),
        ("WA-551029", "551029"),
        ("Use 741 852 to sign in.\n@example.com #741852", "741852"),
        ("Код подтверждения: 904215. Никому не сообщайте код.", "904215"),
        ("Одноразовый пароль для входа в Т-Банк: 3829", "3829"),
        ("Ваш код для входа 551920", "551920"),
        ("Пароль: Xk9!mQ2pL", "Xk9!mQ2pL"),
        ("Temporary password: Tr9#pL2vQ", "Tr9#pL2vQ"),
        ("PIN: 4920", "4920"),
        ("3DS код 839104 для подтверждения оплаты 1500 RUB", "839104"),
    ],
)
def test_redacts_auth_codes_and_passwords(raw: str, secret_fragment: str) -> None:
    cleaned, was_redacted = redact_auth_secrets(raw)
    assert was_redacted is True
    assert secret_fragment not in cleaned
    assert REDACTED_CODE in cleaned or REDACTED_SECRET in cleaned


def test_redacts_auth_magic_link() -> None:
    raw = "Click to confirm your login: https://app.example.com/auth/magic/eyJhbGciOiJIUzI1NiJ9"
    cleaned, was_redacted = redact_auth_secrets(raw)
    assert was_redacted is True
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert REDACTED_AUTH_URL in cleaned


def test_preserves_amount_and_card_while_redacting_3ds_code() -> None:
    raw = "Код подтверждения 618294 для оплаты 2450 RUB по карте *4821. Никому не сообщайте."
    cleaned, was_redacted = redact_auth_secrets(raw)
    assert was_redacted is True
    assert "618294" not in cleaned
    assert REDACTED_CODE in cleaned
    assert "2450 RUB" in cleaned
    assert "*4821" in cleaned


@pytest.mark.parametrize(
    "raw",
    [
        "Покупка 1500 RUB, карта *4821, Ozon. Баланс 42300.50 RUB.",
        "Ваш заказ №849201 доставлен в пункт выдачи до 29.12.2026 20:00.",
        "Order #551920 shipped. Estimated delivery: 2026-12-30.",
        "Привет! Встретимся в 18:30 у метро?",
        "Your Uber receipt: $24.80 on 2026-12-29.",
    ],
)
def test_does_not_false_positive_on_normal_messages(raw: str) -> None:
    cleaned, was_redacted = redact_auth_secrets(raw)
    assert was_redacted is False
    assert cleaned == raw


def test_sanitize_strips_invisible_and_control_chars_preserves_emoji() -> None:
    raw = "Hello\u200b\u202e\x00World\n\n\n\n👨‍👩‍👧‍👦"
    cleaned = sanitize_text(raw)
    assert "\u200b" not in cleaned
    assert "\u202e" not in cleaned
    assert "\x00" not in cleaned
    assert "\n\n\n" not in cleaned
    assert "HelloWorld" in cleaned
    assert "👨‍👩‍👧‍👦" in cleaned


def test_normalize_sender_handles_phones_and_names() -> None:
    assert normalize_sender("+7 (999) 123-45-67") == "+79991234567"
    assert normalize_sender("+79991234567") == "+79991234567"
    assert normalize_sender("T-Bank") == "t-bank"
    assert normalize_sender("  ") is None
