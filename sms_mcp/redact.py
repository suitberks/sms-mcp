"""Redaction of one-time verification codes, passwords, PINs, and auth secrets.

Designed for both English and Russian SMS messages so agents can read normal
notifications (deliveries, bank transactions, appointments) without ever
receiving authentication codes, passwords, or magic login tokens.
"""

from __future__ import annotations

import re

REDACTED_CODE = "[REDACTED_CODE]"
REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_AUTH_URL = "[REDACTED_AUTH_URL]"

# Provider-prefixed verification codes such as G-123456, WA-123456, FB-123456.
_PREFIXED_OTP_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:G|WA|FB|IG|VK|TG|OK|YA|YM|AP|MS|AZ|GH|GL|CF)-\d{4,8}\b"
)

# WebOTP standard footer: "@example.com #123456"
_WEBOTP_RE = re.compile(r"(@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s+#)(\d{4,8})\b")

# Explicit password / PIN / secret value assignment (EN & RU).
_EXPLICIT_SECRET_RE = re.compile(
    r"(?i)"
    r"(\b(?:temp(?:orary)?\s+)?(?:password|passcode|passwd|pin(?:\s*-?\s*code)?|"
    r"secret(?:\s+key)?|recovery\s+code|backup\s+code|auth(?:entication)?\s+token|"
    r"врем(?:енный)?\s+парол[ья]|парол[ья]|пин(?:\s*-?\s*код)?|секретн(?:ый|ое)\s+(?:код|слово)|"
    r"резервн(?:ый|ого)\s+код)\b"
    r"(?:\s+(?:is|for\s+\S+\s+is|для\s+\S+))?\s*[:=—–-]\s*)"
    r"([^\s,.;\"'<>()]{4,64})"
)

# Sensitive auth/verification URLs (magic sign-in, password reset, email/phone verify).
_AUTH_URL_RE = re.compile(
    r"https?://[^\s<>\"']+"
    r"(?:[?&](?:token|code|otp|key|auth|secret|sig|signature|magic|passcode)=[^\s&<>\"']+"
    r"|/(?:auth|login|signin|sign-in|verify|verification|confirm|reset-password|reset|magic)/[^\s<>\"']+)",
    re.IGNORECASE,
)

# Context keywords indicating a message carries an authentication / verification secret.
_AUTH_CONTEXT_RE = re.compile(
    r"(?i)"
    r"(?:"
    r"\b(?:otp|2fa|mfa|tfa|passcode|pin(?:\s*-?\s*code)?|one[\s-]?time|"
    r"verif(?:y|ication)|confirm(?:ation)?\s+code|security\s+code|auth(?:entication)?\s+code|"
    r"login\s+code|sign[\s-]?in\s+code|access\s+code|activation\s+code|"
    r"validation\s+code|recovery\s+code|sms[\s-]?code|"
    r"your\s+code|use\s+code|enter\s+code|code\s+is|code\s*:|"
    r"do\s+not\s+share|don't\s+share|never\s+share|keep\s+it\s+secret|"
    r"temporary\s+password|one[\s-]?time\s+password|apple\s+id\s+code|"
    r"google\s+verification|telegram\s+code|whatsapp\s+code)\b"
    r"|"
    r"(?:(?<![\w])(?:"
    r"код(?:а|ом)?\s+(?:подтвержден\w*|авторизац\w*|входа|доступа|безопасност\w*|активац\w*|восстановлен\w*|проверк\w*|из\s+смс|для\s+\w+)|"
    r"(?:одноразов\w*|проверочн\w*|секретн\w*|смс[\s-]?)\s*код\w*|"
    r"код\s*[:=—–-]|"
    r"ваш\s+код|введите\s+код|используйте\s+код|"
    r"никому\s+не\s+(?:сообщ\w*|переда\w*|говор\w*|называ\w*)|"
    r"не\s+(?:сообщ\w*|переда\w*|говор\w*)\s+(?:код|парол\w*|никому)|"
    r"парол\w*\s+(?:для\s+входа|подтвержден\w*|доступа|от\s+\w+)|"
    r"одноразов\w*\s+парол\w*|"
    r"подтвержден\w*\s+(?:входа|операц\w*|платеж\w*|перевод\w*|действ\w*|телефон\w*|номера|аккаунт\w*)|"
    r"подтверд\w*\s+(?:вход|операц\w*|платеж\w*|перевод\w*)|"
    r"авторизац\w*|пин[\s-]?код\w*|3d[\s-]?secure|3ds"
    r"))"
    r")"
)

# Standalone numeric / grouped OTP codes inside auth-context messages:
# 4-8 digits, or 3+3 / 4+4 split with a space or hyphen.
_AUTH_NUMERIC_CODE_RE = re.compile(
    r"(?<![\w+/.:*-])"
    r"(?:"
    r"\d{3}[\s-]\d{3}"
    r"|\d{4}[\s-]\d{4}"
    r"|\d{4,8}"
    r")"
    r"(?![\w/:*-])"
)

# Alphanumeric code explicitly introduced by "code:" / "код:" (must contain a digit).
_AUTH_ALNUM_AFTER_LABEL_RE = re.compile(
    r"(?i)(\b(?:code|otp|token|код)\b\s*(?:is\s+)?[:=—–-]\s*)([A-Z0-9-]{4,16})\b"
)

# Patterns that look numeric but are NOT OTP codes.
_DATE_OR_TIME_CONTEXT_RE = re.compile(
    r"^(?:\d{2}[./-]\d{2}[./-]\d{2,4}|\d{4}[./-]\d{2}[./-]\d{2}|\d{2}:\d{2}(?::\d{2})?)$"
)
_CURRENCY_AFTER_RE = re.compile(
    r"^\s*(?:RUB|RUR|USD|EUR|GBP|AED|KZT|BYN|UAH|TRY|USDT|BTC|ETH|"
    r"руб(?:\.|лей|ля)?|р\.|₽|\$|€|£|¥|₸|₴)\b",
    re.IGNORECASE,
)
_CURRENCY_BEFORE_RE = re.compile(
    r"(?:[$€£¥₽₸₴]|(?:RUB|USD|EUR|AED|сумма|amount|баланс|balance|остаток|итого|total)\s*[:=]?\s*)$",
    re.IGNORECASE,
)
_CARD_MASK_BEFORE_RE = re.compile(
    r"(?:карт[аеуы]\s*\*+|card\s*\*+|\*{2,4}|•{2,4}|x{2,4}|счет[ау]?\s*\*+)$",
    re.IGNORECASE,
)
_ORDER_BEFORE_RE = re.compile(
    r"(?:заказ\w*|order|договор\w*|ticket|номер\s+обращения)\s*[#№]?\s*$",
    re.IGNORECASE,
)
_YEAR_LIKE_RE = re.compile(r"^(?:19|20)\d{2}$")


def _looks_like_non_code(text: str, start: int, end: int, token: str) -> bool:
    before = text[max(0, start - 32) : start]
    after = text[end : min(len(text), end + 24)]

    # Skip decimal amounts such as 1500.00 or 12,50
    if after.startswith((".", ",")) and len(after) > 1 and after[1].isdigit():
        return True
    if before.endswith((".", ",")) and len(before) > 1 and before[-2].isdigit():
        return True

    # Skip dates/times attached to separators (e.g. 29.12.2026 or 14:30)
    if before.endswith((".", "/", ":", "-")) and len(before) > 1 and before[-2].isdigit():
        return True
    if after.startswith((".", "/", ":")) and len(after) > 1 and after[1].isdigit():
        return True

    # Skip currency amounts, masked card last-4 digits, and order numbers
    if _CURRENCY_AFTER_RE.match(after) or _CURRENCY_BEFORE_RE.search(before):
        return True
    if _CARD_MASK_BEFORE_RE.search(before):
        return True
    if _ORDER_BEFORE_RE.search(before):
        return True

    # Skip plain years when preceded by date/copyright/preposition words
    if _YEAR_LIKE_RE.fullmatch(token) and re.search(
        r"(?i)(?:©|year|год[ау]?|в|in|since|until|до)\s+$", before
    ):
        return True

    return False


def redact_auth_secrets(text: str) -> tuple[str, bool]:
    """Redact OTP codes, passwords, PINs, and auth links from SMS text.

    Returns ``(redacted_text, was_redacted)``.
    """
    if not text:
        return text, False

    redacted = False
    result = text

    def _replace_const(replacement: str):
        def _inner(_match: re.Match[str]) -> str:
            nonlocal redacted
            redacted = True
            return replacement

        return _inner

    def _replace_group2(replacement: str):
        def _inner(match: re.Match[str]) -> str:
            nonlocal redacted
            redacted = True
            return f"{match.group(1)}{replacement}"

        return _inner

    # 1. Always redact provider-prefixed OTP codes (G-123456, WA-123456, ...)
    result = _PREFIXED_OTP_RE.sub(_replace_const(REDACTED_CODE), result)

    # 2. Always redact WebOTP footer codes (@domain.com #123456)
    result = _WEBOTP_RE.sub(_replace_group2(REDACTED_CODE), result)

    # 3. Always redact explicit password/PIN/secret assignments
    result = _EXPLICIT_SECRET_RE.sub(_replace_group2(REDACTED_SECRET), result)

    # 4. Always redact magic login / verification / token URLs
    result = _AUTH_URL_RE.sub(_replace_const(REDACTED_AUTH_URL), result)

    # 5. In authentication-context messages, redact labeled codes and numeric OTPs.
    if _AUTH_CONTEXT_RE.search(result):

        def _replace_alnum(match: re.Match[str]) -> str:
            nonlocal redacted
            candidate = match.group(2)
            if any(ch.isdigit() for ch in candidate):
                redacted = True
                return f"{match.group(1)}{REDACTED_CODE}"
            return match.group(0)

        result = _AUTH_ALNUM_AFTER_LABEL_RE.sub(_replace_alnum, result)

        # Replace numeric OTP codes carefully, skipping amounts, card masks, and dates.
        pieces: list[str] = []
        last_idx = 0
        for match in _AUTH_NUMERIC_CODE_RE.finditer(result):
            start, end = match.span()
            token = match.group(0)
            if _DATE_OR_TIME_CONTEXT_RE.fullmatch(token) or _looks_like_non_code(
                result, start, end, token
            ):
                continue
            pieces.append(result[last_idx:start])
            pieces.append(REDACTED_CODE)
            last_idx = end
            redacted = True
        if last_idx:
            pieces.append(result[last_idx:])
            result = "".join(pieces)

    return result, redacted
