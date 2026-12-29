"""Sanitization utilities for untrusted SMS content.

Mirrors telegram-mcp's defense-in-depth approach:
1. Structural boundary: MCP tools return structured JSON where SMS text and
   sender names sit inside string fields clearly marked as untrusted data.
2. Content sanitization: strips control characters and invisible/bidi Unicode
   characters while preserving normal text, emoji sequences, and joining scripts.
"""

from __future__ import annotations

import re
import unicodedata

_INVISIBLE_CHARS = re.compile(
    "["
    "\u200b"  # zero width space
    "\u200c"  # zero width non-joiner
    "\u200d"  # zero width joiner
    "\u200e"  # left-to-right mark
    "\u200f"  # right-to-left mark
    "\u2028"  # line separator
    "\u2029"  # paragraph separator
    "\u202a-\u202e"  # bidi embedding/override
    "\u2060"  # word joiner
    "\u2061-\u2064"  # invisible operators
    "\ufeff"  # BOM / zero width no-break space
    "\ufff9-\ufffb"  # interlinear annotations
    "]"
)

_EXCESSIVE_NEWLINES = re.compile(r"\n{3,}")
_ZWNJ_SCRIPT_RANGES = ((0x0600, 0x08FF), (0x0900, 0x0DFF), (0xFB50, 0xFDFF), (0xFE70, 0xFEFF))
_PHONE_LIKE_RE = re.compile(r"^[\d\s()+.-]+$")


def _in_zwnj_script(ch: str) -> bool:
    code = ord(ch)
    return any(low <= code <= high for low, high in _ZWNJ_SCRIPT_RANGES)


def _is_emoji_part(ch: str) -> bool:
    return (
        unicodedata.category(ch) == "So"
        or ch == "\ufe0f"
        or "\U0001f3fb" <= ch <= "\U0001f3ff"
    )


def _joiner_glues_text(text: str, index: int) -> bool:
    if index == 0 or index + 1 >= len(text):
        return False
    before, after = text[index - 1], text[index + 1]
    if text[index] == "\u200d" and _is_emoji_part(before) and _is_emoji_part(after):
        return True
    return (
        _in_zwnj_script(before)
        and _in_zwnj_script(after)
        and unicodedata.category(before)[0] in "LM"
        and unicodedata.category(after)[0] in "LM"
    )


def sanitize_text(text: str, *, max_length: int = 4096) -> str:
    """Strip control/invisible characters, normalize newlines, and truncate."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned: list[str] = []
    for i, ch in enumerate(normalized):
        if ch in ("\u200c", "\u200d") and _joiner_glues_text(normalized, i):
            cleaned.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf"):
            if ch in ("\n", "\t"):
                cleaned.append(ch)
        elif not _INVISIBLE_CHARS.match(ch):
            cleaned.append(ch)

    result = _EXCESSIVE_NEWLINES.sub("\n\n", "".join(cleaned)).strip()
    if len(result) > max_length:
        marker = "... [truncated]"
        result = result[: max(0, max_length - len(marker))].rstrip() + marker
    return result


def sanitize_sender(sender: str | None, *, max_length: int = 128) -> str | None:
    """Clean a sender label to a single-line string, or None when empty."""
    if sender is None:
        return None
    cleaned = sanitize_text(sender, max_length=max_length)
    cleaned = " ".join(cleaned.split())
    return cleaned or None


def normalize_sender(sender: str | None) -> str | None:
    """Normalize a sender for case-insensitive and phone-format-insensitive matching."""
    cleaned = sanitize_sender(sender)
    if cleaned is None:
        return None
    if _PHONE_LIKE_RE.fullmatch(cleaned):
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        if len(digits) >= 7:
            return f"+{digits}" if cleaned.startswith("+") else digits
    return cleaned.casefold()
