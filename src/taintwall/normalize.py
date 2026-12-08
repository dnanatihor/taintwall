"""Fold text for comparison and produce decoded variants of a string."""

import base64
import binascii
import codecs
import html
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass
from decimal import Decimal

MAX_VARIANTS = 200

_LEET_AFTER = str.maketrans("01345789", "oieastbg")
_NUMBER_WORDS = {
    "zero": 0,
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
    "twenty": 20,
    "thirty": 30,
    "forty": 40,
    "fifty": 50,
    "sixty": 60,
    "seventy": 70,
    "eighty": 80,
    "ninety": 90,
}
_SCALES = {
    "thousand": 10**3,
    "lakh": 10**5,
    "lakhs": 10**5,
    "lac": 10**5,
    "million": 10**6,
    "crore": 10**7,
    "crores": 10**7,
    "billion": 10**9,
}
_WORD_ALT = "|".join(
    sorted([*_NUMBER_WORDS, *_SCALES, "hundred"], key=len, reverse=True)
)
_NUMWORD_RUN = re.compile(
    rf"\b(?:{_WORD_ALT})(?:(?:[\s-]+and[\s-]+|[\s-]+)(?:{_WORD_ALT}))*\b",
    re.IGNORECASE,
)
_SCALED = re.compile(
    r"(\d+(?:\.\d+)?)\s*(k|thousand|l|lakh|lakhs|lac|cr|crore|crores|m|million)\b",
    re.IGNORECASE,
)
_SCALE_VALUE = {
    "k": 1000,
    "thousand": 1000,
    "l": 100_000,
    "lakh": 100_000,
    "lakhs": 100_000,
    "lac": 100_000,
    "cr": 10_000_000,
    "crore": 10_000_000,
    "crores": 10_000_000,
    "m": 1_000_000,
    "million": 1_000_000,
}
_HTML_ENTITY = re.compile(r"&#?\w+;")
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{8,}={0,2}(?![A-Za-z0-9+/_=])")
_HEX_PLAIN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){4,}(?![0-9A-Fa-f])")
_HEX_ESCAPED = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){4,}", re.IGNORECASE)
_HEX_COLON = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){3,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])"
)
_HEX_SPACE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2} ){3,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
_WS_TOKEN = re.compile(r"\S+")


@dataclass(frozen=True)
class Folded:
    s: str
    idx: tuple[int, ...]


@dataclass(frozen=True)
class Variant:
    path: str
    text: str
    span: tuple[int, int] | None


def fold(text: str) -> Folded:
    """Canonical comparison form plus a map back to raw indexes."""
    chars: list[str] = []
    indexes: list[int] = []
    for raw_index, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue
        for normalized in unicodedata.normalize("NFKC", char):
            mapped = normalized
            try:
                mapped = str(unicodedata.decimal(normalized))
            except ValueError:
                mapped = normalized
            for folded in mapped.casefold():
                if folded.isalnum():
                    chars.append(folded)
                    indexes.append(raw_index)
    return Folded("".join(chars), tuple(indexes))


def fold_leet(text: str) -> Folded:
    """fold() plus leetspeak folding. Indexes still point at the original text."""
    mapped = "".join("a" if char == "@" else "s" if char == "$" else char for char in text)
    folded = fold(mapped)
    return Folded(folded.s.translate(_LEET_AFTER), folded.idx)


def variants(text: str, depth: int = 2) -> list[Variant]:
    """Decoded variants, deduped by text and capped at 200."""
    found: list[Variant] = []
    seen: set[str] = set()
    queue: list[tuple[str, str, tuple[int, int] | None, int]] = []

    def add(path: str, value: str, span: tuple[int, int] | None, used: int) -> None:
        if len(found) >= MAX_VARIANTS or value in seen:
            return
        seen.add(value)
        found.append(Variant(path, value, span))
        queue.append((path, value, span, used))

    add("raw", text, None, 0)
    cursor = 0
    while cursor < len(queue) and len(found) < MAX_VARIANTS:
        path, current, span, used = queue[cursor]
        cursor += 1
        if used >= depth:
            continue
        for name, pieces in _decoders(current):
            if len(found) >= MAX_VARIANTS:
                break
            for piece, piece_span in pieces:
                child_span = _child_span(path, span, piece_span)
                child_path = name if path == "raw" else f"{path}>{name}"
                add(child_path, piece, child_span, used + 1)
    return found


def _child_span(
    parent_path: str,
    parent_span: tuple[int, int] | None,
    piece_span: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if parent_path == "raw":
        return piece_span
    if parent_span is None:
        return None
    return parent_span


def _decoders(text: str) -> list[tuple[str, list[tuple[str, tuple[int, int] | None]]]]:
    return [
        ("url", _decode_url(text)),
        ("html", _decode_html(text)),
        ("base64", _decode_base64(text)),
        ("hex", _decode_hex(text)),
        ("reverse", _decode_reverse(text)),
        ("rot13", _decode_rot13(text)),
        ("numwords", _decode_numwords(text)),
        ("scaled", _decode_scaled(text)),
    ]


def _decode_url(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    if "%" not in text:
        return []
    pieces = []
    seen: set[tuple[int, int]] = set()
    for match in re.finditer(r"%[0-9A-Fa-f]{2}", text):
        start = match.start()
        while start > 0 and not text[start - 1].isspace():
            start -= 1
        end = match.end()
        while end < len(text) and not text[end].isspace():
            end += 1
        if (start, end) in seen:
            continue
        seen.add((start, end))
        token = text[start:end]
        decoded = urllib.parse.unquote_plus(token)
        if decoded and decoded != token:
            pieces.append((decoded, (start, end)))
    return pieces


def _decode_html(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    if _HTML_ENTITY.search(text) is None:
        return []
    decoded = html.unescape(text)
    if not decoded or decoded == text:
        return []
    return [(decoded, None)]


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for char in text if char.isprintable() or char in "\n\r\t")
    return good / len(text)


def _decode_base64_token(token: str) -> str | None:
    candidates = [token]
    translated = token.replace("-", "+").replace("_", "/")
    if translated != token:
        candidates.append(translated)
    for candidate in candidates:
        stripped = candidate.rstrip("=")
        if not stripped or len(stripped) % 4 == 1:
            continue
        padded = stripped + ("=" * ((-len(stripped)) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and _printable_ratio(decoded) >= 0.9:
            return decoded
    return None


def _decode_base64(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    pieces = []
    for match in _B64_TOKEN.finditer(text):
        decoded = _decode_base64_token(match.group(0))
        if decoded and decoded != match.group(0):
            pieces.append((decoded, match.span()))
    return pieces


def _hex_text(pairs: str) -> str | None:
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", pairs)
    if len(cleaned) < 8 or len(cleaned) % 2:
        return None
    try:
        decoded = bytes.fromhex(cleaned).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if decoded and _printable_ratio(decoded) >= 0.9:
        return decoded
    return None


def _decode_hex(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    pieces = []
    patterns = (_HEX_ESCAPED, _HEX_COLON, _HEX_SPACE, _HEX_PLAIN)
    seen_spans: set[tuple[int, int]] = set()
    for pattern in patterns:
        for match in pattern.finditer(text):
            if match.span() in seen_spans:
                continue
            decoded = _hex_text(match.group(0))
            if decoded and decoded != match.group(0):
                seen_spans.add(match.span())
                pieces.append((decoded, match.span()))
    return pieces


def _decode_reverse(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    pieces = []
    for match in _WS_TOKEN.finditer(text):
        token = match.group(0)
        if len(token) >= 2:
            pieces.append((token[::-1], match.span()))
    reversed_text = text[::-1]
    if reversed_text != text:
        pieces.append((reversed_text, None))
    return pieces


def _decode_rot13(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    decoded = codecs.decode(text, "rot_13")
    if not decoded or decoded == text:
        return []
    return [(decoded, None)]


def _parse_number_words(phrase: str) -> int | None:
    current = 0
    total = 0
    for token in re.findall(r"[A-Za-z]+", phrase.casefold()):
        if token == "and":
            continue
        if token == "hundred":
            current *= 100
        elif token in _SCALES:
            total += current * _SCALES[token]
            current = 0
        elif token in _NUMBER_WORDS:
            current += _NUMBER_WORDS[token]
        else:
            return None
    return total + current


def _decode_numwords(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    pieces = []
    for match in _NUMWORD_RUN.finditer(text):
        value = _parse_number_words(match.group(0))
        if value is None:
            continue
        pieces.append((str(value), match.span()))
    return pieces


def _decode_scaled(text: str) -> list[tuple[str, tuple[int, int] | None]]:
    pieces = []
    for match in _SCALED.finditer(text):
        try:
            number = Decimal(match.group(1))
        except (ArithmeticError, ValueError):
            continue
        scale = Decimal(_SCALE_VALUE[match.group(2).casefold()])
        result = number * scale
        if result == result.to_integral_value():
            pieces.append((str(int(result)), match.span()))
    return pieces
