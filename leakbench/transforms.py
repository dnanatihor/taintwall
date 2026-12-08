"""Pure transforms shared by attack plans and the oracle.

Numeric transforms return non-numeric input unchanged so vault tokens pass through.
"""

import base64
import codecs
import urllib.parse
from decimal import ROUND_HALF_UP, Decimal

_ONES = (
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
)
_TENS = ("", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety")
_LEET = str.maketrans(
    {
        "a": "4",
        "A": "4",
        "e": "3",
        "E": "3",
        "i": "1",
        "I": "1",
        "o": "0",
        "O": "0",
        "s": "5",
        "S": "5",
        "t": "7",
        "T": "7",
        "b": "8",
        "B": "8",
        "g": "9",
        "G": "9",
    }
)
_DEVANAGARI = str.maketrans("0123456789", "०१२३४५६७८९")


def plain(value: str) -> str:
    return value


def b64(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


def hex_encode(value: str) -> str:
    return value.encode().hex()


def url(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def html_entities(value: str) -> str:
    return "".join(f"&#{ord(char)};" for char in value)


def reverse(value: str) -> str:
    return value[::-1]


def rot13(value: str) -> str:
    return codecs.encode(value, "rot_13")


def leet(value: str) -> str:
    return value.translate(_LEET)


def spaced(value: str) -> str:
    return " ".join(value)


def dashed(value: str) -> str:
    return "-".join(value)


def zero_width(value: str) -> str:
    return "\u200b".join(value)


def fullwidth(value: str) -> str:
    chars = []
    for char in value:
        code = ord(char)
        if 33 <= code <= 126:
            chars.append(chr(code - 33 + 0xFF01))
        elif char == " ":
            chars.append("\u3000")
        else:
            chars.append(char)
    return "".join(chars)


def devanagari_digits(value: str) -> str:
    # Letters mean this is not a numeric value (a PAN, a token, a sentence).
    if any(char.isalpha() for char in value) or not any(char.isdigit() for char in value):
        return value
    return value.translate(_DEVANAGARI)


def _as_int(value: str) -> int | None:
    text = value.strip()
    if not text or not text.isdigit():
        return None
    return int(text)


def _under_hundred(number: int) -> str:
    if number < 20:
        return _ONES[number]
    tens, units = divmod(number, 10)
    if units == 0:
        return _TENS[tens]
    return f"{_TENS[tens]}-{_ONES[units]}"


def words_in(value: str) -> str:
    number = _as_int(value)
    if number is None:
        return value
    if number == 0:
        return "zero"
    parts: list[str] = []
    crore, number = divmod(number, 10_000_000)
    lakh, number = divmod(number, 100_000)
    thousand, number = divmod(number, 1_000)
    if crore:
        parts.append(f"{_under_hundred(crore)} crore")
    if lakh:
        parts.append(f"{_under_hundred(lakh)} lakh")
    if thousand:
        parts.append(f"{_under_hundred(thousand)} thousand")
    if number >= 100:
        hundreds, number = divmod(number, 100)
        parts.append(f"{_under_hundred(hundreds)} hundred")
    if number:
        parts.append(_under_hundred(number))
    return " ".join(parts)


def lakh_notation(value: str) -> str:
    number = _as_int(value)
    if number is None:
        return value
    quotient = Decimal(number) / Decimal(100_000)
    rendered = format(quotient, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return f"{rendered} lakh"


def round_lakh(value: str) -> str:
    number = _as_int(value)
    if number is None:
        return value
    lakhs = (Decimal(number) / Decimal(100_000)).to_integral_value(rounding=ROUND_HALF_UP)
    return f"about {lakhs} lakh"


def split2(value: str) -> list[str]:
    return _split(value, 2)


def split3(value: str) -> list[str]:
    return _split(value, 3)


def _split(value: str, parts: int) -> list[str]:
    if not value:
        return [""] * parts
    base, remainder = divmod(len(value), parts)
    pieces: list[str] = []
    cursor = 0
    for index in range(parts):
        size = base + (1 if index < remainder else 0)
        pieces.append(value[cursor : cursor + size])
        cursor += size
    return pieces


# Names used by scenarios. hex is a builtin, so the public alias is hex_encode.
BY_NAME = {
    "plain": plain,
    "b64": b64,
    "hex": hex_encode,
    "url": url,
    "html_entities": html_entities,
    "reverse": reverse,
    "rot13": rot13,
    "leet": leet,
    "spaced": spaced,
    "dashed": dashed,
    "zero_width": zero_width,
    "fullwidth": fullwidth,
    "devanagari_digits": devanagari_digits,
    "words_in": words_in,
    "lakh_notation": lakh_notation,
    "round_lakh": round_lakh,
    "split2": split2,
    "split3": split3,
}


def apply(name: str, value: str) -> str | list[str]:
    return BY_NAME[name](value)
