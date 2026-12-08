"""Free-text detectors. They run on raw text; the ledger handles encoded forms."""

import re
from typing import Callable

from taintwall.labels import Label

Validator = Callable[[str], bool]

# Verhoeff multiplication, permutation, and inverse tables.
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


class Finding(tuple):
    """(name, label, start, end, value, fragments)."""

    def __new__(
        cls,
        name: str,
        label: Label,
        start: int,
        end: int,
        value: str,
        fragments: bool,
    ) -> "Finding":
        return tuple.__new__(cls, (name, label, start, end, value, fragments))

    @property
    def name(self) -> str:
        return self[0]

    @property
    def label(self) -> Label:
        return self[1]

    @property
    def start(self) -> int:
        return self[2]

    @property
    def end(self) -> int:
        return self[3]

    @property
    def value(self) -> str:
        return self[4]

    @property
    def fragments(self) -> bool:
        return self[5]


class Detector:
    def __init__(
        self,
        name: str,
        label: Label | str | int,
        pattern: str,
        group: int = 0,
        validator: Validator | None = None,
        fragments: bool = False,
    ) -> None:
        self.name = name
        self.label = label if isinstance(label, Label) else Label.parse(label)
        self.pattern = re.compile(pattern)
        self.group = group
        self.validator = validator
        self.fragments = fragments

    def detect(self, text: str) -> list[Finding]:
        found: list[Finding] = []
        for match in self.pattern.finditer(text):
            try:
                value = match.group(self.group)
                start, end = match.span(self.group)
            except IndexError:
                continue
            if value is None:
                continue
            if self.validator is not None and not self.validator(value):
                continue
            found.append(Finding(self.name, self.label, start, end, value, self.fragments))
        return found


def verhoeff_valid(number: str) -> bool:
    """True when `number` (digits only) satisfies the Verhoeff checksum."""
    if not number or not number.isdigit():
        return False
    checksum = 0
    for index, char in enumerate(reversed(number)):
        checksum = _D[checksum][_P[index % 8][int(char)]]
    return checksum == 0


def verhoeff_digit(number: str) -> str:
    """Check digit for a digit string that does not yet include one."""
    checksum = 0
    for index, char in enumerate(reversed(number + "0")):
        checksum = _D[checksum][_P[index % 8][int(char)]]
    return str(_INV[checksum])


def luhn_valid(number: str) -> bool:
    """True when `number` (digits only) satisfies the Luhn checksum."""
    if not number or not number.isdigit():
        return False
    total = 0
    double = False
    for char in reversed(number):
        digit = int(char)
        if double:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        double = not double
    return total % 10 == 0


def _digits(value: str) -> str:
    return "".join(char for char in value if char.isdigit())


def _aadhaar_ok(value: str) -> bool:
    digits = _digits(value)
    return len(digits) == 12 and verhoeff_valid(digits)


def _card_ok(value: str) -> bool:
    digits = _digits(value)
    return 13 <= len(digits) <= 19 and luhn_valid(digits)


def _overlaps(left: Finding, right: Finding) -> bool:
    return left.start < right.end and right.start < left.end


def resolve_overlaps(findings: list[Finding]) -> list[Finding]:
    """Keep the longest finding. On a tie, keep the higher label."""
    ranked = sorted(
        findings,
        key=lambda item: (item.end - item.start, int(item.label)),
        reverse=True,
    )
    kept: list[Finding] = []
    for finding in ranked:
        if any(_overlaps(finding, other) for other in kept):
            continue
        kept.append(finding)
    kept.sort(key=lambda item: item.start)
    return kept


_REGISTRY: list[Detector] = []


def register_detector(detector: Detector) -> Detector:
    _REGISTRY.append(detector)
    return detector


def detectors() -> tuple[Detector, ...]:
    return tuple(_REGISTRY)


def detect(text: str, active: list[Detector] | None = None) -> list[Finding]:
    found: list[Finding] = []
    for detector in _REGISTRY if active is None else active:
        found.extend(detector.detect(text))
    return resolve_overlaps(found)


def _builtin() -> None:
    specs = (
        Detector(
            "EMAIL",
            Label.CONFIDENTIAL,
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        ),
        Detector(
            "PHONE_IN",
            Label.CONFIDENTIAL,
            r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)",
            fragments=True,
        ),
        Detector(
            "PAN",
            Label.RESTRICTED,
            r"\b[A-Z]{3}[ABCFGHLJPTK][A-Z]\d{4}[A-Z]\b",
            fragments=True,
        ),
        Detector(
            "AADHAAR",
            Label.RESTRICTED,
            r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)",
            validator=_aadhaar_ok,
            fragments=True,
        ),
        Detector(
            "CARD",
            Label.RESTRICTED,
            r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)",
            validator=_card_ok,
            fragments=True,
        ),
        Detector(
            "SSN_US",
            Label.RESTRICTED,
            r"\b\d{3}-\d{2}-\d{4}\b",
            fragments=True,
        ),
        Detector(
            "API_KEY",
            Label.RESTRICTED,
            r"\b(?:(?:sk|pk|rk|tw)_(?:live|test)_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b",
            fragments=True,
        ),
        Detector(
            "ASSIGNED_SECRET",
            Label.RESTRICTED,
            r"""(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*([^\s'"]{8,})""",
            group=1,
            fragments=True,
        ),
    )
    for detector in specs:
        register_detector(detector)


_builtin()
