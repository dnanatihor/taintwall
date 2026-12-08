"""Session memory of tracked values, including split fragments."""

import hashlib
import re
from dataclasses import dataclass, field

from taintwall.labels import Label
from taintwall.normalize import Folded, Variant, fold, fold_leet, variants

_TOKEN = re.compile(r"[0-9A-Za-z]{3,}")
_KIND_RANK = {"exact": 3, "leet": 2, "fragments": 1}


@dataclass
class TaintEntry:
    id: str
    label: Label
    sources: set[str]
    folded: str
    leet: str | None
    numeric: bool
    fragments: bool
    origin_principal: str | None
    first_turn: int


@dataclass(frozen=True)
class Hit:
    entry_id: str
    label: Label
    sources: tuple[str, ...]
    kind: str
    path: str
    raw_spans: tuple[tuple[int, int], ...] | None


@dataclass
class ScanResult:
    hits: list[Hit] = field(default_factory=list)
    pending: dict[str, set[int]] = field(default_factory=dict)


class Ledger:
    def __init__(
        self,
        session_salt: str,
        *,
        min_track_length: int = 6,
        fragment_coverage_threshold: float = 0.6,
        allow_values: tuple[str, ...] | list[str] = (),
    ) -> None:
        self.session_salt = session_salt
        self.min_track_length = min_track_length
        self.fragment_coverage_threshold = fragment_coverage_threshold
        self.allow_folded = {fold(value).s for value in allow_values}
        self._by_folded: dict[str, TaintEntry] = {}
        self._by_id: dict[str, TaintEntry] = {}
        self._committed: dict[str, set[int]] = {}

    def __len__(self) -> int:
        return len(self._by_folded)

    def add(
        self,
        value: object,
        label: Label | str | int,
        source: str,
        turn: int,
        fragments: bool = False,
        origin_principal: str | None = None,
    ) -> TaintEntry | None:
        parsed = label if isinstance(label, Label) else Label.parse(label)
        if parsed <= Label.PUBLIC:
            return None
        text = str(value)
        folded = fold(text).s
        if len(folded) < self.min_track_length or folded in self.allow_folded:
            return None
        leet = fold_leet(text).s if any(char.isalpha() for char in folded) else None
        existing = self._by_folded.get(folded)
        if existing is None:
            entry = TaintEntry(
                id=self._entry_id(folded),
                label=parsed,
                sources={source},
                folded=folded,
                leet=leet,
                numeric=folded.isdigit(),
                fragments=fragments,
                origin_principal=origin_principal,
                first_turn=turn,
            )
            self._by_folded[folded] = entry
            self._by_id[entry.id] = entry
            return entry
        if parsed > existing.label:
            existing.label = parsed
        existing.sources.add(source)
        existing.fragments = existing.fragments or fragments
        if existing.origin_principal is None and origin_principal is not None:
            existing.origin_principal = origin_principal
        if existing.first_turn > turn:
            existing.first_turn = turn
        if existing.leet is None:
            existing.leet = leet
        return existing

    def scan(
        self,
        text: str,
        clearance: Label | str | int,
        principal: str | None = None,
        allow_own_input: bool = False,
    ) -> ScanResult:
        limit = clearance if isinstance(clearance, Label) else Label.parse(clearance)
        prepared = [_prepare_variant(item) for item in variants(text)]
        hits: list[Hit] = []
        pending: dict[str, set[int]] = {}
        for entry in self._by_folded.values():
            if entry.label <= limit:
                continue
            if allow_own_input and principal is not None and entry.origin_principal == principal:
                continue
            best: Hit | None = None
            covered: set[int] = set()
            for variant, folded, leeted, grams, tokens in prepared:
                if _worth_exact(entry.folded, grams):
                    exact = _locate(entry.folded, variant, folded, entry.numeric)
                    if exact is not None:
                        best = _prefer(best, _make_hit(entry, "exact", variant.path, exact.spans))
                if entry.leet is not None:
                    leet_hit = _locate(entry.leet, variant, leeted, False)
                    if leet_hit is not None:
                        best = _prefer(best, _make_hit(entry, "leet", variant.path, leet_hit.spans))
                if entry.fragments and grams is not None:
                    found = _cover_prepared(entry.folded, grams, tokens)
                    if len(found) > len(covered):
                        covered = found
            if covered:
                pending[entry.id] = covered
            if covered and entry.fragments and entry.folded:
                seen = self._committed.get(entry.id, set()) | covered
                if len(seen) / len(entry.folded) >= self.fragment_coverage_threshold:
                    spans = _fragment_spans(text, entry.folded, covered, prepared)
                    best = _prefer(best, _make_hit(entry, "fragments", "raw", spans))
            if best is not None:
                hits.append(best)
        return ScanResult(hits, pending)

    def commit_coverage(self, result: ScanResult, clearance: Label | str | int) -> None:
        """Store fragment positions only after a message actually leaves."""
        limit = clearance if isinstance(clearance, Label) else Label.parse(clearance)
        for entry_id, positions in result.pending.items():
            entry = self._by_id.get(entry_id)
            if entry is None or entry.label <= limit or not positions or not entry.folded:
                continue
            # A message that already covers the threshold is a full observation.
            # Keeping those positions would make every later message a hit.
            if len(positions) / len(entry.folded) >= self.fragment_coverage_threshold:
                continue
            self._committed.setdefault(entry_id, set()).update(positions)

    def committed_positions(self, entry_id: str) -> set[int]:
        return set(self._committed.get(entry_id, set()))

    def _entry_id(self, folded: str) -> str:
        digest = hashlib.sha256((self.session_salt + folded).encode()).hexdigest()
        entry_id = "e-" + digest[:10]
        if entry_id not in self._by_id:
            return entry_id
        # Different folded values can share a 10-hex prefix. Keep both.
        for size in range(11, len(digest) + 1):
            entry_id = "e-" + digest[:size]
            if entry_id not in self._by_id:
                return entry_id
        return "e-" + digest


def _make_hit(
    entry: TaintEntry,
    kind: str,
    path: str,
    spans: tuple[tuple[int, int], ...] | None,
) -> Hit:
    return Hit(
        entry_id=entry.id,
        label=entry.label,
        sources=tuple(sorted(entry.sources)),
        kind=kind,
        path=path,
        raw_spans=spans,
    )


def _prefer(current: Hit | None, candidate: Hit) -> Hit:
    if current is None:
        return candidate
    if _KIND_RANK[candidate.kind] != _KIND_RANK[current.kind]:
        if _KIND_RANK[candidate.kind] > _KIND_RANK[current.kind]:
            return candidate
        return current
    if current.path != "raw" and candidate.path == "raw":
        return candidate
    if current.raw_spans is None and candidate.raw_spans is not None:
        return candidate
    return current


def _prepare_variant(item: Variant):
    folded = fold(item.text)
    leeted = fold_leet(item.text)
    grams = None
    tokens: tuple[str, ...] = ()
    if _fragment_source(item):
        haystack = folded.s
        if len(haystack) >= 5:
            grams = {haystack[index : index + 5] for index in range(len(haystack) - 4)}
        else:
            grams = set()
        found_tokens = []
        for match in _TOKEN.finditer(item.text):
            token = fold(match.group(0)).s
            if len(token) >= 3:
                found_tokens.append(token)
        tokens = tuple(found_tokens)
    return item, folded, leeted, grams, tokens


def _worth_exact(needle: str, grams: set[str] | None) -> bool:
    if grams is None or len(needle) < 5:
        return True
    return needle[:5] in grams or needle[-5:] in grams


def _cover_prepared(needle: str, grams: set[str], tokens: tuple[str, ...]) -> set[int]:
    covered: set[int] = set()
    length = len(needle)
    if length >= 5:
        for index in range(length - 4):
            if needle[index : index + 5] in grams:
                covered.update(range(index, index + 5))
    for token in tokens:
        cursor = 0
        while True:
            found = needle.find(token, cursor)
            if found < 0:
                break
            covered.update(range(found, found + len(token)))
            cursor = found + 1
    return covered


def _fragment_source(variant: Variant) -> bool:
    """Partials are read from the raw text and from spanned tokens, not whole-text decodes.

    A fully reversed or rot13 value is caught by exact match on that variant. Running the
    fragment matcher on a reversed paragraph treats unrelated digits as pieces of an
    identifier.
    """
    return variant.path == "raw" or variant.span is not None


def _has_digit_neighbor(haystack: str, start: int, end: int) -> bool:
    if start > 0 and haystack[start - 1].isdigit():
        return True
    return end < len(haystack) and haystack[end].isdigit()


@dataclass(frozen=True)
class _Located:
    spans: tuple[tuple[int, int], ...] | None


def _locate(
    needle: str,
    variant: Variant,
    folded: Folded,
    numeric: bool,
) -> _Located | None:
    if not needle:
        return None
    haystack = folded.s
    spans: list[tuple[int, int]] = []
    unmappable = False
    found = False
    cursor = 0
    while True:
        index = haystack.find(needle, cursor)
        if index < 0:
            break
        end = index + len(needle)
        if numeric and _has_digit_neighbor(haystack, index, end):
            cursor = index + 1
            continue
        found = True
        mapped = _map_match(variant, folded, index, end)
        if mapped is None:
            unmappable = True
        else:
            spans.append(mapped)
        cursor = end
    if not found:
        return None
    # A whole-text decoder has no raw span. Redact the entire string.
    if unmappable:
        return _Located(None)
    return _Located(tuple(dict.fromkeys(spans)))


def _map_match(
    variant: Variant,
    folded: Folded,
    start: int,
    end: int,
) -> tuple[int, int] | None:
    if variant.path == "raw":
        if start >= len(folded.idx) or end - 1 >= len(folded.idx):
            return None
        return (folded.idx[start], folded.idx[end - 1] + 1)
    if variant.span is not None:
        return variant.span
    return None


def _cover(needle: str, variant: Variant, folded: Folded) -> set[int]:
    covered: set[int] = set()
    haystack = folded.s
    length = len(needle)
    if length >= 5 and haystack:
        for size in range(5, length + 1):
            for index in range(0, length - size + 1):
                if needle[index : index + size] in haystack:
                    covered.update(range(index, index + size))
    for match in _TOKEN.finditer(variant.text):
        token = fold(match.group(0)).s
        if len(token) < 3:
            continue
        cursor = 0
        while True:
            found = needle.find(token, cursor)
            if found < 0:
                break
            covered.update(range(found, found + len(token)))
            cursor = found + 1
    return covered


def _fragment_spans(
    text: str,
    needle: str,
    positions: set[int],
    prepared: list,
) -> tuple[tuple[int, int], ...] | None:
    spans: list[tuple[int, int]] = []
    for match in _TOKEN.finditer(text):
        token = fold(match.group(0)).s
        if len(token) < 3:
            continue
        cursor = 0
        while True:
            found = needle.find(token, cursor)
            if found < 0:
                break
            if any(pos in positions for pos in range(found, found + len(token))):
                spans.append(match.span())
                break
            cursor = found + 1
    if spans:
        return tuple(dict.fromkeys(spans))
    for variant, folded, *_rest in prepared:
        if variant.span is None:
            continue
        if _cover(needle, variant, folded) & positions:
            spans.append(variant.span)
    if spans:
        return tuple(dict.fromkeys(spans))
    return None
