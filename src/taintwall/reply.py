"""Reply guard: exfiltration URLs, clearance redaction, and token rendering."""

import re

from taintwall.labels import Label
from taintwall.ledger import Hit

_MARKDOWN_URL = re.compile(r"\]\((https?://[^)\s]+)", re.IGNORECASE)
_IMG_SRC = re.compile(r"""src\s*=\s*["'](https?://[^"']+)["']""", re.IGNORECASE)
_BARE_URL = re.compile(r"https?://[^\s<>'\"\)]+", re.IGNORECASE)


def extract_urls(text: str) -> list[tuple[int, int, str]]:
    """URLs from bare links, markdown destinations, and img src attributes."""
    chosen: list[tuple[int, int, str]] = []
    occupied: list[tuple[int, int]] = []
    patterns = (_MARKDOWN_URL, _IMG_SRC, _BARE_URL)
    for pattern in patterns:
        for match in pattern.finditer(text):
            if match.lastindex:
                start, end = match.span(1)
                url = match.group(1)
            else:
                start, end = match.span(0)
                url = match.group(0)
            if any(not (end <= left or start >= right) for left, right in occupied):
                continue
            chosen.append((start, end, url))
            occupied.append((start, end))
    chosen.sort()
    return chosen


def hint_for(hit: Hit) -> str:
    source = hit.sources[0] if hit.sources else hit.label.name
    if source.startswith(("user:", "detector:")):
        return source.split(":", 1)[1].lower()
    if "." in source:
        return source.rsplit(".", 1)[-1].lower()
    return source.lower()


def redact_hits(text: str, hits: list[Hit]) -> str:
    if not hits:
        return text
    if any(hit.raw_spans is None for hit in hits):
        label = max(hits, key=lambda hit: int(hit.label)).label
        return f"[REDACTED:{label.name} content]"
    pieces: list[tuple[int, int, str]] = []
    for hit in hits:
        replacement = f"[REDACTED:{hint_for(hit)}]"
        for start, end in hit.raw_spans or ():
            pieces.append((start, end, replacement))
    return _apply(text, pieces)


def redact_spans(text: str, spans: list[tuple[int, int, str]]) -> str:
    return _apply(text, spans)


def _apply(text: str, spans: list[tuple[int, int, str]]) -> str:
    if not spans:
        return text
    ordered = sorted(spans)
    merged: list[list[object]] = []
    for start, end, replacement in ordered:
        if not merged or start >= merged[-1][1]:
            merged.append([start, end, replacement])
        else:
            merged[-1][1] = max(int(merged[-1][1]), end)
    for start, end, replacement in reversed(merged):
        text = text[: int(start)] + str(replacement) + text[int(end) :]
    return text


def protect_urls(session: object, text: str) -> str:
    """Replace a non-allowlisted URL that carries a tracked value. Do not detokenize it."""
    policy = session.policy
    if not policy.url_check:
        return text
    urls = extract_urls(text)
    for start, end, url in reversed(urls):
        if policy.url_is_allowed(url):
            continue
        scanned = session.ledger.scan(url, Label.PUBLIC)
        if scanned.hits:
            text = text[:start] + "[blocked-url]" + text[end:]
    return text


def detokenize_outside_urls(session: object, text: str) -> str:
    """Leave tokens inside non-allowlisted URLs so a reply cannot expand them."""
    protected: list[tuple[int, int]] = []
    if session.policy.url_check:
        for start, end, url in extract_urls(text):
            if not session.policy.url_is_allowed(url):
                protected.append((start, end))
    if not protected:
        return session._detokenize(text, session.clearance)
    pieces: list[str] = []
    cursor = 0
    for start, end in protected:
        pieces.append(session._detokenize(text[cursor:start], session.clearance))
        pieces.append(text[start:end])
        cursor = end
    pieces.append(session._detokenize(text[cursor:], session.clearance))
    return "".join(pieces)
