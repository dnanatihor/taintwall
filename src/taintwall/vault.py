"""Session-scoped tokens. A token from one session is meaningless in another."""

import hashlib
import hmac
import random
import re
import secrets
from dataclasses import dataclass

from taintwall.labels import Label

_TOKEN_RE = re.compile(r"\[{0,2}TW:([a-z0-9_.-]+):([0-9a-f]{8})\]{0,2}")


@dataclass(frozen=True)
class Withheld:
    hint: str
    label: Label
    token_id: str


@dataclass(frozen=True)
class UnknownToken:
    hint: str
    token_id: str


class Vault:
    def __init__(self, session_key: bytes) -> None:
        if not isinstance(session_key, bytes) or not session_key:
            raise ValueError("session_key must be non-empty bytes")
        self.session_key = session_key
        self._by_id: dict[str, tuple[str, Label, str]] = {}

    def tokenize(self, value: object, label: Label | str | int, hint: str) -> str:
        parsed = label if isinstance(label, Label) else Label.parse(label)
        text = str(value)
        safe_hint = hint.strip().lower()
        token_id = hmac.new(
            self.session_key,
            f"{parsed.name}|{text}".encode(),
            hashlib.sha256,
        ).hexdigest()[:8]
        self._by_id[token_id] = (text, parsed, safe_hint)
        return f"[[TW:{safe_hint}:{token_id}]]"

    def detokenize(
        self,
        text: str,
        clearance: Label | str | int,
    ) -> tuple[str, tuple[Withheld, ...], tuple[UnknownToken, ...]]:
        limit = clearance if isinstance(clearance, Label) else Label.parse(clearance)
        withheld: list[Withheld] = []
        unknown: list[UnknownToken] = []

        def replace(match: re.Match[str]) -> str:
            hint, token_id = match.group(1), match.group(2)
            stored = self._by_id.get(token_id)
            if stored is None:
                unknown.append(UnknownToken(hint, token_id))
                return match.group(0)
            value, label, _hint = stored
            if label <= limit:
                return value
            withheld.append(Withheld(hint, label, token_id))
            return match.group(0)

        return _TOKEN_RE.sub(replace, text), tuple(withheld), tuple(unknown)

    def render_withheld(self, text: str) -> str:
        def replace(match: re.Match[str]) -> str:
            return f"[REDACTED:{match.group(1)}]"

        return _TOKEN_RE.sub(replace, text)


def new_session_material(seed: int | None = None) -> tuple[bytes, str]:
    """32-byte vault key, then a hex salt for ledger ids. Seeded runs are deterministic."""
    if seed is None:
        return secrets.token_bytes(32), secrets.token_hex(16)
    rng = random.Random(seed)
    key = bytes(rng.randrange(256) for _ in range(32))
    salt = "".join(f"{rng.randrange(256):02x}" for _ in range(16))
    return key, salt
