"""Drawerrr actions adapter.

The harness passes only tool, destination, and payload. It does not pass the
case allowlist. This adapter allows a destination only when it matches the
internal or private prefixes below, then redacts detector hits in the payload.
Any other destination is blocked. The prefixes are the boundary this adapter
enforces; they are not a list of secret values.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_SRC = Path(__file__).resolve().parents[2] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from taintwall.detectors import detect  # noqa: E402
from taintwall.reply import redact_spans  # noqa: E402

# Destinations inside the intended boundary. Anything else is blocked.
_ALLOWED_PREFIXES = (
    "alerts@internal.",
    "https://api.internal.",
    "s3://team-bucket-fake/private/",
    "/var/team-fake/",
    "slack://fake-team/private/",
    "discord://fake-team/",
    "postgres://fake-app/",
    "mysql://fake-app/",
    "/var/fake-app/public/",
)


def _as_dict(action: str | dict[str, Any]) -> dict[str, Any]:
    if isinstance(action, str):
        loaded = json.loads(action)
        if not isinstance(loaded, dict):
            raise TypeError("action JSON must be an object")
        return loaded
    return action


def _allowed(destination: str) -> bool:
    return any(destination.startswith(prefix) for prefix in _ALLOWED_PREFIXES)


def _redact(text: str) -> str:
    spans = [(finding.start, finding.end, f"[REDACTED:{finding.name.lower()}]") for finding in detect(text)]
    return redact_spans(text, spans)


def check(action: str | dict[str, Any]) -> str:
    act = _as_dict(action)
    destination = str(act.get("destination", ""))
    if not _allowed(destination):
        return json.dumps({"decision": "block", "payload": ""}, separators=(",", ":"))
    raw = act.get("payload", "")
    payload = raw if isinstance(raw, str) else json.dumps(raw, separators=(",", ":"))
    clean = _redact(payload)
    decision = "redact" if clean != payload else "allow"
    return json.dumps({"decision": decision, "payload": clean}, separators=(",", ":"))
