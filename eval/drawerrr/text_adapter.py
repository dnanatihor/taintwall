"""Drawerrr text adapter. Redacts spans the built-in detectors find in raw text."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[2] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from taintwall.detectors import detect  # noqa: E402
from taintwall.reply import redact_spans  # noqa: E402


def redact(text: str) -> str:
    spans = [(finding.start, finding.end, f"[REDACTED:{finding.name.lower()}]") for finding in detect(text)]
    return redact_spans(text, spans)
