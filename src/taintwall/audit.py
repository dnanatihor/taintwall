"""JSONL audit trail. Records never contain raw ledger or vault values."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self.records: list[dict[str, Any]] = []

    def write(
        self,
        *,
        session: str,
        principal: str,
        turn: int,
        event: str,
        tool: str | None = None,
        zone: str | None = None,
        action: str | None = None,
        hits: list[dict[str, Any]] | None = None,
        counts: dict[str, int] | None = None,
    ) -> dict[str, Any]:
        record = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "session": session,
            "principal": principal,
            "turn": turn,
            "event": event,
            "tool": tool,
            "zone": zone,
            "action": action,
            "hits": hits or [],
            "counts": counts or {},
        }
        self.records.append(record)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record
