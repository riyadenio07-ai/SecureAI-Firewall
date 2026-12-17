"""Security activity log and statistics.

Only METADATA is stored: time, decision, score, threat categories, redacted
types and prompt length. The prompt text and secrets are never stored.
Logs are kept in memory and appended to logs/activity_log.jsonl.
"""

import json
import os
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class LogStore:
    """Thread-safe in-memory and JSONL metadata store for scan activity and stats."""

    def __init__(self, max_entries: int = 200) -> None:
        self._entries: deque[dict[str, Any]] = deque(maxlen=max_entries)
        self._lock = threading.Lock()
        self._counter = 0
        self._stats: dict[str, int] = {
            "total_scanned": 0,
            "safe": 0,
            "suspicious": 0,
            "blocked": 0,
            "redacted_prompts": 0,
            "forwarded": 0,
        }
        folder = Path(os.getenv("LOG_DIR", Path(__file__).resolve().parent / "logs"))
        self._file: Path | None = folder / "activity_log.jsonl"
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError:
            self._file = None

    def add(
        self,
        status: str,
        risk_score: int,
        risk_level: str,
        threat_categories: list[str],
        redacted_types: list[str],
        prompt_length: int,
        engine_mode: str,
        forwarded: bool,
    ) -> dict[str, Any]:
        """Record one metadata-only scan entry and update aggregate statistics."""
        with self._lock:
            self._counter += 1
            entry: dict[str, Any] = {
                "id": self._counter,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "status": status,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "threat_categories": list(threat_categories),
                "redacted_types": list(redacted_types),
                "prompt_length": prompt_length,
                "engine_mode": engine_mode,
                "forwarded_to_chatbot": forwarded,
            }
            self._entries.append(entry)
            self._stats["total_scanned"] += 1
            self._stats[status] += 1
            if redacted_types:
                self._stats["redacted_prompts"] += 1
            if forwarded:
                self._stats["forwarded"] += 1
            if self._file is not None:
                try:
                    with open(self._file, "a", encoding="utf-8") as handle:
                        handle.write(json.dumps(entry) + "\n")
                except OSError:
                    pass
            return entry

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return up to `limit` most recent metadata entries, newest first."""
        if limit <= 0:
            return []
        with self._lock:
            return list(self._entries)[-limit:][::-1]

    def stats(self) -> dict[str, int]:
        """Return a copy of the aggregate scan statistics."""
        with self._lock:
            return dict(self._stats)
