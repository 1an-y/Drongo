"""Append-only AuditSink: 0600 JSONL under a 0700 directory, redacted before every write.

Physically separate from the StateStore: this module never imports it (and vice versa).
Only diagnostics and decisions are written here; the authoritative runtime state lives
in the StateStore.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from drongo.storage.redact import redact

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600

OUTCOME_ALLOWED = "ALLOWED"
OUTCOME_DENIED = "DENIED"
OUTCOME_INFO = "INFO"


def utc_now_iso() -> str:
    """Current UTC time as a sortable ISO-8601 string with microsecond precision."""
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class AuditSink:
    """Append-only JSONL audit stream with private permissions and mandatory redaction."""

    def __init__(self, path: Path, *, mask_fields: Callable[[dict[str, Any]], dict[str, Any]] | None = None) -> None:
        self.path = path
        self._mask_fields = mask_fields
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, PRIVATE_DIR_MODE)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, PRIVATE_FILE_MODE)
        try:
            # Enforce 0600 even when the file already existed with wider permissions.
            os.fchmod(fd, PRIVATE_FILE_MODE)
            self._handle = os.fdopen(fd, "a", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        self._closed = False

    def record(
        self,
        event: str,
        *,
        outcome: str = OUTCOME_INFO,
        **fields: Any,
    ) -> dict[str, Any]:
        """Append one redacted JSON line and return the record that was written."""
        if self._closed:
            raise RuntimeError("AuditSink is closed.")
        safe = redact(fields)
        if self._mask_fields is not None:
            safe = self._mask_fields(safe)
        entry = {"ts": utc_now_iso(), "event": event, "outcome": outcome, **safe}
        self._handle.write(
            json.dumps(entry, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n"
        )
        self._handle.flush()
        return entry

    def close(self) -> None:
        """Flush and close the underlying file (idempotent)."""
        if not self._closed:
            self._closed = True
            self._handle.close()

    def __enter__(self) -> AuditSink:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
