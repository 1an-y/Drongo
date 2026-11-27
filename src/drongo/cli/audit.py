"""`drongo audit [--tail N] [--denied-only]`: structured, redacted view of audit.jsonl."""

from __future__ import annotations

import json
import sys
from collections import deque
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from drongo.config import EXIT_OK, ConfigError, load_config
from drongo.storage import OUTCOME_DENIED, redact

_HEAD_FIELDS = ("ts", "outcome", "event")


def read_records(
    path: Path, *, tail: int | None = None, denied_only: bool = False
) -> list[dict[str, Any]]:
    """Stream the JSONL audit file, keeping the last `tail` (denied) records; always redacted."""
    limit = tail if tail is not None else None
    kept: deque[dict[str, Any]] = deque(maxlen=limit)
    malformed = 0
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if not isinstance(record, dict):
                malformed += 1
                continue
            if denied_only and record.get("outcome") != OUTCOME_DENIED:
                continue
            # Redact again on display: defense in depth for files not written by us.
            kept.append(redact(record))
    if malformed:
        print(f"drongo: note: skipped {malformed} malformed audit line(s)", file=sys.stderr)
    return list(kept)


def _encode(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True)


def format_record(record: Mapping[str, Any]) -> str:
    """One line per record for scalar fields; nested values continue on indented lines."""
    outcome = str(record.get("outcome", "")).upper()
    head = f"{record.get('ts', '')}  {outcome:<7} {str(record.get('event', '')):<20}"
    scalars: list[str] = []
    nested: list[str] = []
    for key in sorted(record):
        if key in _HEAD_FIELDS:
            continue
        value = record[key]
        if isinstance(value, (dict, list)):
            nested.append(f"      {key}={_encode(value)}")
        else:
            scalars.append(f"{key}={_encode(value)}")
    lines = [head + ("  " + "  ".join(scalars) if scalars else "")]
    lines.extend(nested)
    return "\n".join(lines)


def run_audit(
    *,
    drongo_home: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    tail: int | None = None,
    denied_only: bool = False,
) -> int:
    """Print audit records newest-last; `--tail N` keeps the last N, `--denied-only` only denials."""
    if tail is not None and tail < 1:
        raise ConfigError("--tail must be a positive integer.")
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    path = config.defaults.audit_log

    if not path.is_file():
        print(f"No audit log at {path}")
        return EXIT_OK
    records = read_records(path, tail=tail, denied_only=denied_only)
    if not records:
        print(f"No {'denied ' if denied_only else ''}audit records in {path}")
        return EXIT_OK
    for record in records:
        print(format_record(record))
    print(f"-- {len(records)} record(s) from {path}")
    return EXIT_OK
