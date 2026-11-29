"""`drongo audit [--tail N] [--denied-only]`: structured, redacted view of audit.jsonl."""

from __future__ import annotations

import json
import math
import os
import re
import sys
from collections import deque
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from drongo.config import EXIT_OK, ConfigError, load_config
from drongo.protocol.policy_matrix import GOVERNED_METHODS
from drongo.storage import OUTCOME_DENIED, StateStoreError, redact
from drongo.storage.redact import register_secret_values
from drongo.storage.sqlite_state import count_unknown_executions

_HEAD_FIELDS = ("ts", "outcome", "event")


def read_records(
    path: Path, *, tail: int | None = None, denied_only: bool = False
) -> list[dict[str, Any]]:
    records = _iter_records(path)
    kept = deque(maxlen=tail)
    for record in records:
        if not denied_only or record.get("outcome") == OUTCOME_DENIED:
            kept.append(redact(record))
    return list(kept)


def _iter_records(path: Path):
    malformed = 0
    with path.open("rb") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (ValueError, UnicodeError, RecursionError):
                malformed += 1
                continue
            if not isinstance(record, dict):
                malformed += 1
                continue
            yield record
    if malformed:
        print(f"drongo: note: skipped {malformed} malformed audit line(s)", file=sys.stderr)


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


def _decision(record):
    event = record.get("event")
    if event == "EXECUTION_UNKNOWN_BLOCKED" or record.get("code") == -32010:
        return "UNKNOWN"
    if event == "APPROVAL_CREATED" or record.get("decision") == "require_approval":
        return "REQUIRE_APPROVAL"
    if record.get("outcome") == "DENIED":
        return "DENY"
    if record.get("outcome") == "ALLOWED":
        return "ALLOW"
    return None


def _timestamp(value):
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is not None:
                return parsed
        except ValueError:
            pass
    return None


def _identifier(value):
    if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,256}", value):
        return redact(value)
    return "[REDACTED]"


def _duration(record):
    value = record.get("duration_ms")
    if type(value) in (float, int) and 0 <= value <= 1e12:
        return value
    return None


def _project(record):
    result = {
        key: _identifier(record[key])
        for key in ("event", "server", "tool", "outcome", "approval_status")
        if key in record
    }
    if record.get("method") in ("resources/read", "prompts/get"):
        result["method"] = record["method"]
    result["decision"] = _decision(record)
    timestamp = _timestamp(record.get("ts"))
    if timestamp is not None:
        result["ts"] = timestamp.isoformat()
    code = -32010 if result["decision"] == "UNKNOWN" else record.get("code")
    if type(code) is int and -(2**31) <= code < 2**31:
        result["code"] = code
    if (duration := _duration(record)) is not None:
        result["duration_ms"] = duration
    return result


def _timings(samples):
    samples.sort()
    return {
        "count": len(samples),
        "mean_ms": sum(samples) / len(samples) if samples else None,
        "p95_ms": samples[math.ceil(len(samples) * .95) - 1] if samples else None,
    }


def _stats(records, *, window, by):
    hours = {"1h": 1, "24h": 24, "7d": 168}
    cutoff = None if window == "all" else datetime.now(UTC) - timedelta(hours=hours[window])
    groups = {}
    emergency_events = {}
    monitored_methods = tuple(GOVERNED_METHODS)
    for record in records:
        when = _timestamp(record.get("ts"))
        if cutoff is not None and (when is None or when < cutoff):
            continue
        event = record.get("event")
        if event in ("EMERGENCY_FREEZE", "EMERGENCY_PANIC", "EMERGENCY_UNFREEZE"):
            emergency_events[event] = emergency_events.get(event, 0) + 1
        decision = _decision(record)
        is_request = (
            (decision == "UNKNOWN" and "approval_id" not in record)
            or event == "APPROVAL_CREATED"
            or (record.get("method") in monitored_methods and decision in ("ALLOW", "DENY")
                and "approval_id" not in record)
        )
        if not is_request and decision != "UNKNOWN" and event not in ("APPROVAL_WAIT", "SANDBOX_STARTED"):
            continue
        key = _identifier(record.get(by)) if by in record else "(none)"
        group = groups.setdefault(key, {
            "requests": 0, "allow": 0, "deny": 0, "require_approval": 0,
            "unknown_blocked": 0, "unknown_requests": 0, "approval_timeouts": 0, "approval": [], "sandbox": [],
        })
        if is_request:
            group["requests"] += 1
            counter = "unknown_requests" if decision == "UNKNOWN" else decision.lower()
            group[counter] += 1
        if decision == "UNKNOWN":
            group["unknown_blocked"] += 1
        duration = _duration(record)
        if event == "APPROVAL_WAIT":
            if duration is not None:
                group["approval"].append(duration)
            if record.get("approval_status") == "EXPIRED" and record.get("code") == -32006:
                group["approval_timeouts"] += 1
        if event == "SANDBOX_STARTED" and duration is not None:
            group["sandbox"].append(duration)
    for group in groups.values():
        total = group["requests"]
        group["blocked_rate"] = (group["deny"] + group["unknown_requests"]) / total if total else 0
        group["approval"] = _timings(group["approval"])
        group["sandbox"] = _timings(group["sandbox"])
    return {"window": window, "by": by, "groups": groups, "emergency_events": emergency_events}


def run_report(args, *, drongo_home, state_dir, env, cwd):
    if args.audit_command == "tail" and args.n < 1:
        raise ConfigError("--n must be a positive integer.")
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    host_env = os.environ if env is None else env
    register_secret_values(
        host_env.get(ref.removeprefix("env:"))
        for server in config.servers.values()
        for ref in server.secrets.values()
    )
    path = config.defaults.audit_log
    records = _iter_records(path) if path.is_file() else ()
    if args.audit_command == "tail":
        kept = deque(maxlen=args.n)
        filters = {field: getattr(args, field) for field in ("server", "tool", "decision", "code")}
        for record in records:
            projected = _project(record)
            if all(value is None or projected.get(key) == value for key, value in filters.items()):
                kept.append(projected)
        if args.as_json:
            print(_encode({"records": list(kept)}))
        else:
            for record in kept:
                print(format_record(record))
            print(f"-- {len(kept)} record(s)")
    else:
        result = _stats(records, window=args.window, by=args.by)
        try:
            result["unknown_unresolved"] = count_unknown_executions(state_dir)
        except StateStoreError as exc:
            print(f"drongo: error: {exc}", file=sys.stderr)
            return 5
        print(json.dumps(result, sort_keys=True, indent=None if args.as_json else 2))
    return EXIT_OK
