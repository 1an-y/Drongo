"""`drongo approve`: the head-less terminal over the one-shot approval queue (SPEC-v0.2 §5).

`approve list` shows what is waiting (after expiring what ran out of time); `allow` and
`deny` are single CAS decisions; `watch` polls for new approvals and answers them with a
key press. Every entry shares the same CAS conditions as the proxy's watchdog, so a human
and a timeout race to exactly one outcome.

Exit codes: 0 success, 1 the approval is gone or no longer PENDING, 3 usage errors (a
`--reason` over the ledger's cap, a non-interactive terminal for `watch`), 5 when
`state.db` is corrupt or unavailable (mapped by the CLI dispatcher).
"""

from __future__ import annotations

import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from drongo.config import ConfigError, EXIT_MISSING_LOCK, EXIT_OK
from drongo.storage import SQLiteWALStateStore, SyncUsageError

#: `decision_reason` cap, shared with the execution ledger (SPEC-v0.2 §5.8).
MAX_REASON_LENGTH = 1000
WATCH_POLL_INTERVAL_S = 0.5


def _remaining_seconds(record: dict[str, Any]) -> int:
    expires = datetime.fromisoformat(record["expires_at"].replace("Z", "+00:00"))
    return max(0, int((expires - datetime.now(UTC)).total_seconds()) + 1)


def _print_pending(record: dict[str, Any]) -> int:
    remaining = _remaining_seconds(record)
    print(
        f"  {record['approval_id']}  server={record['server_name']}  tool={record['tool_name']}  "
        f"expires in {remaining}s"
    )
    print(f"    args: {record['args_preview_redacted']}")
    return remaining


def _reason(reason: str | None) -> str | None:
    """The cleaned reason: absent or blank means none; over the cap is a usage error,
    reported here and signalled by returning `None` after the caller checked the length."""
    if reason is None:
        return None
    return reason.strip() or None


def _reason_is_too_long(reason: str | None) -> bool:
    return reason is not None and len(reason.strip()) > MAX_REASON_LENGTH


def run_approve_list(*, state_dir: Path, as_json: bool) -> int:
    """Expire what ran out of time, then list the still-pending approvals."""
    store = SQLiteWALStateStore(state_dir)
    try:
        store.expire_overdue_approvals()
        pending = store.list_approvals(statuses=("PENDING",), only_unexpired=True)
    finally:
        store.close()

    if as_json:
        import json

        print(
            json.dumps(
                [{**record, "remaining_seconds": _remaining_seconds(record)} for record in pending],
                indent=2,
                sort_keys=True,
            )
        )
        return EXIT_OK

    print(f"pending approvals: {len(pending)}")
    for record in pending:
        _print_pending(record)
    return EXIT_OK


def run_approve_decision(
    *,
    state_dir: Path,
    approval_id: str,
    decision: str,
    reason: str | None,
    lease: str | None = None,
    lease_scope: str | None = None,
    max_lease_ttl_ms: int = 3600000,
) -> int:
    """CAS `PENDING -> APPROVED | DENIED`; refuse anything that is no longer pending."""
    if _reason_is_too_long(reason):
        print(
            f"drongo: error: --reason must be at most {MAX_REASON_LENGTH} characters.",
            file=sys.stderr,
        )
        return 3
    cleaned = _reason(reason)  # absent or blank means "no reason recorded"
    if lease_scope is not None and lease is None:
        raise ConfigError("--lease-scope requires --lease.")
    duration_ms = None
    if lease is not None and lease != "session":
        match = re.fullmatch(r"([1-9][0-9]{0,9})(ms|s|m|h)", lease)
        if match is None:
            raise ConfigError("--lease must be 'session' or a positive duration with ms, s, m or h.")
        units = {"ms": 1, "s": 1000, "m": 60000, "h": 3600000}
        duration_ms = int(match[1]) * units[match[2]]
        if duration_ms > max_lease_ttl_ms:
            raise ConfigError("--lease duration exceeds defaults.max_lease_ttl_ms.")
    store = SQLiteWALStateStore(state_dir)
    try:
        store.expire_overdue_approvals()  # a decision against an expired slot is a refusal
        if lease is not None:
            store.sweep()
            try:
                lease_id = store.grant_lease(
                    approval_id, duration_ms=duration_ms, scope=lease_scope or "tool",
                    decision_reason=cleaned,
                )
            except SyncUsageError as exc:
                raise ConfigError(str(exc)) from exc
            if lease_id is None:
                print(f"drongo: error: approval '{approval_id}' is not eligible for a lease.", file=sys.stderr)
                return EXIT_MISSING_LOCK
            print(f"approved {approval_id}: granted lease {lease_id}")
            return EXIT_OK
        decided = store.decide_approval(
            approval_id,
            status=decision,
            decided_by="cli",
            decision_reason=cleaned,
        )
        if not decided:
            record = store.get_approval(approval_id)
    finally:
        store.close()

    verb = "approved" if decision == "APPROVED" else "denied"
    if decided:
        print(f"{verb} {approval_id}: the proxy forwards the call on its next poll.")
        return EXIT_OK
    if record is None:
        print(f"drongo: error: no approval '{approval_id}'.", file=sys.stderr)
    else:
        print(
            f"drongo: error: approval '{approval_id}' is '{record['status']}', not PENDING; "
            "the decision did not take effect.",
            file=sys.stderr,
        )
    return EXIT_MISSING_LOCK


def run_approve_leases(*, state_dir: Path, as_json: bool) -> int:
    store = SQLiteWALStateStore(state_dir)
    try:
        store.sweep()
        leases = store.list_leases()
    finally:
        store.close()
    if as_json:
        print(json.dumps(leases, sort_keys=True, indent=2))
    else:
        print(f"active leases: {len(leases)}")
        for row in leases:
            lifetime = row["expires_at"] or f"session={row['session_id']}"
            print(f"  {row['lease_id']}  {row['server_name']}.{row['tool_name']}  {row['scope']}  {lifetime}")
    return EXIT_OK


def run_approve_revoke(*, state_dir: Path, lease_id: str | None, all_leases: bool) -> int:
    if (lease_id is None) == (not all_leases):
        raise ConfigError("Supply a lease ID or --all.")
    store = SQLiteWALStateStore(state_dir)
    try:
        revoked = store.revoke_leases(lease_id)
    finally:
        store.close()
    print(f"revoked leases: {revoked}")
    return EXIT_OK if revoked or all_leases else EXIT_MISSING_LOCK


def run_approve_watch(*, state_dir: Path, poll_interval_s: float = WATCH_POLL_INTERVAL_S) -> int:
    """Poll for new PENDING approvals and answer them with y / n / q until Ctrl-C, a `q`
    at a prompt, or EOF at a prompt (SPEC-v0.2 §5.8)."""
    if not sys.stdin.isatty():
        print(
            "drongo: error: `drongo approve watch` needs an interactive terminal "
            "(use `approve list` and `approve allow` / `deny` in scripts).",
            file=sys.stderr,
        )
        return 3
    store = SQLiteWALStateStore(state_dir)
    seen: set[str] = set()
    try:
        while True:
            store.expire_overdue_approvals()
            pending = store.list_approvals(statuses=("PENDING",), only_unexpired=True)
            for record in pending:
                approval_id = record["approval_id"]
                if approval_id in seen:
                    continue
                seen.add(approval_id)
                print("approval needed:")
                _print_pending(record)
                try:
                    answer = input("approve this call? [y/n/q] ").strip().lower()
                except EOFError:
                    print("input closed; leaving the remaining approvals to the watchdog.")
                    return EXIT_OK
                if answer == "q":
                    return EXIT_OK
                if answer not in {"y", "n"}:
                    print("  skipped: answer y, n or q.")
                    continue
                status = "APPROVED" if answer == "y" else "DENIED"
                verb = "approved" if answer == "y" else "denied"
                if store.decide_approval(approval_id, status=status, decided_by="cli"):
                    print(f"  {verb}.")
                else:
                    current = store.get_approval(approval_id)
                    state = current["status"] if current is not None else "gone"
                    print(f"  too late: the approval is '{state}' now.")
            time.sleep(poll_interval_s)
    finally:
        store.close()
