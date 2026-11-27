"""Unit tests for storage: redaction, the 0600 JSONL AuditSink, and the in-memory StateStore."""

from __future__ import annotations

import json
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from drongo.storage import (
    AuditSink,
    InMemoryStateStore,
    REDACTED,
    SessionRecord,
    StateStore,
    StateTransition,
    VerificationRecord,
    is_sensitive_key,
    known_secret_values,
    redact,
    register_secret_values,
    register_secrets_in,
    reset_secret_values,
    scrub_text,
    utc_now_iso,
)

SECRET = "ghp_plainTextSecretValue"
_HEADERS = {"Authorization": "Bearer abc", "X-Api-Key": "k"}


@pytest.mark.parametrize(
    "key, sensitive",
    [
        ("env", True),
        ("ENV", True),
        ("secrets", True),
        ("headers", True),
        ("authorization", True),
        ("cookie", True),
        ("GITHUB_PERSONAL_ACCESS_TOKEN", True),
        ("client_secret", True),
        ("api-key", True),
        ("x-api-key", True),
        ("password1", True),
        ("environment", True),
        ("tool", False),
        ("reason", False),
        ("method", False),
        ("state", False),
        ("envelope", False),  # `env` is matched exactly; only credential words match as sub-words
        ("event", False),
    ],
)
def test_is_sensitive_key(key: str, sensitive: bool) -> None:
    assert is_sensitive_key(key) is sensitive


def test_redact_replaces_values_under_sensitive_keys_recursively() -> None:
    record = {
        "event": "POLICY_DENIED",
        "tool": "delete_file",
        "env": {"PATH": "/bin", "HOME": "/home/alice"},
        "secrets": {"TOKEN": SECRET},
        "headers": _HEADERS,
        "nested": {"inner": [{"api_key": SECRET, "note": "keep"}]},
        "credentials": SECRET,
        "list_of_dicts": [{"password": "hunter2", "ok": True}],
    }

    redacted = redact(record)

    assert redacted["event"] == "POLICY_DENIED" and redacted["tool"] == "delete_file"
    assert redacted["env"] == {"PATH": REDACTED, "HOME": REDACTED}
    assert redacted["secrets"] == {"TOKEN": REDACTED}
    assert redacted["headers"] == {"Authorization": REDACTED, "X-Api-Key": REDACTED}
    assert redacted["nested"] == {"inner": [{"api_key": REDACTED, "note": "keep"}]}
    assert redacted["credentials"] == REDACTED
    assert redacted["list_of_dicts"] == [{"password": REDACTED, "ok": True}]
    assert SECRET not in json.dumps(redacted)
    # The input is left untouched and non-mapping sensitive values redact uniformly.
    assert record["secrets"]["TOKEN"] == SECRET
    assert redact({"token": None}) == {"token": REDACTED}
    assert redact({"env": ["A=1", "B=2"]}) == {"env": [REDACTED, REDACTED]}


def test_redact_leaves_ordinary_scalars_and_containers_alone() -> None:
    value: dict[str, Any] = {"a": 1, "b": [1, 2.5, None, True], "c": {"d": "text"}}
    assert redact(value) == value
    assert redact(5) == 5 and redact("s") == "s" and redact(None) is None


# -- the value layer: known secrets masked where their key is not in sight -----------------


@pytest.fixture(autouse=True)
def _no_registered_secrets() -> Iterator[None]:
    reset_secret_values()
    yield
    reset_secret_values()


def test_secrets_in_client_entries_are_registered_and_masked_in_free_text() -> None:
    entries = {
        "notes": {
            "command": "npx",
            "args": ["-y", "some-server"],
            "env": {"HOME": "/home/alice", "PATH": "/usr/bin", "GITHUB_TOKEN": SECRET},
            "headers": {"X-Auth": "Bearer-abc123"},
            "password": "hunter2",
        }
    }

    register_secrets_in(entries)

    # An ordinary variable such as a home directory is masked by key, but a path that
    # happens to contain it must stay readable; credentials are remembered by value.
    assert known_secret_values() == {SECRET, "Bearer-abc123", "hunter2"}
    message = f"failed to start {SECRET} for /home/alice with Bearer-abc123 (hunter2)"
    assert scrub_text(message) == "failed to start [REDACTED] for /home/alice with [REDACTED] ([REDACTED])"
    assert redact({"error": f"boom {SECRET}", "tool": "read_file"}) == {
        "error": "boom [REDACTED]",
        "tool": "read_file",
    }


def test_registration_skips_what_is_too_short_or_too_common_to_mask_in_text() -> None:
    register_secret_values(["abc", "true", " None ", None, 42, ""])
    assert known_secret_values() == frozenset()
    register_secret_values([SECRET, "sk-live-" + SECRET])
    assert scrub_text(f"key sk-live-{SECRET} then {SECRET}") == "key [REDACTED] then [REDACTED]"
    reset_secret_values()
    assert known_secret_values() == frozenset() and scrub_text(SECRET) == SECRET


def test_audit_sink_masks_known_secret_values_inside_messages(tmp_path: Path) -> None:
    register_secret_values([SECRET])
    path = tmp_path / "audit.jsonl"
    sink = AuditSink(path)

    sink.record("SYNC_RECOVERY_REQUIRED", outcome="DENIED", problems=[f"'{SECRET}' failed"])
    sink.close()

    assert SECRET not in path.read_text(encoding="utf-8")


def _lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_audit_sink_writes_private_redacted_jsonl(tmp_path: Path) -> None:
    path = tmp_path / "state" / "audit.jsonl"
    sink = AuditSink(path)

    entry = sink.record(
        "POLICY_DENIED",
        outcome="DENIED",
        server="mock",
        code=-32003,
        env={"A": "1"},
        secrets={"TOKEN": SECRET},
        headers=_HEADERS,
        reason="default_deny",
    )
    sink.record("TOOL_CALL_ALLOWED", outcome="ALLOWED", server="mock", tool="read_file")
    sink.close()

    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    text = path.read_text(encoding="utf-8")
    assert SECRET not in text and "Bearer abc" not in text and '"A":"1"' not in text
    assert text.isascii() and text.endswith("\n") and "\n\n" not in text
    first, second = _lines(path)
    assert first["event"] == "POLICY_DENIED" and first["outcome"] == "DENIED"
    assert first["ts"] == entry["ts"] and first["ts"].endswith("Z")
    assert first["env"] == {"A": REDACTED} and first["secrets"] == {"TOKEN": REDACTED}
    assert first["headers"] == {"Authorization": REDACTED, "X-Api-Key": REDACTED}
    assert first["reason"] == "default_deny" and first["code"] == -32003
    assert second == {
        "ts": second["ts"], "event": "TOOL_CALL_ALLOWED", "outcome": "ALLOWED", "server": "mock",
        "tool": "read_file",
    }
    assert list(first) == sorted(first)  # deterministic key order


def test_audit_sink_appends_and_tightens_pre_existing_permissions(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    path.chmod(0o666)
    tmp_path.chmod(0o755)

    with AuditSink(path) as sink:
        sink.record("FIRST")
    with AuditSink(path) as sink:
        sink.record("SECOND")

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    assert [line["event"] for line in _lines(path)] == ["FIRST", "SECOND"]


def test_audit_sink_rejects_writes_after_close(tmp_path: Path) -> None:
    sink = AuditSink(tmp_path / "audit.jsonl")
    sink.close()
    sink.close()  # idempotent
    with pytest.raises(RuntimeError, match="closed"):
        sink.record("LATE")


def test_utc_now_iso_is_sortable_utc() -> None:
    stamp = utc_now_iso()
    assert stamp.endswith("Z") and "T" in stamp
    assert utc_now_iso() >= stamp


def test_state_store_tracks_the_authoritative_session_state() -> None:
    store = InMemoryStateStore()
    assert isinstance(store, StateStore)

    session = store.open_session("mock", profile="default", mode="live")
    assert isinstance(session, SessionRecord)
    assert session.state == "STARTING" and session.integrity_verified is False
    assert store.get_session(session.session_id) is session
    assert store.latest_session("mock") is session
    assert store.get_session("nope") is None and store.latest_session("ghost") is None

    store.record_transition(
        session.session_id,
        StateTransition(from_state="STARTING", to_state="VERIFYING_INITIAL", reason="initialized", at="t1"),
        integrity_verified=False,
    )
    store.record_verification(
        session.session_id,
        VerificationRecord(trigger="initial", outcome="ok", detail={"pages": 3}, at="t2"),
    )
    store.record_transition(
        session.session_id,
        StateTransition(from_state="VERIFYING_INITIAL", to_state="READY", reason="passed", at="t3"),
        integrity_verified=True,
    )

    assert session.state == "READY" and session.integrity_verified is True
    assert session.drift_reason is None
    assert [transition.to_state for transition in session.transitions] == ["VERIFYING_INITIAL", "READY"]
    assert session.verifications[0].detail == {"pages": 3}


def test_state_store_keeps_the_drift_reason_and_session_history() -> None:
    store = InMemoryStateStore()
    first = store.open_session("mock", profile="default", mode="live")
    second = store.open_session("mock", profile="coding", mode="drift_locked_stub")

    assert store.latest_session("mock") is second  # most recent wins
    assert store.get_session(first.session_id) is first  # history is kept
    assert (second.profile, second.mode) == ("coding", "drift_locked_stub")

    store.record_transition(
        second.session_id,
        StateTransition(from_state="STARTING", to_state="DRIFT_LOCKED", reason="L1 drift", at="t"),
        integrity_verified=False,
    )
    assert second.state == "DRIFT_LOCKED" and second.drift_reason == "L1 drift"
    store.record_transition(
        second.session_id,
        StateTransition(from_state="DRIFT_LOCKED", to_state="CLOSED", reason="eof", at="t"),
        integrity_verified=False,
    )
    assert second.state == "CLOSED" and second.drift_reason == "L1 drift"  # why it locked is kept


def test_state_store_fails_closed_on_unknown_session_and_outcome() -> None:
    store = InMemoryStateStore()
    transition = StateTransition(from_state="STARTING", to_state="READY", reason="x", at="t")
    with pytest.raises(KeyError, match="Unknown session"):
        store.record_transition("ghost", transition, integrity_verified=True)

    session = store.open_session("mock", profile="default", mode="live")
    with pytest.raises(ValueError, match="Unknown verification outcome"):
        store.record_verification(
            session.session_id, VerificationRecord(trigger="initial", outcome="maybe", detail={}, at="t")
        )
    assert session.verifications == []
