"""Unit tests for the M09 approval runtime: the masked preview, the visible-tool filter,
the approval timeout configuration, and the approval CLI (list / allow / deny / watch)."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest
from conftest import DrongoSandbox

from drongo.config import load_config
from drongo.policy import DecisionAction, EffectivePolicy, PolicyEngine, ProfilePolicy
from drongo.runtime.session import APPROVAL_PREVIEW_LIMIT, _args_preview
from drongo.storage import SQLiteWALStateStore

SECRET = "super-secret-env-value-9182"
FUTURE = "2099-01-01T00:00:00.000000Z"
NOW = "2026-06-01T12:00:00.000000Z"
ARGS_HASH = "sha256:" + "b" * 64


# -- the masked preview -------------------------------------------------------------------


def test_args_preview_keeps_keys_masks_sensitive_values() -> None:
    preview = _args_preview({"path": "/tmp/report.md", "password": "hunter2", "mode": "overwrite"})

    assert json.loads(preview) == {
        "path": "/tmp/report.md",
        "password": "[REDACTED]",
        "mode": "overwrite",
    }


def test_args_preview_masks_known_secret_values_in_free_text() -> None:
    from drongo.storage import register_secret_values, reset_secret_values

    register_secret_values([SECRET])
    try:
        preview = _args_preview({"note": f"token is {SECRET}", "target": "/tmp"})

        assert SECRET not in preview and "[REDACTED]" in preview
        assert json.loads(preview)["target"] == "/tmp"
    finally:
        reset_secret_values()


def test_args_preview_is_hard_capped_at_512_characters() -> None:
    preview = _args_preview({"pad": "x" * 4000})

    assert len(preview) == APPROVAL_PREVIEW_LIMIT
    assert preview.endswith("…[truncated]")


# -- the approval timeout configuration ---------------------------------------------------


def _config_yaml(extra: str = "") -> str:
    return (
        'schema_version: "0.1"\n'
        "defaults:\n"
        '  profile: "default"\n'
        '  on_unknown_tool: "deny"\n'
        '  on_drift: "block"\n'
        '  on_list_changed: "reverify"\n'
        "  probe_timeout_ms: 8000\n"
        f"{extra}"
        '  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"\n'
        "servers: {}\n"
        "profiles:\n"
        '  default:\n    description: "x"\n    servers: []\n    allow: []\n    deny: []\n'
    )


@pytest.mark.parametrize("value", ["0", "-1000", '"soon"', "1.5"])
def test_approval_timeout_must_be_a_positive_integer(tmp_path: Path, value: str) -> None:
    path = tmp_path / "drongo.yaml"
    path.write_text(_config_yaml(f"  approval_timeout_ms: {value}\n"), encoding="utf-8")

    with pytest.raises(Exception) as exc_info:
        load_config(path, env={"HOME": str(tmp_path), "DRONGO_STATE_DIR": str(tmp_path / "state")})

    assert "approval_timeout_ms" in str(exc_info.value)


def test_approval_timeout_defaults_to_60000_and_accepts_an_override(tmp_path: Path) -> None:
    path = tmp_path / "drongo.yaml"
    path.write_text(_config_yaml(), encoding="utf-8")
    assert load_config(path, env={"HOME": str(tmp_path)}).defaults.approval_timeout_ms == 60000

    path.write_text(_config_yaml("  approval_timeout_ms: 250\n"), encoding="utf-8")
    assert load_config(path, env={"HOME": str(tmp_path)}).defaults.approval_timeout_ms == 250


# -- the visible-tool filter ----------------------------------------------------------------


def test_visible_tools_offers_everything_that_is_not_denied() -> None:
    user = ProfilePolicy(
        "user",
        frozenset({"github"}),
        allow=("github.*",),
        deny=("github.delete_*",),
        require_approval=("github.write_*",),
    )
    effective = EffectivePolicy(user)
    tools = ["read_file", "write_file", "delete_file"]

    assert PolicyEngine.visible_tools(effective, "github", tools) == ["read_file", "write_file"]
    # The token estimate's ALLOW-only helper stays available for comparisons.
    assert PolicyEngine.filter_tools(effective, "github", tools) == ["read_file"]


def test_visible_tools_matches_the_decision_actions() -> None:
    user = ProfilePolicy("user", frozenset({"test"}), allow=("test.read_*",), deny=(), require_approval=("test.write",))
    effective = EffectivePolicy(user)

    for tool, expected in (("read_file", True), ("write", True), ("absent", False)):
        decision = PolicyEngine.evaluate(effective, "test", tool)
        assert (decision.action is not DecisionAction.DENY) is expected, tool


# -- the approval CLI -----------------------------------------------------------------------


def _pending(sandbox: DrongoSandbox, approval_id: str = "a1", *, expires_at: str = FUTURE) -> None:
    store = SQLiteWALStateStore(sandbox.state_dir)
    session = store.open_session("mock", profile="default", mode="live").session_id
    store.record_approval(
        approval_id,
        session_id=session,
        server_name="mock",
        tool_name="write_file",
        l3_tool_hash="sha256:" + "a" * 64,
        args_jcs_sha256=ARGS_HASH,
        args_preview_redacted='{"path": "/tmp/x", "password": "[REDACTED]"}',
        created_at=NOW,
        expires_at=expires_at,
    )
    store.close()


def test_approve_list_shows_pending_with_masked_preview_and_time_left(sandbox: DrongoSandbox) -> None:
    _pending(sandbox, "a1")
    _pending(sandbox, "a2")

    listed = sandbox.run("approve", "list")
    as_json = sandbox.run("approve", "list", "--json")

    assert listed.code == 0, listed.err
    assert "pending approvals: 2" in listed.out
    assert "tool=write_file" in listed.out and "expires in" in listed.out
    assert '"path": "/tmp/x"' in listed.out and "[REDACTED]" in listed.out
    document = json.loads(as_json.out)
    assert sorted(row["approval_id"] for row in document) == ["a1", "a2"]
    assert all(row["remaining_seconds"] > 0 for row in document)


def test_approve_allow_and_deny_are_single_shot_cas_decisions(sandbox: DrongoSandbox) -> None:
    _pending(sandbox, "a1")

    allowed = sandbox.run("approve", "allow", "a1", "--reason", "verified the target path")
    again = sandbox.run("approve", "allow", "a1")
    missing = sandbox.run("approve", "allow", "no-such")

    assert allowed.code == 0, allowed.err
    assert again.code == 1 and "is 'APPROVED'" in again.err  # consumption happens at dispatch
    assert missing.code == 1 and "no approval 'no-such'" in missing.err

    store = SQLiteWALStateStore(sandbox.state_dir)
    record = store.get_approval("a1")
    store.close()
    assert record["status"] == "APPROVED"
    assert (record["decided_by"], record["decision_reason"]) == ("cli", "verified the target path")


def test_approve_deny_records_the_reason_and_refuses_expired_slots(sandbox: DrongoSandbox) -> None:
    _pending(sandbox, "live")
    _pending(sandbox, "old", expires_at=NOW)  # already past its deadline

    denied = sandbox.run("approve", "deny", "live", "--reason", "too dangerous")
    expired = sandbox.run("approve", "deny", "old")  # expire-first turns this into a refusal
    missing_note = sandbox.run("approve", "deny", "live", "--reason", "   ")

    assert denied.code == 0, denied.err
    assert expired.code == 1 and "is 'EXPIRED'" in expired.err
    assert missing_note.code == 1 and "is 'DENIED'" in missing_note.err

    store = SQLiteWALStateStore(sandbox.state_dir)
    records = {record["approval_id"]: record["status"] for record in store.list_approvals()}
    reason = store.get_approval("live")["decision_reason"]
    store.close()
    assert records == {"live": "DENIED", "old": "EXPIRED"}
    assert reason == "too dangerous"


def test_approve_reason_over_the_cap_is_a_usage_error(sandbox: DrongoSandbox) -> None:
    _pending(sandbox, "a1")

    result = sandbox.run("approve", "allow", "a1", "--reason", "x" * 1001)

    assert result.code == 3 and "at most 1000 characters" in result.err
    store = SQLiteWALStateStore(sandbox.state_dir)
    assert store.get_approval("a1")["status"] == "PENDING"  # nothing was decided
    store.close()


class _ScriptedStdin:
    """A terminal-looking stdin that answers the watch prompts line by line."""

    def __init__(self, lines: list[str]) -> None:
        self._lines = iter(lines)

    def isatty(self) -> bool:  # noqa: D105 - protocol shim
        return True

    def readline(self) -> str:
        try:
            return next(self._lines)
        except StopIteration:
            raise EOFError from None


class _WatchdogWinsStore(SQLiteWALStateStore):
    """Stands in for the watchdog firing exactly between the prompt and the human's CAS."""

    def decide_approval(self, approval_id: str, *, status: str, **kwargs: object) -> bool:
        with raw_connection(self.db_path) as conn:
            with conn:
                conn.execute(
                    "UPDATE approvals SET expires_at = ? "
                    "WHERE approval_id = ? AND status = 'PENDING'",
                    ("2020-01-01T00:00:00.000000Z", approval_id),
                )
        self.expire_overdue_approvals()
        return SQLiteWALStateStore.decide_approval(self, approval_id, status=status, **kwargs)


@contextlib.contextmanager
def raw_connection(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    try:
        yield conn
    finally:
        conn.close()


def test_approve_watch_answers_new_approvals_and_leaves_on_q(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pending(sandbox, "a1")
    _pending(sandbox, "a2")  # a second slot, so the prompts reach the final `q`
    monkeypatch.setattr(sys, "stdin", _ScriptedStdin(["y", "q"]))

    watched = sandbox.run("approve", "watch")

    assert watched.code == 0, watched.err
    assert watched.out.count("approval needed") == 2
    assert watched.out.count("approved.") == 1
    store = SQLiteWALStateStore(sandbox.state_dir)
    records = {record["approval_id"]: record["status"] for record in store.list_approvals()}
    store.close()
    assert records == {"a1": "APPROVED", "a2": "PENDING"}  # q leaves the rest to the watchdog


def test_approve_watch_reports_a_lost_race_instead_of_deciding(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pending(sandbox, "a1")
    _pending(sandbox, "a2")  # the second slot gives the prompts a way to reach `q`
    monkeypatch.setattr(sys, "stdin", _ScriptedStdin(["y", "q"]))
    monkeypatch.setattr(
        "drongo.cli.approve_cmd.SQLiteWALStateStore",
        lambda state_dir, **kwargs: _WatchdogWinsStore(state_dir, **kwargs),
    )

    watched = sandbox.run("approve", "watch")

    assert watched.code == 0, watched.err
    assert "approval needed" in watched.out
    assert "too late: the approval is 'EXPIRED' now." in watched.out
    store = SQLiteWALStateStore(sandbox.state_dir)
    records = {record["approval_id"]: record["status"] for record in store.list_approvals()}
    store.close()
    assert records == {"a1": "EXPIRED", "a2": "PENDING"}


def test_approve_watch_exits_cleanly_at_a_prompt_eof(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pending(sandbox, "a1")
    _pending(sandbox, "a2")  # one answer, then the scripted input ends at the next prompt
    monkeypatch.setattr(sys, "stdin", _ScriptedStdin(["y"]))

    eof = sandbox.run("approve", "watch")

    assert eof.code == 0 and "input closed" in eof.out
    store = SQLiteWALStateStore(sandbox.state_dir)
    records = {record["approval_id"]: record["status"] for record in store.list_approvals()}
    store.close()
    assert records == {"a1": "APPROVED", "a2": "PENDING"}  # the watchdog takes the rest


def test_approve_watch_refuses_a_non_interactive_terminal(sandbox: DrongoSandbox) -> None:
    # Under sandbox.run, sys.stdin is pytest's non-tty stand-in.
    refused = sandbox.run("approve", "watch")

    assert refused.code == 3 and "interactive terminal" in refused.err
    assert refused.out == ""


def test_approve_refuses_a_broken_ledger_with_5(sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch) -> None:
    SQLiteWALStateStore(sandbox.state_dir).close()
    with raw_connection(sandbox.state_dir / "state.db") as conn:
        with conn:
            conn.execute("INSERT INTO schema_migrations VALUES (99, '2026-01-01T00:00:00Z')")

    for argv in (("approve", "list"), ("approve", "allow", "a1"), ("approve", "watch")):
        if argv[-1] == "watch":
            monkeypatch.setattr(sys, "stdin", _ScriptedStdin(["q"]))
        result = sandbox.run(*argv)
        monkeypatch.undo()
        assert result.code == 5 and "newer Drongo" in result.err, argv
