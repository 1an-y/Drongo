"""GT-10: a file that someone else rewrote between the preflight read and the write is never overwritten.

Claude Code saves `.claude.json` on its own (a project was opened, a counter bumped). When
that happens after Drongo read the file and before Drongo replaces it, the compare-and-swap
check refuses the write: nothing is lost, the external edit is what stays, and the next sync
starts from it.
"""

from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path
from typing import Any

import pytest
from conftest import DrongoSandbox, unmanaged_entry

from drongo.sync.engine import SyncEngine
from drongo.sync.errors import ERR_CONCURRENT_MODIFICATION
from drongo.sync.journal import ROLLED_BACK

NEW_PROJECT = {"allowedTools": ["Bash"], "lastCost": {"total_input_tokens": 12}}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_gt10_external_rewrite_between_read_and_write_is_caught_by_the_cas(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), clients=("claude_code",))
    path = sandbox.write_client("claude_code", {"notes": unmanaged_entry()})
    path.chmod(0o600)
    original_sha256 = _sha256(path)

    # What Claude Code itself writes while Drongo is between its read and its write.
    saved_by_claude: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    saved_by_claude["numStartups"] = 8
    saved_by_claude["projects"]["/home/alice/second-project"] = NEW_PROJECT
    external = (json.dumps(saved_by_claude, indent=2) + "\n").encode("utf-8")
    real_check = SyncEngine._check_unchanged

    def save_then_check(self: SyncEngine, client: Any) -> None:
        path.write_bytes(external)
        real_check(self, client)

    monkeypatch.setattr(SyncEngine, "_check_unchanged", save_then_check)

    result = sandbox.run("sync", "--client", "claude_code")

    assert result.code == 5, result.out
    assert ERR_CONCURRENT_MODIFICATION in result.err and "rolled back" in result.err
    assert path.read_bytes() == external  # the external change is what stays, byte for byte
    assert "mock" not in sandbox.client_entries("claude_code")  # nothing of Drongo's was written
    assert sandbox.sync_state() == {} and sandbox.journal_states() == [ROLLED_BACK]
    assert not (sandbox.state_dir / "backups").exists()  # refused before a backup was made

    # The next sync starts from what is on disk now and keeps Claude Code's changes.
    monkeypatch.undo()
    again = sandbox.run("sync", "--client", "claude_code")

    assert again.code == 0, again.err
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["numStartups"] == 8
    assert document["projects"]["/home/alice/second-project"] == NEW_PROJECT
    assert document["mcpServers"]["mock"] == {"type": "stdio", "command": "drongo", "args": ["wrap", "mock"]}
    assert _sha256(path) != original_sha256
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
