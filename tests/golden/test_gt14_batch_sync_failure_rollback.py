"""GT-14: when one client's write fails, the batch is rolled back automatically.

`drongo sync --all` writes `claude_code` (the first client by name) and then fails on
`codex` (the disk is full). Drongo puts `.claude.json` back from the 0600 backup it made
just before, to the very bytes it had, and the journal ends in ROLLED_BACK.
"""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path
from typing import Any

import pytest
from conftest import CLIENT_ORDER, DrongoSandbox, unmanaged_entry

import drongo.sync.engine as engine_module
from drongo.sync.journal import ROLLED_BACK

SECRET = "ghp_plaintextInAnUnmanagedEntry"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_gt14_a_failed_client_rolls_back_the_ones_written_before_it(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml() + sandbox.mock_server_yaml(name="other"), clients=CLIENT_ORDER
    )
    for name in CLIENT_ORDER:
        sandbox.write_client(
            name, {"notes": {**unmanaged_entry(), "env": {"NOTES_TOKEN": SECRET}}}, mode=0o600
        )
    before = {name: _sha256(sandbox.client_paths[name]) for name in CLIENT_ORDER}
    real_write = engine_module.atomic_write_bytes

    def write_until_the_disk_is_full(path: Path, data: bytes, *, mode: int | None = None) -> None:
        if path == sandbox.client_paths["codex"]:
            raise OSError(28, "No space left on device")
        real_write(path, data, mode=mode)

    monkeypatch.setattr(engine_module, "atomic_write_bytes", write_until_the_disk_is_full)

    result = sandbox.run("sync", "--all")

    assert result.code == 5, result.out
    assert "No space left on device" in result.err and "rolled back" in result.err
    # `.claude.json` was written, and is back to its original SHA-256, byte for byte.
    claude = sandbox.client_paths["claude_code"]
    assert _sha256(claude) == before["claude_code"]
    assert stat.S_IMODE(claude.stat().st_mode) == 0o600
    # The two clients after the failing one were never reached.
    assert _sha256(sandbox.client_paths["codex"]) == before["codex"]
    assert _sha256(sandbox.client_paths["vscode"]) == before["vscode"]

    # It was restored from the private backup taken right before the write.
    (backup,) = (sandbox.state_dir / "backups" / "claude_code").glob("*.bak")
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert hashlib.sha256(backup.read_bytes()).hexdigest() == before["claude_code"]
    (tx,) = sandbox.state_json("sync-journal.json")["transactions"]
    record: dict[str, Any] = tx["clients"]["claude_code"]
    assert tx["state"] == ROLLED_BACK and "No space left on device" in tx["error"]
    assert record["backup"] == str(backup) and record["applied"] is False
    assert record["before_sha256"] == before["claude_code"]
    assert record["after_sha256"] != before["claude_code"]

    # Drongo's own records say it owns nothing, and the audit tells the story without the secret.
    assert sandbox.sync_state() == {}
    audit = sandbox.audit_path.read_text(encoding="utf-8")
    assert [record["event"] for record in sandbox.audit_records()] == ["SYNC_ROLLED_BACK"]
    assert '"restored":["claude_code"]' in audit and SECRET not in audit
    assert SECRET not in result.out + result.err

    # Once the disk has room again the same sync goes through.
    monkeypatch.undo()
    done = sandbox.run("sync", "--all")
    assert done.code == 0, done.err
    assert all(_sha256(sandbox.client_paths[name]) != before[name] for name in CLIENT_ORDER)
