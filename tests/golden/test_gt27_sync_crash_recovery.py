"""GT-27 and GT-28 exercise recovery across actual process restarts."""

from __future__ import annotations

import hashlib
import json
import signal

import pytest
from conftest import CLIENT_ORDER, DrongoSandbox

_CRASH_AFTER_REPLACE = """
import os
import signal
import drongo.sync.engine as engine

write = engine.atomic_write_bytes

def write_then_kill(path, data, *, mode=None):
    write(path, data, mode=mode)
    os.kill(os.getpid(), signal.SIGKILL)

engine.atomic_write_bytes = write_then_kill
"""


@pytest.fixture
def interrupted_sync(sandbox: DrongoSandbox) -> dict[str, bytes]:
    sandbox.write_config(sandbox.mock_server_yaml(), clients=CLIENT_ORDER)
    before = {name: sandbox.write_client(name, {}).read_bytes() for name in CLIENT_ORDER}
    stopped = sandbox.run_patched(_CRASH_AFTER_REPLACE, "sync", "--all")
    assert stopped.returncode == -signal.SIGKILL, stopped.stderr
    (tx,) = sandbox.state_json("sync-journal.json")["transactions"]
    first = tx["clients"]["claude_code"]
    assert tx["state"] == "APPLYING" and first["applied"] is False
    assert first["before_sha256"] == hashlib.sha256(before["claude_code"]).hexdigest()
    written = sandbox.client_paths["claude_code"].read_bytes()
    assert written != before["claude_code"]
    assert first["after_sha256"] == hashlib.sha256(written).hexdigest()
    assert all(sandbox.client_paths[name].read_bytes() == before[name] for name in CLIENT_ORDER[1:])
    return before


def test_gt27_sigkill_after_first_replace_requires_recovery(
    sandbox: DrongoSandbox, interrupted_sync: dict[str, bytes]
) -> None:
    blocked = sandbox.run_process("sync")
    assert blocked.returncode == 5 and "--recover" in blocked.stderr
    assert sandbox.journal_states() == ["APPLYING"]

    assert sandbox.run_process("trust", "server", "mock").returncode == 0
    plan = sandbox.run_process("plan", "--json")
    assert plan.returncode == 5
    assert "--recover" in json.loads(plan.stdout)["sync"]["journal_error"]

    recovered = sandbox.run_process("sync", "--recover")
    assert recovered.returncode == 0, recovered.stderr
    assert "restored: claude_code" in recovered.stdout
    assert {name: path.read_bytes() for name, path in sandbox.client_paths.items()} == interrupted_sync
    assert sandbox.journal_states() == ["ROLLED_BACK"]
    assert sandbox.sync_state() == {}
    assert sandbox.run_process("sync").returncode == 0
    assert sandbox.journal_states() == ["ROLLED_BACK", "COMMITTED"]


@pytest.mark.parametrize("decision", ["--force", "--abandon"])
def test_gt28_recovery_conflict_preserves_external_edit_until_explicit_decision(
    sandbox: DrongoSandbox, interrupted_sync: dict[str, bytes], decision: str
) -> None:
    path = sandbox.client_paths["claude_code"]
    current = json.loads(path.read_bytes())
    current["mcpServers"]["mock"]["args"].append("--external")
    edited = json.dumps(current).encode()
    path.write_bytes(edited)

    blocked = sandbox.run_process("sync", "--recover")
    assert blocked.returncode == 5, blocked.stderr
    assert path.read_bytes() == edited
    assert sandbox.journal_states() == ["RECOVERY_REQUIRED"]
    (tx,) = sandbox.state_json("sync-journal.json")["transactions"]
    assert tx["clients"]["claude_code"]["backup"] in blocked.stderr
    assert "mock" in blocked.stderr and "--external" not in blocked.stderr
    assert "--force" in blocked.stderr and "--abandon" in blocked.stderr
    assert sandbox.run_process("sync", "--all").returncode == 5
    assert sandbox.run_process("sync", "--recover").returncode == 5

    resolved = sandbox.run_process("sync", "--recover", decision)
    assert resolved.returncode == 0, resolved.stderr
    if decision == "--force":
        assert path.read_bytes() == interrupted_sync["claude_code"]
        assert sandbox.journal_states() == ["ROLLED_BACK"]
    else:
        assert path.read_bytes() == edited
        assert sandbox.journal_states() == ["ABANDONED"]
