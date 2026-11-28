"""GT-45: a v0.1.0 installation upgrades to v0.2.0 without touching a byte (SPEC-v0.2 §10.5).

A `drongo.yaml`, a codex client config and a `drongo.lock` written in the pure v0.1.0
shape -- no `require_approval`, no `extra_require_approval`, no `approval_timeout_ms` --
run under the v0.2 program: `verify --offline`, `tokens`, `plan`, `sync` (adopt) and
`sync --dry-run` behave exactly as before, and the first `wrap` creates the `0600`
`state.db` next to the existing state files without changing the lock or the config.
Policy rules never enter the launch hash: adding `require_approval` afterwards leaves
`l1_launch_hash` and the lock untouched, and the v0.1 config still verifies.
"""

from __future__ import annotations

import stat
from pathlib import Path

import asyncio

from conftest import DrongoSandbox, error_code, lock_for_wrap, wrapped

V01_PROFILES = """  default:
    description: "Read-only baseline (pure v0.1.0 shape)"
    servers: ["mock"]
    allow: ["mock.read_*"]
    deny: []

  coding:
    description: "Read and write"
    servers: ["mock"]
    allow: ["mock.read_*", "mock.write_*"]
    deny: ["mock.delete_*"]
"""

V01_PROFILES_WITH_APPROVAL = V01_PROFILES.replace(
    '    description: "Read-only baseline (pure v0.1.0 shape)"\n    servers: ["mock"]\n    allow: ["mock.read_*"]\n    deny: []',
    '    description: "Read-only baseline (pure v0.1.0 shape)"\n    servers: ["mock"]\n    allow: ["mock.read_*"]\n    deny: []\n    require_approval: ["mock.write_*"]',
)
V02_FIELDS = ("require_approval", "extra_require_approval", "approval_timeout_ms")


def _assert_pure_v01(text: str) -> None:
    for field in V02_FIELDS:
        assert field not in text, field


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _v01_client_file(sandbox: DrongoSandbox) -> None:
    from conftest import render_client_file

    path = sandbox.client_paths["codex"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(render_client_file("codex", {"notes": {"command": "npx", "args": ["-y", "notes-server"]}}))
    path.chmod(0o644)


async def test_gt45_v01_config_and_lock_upgrade_without_a_byte(sandbox: DrongoSandbox, spawn_log: list) -> None:
    # A pure v0.1.0 installation: no client adoption yet, no approval fields anywhere.
    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=V01_PROFILES, clients=("codex",))
    _v01_client_file(sandbox)
    _assert_pure_v01(sandbox.config_path.read_text(encoding="utf-8"))

    locked = await sandbox.run_async("lock", "--trust-new")
    assert locked.code == 0, locked.err
    lock_bytes_before = sandbox.lock_path.read_bytes()
    l1_hash_before = sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"]
    config_before = sandbox.config_path.read_text(encoding="utf-8")

    # The four CLI surfaces a v0.1 user runs, under the v0.2 program.
    verified = sandbox.run("verify", "--offline")  # offline: no probe, no event loop
    tokens = sandbox.run("tokens")
    adopted = sandbox.run("sync", "--all", "--adopt")
    # `plan` probes online by default; its asyncio.run needs a thread of its own here.
    planned_after_adopt = await asyncio.to_thread(sandbox.run, "plan")
    dry_run = sandbox.run("sync", "--dry-run", "--all")

    assert verified.code == 0, verified.err
    assert tokens.code == 0, tokens.err
    assert adopted.code == 0, adopted.err
    assert planned_after_adopt.code == 0, planned_after_adopt.out + planned_after_adopt.err
    assert "nothing to change" in planned_after_adopt.out
    assert dry_run.code == 0, dry_run.err
    assert "nothing was written" in dry_run.out and "NOOP" in dry_run.out  # the adopted state is already what sync would write

    files_before = {p.name for p in sandbox.state_dir.iterdir()}

    # The first `wrap` creates the authoritative state store next to the existing files.
    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]  # v0.1 visibility: ALLOW only
        assert (await proxy.call_tool("read_file")).error is None
        denied = await proxy.call_tool("delete_file")
        assert error_code(denied) == -32003  # the same default-deny as v0.1

        assert sandbox.state_dir.exists()
        assert _mode(sandbox.state_dir) == 0o700
        assert _mode(sandbox.state_dir / "state.db") == 0o600
        assert _mode(sandbox.audit_path) == 0o600
        files_after = {p.name for p in sandbox.state_dir.iterdir()}
        assert files_before <= files_after  # nothing the v0.1 install had was removed
        assert files_after - files_before <= {"state.db", "state.db-wal", "state.db-shm"}

    assert proxy.exit_code == 0
    # Neither the lock nor the config moved; the new store coexists with the old files.
    assert sandbox.lock_path.read_bytes() == lock_bytes_before
    assert sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"] == l1_hash_before
    assert sandbox.config_path.read_text(encoding="utf-8") == config_before
    assert verified.code == 0

    # Policy is not part of the launch hash: adding require_approval leaves lock and
    # trust valid, so the same v0.1 lock keeps verifying.
    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=V01_PROFILES_WITH_APPROVAL, clients=("codex",)
    )
    assert sandbox.config_path.read_text(encoding="utf-8").count("require_approval:") == 1
    verified_after = sandbox.run("verify", "--offline")

    assert verified_after.code == 0, verified_after.err
    assert sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"] == l1_hash_before
    assert sandbox.lock_path.read_bytes() == lock_bytes_before


def test_gt45_plan_reports_pending_client_changes_as_changes_not_errors(sandbox: DrongoSandbox) -> None:
    """Without adoption, plan reports the pending client work as exit 2 -- the v0.1
    meaning of "changes pending", not a failure."""
    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=V01_PROFILES, clients=("codex",))
    _v01_client_file(sandbox)
    sandbox.run("trust", "server", "mock")
    sandbox.run("lock", "--trust-new")

    planned = sandbox.run("plan")

    assert planned.code == 2
    assert "client file(s) to change" in planned.out and "exit code 2)" in planned.out
    assert not sandbox.state_dir.exists() or not (sandbox.state_dir / "state.db").exists()
