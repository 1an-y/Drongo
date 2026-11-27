"""GT-18: changing a plain `env` value triggers L1 drift (MCP_FS_READONLY "true" -> "false")."""

from __future__ import annotations

from conftest import DrongoSandbox


def test_gt18_plain_env_value_change_is_detected_as_l1_drift(sandbox: DrongoSandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(env={"MCP_FS_READONLY": "true"}))
    locked = sandbox.run("lock", "--trust-new")
    assert locked.code == 0, locked.err
    locked_hash = sandbox.lock_json()["servers"]["mock"]["l1_launch_hash"]

    # The upstream command, args, allowlist and secrets are untouched: only the env value flips.
    sandbox.write_config(sandbox.mock_server_yaml(env={"MCP_FS_READONLY": "false"}))

    spawn_log.clear()
    offline = sandbox.run("verify", "--offline")
    assert offline.code == 2
    assert "L1 launch config: DRIFT" in offline.out
    assert f"locked {locked_hash}" in offline.out
    assert spawn_log == []

    spawn_log.clear()
    online = sandbox.run("verify")
    assert online.code == 2  # reported as drift, not as an untrusted probe
    assert "L1 launch config: DRIFT" in online.out
    assert spawn_log == []  # config and lock disagree, so nothing is started

    # Re-locking the changed config needs explicit consent: its L1 hash is not trusted.
    assert sandbox.run("lock").code == 6
    assert spawn_log == []

    # Control: restoring the value clears the drift, and offline commands are never blocked.
    sandbox.write_config(sandbox.mock_server_yaml(env={"MCP_FS_READONLY": "true"}))
    assert sandbox.run("verify", "--offline").code == 0
    assert sandbox.run("tokens").code == 0
