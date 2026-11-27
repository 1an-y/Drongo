"""GT-19: changing a secret reference triggers drift; the secret value never leaks anywhere."""

from __future__ import annotations

from conftest import DrongoSandbox

SECRET_VALUE = "ghp_superSecretTokenValue_0123456789"
OTHER_VALUE = "ghp_otherSecretValue_0987654321"


def _private_state_text(sandbox: DrongoSandbox) -> str:
    parts = [sandbox.lock_path.read_text(encoding="utf-8")]
    for filename in ("trusted-servers.json", "local-exec-pins.json"):
        path = sandbox.state_dir / filename
        if path.exists():
            parts.append(path.read_text(encoding="utf-8"))
    return "\n".join(parts)


def test_gt19_secret_reference_change_is_detected_and_values_never_leak(
    sandbox: DrongoSandbox, spawn_log
) -> None:
    sandbox.env.update({"GITHUB_PAT": SECRET_VALUE, "OTHER_TOKEN": OTHER_VALUE})
    original = sandbox.mock_server_yaml(
        secrets={"GITHUB_PERSONAL_ACCESS_TOKEN": "env:GITHUB_PAT"}
    )
    sandbox.write_config(original)

    locked = sandbox.run("lock", "--trust-new")
    assert locked.code == 0, locked.err
    assert "env:GITHUB_PAT" not in _private_state_text(sandbox)  # only the hash is stored
    assert SECRET_VALUE not in _private_state_text(sandbox) + locked.out + locked.err

    # Reference source swapped: env:GITHUB_PAT -> env:OTHER_TOKEN.
    sandbox.write_config(
        sandbox.mock_server_yaml(secrets={"GITHUB_PERSONAL_ACCESS_TOKEN": "env:OTHER_TOKEN"})
    )

    spawn_log.clear()
    offline = sandbox.run("verify", "--offline")
    assert offline.code == 2
    assert "L1 launch config: DRIFT" in offline.out
    assert spawn_log == []

    online = sandbox.run("verify")
    assert online.code == 2
    assert "L1 launch config: DRIFT" in online.out
    assert spawn_log == []
    for secret in (SECRET_VALUE, OTHER_VALUE):
        assert secret not in offline.out + offline.err + online.out + online.err
        assert secret not in _private_state_text(sandbox)

    # Rotating the secret value itself is not drift: L1 covers the reference name only.
    sandbox.write_config(original)
    sandbox.env["GITHUB_PAT"] = "ghp_rotatedValue_2468"
    assert sandbox.run("verify", "--offline").code == 0

    # A missing secret fails closed with Exit 3 only when that server must be launched.
    del sandbox.env["GITHUB_PAT"]
    spawn_log.clear()
    missing = sandbox.run("verify")
    assert missing.code == 3
    assert "GITHUB_PAT" in missing.err
    assert spawn_log == []  # resolved before the process is started
    assert sandbox.run("verify", "--offline").code == 0
    assert sandbox.run("tokens").code == 0
