"""M24 kernel acceptance. Native macOS is required to exercise Seatbelt."""

from __future__ import annotations

import asyncio
import json
import stat
import sys
from pathlib import Path

import pytest

from drongo.config import ConfigError, IntegrityConfig, SandboxConfig, ServerConfig
from drongo.process import manager, spawn_server_stdio
from drongo.sandbox import macos

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin", reason="requires native macOS Seatbelt"
)


@pytest.fixture
def profiles(monkeypatch):
    """Inspect the real profile immediately before sandbox-exec opens it."""
    spawn = manager._spawn
    observed = []

    async def inspect(argv, launch_env, cwd, limit, descriptors):
        assert (
            Path(argv[0]) == macos.SANDBOX_EXEC.resolve(strict=True) and argv[1] == "-f"
        )
        path = Path(argv[2])
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        observed.append((path, path.read_text(), argv))
        return await spawn(argv, launch_env, cwd, limit, descriptors)

    monkeypatch.setattr(manager, "_spawn", inspect)
    return observed


def _env(root: Path) -> dict[str, str]:
    return {
        "HOME": str(root / "home"),
        "DRONGO_STATE_DIR": str(root / "home/control/state"),
        "DRONGO_HOME": str(root / "home/config"),
    }


def _server(policy: SandboxConfig, script: str, *args: str) -> ServerConfig:
    return ServerConfig(
        "mock",
        "stdio",
        sys.executable,
        ("-c", script, *args),
        (),
        {},
        {"M24_TEST_SECRET": "env:M24_SOURCE"},
        IntegrityConfig("dev_unpinned"),
        isolation="per-workspace",
        sandbox=policy,
    )


async def test_gt82_native_seatbelt_filesystem_and_profile_confidentiality(
    tmp_path, profiles
):
    root = tmp_path.resolve()
    env = _env(root)
    home = Path(env["HOME"])
    readonly, output = root / "readonly", root / "output"
    secret_targets = [
        Path(env["DRONGO_STATE_DIR"]) / "drongod.token",
        Path(env["DRONGO_HOME"]) / "drongo.lock",
        *(home / name / "secret" for name in (".ssh", ".gnupg", ".aws")),
        root / "private-file",
    ]
    for target in secret_targets:
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_text("synthetic")
    readonly.mkdir()
    (readonly / "present").write_text("read-only")
    output.mkdir()
    escape = output / "secret-alias"
    escape.symlink_to(secret_targets[0])
    secret = "{{SECRET_s4yqdr2f}}"
    script = """
import json, os, sys
from pathlib import Path
blocked = []
for path in json.loads(sys.argv[1]):
    try:
        with open(path, "rb") as stream:
            stream.read()
    except PermissionError:
        try:
            with open(path, "r+b") as stream:
                stream.write(b"unexpected")
        except PermissionError:
            blocked.append(path)
try:
    Path("readonly/present").write_text("unexpected")
except PermissionError:
    readonly_blocked = True
else:
    readonly_blocked = False
try:
    Path("home/control").rename("home/relocated")
except PermissionError:
    rename_blocked = True
else:
    rename_blocked = False
assert Path("readonly/present").read_text() == "read-only"
Path("output/written").write_text("ok")
print(json.dumps([blocked, readonly_blocked, rename_blocked, bool(os.environ.get("M24_TEST_SECRET"))]))
"""
    policy = SandboxConfig(
        enabled=True,
        ro_paths=("${WORKSPACE}/readonly",),
        rw_paths=("${WORKSPACE}",),
        deny_paths=("${WORKSPACE}/private-file",),
    )
    denied = [str(path) for path in (*secret_targets, escape)]
    child = await spawn_server_stdio(
        _server(policy, script, json.dumps(denied)),
        host_env=env,
        cwd=root,
        secrets={"M24_TEST_SECRET": secret},
    )
    try:
        stdout, stderr = await asyncio.wait_for(child.proc.communicate(), 10)
        assert child.returncode == 0, stderr.decode(errors="replace")
        assert json.loads(stdout) == [denied, True, True, True]
        assert (output / "written").read_text() == "ok"
        assert all(path.read_text() == "synthetic" for path in secret_targets)
        assert len(profiles) == 1
        path, profile, argv = profiles[0]
        assert secret not in profile and secret not in " ".join(argv)
        assert not path.parent.exists()
    finally:
        await child.terminate_process_group()


async def test_gt83_native_seatbelt_network_and_live_profile_cleanup(
    tmp_path, profiles
):
    root = tmp_path.resolve()
    accepted = asyncio.Event()

    async def handle(_reader, writer):
        accepted.set()
        writer.write(b"ok")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    listener = await asyncio.start_server(handle, "127.0.0.1", 0)
    script = """
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2) as connection:
        print(connection.recv(2).decode(), flush=True)
except OSError:
    print("blocked", flush=True)
sys.stdin.buffer.read()
"""
    async with listener:
        port = str(listener.sockets[0].getsockname()[1])
        for network, expected in (("none", b"blocked\n"), ("outbound", b"ok\n")):
            child = await spawn_server_stdio(
                _server(SandboxConfig(enabled=True, network=network), script, port),
                host_env=_env(root),
                cwd=root,
                secrets={},
            )
            try:
                assert not profiles[-1][0].parent.exists()
                line = await asyncio.wait_for(child.stdout.readline(), 10)
                if not line:
                    pytest.fail((await child.stderr.read()).decode(errors="replace"))
                assert line == expected and child.returncode is None
                assert accepted.is_set() is (network == "outbound")
            finally:
                await child.terminate_process_group()


async def test_gt83_native_invalid_profile_is_cleaned_without_exec(
    tmp_path, monkeypatch, profiles
):
    root = tmp_path.resolve()
    marker = root / "bare-start"
    monkeypatch.setattr(macos, "compile_seatbelt", lambda *a, **kw: "(version 1\n")
    script = f"from pathlib import Path; Path({str(marker)!r}).touch()"
    with pytest.raises(ConfigError, match="Seatbelt rejected"):
        await spawn_server_stdio(
            _server(SandboxConfig(enabled=True), script),
            host_env=_env(root),
            cwd=root,
            secrets={},
        )
    assert len(profiles) == 1 and not profiles[0][0].parent.exists()
    assert not marker.exists()
