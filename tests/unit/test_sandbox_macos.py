"""Cross-platform checks for Seatbelt compilation and the launch handshake."""

from __future__ import annotations

import asyncio
import json
import stat
import sys
import venv
from dataclasses import replace
from pathlib import Path

import pytest

from drongo import sandbox as dispatch
from drongo.config import ConfigError, IntegrityConfig, SandboxConfig, ServerConfig
from drongo.process import env, manager, spawn_server_stdio
from drongo.sandbox import macos


def _context(tmp_path: Path) -> dict[str, str]:
    return {
        "HOME": str(tmp_path / "home"),
        "WORKSPACE": str(tmp_path),
        "DRONGO_STATE_DIR": str(tmp_path / "home/control/state"),
    }


def _server(script: str = "print('upstream')") -> ServerConfig:
    return ServerConfig(
        "mock",
        "stdio",
        sys.executable,
        ("-c", script),
        (),
        {},
        {"M24_TEST_SECRET": "env:M24_SOURCE"},
        IntegrityConfig("dev_unpinned"),
        sandbox=SandboxConfig(enabled=True),
    )


def test_seatbelt_canonicalizes_system_alias_without_granting_symlink_suffix(
    tmp_path, monkeypatch
):
    actual = tmp_path / "private/var"
    actual.mkdir(parents=True)
    (actual / "output").mkdir()
    alias = tmp_path / "var"
    alias.symlink_to(actual)
    (actual / "jump").symlink_to(tmp_path)
    monkeypatch.setattr(macos, "_SYSTEM_ALIASES", ((alias, actual),))
    context = _context(tmp_path)

    assert macos._grant(str(alias / "output"), context) == actual / "output"
    with pytest.raises(ConfigError, match="symbolic link"):
        macos._grant(str(alias / "jump"), context)
    with pytest.raises(ConfigError, match="symbolic link"):
        macos._grant(str(actual / "jump"), context)


def test_seatbelt_compiles_precise_grants_and_protection(tmp_path):
    writable = tmp_path / "home"
    readonly = writable / 'ro"quoted'
    writable.mkdir()
    readonly.mkdir()
    context = _context(tmp_path)
    policy = SandboxConfig(
        enabled=True,
        ro_paths=(str(readonly),),
        rw_paths=(str(writable),),
        deny_paths=(str(writable / "blocked"),),
        env_passthrough=("M24_SECRET_NAME",),
    )
    profile = macos.compile_seatbelt(
        policy,
        Path(sys.executable),
        context=context,
        drongo_home=writable / "config",
        workspace_bound=False,
    )
    assert profile.startswith("(version 1)\n(deny default)\n")
    quoted = json.dumps(str(readonly))
    assert f"(allow file-read* file-test-existence (literal {quoted}) (subpath {quoted}))" in profile
    assert f"(allow file-write* (literal {quoted})" not in profile
    assert f"(deny file-write* (literal {quoted}) (subpath {quoted}))" in profile
    assert f"(allow file-write* (literal {json.dumps(str(writable))})" in profile
    for path in (
        writable / ".ssh",
        writable / ".gnupg",
        writable / ".aws",
        writable / "config",
        Path(context["DRONGO_STATE_DIR"]),
        writable / "blocked",
    ):
        assert (
            f"(deny file-read* file-write* file-test-existence file-map-executable (literal {json.dumps(str(path))})" in profile
        )
    control = json.dumps(str(writable / "control"))
    assert f"(deny file-write-unlink (literal {control}))" in profile
    assert f'(allow file-map-executable (literal {json.dumps(str(Path(sys.executable).resolve()))}))' in profile
    assert f"(allow file-map-executable (literal {quoted})" not in profile
    for path in macos._DYLD_ROOTS:
        assert f'(allow file-read* file-test-existence file-map-executable (literal "{path}")' in profile
    assert '(allow file-read-metadata file-test-existence (literal "/System/Volumes/Preboot"))' in profile
    assert '(allow file-read-data (literal "/"))' in profile
    assert "network-outbound" not in profile
    assert "M24_SECRET_NAME" not in profile
    assert '(allow process-exec (literal "/"))' not in profile


def test_seatbelt_rejects_protected_executable(tmp_path):
    context = _context(tmp_path)
    path = Path(context["DRONGO_STATE_DIR"])
    path.mkdir(parents=True)
    binary = path / "app"
    binary.write_text("test")
    with pytest.raises(ConfigError, match="executable falls under a protected path"):
        macos.compile_seatbelt(
            SandboxConfig(enabled=True),
            binary,
            context=context,
            drongo_home=tmp_path / "config",
            workspace_bound=False,
        )


async def test_seatbelt_missing_backend_fails_before_spawn(tmp_path, monkeypatch):
    monkeypatch.setattr(dispatch, "platform", "darwin")
    monkeypatch.setattr(macos, "SANDBOX_EXEC", tmp_path / "missing")
    marker = tmp_path / "bare-start"
    script = f"from pathlib import Path; Path({str(marker)!r}).touch()"
    with pytest.raises(ConfigError, match="backend unavailable"):
        await spawn_server_stdio(_server(script), host_env={}, cwd=tmp_path, secrets={})
    assert not marker.exists()


@pytest.mark.parametrize(
    "override", ["DYLD_INSERT_LIBRARIES", "BASH_ENV", "BASH_FUNC_printf%%"]
)
def test_seatbelt_forbids_bootstrap_environment_overrides(monkeypatch, override):
    monkeypatch.setattr(env, "platform", "darwin")
    server = replace(_server(), env={override: "/synthetic/config"})
    with pytest.raises(ConfigError, match="loader or bootstrap"):
        env.build_server_env(server, {}, host_env={})


@pytest.mark.parametrize("outcome", ["success", "invalid", "spawn-error", "cancelled"])
async def test_seatbelt_profile_lifetime_across_launch_outcomes(
    tmp_path, monkeypatch, outcome
):
    monkeypatch.setattr(dispatch, "platform", "darwin")
    monkeypatch.setattr(macos, "SANDBOX_EXEC", Path("/bin/sh"))
    if outcome == "invalid":
        monkeypatch.setattr(
            macos, "compile_seatbelt", lambda *a, **kw: "(invalid-test-policy)"
        )
    spawn = manager._spawn
    files: list[Path] = []
    created = asyncio.Event()
    children = []
    credential = "synthetic-m24-value"

    async def simulate_backend(argv, launch_env, cwd):
        filename = Path(argv[2])
        files.append(filename)
        assert stat.S_IMODE(filename.stat().st_mode) == 0o600
        assert stat.S_IMODE(filename.parent.stat().st_mode) == 0o700
        assert credential not in filename.read_text()
        assert (
            credential not in " ".join(argv)
            and launch_env["M24_TEST_SECRET"] == credential
        )
        if outcome == "spawn-error":
            raise OSError("test spawn error")
        if outcome == "invalid":
            assert filename.read_text() == "(invalid-test-policy)"
            command = (
                sys.executable, "-c",
                ("import os, sys; print('sandbox-exec: invalid policy', file=sys.stderr); "
                 "print(os.environ['M24_TEST_SECRET'], os.environ['HOME'], file=sys.stderr); "
                 "raise SystemExit(65)"),
            )
        elif outcome == "cancelled":
            command = (sys.executable, "-c", "import time; time.sleep(15)")
        else:
            command = argv[3:]
        child = await spawn(command, launch_env, cwd, manager.SUBPROCESS_STREAM_LIMIT)
        children.append(child)
        created.set()
        return child

    monkeypatch.setattr(manager, "_spawn_seatbelt", simulate_backend)
    task = asyncio.create_task(
        spawn_server_stdio(
            _server(
                "import sys; print('MCP frame', flush=True); sys.stdin.buffer.read()"
            ),
            host_env={},
            cwd=tmp_path,
            secrets={"M24_TEST_SECRET": credential},
        )
    )
    if outcome == "success":
        child = await task
        try:
            assert child.returncode is None
            assert not files[0].exists()
            assert await asyncio.wait_for(child.stdout.readline(), 5) == b"MCP frame\n"
        finally:
            await child.terminate_process_group()
    elif outcome == "cancelled":
        await asyncio.wait_for(created.wait(), 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert children[0].returncode is not None
    else:
        with pytest.raises(ConfigError, match="Seatbelt") as failure:
            await task
        if outcome == "invalid":
            diagnostic = str(failure.value)
            assert "sandbox-exec: invalid policy" in diagnostic
            assert "65" in diagnostic
            assert credential not in diagnostic
            assert "/tmp" not in diagnostic
    assert len(files) == 1 and not files[0].parent.exists()


async def test_seatbelt_bootstrap_preserves_virtualenv_entrypoint(tmp_path, monkeypatch):
    monkeypatch.setattr(dispatch, "platform", "darwin")
    monkeypatch.setattr(macos, "SANDBOX_EXEC", Path("/bin/sh"))
    virtualenv = tmp_path / "virtualenv"
    venv.EnvBuilder(symlinks=True).create(virtualenv)
    executable = virtualenv / "bin/python"

    async def simulate_backend(argv, launch_env, cwd):
        assert argv[-4:-2] == (str(executable), str(executable.resolve()))
        profile = Path(argv[2]).read_text()
        assert f'(allow process-exec (literal {json.dumps(str(executable.resolve()))}))' in profile
        assert f'(allow process-exec (literal {json.dumps(str(executable))}))' not in profile
        return await manager._spawn(argv[3:], launch_env, cwd, manager.SUBPROCESS_STREAM_LIMIT)

    monkeypatch.setattr(manager, "_spawn_seatbelt", simulate_backend)
    server = replace(_server("import sys; print(sys.prefix)"), command=str(executable))
    child = await spawn_server_stdio(server, host_env={}, cwd=tmp_path, secrets={})
    try:
        stdout, stderr = await asyncio.wait_for(child.proc.communicate(), timeout=5)
        assert child.returncode == 0, stderr.decode()
        assert Path(stdout.decode().strip()).resolve() == virtualenv.resolve()
    finally:
        await child.terminate_process_group()


async def test_unsupported_platform_never_spawns(tmp_path, monkeypatch):
    monkeypatch.setattr(dispatch, "platform", "freebsd")
    with pytest.raises(ConfigError, match="no backend"):
        await spawn_server_stdio(_server(), host_env={}, cwd=tmp_path, secrets={})
