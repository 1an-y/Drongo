"""Linux compiler and launch-environment checks independent of bwrap availability."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from drongo.config import ConfigError, IntegrityConfig, SandboxConfig, ServerConfig
from drongo.process import build_server_env
from drongo.sandbox import compile_bwrap
from drongo.sandbox.linux import _check_mount_tree

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux sandbox compiler"
)


def _context(tmp_path: Path) -> dict[str, str]:
    return {
        "HOME": str(tmp_path / "home"),
        "WORKSPACE": str(tmp_path / "workspace"),
        "DRONGO_STATE_DIR": str(tmp_path / "state"),
    }


def test_linux_compiler_uses_descriptor_binds_and_closes_them(tmp_path: Path) -> None:
    context = _context(tmp_path)
    workspace = Path(context["WORKSPACE"])
    writable = workspace / "out"
    writable.mkdir(parents=True)
    policy = SandboxConfig(enabled=True, rw_paths=("${WORKSPACE}/out",))
    with compile_bwrap(
        "/usr/bin/bwrap",
        policy,
        sys.executable,
        ("app.py",),
        context=context,
        drongo_home=tmp_path / "config",
        launch_env={"PATH": os.defpath},
        workspace_bound=True,
    ) as (argv, descriptors):
        readonly_index = argv.index(str(workspace))
        writable_index = argv.index(str(writable))
        assert argv[readonly_index - 2] == "--ro-bind-fd"
        assert argv[writable_index - 2] == "--bind-fd"
        assert readonly_index < writable_index
        assert argv[argv.index("--chdir") + 1] == str(workspace)
        assert argv[-1] == "app.py"
        assert "--unshare-net" in argv and "--die-with-parent" in argv
        for fd in descriptors:
            os.fstat(fd)
    for fd in descriptors:
        with pytest.raises(OSError):
            os.fstat(fd)


def test_linux_compiler_refuses_symlink_grant_outside_workspace(tmp_path: Path) -> None:
    context = _context(tmp_path)
    workspace = Path(context["WORKSPACE"])
    workspace.mkdir()
    external = tmp_path / "external"
    external.mkdir()
    (workspace / "output").symlink_to(external, target_is_directory=True)
    policy = SandboxConfig(enabled=True, rw_paths=("${WORKSPACE}/output",))
    with (
        pytest.raises(ConfigError, match="symbolic link"),
        compile_bwrap(
            "/usr/bin/bwrap",
            policy,
            sys.executable,
            (),
            context=context,
            drongo_home=tmp_path / "config",
            launch_env={"PATH": os.defpath},
            workspace_bound=True,
        ),
    ):
        pytest.fail("must reject a grant that traverses a symlink")


def test_linux_compiler_refuses_unmaskable_sensitive_path(tmp_path: Path) -> None:
    context = _context(tmp_path)
    workspace = Path(context["WORKSPACE"])
    workspace.mkdir()
    absent = workspace / "state"
    context["DRONGO_STATE_DIR"] = str(absent)
    with (
        pytest.raises(ConfigError, match="Cannot compile OS sandbox launch"),
        compile_bwrap(
            "/usr/bin/bwrap",
            SandboxConfig(enabled=True, rw_paths=("${WORKSPACE}",)),
            sys.executable,
            (),
            context=context,
            drongo_home=tmp_path / "config",
            launch_env={"PATH": os.defpath},
            workspace_bound=True,
        ),
    ):
        pytest.fail("must reject an exposed deny target without a safe mountpoint")
    assert not absent.exists()


def test_linux_compiler_rejects_recursive_host_mount_aliases(monkeypatch) -> None:
    from io import StringIO

    info = "99 42 0:12 /protected /workspace/mount\\040alias rw - tmpfs tmpfs rw\n"
    monkeypatch.setattr(
        "drongo.sandbox.linux.open",
        lambda *args, **kwargs: StringIO(info),
        raising=False,
    )
    with pytest.raises(ConfigError, match="host mount"):
        _check_mount_tree({Path("/workspace")}, set())
    with pytest.raises(ConfigError, match="host mount"):
        _check_mount_tree({Path("/workspace/mount alias")}, set())


@pytest.mark.parametrize(
    "name", ["LD_PRELOAD", "GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH"]
)
def test_sandbox_environment_rejects_overrides_that_affect_wrapper(name: str) -> None:
    server = ServerConfig(
        "mock",
        "stdio",
        "/bin/true",
        (),
        (),
        {},
        {},
        IntegrityConfig("dev_unpinned"),
        sandbox=SandboxConfig(enabled=True, env_passthrough=(name,)),
    )
    with pytest.raises(ConfigError, match="host loader or locale overrides"):
        build_server_env(server, {}, host_env={name: "synthetic"})
