"""Unit tests for local-exec fingerprinting, the probe trust gate, and the pure-state trust stores."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

import drongo.config.trust as trust_store
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_UNTRUSTED_PROBE,
    ConfigError,
    DrongoConfig,
    IntegrityConfig,
    ServerConfig,
    load_config,
    lookup_local_exec_pin,
    lookup_trusted_server_hash,
    pin_local_exec,
    trust_server,
)
from drongo.integrity import (
    UntrustedProbeError,
    authorize_probe,
    compare_exec_pin,
    fingerprint_local_exec,
    host_platform_key,
    is_probe_authorized,
    resolve_command_realpath,
    sha256_file,
)
from drongo.integrity.errors import LocalExecError

_A = "sha256:" + "a" * 64
_B = "sha256:" + "b" * 64


def _make_exec(path: Path, content: str = "#!/bin/sh\nexit 0\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)
    return path


def _server(name: str = "srv") -> ServerConfig:
    return ServerConfig(
        name=name,
        transport="stdio",
        command="uvx",
        args=("mcp-server-filesystem==1.2.0", "${WORKSPACE}"),
        env_allowlist=("PATH",),
        env={},
        secrets={},
        integrity=IntegrityConfig(guarantee="version_pinned", package_manager="uvx"),
    )


# -- local executable fingerprint ---------------------------------------------


def test_fingerprint_resolves_symlinks_to_the_real_file_and_hashes_its_content(tmp_path: Path) -> None:
    real = _make_exec(tmp_path / "real" / "tool-v1", "#!/bin/sh\necho v1\n")
    link_dir = tmp_path / "bin"
    link_dir.mkdir()
    (link_dir / "tool").symlink_to(real)

    fingerprint = fingerprint_local_exec("tool", search_path=str(link_dir), logical_command="tool")
    assert fingerprint.realpath == str(real.resolve())
    assert fingerprint.sha256 == "sha256:" + hashlib.sha256(real.read_bytes()).hexdigest()
    assert fingerprint.command == "tool"
    assert fingerprint.sha256 == sha256_file(real)


def test_path_search_order_selects_the_first_matching_executable(tmp_path: Path) -> None:
    first = _make_exec(tmp_path / "first" / "tool", "#!/bin/sh\necho first\n")
    second = _make_exec(tmp_path / "second" / "tool", "#!/bin/sh\necho second\n")

    hijacked = fingerprint_local_exec("tool", search_path=f"{tmp_path / 'first'}:{tmp_path / 'second'}")
    legit = fingerprint_local_exec("tool", search_path=f"{tmp_path / 'second'}:{tmp_path / 'first'}")
    assert hijacked.realpath == str(first)
    assert legit.realpath == str(second)
    assert hijacked.sha256 != legit.sha256


def test_non_executable_files_are_skipped_and_direct_paths_ignore_the_search_path(tmp_path: Path) -> None:
    not_executable = tmp_path / "dir" / "tool"
    not_executable.parent.mkdir()
    not_executable.write_text("data", encoding="utf-8")
    executable = _make_exec(tmp_path / "dir" / "sub" / "tool")
    search_path = f"{tmp_path / 'dir'}:{tmp_path / 'dir' / 'sub'}"
    found = fingerprint_local_exec("tool", search_path=search_path)
    assert found.realpath == str(executable)

    direct = fingerprint_local_exec(str(executable), search_path="/nonexistent")
    assert direct.realpath == str(executable)


def test_unresolvable_command_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(LocalExecError) as exc_info:
        fingerprint_local_exec("missing-tool", search_path=str(tmp_path))
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR
    assert "missing-tool" in str(exc_info.value)

    directory = tmp_path / "adir"
    directory.mkdir()
    directory.chmod(0o755)
    (tmp_path / "tool").symlink_to(directory)
    with pytest.raises(LocalExecError, match="Cannot resolve"):
        resolve_command_realpath("tool", search_path=str(tmp_path))


def test_a_resolved_path_that_is_not_a_regular_file_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "adir"
    directory.mkdir()
    # Only reachable through a race between lookup and realpath; pin the behavior anyway.
    monkeypatch.setattr("drongo.integrity.local_exec.shutil.which", lambda command, path=None: str(directory))
    with pytest.raises(LocalExecError, match="not a regular file"):
        resolve_command_realpath("tool", search_path=str(tmp_path))


def test_compare_exec_pin_distinguishes_realpath_and_content_drift(tmp_path: Path) -> None:
    binary = _make_exec(tmp_path / "tool")
    fingerprint = fingerprint_local_exec(str(binary), search_path="")
    assert (
        compare_exec_pin(
            pinned_realpath=fingerprint.realpath, pinned_sha256=fingerprint.sha256, fingerprint=fingerprint
        )
        is None
    )

    moved = type(fingerprint)(command=fingerprint.command, realpath=str(tmp_path / "elsewhere"), sha256=fingerprint.sha256)
    assert "realpath" in compare_exec_pin(pinned_realpath=fingerprint.realpath, pinned_sha256=_A, fingerprint=moved)

    replaced = fingerprint_local_exec(str(_make_exec(binary, "#!/bin/sh\necho replaced\n")), search_path="")
    detail = compare_exec_pin(pinned_realpath=replaced.realpath, pinned_sha256=fingerprint.sha256, fingerprint=replaced)
    assert detail is not None and detail.startswith(f"sha256 {fingerprint.sha256} -> {replaced.sha256}")


@pytest.mark.parametrize(
    "system, machine, expected",
    [("Linux", "x86_64", "linux/amd64"), ("Darwin", "arm64", "darwin/arm64"), ("Darwin", "aarch64", "darwin/arm64"), ("Linux", "riscv64", "linux/riscv64")],
)
def test_host_platform_key_uses_os_arch_with_oci_names(
    monkeypatch: pytest.MonkeyPatch, system: str, machine: str, expected: str
) -> None:
    monkeypatch.setattr(os, "uname", lambda: SimpleNamespace(sysname=system, machine=machine))
    assert host_platform_key() == expected


# -- probe trust gate ---------------------------------------------------------


def test_gate_refuses_an_untrusted_launch_config_with_exit_6() -> None:
    server = _server()
    with pytest.raises(UntrustedProbeError) as exc_info:
        authorize_probe(
            server,
            current_l1_launch_hash=_A,
            locked_l1_launch_hash=_B,
            trusted_l1_launch_hash=None,
        )
    message = str(exc_info.value)
    assert exc_info.value.exit_code == EXIT_UNTRUSTED_PROBE
    assert "probing will execute the command" in message
    assert "`uvx mcp-server-filesystem==1.2.0 ${WORKSPACE}`" in message
    assert "drongo trust server srv" in message and "--trust-new" in message

    with pytest.raises(UntrustedProbeError):
        authorize_probe(server, current_l1_launch_hash=_A, locked_l1_launch_hash=None, trusted_l1_launch_hash=None)


@pytest.mark.parametrize(
    "locked, trusted",
    [(_A, None), (None, _A), (_B, _A), (_A, _B)],
)
def test_gate_accepts_a_locked_or_trusted_hash(locked: str | None, trusted: str | None) -> None:
    assert is_probe_authorized(current_l1_launch_hash=_A, locked_l1_launch_hash=locked, trusted_l1_launch_hash=trusted)
    authorize_probe(_server(), current_l1_launch_hash=_A, locked_l1_launch_hash=locked, trusted_l1_launch_hash=trusted)


def test_explicit_trust_new_authorizes_any_launch_config() -> None:
    authorize_probe(
        _server(), current_l1_launch_hash=_A, locked_l1_launch_hash=_B, trusted_l1_launch_hash=_B, trust_new=True
    )


# -- trust stores are pure state (no hashing) ---------------------------------


def _config(tmp_path: Path) -> DrongoConfig:
    config_path = tmp_path / "drongo.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "0.1",
                "defaults": {
                    "profile": "default",
                    "on_unknown_tool": "deny",
                    "on_drift": "block",
                    "on_list_changed": "reverify",
                    "probe_timeout_ms": 8000,
                    "audit_log": "${DRONGO_STATE_DIR}/audit.jsonl",
                },
                "servers": {
                    "srv": {"transport": "stdio", "command": "uvx", "integrity": {"guarantee": "dev_unpinned"}}
                },
                "profiles": {"default": {"description": "d", "servers": ["srv"], "allow": [], "deny": []}},
                "clients": {},
            }
        ),
        encoding="utf-8",
    )
    return load_config(config_path, cwd=tmp_path, env={**os.environ, "DRONGO_STATE_DIR": str(tmp_path / "state")})


def test_trust_module_no_longer_hashes_anything() -> None:
    assert not hasattr(trust_store, "compute_l1_launch_hash")
    assert not hasattr(trust_store, "build_l1_launch_payload")
    source = Path(trust_store.__file__).read_text(encoding="utf-8")
    assert "hashlib" not in source and "rfc8785" not in source


def test_trust_server_stores_exactly_the_hash_it_is_given(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    config = _config(tmp_path)

    assert trust_server(state_dir, "srv", config, l1_launch_hash=_A) == _A
    stored = lookup_trusted_server_hash(state_dir, "srv")
    assert stored == _A
    assert lookup_trusted_server_hash(state_dir, "other") is None
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((state_dir / "trusted-servers.json").stat().st_mode) == 0o600

    trust_server(state_dir, "srv", config, l1_launch_hash=_B)
    assert lookup_trusted_server_hash(state_dir, "srv") == _B
    with pytest.raises(ConfigError, match="Unknown server 'ghost'"):
        trust_server(state_dir, "ghost", config, l1_launch_hash=_A)


def test_local_exec_pins_are_explicit_and_private(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    assert lookup_local_exec_pin(state_dir, "srv") is None
    assert not (state_dir / "local-exec-pins.json").exists()  # no silent TOFU

    pin_local_exec(state_dir, "srv", command="uvx", realpath="/usr/bin/uvx", sha256=_A)
    pin = lookup_local_exec_pin(state_dir, "srv")
    assert pin is not None
    assert (pin.command, pin.realpath, pin.sha256) == ("uvx", "/usr/bin/uvx", _A)
    assert pin.pinned_at.endswith("Z")
    assert stat.S_IMODE((state_dir / "local-exec-pins.json").stat().st_mode) == 0o600
    raw: Mapping[str, Any] = json.loads((state_dir / "local-exec-pins.json").read_text(encoding="utf-8"))
    assert set(raw["servers"]["srv"]) == {"command", "realpath", "sha256", "pinned_at"}
    assert raw["schema_version"] == "0.1"

    pin_local_exec(state_dir, "srv", command="uvx", realpath="/opt/uvx", sha256=_B)
    repinned = lookup_local_exec_pin(state_dir, "srv")
    assert repinned is not None and repinned.sha256 == _B


def test_malformed_local_exec_pin_fails_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "local-exec-pins.json").write_text(
        '{"schema_version": "0.1", "servers": {"srv": {"realpath": "/x"}}}', encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="Malformed local-exec pin"):
        lookup_local_exec_pin(state_dir, "srv")
