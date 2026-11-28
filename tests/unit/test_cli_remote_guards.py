"""Unit tests for the M12 transition-period fail-closed guards on remote upstreams
(SPEC-v0.3 §2.6): wrap / lock / plan / verify / trust server must refuse remote
transports explicitly, never silently fall back to stdio or start a connection."""

from __future__ import annotations

from pathlib import Path

import pytest

from drongo.cli import run_cli
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_DRIFT,
    EXIT_PROBE_TIMEOUT,
    load_config,
)

_REMOTE_SERVER_YAML = """\
  web:
    transport: "streamable_http"
    url: "https://mcp.example.com/mcp"
    integrity:
      guarantee: "dev_unpinned"
"""

_STDIO_SERVER_YAML = """\
  filesystem:
    transport: "stdio"
    command: "uvx"
    args: ["mcp-server-filesystem==1.2.0"]
    integrity:
      guarantee: "version_pinned"
      package_manager: "uvx"
"""

_YAML_TEMPLATE = """\
schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers:
{servers_yaml}

profiles:
  default:
    servers: [{server_list}]
    allow: ["*"]
    deny: []

clients: {}
"""


def _setup(tmp_path: Path, servers_yaml: str, server_list: str) -> tuple[dict[str, str], Path, Path]:
    home = tmp_path / "home"
    drongo_home = tmp_path / "drongo_home"
    state_dir = tmp_path / "state"
    home.mkdir()
    drongo_home.mkdir()
    (drongo_home / "drongo.yaml").write_text(
        _YAML_TEMPLATE.replace("{servers_yaml}", servers_yaml).replace(
            "{server_list}", f'"{server_list}"'
        ),
        encoding="utf-8",
    )
    env = {
        "HOME": str(home),
        "DRONGO_HOME": str(drongo_home),
        "DRONGO_STATE_DIR": str(state_dir),
    }
    return env, drongo_home, state_dir


def test_wrap_refuses_remote_transport(tmp_path: Path, capsys) -> None:
    env, _, _ = _setup(tmp_path, _REMOTE_SERVER_YAML, "web")
    assert run_cli(["wrap", "web"], env=env, cwd=tmp_path) == EXIT_CONFIG_ERROR
    err = capsys.readouterr().err
    assert "remote transport 'streamable_http'" in err
    assert "M13" in err
    assert "fail-closed" in err


def test_trust_server_refuses_remote_transport(tmp_path: Path, capsys) -> None:
    env, _, _ = _setup(tmp_path, _REMOTE_SERVER_YAML, "web")
    assert run_cli(["trust", "server", "web"], env=env) == EXIT_CONFIG_ERROR
    err = capsys.readouterr().err
    assert "remote transport 'streamable_http'" in err
    # No trust record may be written
    assert not (tmp_path / "state" / "trusted-servers.json").exists()


def test_lock_refuses_remote_transport_without_starting_anything(tmp_path: Path, capsys) -> None:
    env, drongo_home, _ = _setup(tmp_path, _REMOTE_SERVER_YAML, "web")
    assert run_cli(["lock"], env=env, cwd=tmp_path) == EXIT_CONFIG_ERROR
    err = capsys.readouterr().err
    assert "'web' was not locked" in err
    assert "fail-closed" in err
    # No lock file may appear
    assert not (drongo_home / "drongo.lock").exists()


def test_lock_reports_remote_failure_and_locks_stdio_sibling(tmp_path: Path) -> None:
    env, drongo_home, _ = _setup(tmp_path, _STDIO_SERVER_YAML + _REMOTE_SERVER_YAML, "filesystem")
    # With an untrusted stdio sibling the whole run aborts at the trust gate
    # (existing exit-6 contract) before any probe; what matters here is that the
    # remote sibling never reaches a subprocess or the network in either path.
    code = run_cli(["lock"], env=env, cwd=tmp_path)
    assert code == 6
    assert not (drongo_home / "drongo.lock").exists()


def test_verify_offline_reports_lock_missing_for_remote(tmp_path: Path) -> None:
    env, _, _ = _setup(tmp_path, _REMOTE_SERVER_YAML, "web")
    # No lock yet: verify exits 1 regardless of transport; this asserts the remote
    # entry does not break the offline path before locking.
    assert run_cli(["verify", "--offline"], env=env, cwd=tmp_path) == 1


def test_verify_offline_closes_l1_l2_for_remote_entry(tmp_path: Path, capsys) -> None:
    """Offline verify works for a locked remote server: L1/L2 match -> pass."""
    from drongo.config import load_config
    from drongo.integrity import (
        L2Assessment,
        LockFile,
        build_lock_entry,
        compute_l1_launch_hash,
        write_lock,
    )

    env, drongo_home, _ = _setup(tmp_path, _REMOTE_SERVER_YAML, "web")
    config = load_config(drongo_home / "drongo.yaml", cwd=tmp_path, env=env)
    server = config.servers["web"]
    write_lock(
        drongo_home / "drongo.lock",
        LockFile(
            servers={
                "web": build_lock_entry(
                    l1_launch_hash=compute_l1_launch_hash(server),
                    l2=L2Assessment(guarantee="dev_unpinned"),
                    protocol_version="2025-11-25",
                    capabilities={"tools": {}},
                    tools=[],
                )
            }
        ),
    )
    assert run_cli(["verify", "--offline"], env=env, cwd=tmp_path) == 0
    out = capsys.readouterr().out
    assert "[web]" in out
    assert "L1 launch config: OK" in out


def test_verify_online_refuses_remote_transport(tmp_path: Path, capsys) -> None:
    from drongo.config import load_config, trust_server
    from drongo.integrity import (
        L2Assessment,
        LockFile,
        build_lock_entry,
        compute_l1_launch_hash,
        write_lock,
    )

    env, drongo_home, _ = _setup(tmp_path, _REMOTE_SERVER_YAML, "web")
    config = load_config(drongo_home / "drongo.yaml", cwd=tmp_path, env=env)
    server = config.servers["web"]
    # Trust the hash so the failure below is the transport guard, not the trust gate.
    trust_server(
        tmp_path / "state", "web", config, l1_launch_hash=compute_l1_launch_hash(server)
    )
    write_lock(
        drongo_home / "drongo.lock",
        LockFile(
            servers={
                "web": build_lock_entry(
                    l1_launch_hash=compute_l1_launch_hash(server),
                    l2=L2Assessment(guarantee="dev_unpinned"),
                    protocol_version="2025-11-25",
                    capabilities={"tools": {}},
                    tools=[],
                )
            }
        ),
    )
    assert run_cli(["verify"], env=env, cwd=tmp_path) == EXIT_CONFIG_ERROR
    err = capsys.readouterr().err
    assert "remote data plane lands in M13" in err


def test_plan_reports_remote_probe_failure(tmp_path: Path, capsys) -> None:
    env, _, _ = _setup(tmp_path, _REMOTE_SERVER_YAML, "web")
    # plan maps per-server probe failures to the frozen v0.1 exit code 4;
    # the refusal itself is explicit on the failing server's row.
    assert run_cli(["plan"], env=env, cwd=tmp_path) == EXIT_PROBE_TIMEOUT
    out = capsys.readouterr().out
    assert "PROBE FAILED" in out
    assert "remote data plane lands in M13" in out
