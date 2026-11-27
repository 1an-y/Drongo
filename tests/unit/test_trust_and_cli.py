"""Unit tests for trust stores, nested workspace matching, P_user precedence, and M01 CLI."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest

from drongo.cli import run_cli
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_OK,
    ConfigError,
    load_config,
    resolve_effective_policy,
    trust_workspace,
)
from drongo.integrity import compute_l1_launch_hash, sha256_file
from drongo.policy import DecisionAction


MULTI_PROFILE_YAML = """schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers:
  filesystem:
    transport: "stdio"
    command: "uvx"
    args:
      - "mcp-server-filesystem==1.2.0"
      - "${WORKSPACE}"
    env_allowlist: ["PATH", "LANG"]
    env:
      MCP_FS_READONLY: "true"
    integrity:
      guarantee: "version_pinned"
      package_manager: "uvx"

  github:
    transport: "stdio"
    command: "npx"
    args:
      - "-y"
      - "@modelcontextprotocol/server-github@0.6.2"
    env_allowlist: ["PATH", "HOME"]
    secrets:
      GITHUB_PERSONAL_ACCESS_TOKEN: "env:GITHUB_PAT"
    integrity:
      guarantee: "version_pinned"
      package_manager: "npx"

profiles:
  default:
    description: "Read-only filesystem"
    servers: ["filesystem"]
    allow:
      - "filesystem.read_*"
    deny: []

  coding:
    description: "Filesystem + GitHub read"
    servers: ["filesystem", "github"]
    allow:
      - "filesystem.read_*"
      - "filesystem.write_*"
      - "github.get_*"
    deny:
      - "filesystem.delete_*"

  admin:
    description: "Full tools"
    servers: ["filesystem", "github"]
    allow:
      - "*"
    deny: []

clients: {}
"""


def _setup_env(tmp_path: Path) -> tuple[dict[str, str], Path, Path]:
    home = tmp_path / "home"
    drongo_home = tmp_path / "drongo_home"
    state_dir = tmp_path / "state"
    home.mkdir()
    drongo_home.mkdir()
    env = {
        "HOME": str(home),
        "DRONGO_HOME": str(drongo_home),
        "DRONGO_STATE_DIR": str(state_dir),
    }
    return env, drongo_home, state_dir


def test_cli_init_lifecycle_and_minimal_config_validity(tmp_path: Path) -> None:
    env, drongo_home, _ = _setup_env(tmp_path)

    assert run_cli(["init"], env=env) == EXIT_OK
    cfg_file = drongo_home / "drongo.yaml"
    assert cfg_file.is_file()

    # Generated minimal config must pass strict loader
    cfg = load_config(cfg_file, cwd=tmp_path, env=env)
    assert cfg.defaults.profile == "default"
    assert cfg.servers == {}
    assert cfg.profiles["default"].deny == ()

    # Re-running without --force exits with 3
    assert run_cli(["init"], env=env) == EXIT_CONFIG_ERROR
    # Re-running with --force exits with 0
    assert run_cli(["init", "--force"], env=env) == EXIT_OK


def test_trust_workspace_permissions_symlink_and_prefix_boundary(tmp_path: Path) -> None:
    env, drongo_home, state_dir = _setup_env(tmp_path)
    cfg_path = drongo_home / "drongo.yaml"
    cfg_path.write_text(MULTI_PROFILE_YAML, encoding="utf-8")
    cfg = load_config(cfg_path, cwd=tmp_path, env=env)

    repo = tmp_path / "repo"
    repo_sub = repo / "packages" / "core"
    repo_restricted = repo / "restricted"
    repo_evil = tmp_path / "repo-evil"
    repo_symlink = tmp_path / "repo_link"
    for d in (repo_sub, repo_restricted, repo_evil):
        d.mkdir(parents=True)
    repo_symlink.symlink_to(repo)

    # Invalid directory or profile fails closed with Exit Code 3
    assert run_cli(["trust", "workspace", str(tmp_path / "missing"), "--max-profile", "coding"], env=env) == EXIT_CONFIG_ERROR
    assert run_cli(["trust", "workspace", str(repo), "--max-profile", "nonexistent"], env=env) == EXIT_CONFIG_ERROR

    # Trust via symlink stores canonical realpath and sets 0700/0600 modes
    assert run_cli(["trust", "workspace", str(repo_symlink), "--max-profile", "admin"], env=env) == EXIT_OK
    trust_workspace(state_dir, repo_restricted, "default", cfg)

    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    tw_file = state_dir / "trusted-workspaces.json"
    assert stat.S_IMODE(tw_file.stat().st_mode) == 0o600
    raw = json.loads(tw_file.read_text(encoding="utf-8"))
    assert str(repo.resolve()) in raw["workspaces"]

    # /repo/packages/core inherits longest matching ancestor (/repo -> admin)
    res_sub = resolve_effective_policy(cfg, cwd=repo_sub, env=env)
    assert res_sub.user_profile_name == "admin"
    assert res_sub.user_profile_source == "trusted-workspaces.json"

    # /repo/restricted uses deeper binding (/repo/restricted -> default)
    res_restricted = resolve_effective_policy(cfg, cwd=repo_restricted, env=env)
    assert res_restricted.user_profile_name == "default"

    # /repo-evil must NEVER match /repo!
    res_evil = resolve_effective_policy(cfg, cwd=repo_evil, env=env)
    assert res_evil.user_profile_name == "default"
    assert res_evil.user_profile_source == "defaults.profile"
    assert res_evil.effective_servers == frozenset({"filesystem"})


def test_user_profile_precedence_and_unknown_profile_fail_closed(tmp_path: Path) -> None:
    env, drongo_home, state_dir = _setup_env(tmp_path)
    cfg_path = drongo_home / "drongo.yaml"
    cfg_path.write_text(MULTI_PROFILE_YAML, encoding="utf-8")
    cfg = load_config(cfg_path, cwd=tmp_path, env=env)

    ws = tmp_path / "ws"
    ws.mkdir()
    trust_workspace(state_dir, ws, "coding", cfg)

    # DRONGO_PROFILE overrides trusted-workspaces.json
    res_env = resolve_effective_policy(
        cfg,
        cwd=ws,
        env={**env, "DRONGO_PROFILE": "admin"},
    )
    assert res_env.user_profile_name == "admin"
    assert res_env.user_profile_source == "env:DRONGO_PROFILE"

    # CLI --profile overrides DRONGO_PROFILE
    res_cli = resolve_effective_policy(
        cfg,
        cwd=ws,
        cli_profile="default",
        env={**env, "DRONGO_PROFILE": "admin"},
    )
    assert res_cli.user_profile_name == "default"
    assert res_cli.user_profile_source == "cli:--profile"

    # Unknown profile from any source fails closed with ConfigError (Exit Code 3)
    with pytest.raises(ConfigError):
        resolve_effective_policy(cfg, cwd=ws, cli_profile="ghost", env=env)
    with pytest.raises(ConfigError):
        resolve_effective_policy(cfg, cwd=ws, env={**env, "DRONGO_PROFILE": "ghost"})

    # Workspace .drongo.yaml referencing unknown profile also fails closed
    (ws / ".drongo.yaml").write_text('schema_version: "0.1"\nprofile: "ghost"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        resolve_effective_policy(cfg, cwd=ws, env=env)


def test_workspace_omitting_profile_preserves_user_cap_minus_extra_deny(tmp_path: Path) -> None:
    env, drongo_home, state_dir = _setup_env(tmp_path)
    cfg_path = drongo_home / "drongo.yaml"
    cfg_path.write_text(MULTI_PROFILE_YAML, encoding="utf-8")
    cfg = load_config(cfg_path, cwd=tmp_path, env=env)

    ws = tmp_path / "ws"
    ws.mkdir()
    trust_workspace(state_dir, ws, "coding", cfg)
    (ws / ".drongo.yaml").write_text(
        'schema_version: "0.1"\nextra_deny:\n  - "filesystem.write_*"\n',
        encoding="utf-8",
    )

    res = resolve_effective_policy(cfg, cwd=ws, env=env)
    assert res.workspace_profile_name is None
    assert res.effective_servers == frozenset({"filesystem", "github"})
    from drongo.policy import PolicyEngine

    assert PolicyEngine.evaluate(res.effective_policy, "github", "get_issue").action is DecisionAction.ALLOW
    assert PolicyEngine.evaluate(res.effective_policy, "filesystem", "write_file").action is DecisionAction.DENY


def test_cli_trust_server_persists_l1_hash_with_private_perms(tmp_path: Path) -> None:
    env, drongo_home, state_dir = _setup_env(tmp_path)
    cfg_path = drongo_home / "drongo.yaml"
    # trust server also pins the local executable, so the command must be resolvable here.
    cfg_path.write_text(
        MULTI_PROFILE_YAML.replace('command: "npx"', f"command: {json.dumps(sys.executable)}"),
        encoding="utf-8",
    )

    assert run_cli(["trust", "server", "missing_srv"], env=env) == EXIT_CONFIG_ERROR
    assert run_cli(["trust", "server", "github"], env=env) == EXIT_OK

    ts_file = state_dir / "trusted-servers.json"
    assert stat.S_IMODE(ts_file.stat().st_mode) == 0o600
    data = json.loads(ts_file.read_text(encoding="utf-8"))
    cfg = load_config(cfg_path, cwd=tmp_path, env=env)
    assert data["servers"]["github"]["l1_launch_hash"] == compute_l1_launch_hash(cfg.servers["github"])
    assert "ghp_" not in ts_file.read_text(encoding="utf-8")

    pins_file = state_dir / "local-exec-pins.json"
    assert stat.S_IMODE(pins_file.stat().st_mode) == 0o600
    pins = json.loads(pins_file.read_text(encoding="utf-8"))["servers"]["github"]
    assert pins["realpath"] == str(Path(sys.executable).resolve())
    assert pins["sha256"] == sha256_file(Path(sys.executable).resolve())


def test_cli_trust_server_fails_closed_when_the_command_cannot_be_pinned(tmp_path: Path) -> None:
    env, drongo_home, state_dir = _setup_env(tmp_path)
    cfg_path = drongo_home / "drongo.yaml"
    cfg_path.write_text(MULTI_PROFILE_YAML, encoding="utf-8")

    result = run_cli(["trust", "server", "github"], env=env)

    assert result == EXIT_CONFIG_ERROR
    # Neither half of the trust record is written when the pin cannot be taken.
    assert not (state_dir / "trusted-servers.json").exists()
    assert not (state_dir / "local-exec-pins.json").exists()
