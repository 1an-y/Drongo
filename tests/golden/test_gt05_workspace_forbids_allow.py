"""GT-05: .drongo.yaml forbids 'allow' (Exit Code 3); valid extra_deny stacks cleanly."""

from __future__ import annotations

from pathlib import Path

import pytest

from drongo.config import (
    EXIT_CONFIG_ERROR,
    ConfigError,
    load_config,
    load_workspace_config,
    resolve_effective_policy,
    trust_workspace,
)
from drongo.policy import DecisionAction, DecisionReason, PolicyEngine

BASE_CONFIG_YAML = """schema_version: "0.1"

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
    args: ["mcp-server-filesystem==1.2.0", "${WORKSPACE}"]
    integrity:
      guarantee: "version_pinned"
      package_manager: "uvx"

  github:
    transport: "stdio"
    command: "npx"
    args: ["-y", "@modelcontextprotocol/server-github@0.6.2"]
    integrity:
      guarantee: "version_pinned"
      package_manager: "npx"

profiles:
  default:
    description: "Baseline"
    servers: ["filesystem"]
    allow:
      - "filesystem.read_*"
    deny: []

  coding:
    description: "Coding"
    servers: ["filesystem", "github"]
    allow:
      - "filesystem.read_*"
      - "filesystem.write_*"
      - "github.get_*"
      - "github.repo.*"
    deny: []
"""


def test_gt05_workspace_with_allow_fails_exit_code_3(tmp_path: Path) -> None:
    home = tmp_path / "home"
    state_dir = tmp_path / "state"
    ws = tmp_path / "workspace"
    home.mkdir()
    ws.mkdir()

    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(BASE_CONFIG_YAML, encoding="utf-8")
    env = {"HOME": str(home), "DRONGO_STATE_DIR": str(state_dir)}
    cfg = load_config(cfg_path, cwd=ws, env=env)

    ws_cfg_path = ws / ".drongo.yaml"
    ws_cfg_path.write_text(
        'schema_version: "0.1"\nprofile: "coding"\nallow:\n  - "*"\n',
        encoding="utf-8",
    )

    with pytest.raises(ConfigError) as exc_info:
        load_workspace_config(ws_cfg_path)
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR

    with pytest.raises(ConfigError) as res_exc:
        resolve_effective_policy(cfg, cwd=ws, env=env)
    assert res_exc.value.exit_code == EXIT_CONFIG_ERROR


def test_gt05_valid_extra_deny_stacks_over_user_profile(tmp_path: Path) -> None:
    home = tmp_path / "home"
    state_dir = tmp_path / "state"
    ws = tmp_path / "workspace"
    home.mkdir()
    ws.mkdir()

    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(BASE_CONFIG_YAML, encoding="utf-8")
    env = {"HOME": str(home), "DRONGO_STATE_DIR": str(state_dir)}
    cfg = load_config(cfg_path, cwd=ws, env=env)

    trust_workspace(state_dir, ws, "coding", cfg)
    (ws / ".drongo.yaml").write_text(
        'schema_version: "0.1"\n'
        'profile: "coding"\n'
        "extra_deny:\n"
        '  - "filesystem.write_*"\n'
        '  - "github.repo.delete_*"\n',
        encoding="utf-8",
    )

    resolved = resolve_effective_policy(cfg, cwd=ws, env=env)
    eff = resolved.effective_policy

    assert PolicyEngine.evaluate(eff, "filesystem", "read_file").action is DecisionAction.ALLOW
    assert PolicyEngine.evaluate(eff, "github", "repo.get_file").action is DecisionAction.ALLOW

    d_write = PolicyEngine.evaluate(eff, "filesystem", "write_file")
    assert d_write.action is DecisionAction.DENY
    assert d_write.reason is DecisionReason.EXTRA_DENY

    d_repo_del = PolicyEngine.evaluate(eff, "github", "repo.delete_branch")
    assert d_repo_del.action is DecisionAction.DENY
    assert d_repo_del.reason is DecisionReason.EXTRA_DENY
