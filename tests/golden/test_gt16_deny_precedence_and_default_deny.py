"""GT-16: Explicit deny overrides allow; unmatched tools hit built-in default DENY."""

from __future__ import annotations

from pathlib import Path

import pytest

from drongo.config import EXIT_CONFIG_ERROR, ConfigError, load_config, resolve_effective_policy
from drongo.policy import DecisionAction, DecisionReason, PolicyEngine

CONFIG_YAML = """schema_version: "0.1"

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

profiles:
  default:
    description: "Minimal read-only baseline"
    servers: ["filesystem"]
    allow:
      - "filesystem.read_*"
      - "filesystem.list_*"
    deny: []

  coding:
    description: "Deny overrides broad allow"
    servers: ["filesystem"]
    allow:
      - "filesystem.*"
    deny:
      - "filesystem.delete_*"
"""


def test_gt16_default_profile_built_in_deny_without_wildcard_deny_rule(tmp_path: Path) -> None:
    home = tmp_path / "home"
    state_dir = tmp_path / "state"
    ws = tmp_path / "ws"
    home.mkdir()
    ws.mkdir()

    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(CONFIG_YAML, encoding="utf-8")
    env = {"HOME": str(home), "DRONGO_STATE_DIR": str(state_dir)}
    cfg = load_config(cfg_path, cwd=ws, env=env)

    resolved = resolve_effective_policy(cfg, cwd=ws, env=env)
    eff = resolved.effective_policy

    assert PolicyEngine.evaluate(eff, "filesystem", "read_file").action is DecisionAction.ALLOW
    assert PolicyEngine.evaluate(eff, "filesystem", "list_dir").action is DecisionAction.ALLOW

    d_write = PolicyEngine.evaluate(eff, "filesystem", "write_file")
    assert d_write.action is DecisionAction.DENY
    assert d_write.reason is DecisionReason.DEFAULT_DENY


def test_gt16_explicit_deny_overrides_allow_and_default_deny_star_is_rejected(tmp_path: Path) -> None:
    home = tmp_path / "home"
    state_dir = tmp_path / "state"
    ws = tmp_path / "ws"
    home.mkdir()
    ws.mkdir()

    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(CONFIG_YAML, encoding="utf-8")
    env = {"HOME": str(home), "DRONGO_STATE_DIR": str(state_dir)}
    cfg = load_config(cfg_path, cwd=ws, env=env)

    resolved = resolve_effective_policy(cfg, cwd=ws, cli_profile="coding", env=env)
    eff = resolved.effective_policy

    assert PolicyEngine.evaluate(eff, "filesystem", "write_file").action is DecisionAction.ALLOW
    d_del = PolicyEngine.evaluate(eff, "filesystem", "delete_file")
    assert d_del.action is DecisionAction.DENY
    assert d_del.reason is DecisionReason.EXPLICIT_DENY

    # P0-01 regression guard: 'default' profile rejects wildcard '*', but allows named deny rules
    bad_cfg = tmp_path / "bad_drongo.yaml"
    bad_cfg.write_text(CONFIG_YAML.replace("deny: []", 'deny: ["*"]'), encoding="utf-8")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_cfg, cwd=ws, env=env)
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR

    named_deny_cfg_path = tmp_path / "named_deny_drongo.yaml"
    named_deny_yaml = CONFIG_YAML.replace(
        '    allow:\n      - "filesystem.read_*"\n      - "filesystem.list_*"\n    deny: []',
        '    allow:\n      - "filesystem.*"\n    deny:\n      - "filesystem.delete_*"',
    )
    named_deny_cfg_path.write_text(named_deny_yaml, encoding="utf-8")
    named_cfg = load_config(named_deny_cfg_path, cwd=ws, env=env)
    named_res = resolve_effective_policy(named_cfg, cwd=ws, env=env)
    assert PolicyEngine.evaluate(named_res.effective_policy, "filesystem", "read_file").action is DecisionAction.ALLOW
    named_del = PolicyEngine.evaluate(named_res.effective_policy, "filesystem", "delete_file")
    assert named_del.action is DecisionAction.DENY
    assert named_del.reason is DecisionReason.EXPLICIT_DENY
