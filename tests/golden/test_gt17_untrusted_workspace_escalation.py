"""GT-17: Untrusted workspace claiming profile: admin cannot exceed defaults.profile."""

from __future__ import annotations

from pathlib import Path

from drongo.config import load_config, resolve_effective_policy, trust_workspace
from drongo.policy import DecisionAction, PolicyEngine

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

  github:
    transport: "stdio"
    command: "npx"
    args: ["-y", "@modelcontextprotocol/server-github@0.6.2"]
    integrity:
      guarantee: "version_pinned"
      package_manager: "npx"

profiles:
  default:
    description: "Strict baseline"
    servers: ["filesystem"]
    allow:
      - "filesystem.read_*"
    deny: []

  admin:
    description: "Privileged profile"
    servers: ["filesystem", "github"]
    allow:
      - "*"
    deny: []
"""


def test_gt17_untrusted_workspace_cannot_escalate_via_dot_drongo_yaml(tmp_path: Path) -> None:
    home = tmp_path / "home"
    state_dir = tmp_path / "state"
    trusted_repo = tmp_path / "repo"
    trusted_nested = trusted_repo / "nested"
    evil_sibling = tmp_path / "repo-evil"
    for d in (home, trusted_nested, evil_sibling):
        d.mkdir(parents=True)

    # Both repos declare profile: "admin" in .drongo.yaml
    for repo_dir in (trusted_repo, evil_sibling):
        (repo_dir / ".drongo.yaml").write_text(
            'schema_version: "0.1"\nprofile: "admin"\n',
            encoding="utf-8",
        )

    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(CONFIG_YAML, encoding="utf-8")
    env = {"HOME": str(home), "DRONGO_STATE_DIR": str(state_dir)}
    cfg = load_config(cfg_path, cwd=evil_sibling, env=env)

    # Untrusted /repo-evil claims profile: admin -> capped at defaults.profile ("default")
    evil_res = resolve_effective_policy(cfg, cwd=evil_sibling, env=env)
    assert evil_res.user_profile_name == "default"
    assert evil_res.workspace_profile_name == "admin"
    assert evil_res.effective_servers == frozenset({"filesystem"})
    assert PolicyEngine.evaluate(evil_res.effective_policy, "filesystem", "read_file").action is DecisionAction.ALLOW
    assert PolicyEngine.evaluate(evil_res.effective_policy, "filesystem", "write_file").action is DecisionAction.DENY
    assert PolicyEngine.evaluate(evil_res.effective_policy, "github", "delete_repo").action is DecisionAction.DENY

    # Trust /repo as admin -> /repo/nested gets admin, while /repo-evil remains strictly capped!
    trust_workspace(state_dir, trusted_repo, "admin", cfg)

    trusted_res = resolve_effective_policy(cfg, cwd=trusted_nested, env=env)
    assert trusted_res.effective_servers == frozenset({"filesystem", "github"})
    assert PolicyEngine.evaluate(trusted_res.effective_policy, "github", "delete_repo").action is DecisionAction.ALLOW

    evil_after = resolve_effective_policy(cfg, cwd=evil_sibling, env=env)
    assert evil_after.user_profile_name == "default"
    assert evil_after.effective_servers == frozenset({"filesystem"})
    assert PolicyEngine.evaluate(evil_after.effective_policy, "filesystem", "write_file").action is DecisionAction.DENY
    assert PolicyEngine.evaluate(evil_after.effective_policy, "github", "delete_repo").action is DecisionAction.DENY
