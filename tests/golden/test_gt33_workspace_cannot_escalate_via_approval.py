"""GT-33: A workspace cannot use the approval fields to escalate (SPEC-v0.2 §10.1).

An untrusted repository declares a wider `profile` and piles `extra_require_approval` on
top. Whatever it writes, a tool the user's cap denies stays DENY, a tool the user's cap
gates stays REQUIRE_APPROVAL, and only ALLOW can be tightened. `allow`, a workspace-level
`require_approval` and every malformed value are configuration errors.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from drongo.config import (
    EXIT_CONFIG_ERROR,
    ConfigError,
    ResolvedEffectiveConfig,
    load_config,
    load_workspace_config,
    resolve_effective_policy,
)
from drongo.policy import DecisionAction, DecisionReason, PolicyEngine

ALLOW = DecisionAction.ALLOW
REQUIRE_APPROVAL = DecisionAction.REQUIRE_APPROVAL
DENY = DecisionAction.DENY

CONFIG_YAML = """schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers:
  test:
    transport: "stdio"
    command: "uvx"
    args: ["mcp-server-test==1.0.0"]
    integrity:
      guarantee: "version_pinned"
      package_manager: "uvx"

profiles:
  default:
    description: "The user's cap: list and read, write only with a human, nothing else"
    servers: ["test"]
    allow: ["test.list", "test.read"]
    deny: []
    require_approval: ["test.write"]

  broad:
    description: "Wider than the user is willing to go"
    servers: ["test"]
    allow: ["*"]
    deny: []
"""

TOOLS = ["list", "read", "write", "delete"]
MALFORMED = ['"test.*"', "null", "42", "[42]", "[missing_dot]"]


def _env(tmp_path: Path) -> dict[str, str]:
    return {"HOME": str(tmp_path / "home"), "DRONGO_STATE_DIR": str(tmp_path / "state")}


def _resolve_from_untrusted_repo(tmp_path: Path, workspace_yaml: str) -> ResolvedEffectiveConfig:
    (tmp_path / "home").mkdir(exist_ok=True)
    repo = tmp_path / "untrusted-repo"
    repo.mkdir(exist_ok=True)
    (repo / ".drongo.yaml").write_text(workspace_yaml, encoding="utf-8")
    config_path = tmp_path / "drongo.yaml"
    config_path.write_text(CONFIG_YAML, encoding="utf-8")
    env = _env(tmp_path)
    return resolve_effective_policy(load_config(config_path, cwd=repo, env=env), cwd=repo, env=env)


def _actions(resolved: ResolvedEffectiveConfig) -> dict[str, DecisionAction]:
    return {tool: PolicyEngine.evaluate(resolved.effective_policy, "test", tool).action for tool in TOOLS}


def test_gt33_wider_profile_plus_extra_require_approval_cannot_exceed_the_user_cap(tmp_path: Path) -> None:
    resolved = _resolve_from_untrusted_repo(
        tmp_path, 'schema_version: "0.1"\nprofile: "broad"\nextra_require_approval: ["*"]\n'
    )
    effective = resolved.effective_policy

    # The workspace asked for `broad`; the user's cap is still defaults.profile.
    assert resolved.user_profile_name == "default"
    assert resolved.workspace_profile_name == "broad"
    assert {
        tool: (decision.action, decision.reason)
        for tool in TOOLS
        for decision in [PolicyEngine.evaluate(effective, "test", tool)]
    } == {
        # ALLOW is the only thing the workspace could tighten.
        "list": (REQUIRE_APPROVAL, DecisionReason.EXTRA_REQUIRE_APPROVAL),
        "read": (REQUIRE_APPROVAL, DecisionReason.EXTRA_REQUIRE_APPROVAL),
        # The user's own REQUIRE_APPROVAL is neither relaxed to ALLOW by `broad` nor re-labelled.
        "write": (REQUIRE_APPROVAL, DecisionReason.EXPLICIT_REQUIRE_APPROVAL),
        # `broad` allows everything; the user's cap does not, so it stays denied.
        "delete": (DENY, DecisionReason.DEFAULT_DENY),
    }
    assert PolicyEngine.filter_tools(effective, "test", TOOLS) == []


@pytest.mark.parametrize(
    "workspace_yaml, expected",
    [
        # Only the extra field, no profile switch: list stays ALLOW, read is gated.
        (
            'schema_version: "0.1"\nextra_require_approval: ["test.read"]\n',
            {"list": ALLOW, "read": REQUIRE_APPROVAL, "write": REQUIRE_APPROVAL, "delete": DENY},
        ),
        # The workspace names a wider profile: its allow rules cannot undo the user's gate or denial.
        (
            'schema_version: "0.1"\nprofile: "broad"\n',
            {"list": ALLOW, "read": ALLOW, "write": REQUIRE_APPROVAL, "delete": DENY},
        ),
        # Tightening all the way to deny is always allowed.
        ('schema_version: "0.1"\nextra_deny: ["*"]\n', {"list": DENY, "read": DENY, "write": DENY, "delete": DENY}),
        # Asking for a nonexistent profile is refused rather than ignored.
        (
            'schema_version: "0.1"\nprofile: "admin"\nextra_require_approval: ["*"]\n',
            ConfigError,
        ),
    ],
)
def test_gt33_every_workspace_move_stays_within_the_user_cap(
    tmp_path: Path, workspace_yaml: str, expected: dict[str, DecisionAction] | type[ConfigError]
) -> None:
    if expected is ConfigError:
        with pytest.raises(ConfigError) as exc_info:
            _resolve_from_untrusted_repo(tmp_path, workspace_yaml)
        assert exc_info.value.exit_code == EXIT_CONFIG_ERROR  # Fail-Closed: no silent fallback to a wider profile
        return

    assert _actions(_resolve_from_untrusted_repo(tmp_path, workspace_yaml)) == expected


@pytest.mark.parametrize(
    "field, text",
    [
        ("allow", 'schema_version: "0.1"\nallow: ["*"]\n'),
        ("require_approval", 'schema_version: "0.1"\nrequire_approval: ["*"]\n'),
        ("extra_allow", 'schema_version: "0.1"\nextra_allow: ["*"]\n'),
    ],
)
def test_gt33_workspace_file_rejects_every_grant_shaped_field(tmp_path: Path, field: str, text: str) -> None:
    workspace_file = tmp_path / ".drongo.yaml"
    workspace_file.write_text(text, encoding="utf-8")

    with pytest.raises(ConfigError, match=field) as exc_info:
        load_workspace_config(workspace_file)

    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


@pytest.mark.parametrize("value", MALFORMED)
def test_gt33_extra_require_approval_is_strictly_validated(tmp_path: Path, value: str) -> None:
    workspace_file = tmp_path / ".drongo.yaml"
    workspace_file.write_text(f'schema_version: "0.1"\nextra_require_approval: {value}\n', encoding="utf-8")

    with pytest.raises(ConfigError, match="extra_require_approval") as exc_info:
        load_workspace_config(workspace_file)

    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


def test_gt33_a_malformed_workspace_rule_fails_the_whole_resolution(tmp_path: Path) -> None:
    # A malformed rule is never read as "no rule": the path `wrap` takes fails with Exit Code 3
    # instead of quietly going ahead with a narrower-than-intended gate.
    with pytest.raises(ConfigError, match="extra_require_approval") as exc_info:
        _resolve_from_untrusted_repo(tmp_path, 'schema_version: "0.1"\nextra_require_approval: ["missing_dot"]\n')

    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR
