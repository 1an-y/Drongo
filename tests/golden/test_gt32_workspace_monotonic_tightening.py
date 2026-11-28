"""GT-32: The workspace side can only tighten a decision (SPEC-v0.2 §10.1).

Across P_user and P_workspace the stricter of the two decisions wins for every tool.
extra_require_approval only turns ALLOW into REQUIRE_APPROVAL; extra_deny always denies.
With no approval rule anywhere, the engine judges exactly as v0.1 did.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from drongo.config import load_config, load_workspace_config, resolve_effective_policy
from drongo.policy import (
    DecisionAction,
    DecisionReason,
    EffectivePolicy,
    PolicyEngine,
    ProfilePolicy,
    match_tool_pattern,
)

ALLOW = DecisionAction.ALLOW
REQUIRE_APPROVAL = DecisionAction.REQUIRE_APPROVAL
DENY = DecisionAction.DENY
RANK = {ALLOW: 0, REQUIRE_APPROVAL: 1, DENY: 2}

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
    description: "Read and write"
    servers: ["filesystem"]
    allow: ["filesystem.read_*", "filesystem.write_*"]
    deny: []

  review:
    description: "Writes may happen, but each one needs a human"
    servers: ["filesystem"]
    allow: ["filesystem.read_*", "filesystem.write_*"]
    deny: []
    require_approval: ["filesystem.write_*"]
"""

NINE_COMBINATIONS = [
    (ALLOW, ALLOW, ALLOW, "user"),
    (ALLOW, REQUIRE_APPROVAL, REQUIRE_APPROVAL, "workspace"),
    (ALLOW, DENY, DENY, "workspace"),
    (REQUIRE_APPROVAL, ALLOW, REQUIRE_APPROVAL, "user"),
    (REQUIRE_APPROVAL, REQUIRE_APPROVAL, REQUIRE_APPROVAL, "user"),
    (REQUIRE_APPROVAL, DENY, DENY, "workspace"),
    (DENY, ALLOW, DENY, "user"),
    (DENY, REQUIRE_APPROVAL, DENY, "user"),
    (DENY, DENY, DENY, "user"),
]


def _profile(name: str, action: DecisionAction) -> ProfilePolicy:
    """A profile that judges test.write exactly as `action` says, through an explicit rule."""
    return ProfilePolicy(
        name,
        frozenset({"test"}),
        allow=("test.write",) if action is ALLOW else (),
        deny=("test.write",) if action is DENY else (),
        require_approval=("test.write",) if action is REQUIRE_APPROVAL else (),
    )


@pytest.mark.parametrize("user, workspace, expected, decided_by", NINE_COMBINATIONS)
def test_gt32_workspace_takes_the_stricter_of_the_two_decisions(
    user: DecisionAction, workspace: DecisionAction, expected: DecisionAction, decided_by: str
) -> None:
    effective = EffectivePolicy(_profile("user", user), _profile("workspace", workspace))

    decision = PolicyEngine.evaluate(effective, "test", "write")

    assert decision.action is expected
    # The side that produced the final decision is the one named; at equal strictness it is the user's.
    assert decision.profile_name == decided_by
    assert decision.matched_rule == "test.write"


@pytest.mark.parametrize("user, workspace, expected, _", NINE_COMBINATIONS)
@pytest.mark.parametrize("extras", ["extra_require_approval", "extra_deny", "both"])
def test_gt32_extras_never_make_a_decision_less_strict(
    user: DecisionAction, workspace: DecisionAction, expected: DecisionAction, _: str, extras: str
) -> None:
    plain = EffectivePolicy(_profile("user", user), _profile("workspace", workspace))
    tightened = EffectivePolicy(
        _profile("user", user),
        _profile("workspace", workspace),
        extra_deny=("*",) if extras in {"extra_deny", "both"} else (),
        extra_require_approval=("*",) if extras in {"extra_require_approval", "both"} else (),
    )

    before = PolicyEngine.evaluate(plain, "test", "write")
    after = PolicyEngine.evaluate(tightened, "test", "write")

    assert before.action is expected
    assert RANK[after.action] >= RANK[before.action]
    if extras in {"extra_deny", "both"}:
        # An explicit deny from either profile is reported as-is and ends the evaluation;
        # otherwise extra_deny is what denies, and it always wins.
        assert after.action is DENY
        assert after.reason == (before.reason if expected is DENY else DecisionReason.EXTRA_DENY)
    elif expected is ALLOW:
        # Only ALLOW is turned into REQUIRE_APPROVAL ...
        assert (after.action, after.reason, after.matched_rule, after.profile_name) == (
            REQUIRE_APPROVAL,
            DecisionReason.EXTRA_REQUIRE_APPROVAL,
            "*",
            "workspace",
        )
    else:
        # ... a decision that is already REQUIRE_APPROVAL or DENY is left exactly as it was.
        assert after == before


def test_gt32_extra_require_approval_leaves_other_tools_and_the_users_own_rule_alone() -> None:
    user = ProfilePolicy(
        "user", frozenset({"test"}), allow=("test.read_*",), deny=(), require_approval=("test.write",)
    )
    gated = EffectivePolicy(user, extra_require_approval=("test.write", "test.read_secret"))

    read = PolicyEngine.evaluate(gated, "test", "read_file")
    write = PolicyEngine.evaluate(gated, "test", "write")
    delete = PolicyEngine.evaluate(gated, "test", "delete_file")

    # A tool no extra rule mentions keeps the user's own ALLOW.
    assert (read.action, read.reason, read.profile_name) == (ALLOW, DecisionReason.EXPLICIT_ALLOW, "user")
    assert (write.action, write.reason, write.profile_name) == (
        REQUIRE_APPROVAL,
        DecisionReason.EXPLICIT_REQUIRE_APPROVAL,
        "user",  # not re-labelled as an extra rule: the user's own rule already asked for approval
    )
    # And one the user never granted is still denied by the built-in default.
    assert (delete.action, delete.reason) == (DENY, DecisionReason.DEFAULT_DENY)


def _v01_action(
    user: ProfilePolicy, workspace: ProfilePolicy | None, extra_deny: tuple[str, ...], server: str, tool: str
) -> DecisionAction:
    """The v0.1 rule, spelled out: allowed by the user cap, by the workspace profile if any, not in extra_deny."""

    def allows(profile: ProfilePolicy) -> bool:
        if server not in profile.servers:
            return False
        if any(match_tool_pattern(rule, server, tool) for rule in profile.deny):
            return False
        return any(match_tool_pattern(rule, server, tool) for rule in profile.allow)

    if not allows(user) or (workspace is not None and not allows(workspace)):
        return DENY
    if any(match_tool_pattern(rule, server, tool) for rule in extra_deny):
        return DENY
    return ALLOW


def test_gt32_without_approval_rules_the_engine_judges_exactly_as_v01() -> None:
    user_caps = {
        "default": ProfilePolicy("default", frozenset({"filesystem"}), allow=("filesystem.read_*",), deny=()),
        "coding": ProfilePolicy(
            "coding", frozenset({"filesystem", "github"}), allow=("filesystem.*",), deny=("filesystem.delete_*",)
        ),
        "admin": ProfilePolicy("admin", frozenset({"filesystem", "github"}), allow=("*",), deny=()),
    }
    workspace_profiles = {
        None: None,
        "readonly": ProfilePolicy("readonly", frozenset({"filesystem"}), allow=("filesystem.read_*",), deny=()),
        "narrow": ProfilePolicy(
            "narrow", frozenset({"filesystem", "github"}), allow=("filesystem.read_*",), deny=("filesystem.write_*",)
        ),
        "broad": ProfilePolicy("broad", frozenset({"filesystem", "github"}), allow=("*",), deny=()),
    }
    extra_denies = ((), ("filesystem.read_secret",), ("*",))
    compared = 0

    for user in user_caps.values():
        for workspace in workspace_profiles.values():
            for extra_deny in extra_denies:
                effective = EffectivePolicy(user, workspace, extra_deny=extra_deny)
                for server in ("filesystem", "github", "slack"):
                    for tool in ("read_file", "read_secret", "write_file", "delete_file", "merge_pr"):
                        decision = PolicyEngine.evaluate(effective, server, tool)
                        expected = _v01_action(user, workspace, extra_deny, server, tool)
                        assert decision.action is expected, (user.name, workspace and workspace.name, extra_deny, server, tool)
                        if expected is ALLOW:
                            # v0.1 attributed an ALLOW to the user's own rule.
                            assert decision.reason is DecisionReason.EXPLICIT_ALLOW
                            assert decision.profile_name == user.name
                        compared += 1

    assert compared == 3 * 4 * 3 * 3 * 5


def test_gt32_workspace_file_fields_reach_the_effective_policy(tmp_path: Path) -> None:
    home = tmp_path / "home"
    ws = tmp_path / "repo"
    home.mkdir()
    ws.mkdir()
    config_path = tmp_path / "drongo.yaml"
    config_path.write_text(CONFIG_YAML, encoding="utf-8")
    env = {"HOME": str(home), "DRONGO_STATE_DIR": str(tmp_path / "state")}
    workspace_file = ws / ".drongo.yaml"
    workspace_file.write_text(
        'schema_version: "0.1"\n'
        'profile: "review"\n'
        'extra_deny: ["filesystem.read_secret"]\n'
        'extra_require_approval: ["filesystem.read_*"]\n',
        encoding="utf-8",
    )

    workspace = load_workspace_config(workspace_file)
    config = load_config(config_path, cwd=ws, env=env)
    effective = resolve_effective_policy(config, cwd=ws, env=env).effective_policy

    assert workspace.profile == "review"
    assert workspace.extra_deny == ("filesystem.read_secret",)
    assert workspace.extra_require_approval == ("filesystem.read_*",)
    assert effective.extra_require_approval == ("filesystem.read_*",)
    assert effective.workspace_profile is not None and effective.workspace_profile.require_approval == (
        "filesystem.write_*",
    )

    read = PolicyEngine.evaluate(effective, "filesystem", "read_file")
    write = PolicyEngine.evaluate(effective, "filesystem", "write_file")
    assert (read.action, read.reason) == (REQUIRE_APPROVAL, DecisionReason.EXTRA_REQUIRE_APPROVAL)
    assert (write.action, write.reason, write.profile_name) == (
        REQUIRE_APPROVAL,
        DecisionReason.EXPLICIT_REQUIRE_APPROVAL,
        "review",
    )
    assert PolicyEngine.evaluate(effective, "filesystem", "read_secret").reason is DecisionReason.EXTRA_DENY
    assert PolicyEngine.evaluate(effective, "filesystem", "delete_file").reason is DecisionReason.DEFAULT_DENY


def test_gt32_workspace_file_without_the_new_field_defaults_to_nothing(tmp_path: Path) -> None:
    workspace_file = tmp_path / ".drongo.yaml"
    workspace_file.write_text('schema_version: "0.1"\n', encoding="utf-8")

    workspace = load_workspace_config(workspace_file)

    assert workspace.extra_require_approval == () and workspace.extra_deny == ()
