"""Unit tests for stateless drongo.policy.engine."""

from __future__ import annotations

from drongo.policy import (
    DecisionAction,
    DecisionReason,
    EffectivePolicy,
    PolicyEngine,
    ProfilePolicy,
)


def test_single_profile_deny_allow_default_order() -> None:
    profile = ProfilePolicy(
        name="coding",
        servers=frozenset({"filesystem", "github"}),
        allow=("filesystem.*", "github.get_*"),
        deny=("filesystem.delete_*",),
    )

    # Explicit deny beats explicit allow
    d_del = PolicyEngine.evaluate_profile(profile, "filesystem", "delete_file")
    assert d_del.action is DecisionAction.DENY
    assert d_del.reason is DecisionReason.EXPLICIT_DENY
    assert d_del.matched_rule == "filesystem.delete_*"

    # Explicit allow succeeds
    d_read = PolicyEngine.evaluate_profile(profile, "filesystem", "read_file")
    assert d_read.action is DecisionAction.ALLOW
    assert d_read.reason is DecisionReason.EXPLICIT_ALLOW

    # Unmatched falls back to built-in DENY
    d_merge = PolicyEngine.evaluate_profile(profile, "github", "merge_pr")
    assert d_merge.action is DecisionAction.DENY
    assert d_merge.reason is DecisionReason.DEFAULT_DENY

    # Server not in profile is denied even if allow has '*'
    broad = ProfilePolicy(
        name="broad",
        servers=frozenset({"filesystem"}),
        allow=("*",),
        deny=(),
    )
    d_other = PolicyEngine.evaluate_profile(broad, "github", "get_repo")
    assert d_other.action is DecisionAction.DENY
    assert d_other.reason is DecisionReason.SERVER_NOT_IN_PROFILE


def test_effective_policy_intersection_and_extra_deny() -> None:
    user_cap = ProfilePolicy(
        name="coding",
        servers=frozenset({"filesystem", "github"}),
        allow=("filesystem.read_*", "filesystem.list_*", "github.get_*"),
        deny=("filesystem.delete_*",),
    )
    ws_profile = ProfilePolicy(
        name="reader",
        servers=frozenset({"filesystem", "slack"}),
        allow=("filesystem.read_*", "slack.list_*"),
        deny=("filesystem.read_secret",),
    )
    eff = EffectivePolicy(
        user_profile=user_cap,
        workspace_profile=ws_profile,
        extra_deny=("filesystem.read_env",),
    )

    assert eff.effective_servers == frozenset({"filesystem"})
    assert PolicyEngine.evaluate(eff, "github", "get_issue").action is DecisionAction.DENY
    assert PolicyEngine.evaluate(eff, "slack", "list_channels").action is DecisionAction.DENY
    assert PolicyEngine.evaluate(eff, "filesystem", "list_dir").action is DecisionAction.DENY
    assert PolicyEngine.evaluate(eff, "filesystem", "read_secret").reason is DecisionReason.EXPLICIT_DENY
    assert PolicyEngine.evaluate(eff, "filesystem", "read_env").reason is DecisionReason.EXTRA_DENY
    assert PolicyEngine.evaluate(eff, "filesystem", "read_file").action is DecisionAction.ALLOW

    filtered = PolicyEngine.filter_tools(
        eff,
        "filesystem",
        ["read_file", "read_secret", "read_env", "list_dir", "delete_file"],
    )
    assert filtered == ["read_file"]


def test_effective_policy_without_workspace_profile_keeps_user_cap_minus_extra_deny() -> None:
    user_cap = ProfilePolicy(
        name="coding",
        servers=frozenset({"filesystem"}),
        allow=("filesystem.read_*", "filesystem.list_*"),
        deny=(),
    )
    eff = EffectivePolicy(
        user_profile=user_cap,
        workspace_profile=None,
        extra_deny=("filesystem.list_*",),
    )
    assert eff.effective_servers == frozenset({"filesystem"})
    assert PolicyEngine.evaluate(eff, "filesystem", "read_file").action is DecisionAction.ALLOW
    assert PolicyEngine.evaluate(eff, "filesystem", "list_dir").reason is DecisionReason.EXTRA_DENY
