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


def test_require_approval_is_judged_between_deny_and_allow() -> None:
    profile = ProfilePolicy(
        name="coding",
        servers=frozenset({"github"}),
        allow=("github.read_*",),
        deny=("github.delete_*",),
        require_approval=("github.write_*", "github.delete_branch"),
    )

    both = PolicyEngine.evaluate_profile(profile, "github", "delete_branch")  # deny and require_approval match
    gated = PolicyEngine.evaluate_profile(profile, "github", "write_file")  # only require_approval matches
    plain = PolicyEngine.evaluate_profile(profile, "github", "read_file")
    unmatched = PolicyEngine.evaluate_profile(profile, "github", "push_branch")

    assert (both.action, both.reason, both.matched_rule) == (
        DecisionAction.DENY,
        DecisionReason.EXPLICIT_DENY,
        "github.delete_*",
    )
    assert (gated.action, gated.reason, gated.matched_rule) == (
        DecisionAction.REQUIRE_APPROVAL,
        DecisionReason.EXPLICIT_REQUIRE_APPROVAL,
        "github.write_*",
    )
    assert (plain.action, plain.reason) == (DecisionAction.ALLOW, DecisionReason.EXPLICIT_ALLOW)
    assert (unmatched.action, unmatched.reason) == (DecisionAction.DENY, DecisionReason.DEFAULT_DENY)


def test_workspace_intersection_keeps_the_stricter_decision_and_extras_only_tighten() -> None:
    def profile(
        name: str, allow: tuple[str, ...], require_approval: tuple[str, ...] = ()
    ) -> ProfilePolicy:
        return ProfilePolicy(name, frozenset({"github"}), allow=allow, deny=(), require_approval=require_approval)

    user_gated = profile("user", allow=(), require_approval=("github.write_*",))
    user_open = profile("user", allow=("github.*",))
    workspace_open = profile("workspace", allow=("github.*",))
    workspace_gated = profile("workspace", allow=("github.*",), require_approval=("github.write_*",))

    # The workspace cannot relax the user's REQUIRE_APPROVAL back to ALLOW ...
    kept = PolicyEngine.evaluate(EffectivePolicy(user_gated, workspace_open), "github", "write_file")
    assert (kept.action, kept.reason, kept.profile_name) == (
        DecisionAction.REQUIRE_APPROVAL,
        DecisionReason.EXPLICIT_REQUIRE_APPROVAL,
        "user",
    )
    # ... nor can extra_require_approval, however wide it is written.
    assert PolicyEngine.evaluate(EffectivePolicy(user_gated, extra_require_approval=("*",)), "github", "write_file") == kept
    # ... but it can turn the user's ALLOW into REQUIRE_APPROVAL.
    tightened = PolicyEngine.evaluate(EffectivePolicy(user_open, workspace_gated), "github", "write_file")
    assert (tightened.action, tightened.reason, tightened.profile_name) == (
        DecisionAction.REQUIRE_APPROVAL,
        DecisionReason.EXPLICIT_REQUIRE_APPROVAL,
        "workspace",
    )

    # extra_require_approval gates only what is still ALLOW ...
    extra = PolicyEngine.evaluate(
        EffectivePolicy(user_open, extra_require_approval=("github.write_*",)), "github", "write_file"
    )
    assert (extra.action, extra.reason, extra.matched_rule) == (
        DecisionAction.REQUIRE_APPROVAL,
        DecisionReason.EXTRA_REQUIRE_APPROVAL,
        "github.write_*",
    )
    assert (
        PolicyEngine.evaluate(
            EffectivePolicy(user_open, extra_require_approval=("github.write_*",)), "github", "read_file"
        ).action
        is DecisionAction.ALLOW
    )
    # ... and extra_deny still wins over everything.
    blocked = PolicyEngine.evaluate(
        EffectivePolicy(user_open, workspace_open, extra_deny=("github.write_*",), extra_require_approval=("*",)),
        "github",
        "write_file",
    )
    assert (blocked.action, blocked.reason) == (DecisionAction.DENY, DecisionReason.EXTRA_DENY)


def test_filter_tools_offers_only_what_needs_no_human() -> None:
    user = ProfilePolicy(
        "user",
        frozenset({"github"}),
        allow=("github.*",),
        deny=("github.delete_*",),
        require_approval=("github.write_*",),
    )

    tools = ["read_file", "write_file", "delete_file", "merge_pr"]

    assert PolicyEngine.filter_tools(EffectivePolicy(user), "github", tools) == ["read_file", "merge_pr"]
