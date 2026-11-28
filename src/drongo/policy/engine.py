"""Stateless pure-function policy evaluation engine (no I/O)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from drongo.policy.glob import match_tool_pattern


class DecisionAction(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class DecisionReason(str, Enum):
    EXPLICIT_ALLOW = "explicit_allow"
    EXPLICIT_DENY = "explicit_deny"
    EXPLICIT_REQUIRE_APPROVAL = "explicit_require_approval"
    EXTRA_DENY = "extra_deny"
    EXTRA_REQUIRE_APPROVAL = "extra_require_approval"
    DEFAULT_DENY = "default_deny"
    SERVER_NOT_IN_PROFILE = "server_not_in_profile"
    SERVER_NOT_IN_EFFECTIVE_SET = "server_not_in_effective_set"


@dataclass(frozen=True, slots=True)
class ProfilePolicy:
    """Pure policy representation of a single named profile."""

    name: str
    servers: frozenset[str]
    allow: tuple[str, ...]
    deny: tuple[str, ...]
    require_approval: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class EffectivePolicy:
    """Monotonic tightening of the user cap, the optional workspace profile, extra_deny and
    extra_require_approval: the stricter decision always wins (SPEC-v0.2 §3.3)."""

    user_profile: ProfilePolicy
    workspace_profile: ProfilePolicy | None = None
    extra_deny: tuple[str, ...] = ()
    extra_require_approval: tuple[str, ...] = ()

    @property
    def effective_servers(self) -> frozenset[str]:
        if self.workspace_profile is None:
            return self.user_profile.servers
        return self.user_profile.servers & self.workspace_profile.servers


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Immutable decision output from the stateless policy engine."""

    action: DecisionAction
    reason: DecisionReason
    matched_rule: str | None = None
    profile_name: str | None = None


def evaluate_profile(
    profile: ProfilePolicy, server: str, tool: str, *, virtual: bool = False
) -> PolicyDecision:
    """Evaluate (server, tool) against a single profile: deny -> require_approval -> allow -> built-in DENY."""
    if not virtual and server not in profile.servers:
        return PolicyDecision(
            action=DecisionAction.DENY,
            reason=DecisionReason.SERVER_NOT_IN_PROFILE,
            profile_name=profile.name,
        )

    explicitly_allowed = not virtual or any(
        rule.startswith("drongo.") and match_tool_pattern(rule, server, tool)
        for rule in profile.allow
    )

    for rules, action, reason in (
        (profile.deny, DecisionAction.DENY, DecisionReason.EXPLICIT_DENY),
        (
            profile.require_approval,
            DecisionAction.REQUIRE_APPROVAL,
            DecisionReason.EXPLICIT_REQUIRE_APPROVAL,
        ),
        (profile.allow, DecisionAction.ALLOW, DecisionReason.EXPLICIT_ALLOW),
    ):
        if action is not DecisionAction.DENY and not explicitly_allowed:
            continue
        for rule in rules:
            if match_tool_pattern(rule, server, tool):
                return PolicyDecision(action, reason, rule, profile.name)

    return PolicyDecision(
        action=DecisionAction.DENY,
        reason=DecisionReason.DEFAULT_DENY,
        profile_name=profile.name,
    )


def evaluate_effective(
    effective: EffectivePolicy, server: str, tool: str, *, virtual: bool = False
) -> PolicyDecision:
    """Evaluate the effective decision without I/O: the stricter of the user and workspace
    decisions, then extra_deny and extra_require_approval (both only tighten)."""
    if not virtual and server not in effective.effective_servers:
        return PolicyDecision(
            action=DecisionAction.DENY,
            reason=DecisionReason.SERVER_NOT_IN_EFFECTIVE_SET,
            profile_name=effective.user_profile.name,
        )

    user_decision = evaluate_profile(
        effective.user_profile, server, tool, virtual=virtual
    )
    if user_decision.action is DecisionAction.DENY:
        return user_decision

    decision = user_decision
    workspace = effective.workspace_profile
    if workspace is not None:
        ws_decision = evaluate_profile(workspace, server, tool, virtual=virtual)
        if ws_decision.action is DecisionAction.DENY:
            return ws_decision
        if (
            decision.action is DecisionAction.ALLOW
            and ws_decision.action is DecisionAction.REQUIRE_APPROVAL
        ):
            decision = ws_decision

    for rule in effective.extra_deny:
        if match_tool_pattern(rule, server, tool):
            return PolicyDecision(
                action=DecisionAction.DENY,
                reason=DecisionReason.EXTRA_DENY,
                matched_rule=rule,
                profile_name=(workspace or effective.user_profile).name,
            )

    if decision.action is DecisionAction.ALLOW:
        for rule in effective.extra_require_approval:
            if match_tool_pattern(rule, server, tool):
                return PolicyDecision(
                    action=DecisionAction.REQUIRE_APPROVAL,
                    reason=DecisionReason.EXTRA_REQUIRE_APPROVAL,
                    matched_rule=rule,
                    profile_name=(workspace or effective.user_profile).name,
                )

    return decision


class PolicyEngine:
    """Stateless namespace wrapper for policy evaluation and tool filtering."""

    @staticmethod
    def evaluate_profile(
        profile: ProfilePolicy, server: str, tool: str
    ) -> PolicyDecision:
        return evaluate_profile(profile, server, tool)

    @staticmethod
    def evaluate(effective: EffectivePolicy, server: str, tool: str) -> PolicyDecision:
        return evaluate_effective(effective, server, tool)

    @staticmethod
    def filter_tools(
        effective: EffectivePolicy, server: str, tool_names: list[str] | tuple[str, ...]
    ) -> list[str]:
        return [
            name
            for name in tool_names
            if evaluate_effective(effective, server, name).action
            is DecisionAction.ALLOW
        ]

    @staticmethod
    def visible_tools(
        effective: EffectivePolicy, server: str, tool_names: list[str] | tuple[str, ...]
    ) -> list[str]:
        """The tools a client may see: everything that is not denied (SPEC-v0.2 §3.4).

        Tools granted only through require_approval are listed as well -- their calls
        then go through the one-shot approval instead of being hidden.
        """
        return [
            name
            for name in tool_names
            if evaluate_effective(effective, server, name).action
            is not DecisionAction.DENY
        ]
