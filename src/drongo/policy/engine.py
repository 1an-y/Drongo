"""Stateless pure-function policy evaluation engine (no I/O)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from drongo.policy.glob import match_tool_pattern


class DecisionAction(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class DecisionReason(str, Enum):
    EXPLICIT_ALLOW = "explicit_allow"
    EXPLICIT_DENY = "explicit_deny"
    EXTRA_DENY = "extra_deny"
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


@dataclass(frozen=True, slots=True)
class EffectivePolicy:
    """Monotonic intersection of user cap, optional workspace profile, and extra_deny."""

    user_profile: ProfilePolicy
    workspace_profile: ProfilePolicy | None = None
    extra_deny: tuple[str, ...] = ()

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


def evaluate_profile(profile: ProfilePolicy, server: str, tool: str) -> PolicyDecision:
    """Evaluate (server, tool) against a single profile: deny -> allow -> built-in DENY."""
    if server not in profile.servers:
        return PolicyDecision(
            action=DecisionAction.DENY,
            reason=DecisionReason.SERVER_NOT_IN_PROFILE,
            profile_name=profile.name,
        )

    for rule in profile.deny:
        if match_tool_pattern(rule, server, tool):
            return PolicyDecision(
                action=DecisionAction.DENY,
                reason=DecisionReason.EXPLICIT_DENY,
                matched_rule=rule,
                profile_name=profile.name,
            )

    for rule in profile.allow:
        if match_tool_pattern(rule, server, tool):
            return PolicyDecision(
                action=DecisionAction.ALLOW,
                reason=DecisionReason.EXPLICIT_ALLOW,
                matched_rule=rule,
                profile_name=profile.name,
            )

    return PolicyDecision(
        action=DecisionAction.DENY,
        reason=DecisionReason.DEFAULT_DENY,
        profile_name=profile.name,
    )


def evaluate_effective(effective: EffectivePolicy, server: str, tool: str) -> PolicyDecision:
    """Evaluate P_eff = (P_user ∩ P_workspace) \\ D_extra without I/O."""
    if server not in effective.effective_servers:
        return PolicyDecision(
            action=DecisionAction.DENY,
            reason=DecisionReason.SERVER_NOT_IN_EFFECTIVE_SET,
            profile_name=effective.user_profile.name,
        )

    user_decision = evaluate_profile(effective.user_profile, server, tool)
    if user_decision.action is DecisionAction.DENY:
        return user_decision

    if effective.workspace_profile is not None:
        ws_decision = evaluate_profile(effective.workspace_profile, server, tool)
        if ws_decision.action is DecisionAction.DENY:
            return ws_decision

    for rule in effective.extra_deny:
        if match_tool_pattern(rule, server, tool):
            return PolicyDecision(
                action=DecisionAction.DENY,
                reason=DecisionReason.EXTRA_DENY,
                matched_rule=rule,
                profile_name=(
                    effective.workspace_profile.name
                    if effective.workspace_profile is not None
                    else effective.user_profile.name
                ),
            )

    return PolicyDecision(
        action=DecisionAction.ALLOW,
        reason=DecisionReason.EXPLICIT_ALLOW,
        matched_rule=user_decision.matched_rule,
        profile_name=effective.user_profile.name,
    )


class PolicyEngine:
    """Stateless namespace wrapper for policy evaluation and tool filtering."""

    @staticmethod
    def evaluate_profile(profile: ProfilePolicy, server: str, tool: str) -> PolicyDecision:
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
            if evaluate_effective(effective, server, name).action is DecisionAction.ALLOW
        ]
