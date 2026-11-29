"""Stateless pure-function policy evaluation engine (no I/O)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from drongo.policy.glob import match_tool_pattern
from drongo.policy.parameters import ParamRule, assertion
from drongo.policy.targets import TargetRule, matching_rules, target_operands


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
    PARAM_RULE = "param_rule"


@dataclass(frozen=True, slots=True)
class ProfilePolicy:
    """Pure policy representation of a single named profile."""

    name: str
    servers: frozenset[str]
    allow: tuple[str, ...]
    deny: tuple[str, ...]
    require_approval: tuple[str, ...] = ()
    param_rules: tuple[ParamRule, ...] = ()
    resource_rules: tuple[TargetRule, ...] = ()
    prompt_rules: tuple[TargetRule, ...] = ()


@dataclass(frozen=True, slots=True)
class EffectivePolicy:
    """Monotonic tightening of the user cap, the optional workspace profile, extra_deny and
    extra_require_approval: the stricter decision always wins (SPEC-v0.2 §3.3)."""

    user_profile: ProfilePolicy
    workspace_profile: ProfilePolicy | None = None
    extra_deny: tuple[str, ...] = ()
    extra_require_approval: tuple[str, ...] = ()
    extra_param_rules: tuple[ParamRule, ...] = ()
    resource_rules: tuple[TargetRule, ...] = ()
    prompt_rules: tuple[TargetRule, ...] = ()
    extra_resource_rules: tuple[TargetRule, ...] = ()
    extra_prompt_rules: tuple[TargetRule, ...] = ()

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


def evaluate_call(
    effective: EffectivePolicy,
    server: str,
    tool: str,
    arguments: dict[str, object] | None,
    workspace: str,
    *,
    virtual: bool = False,
) -> tuple[PolicyDecision, bool, tuple[str, ...]]:
    """Return the strictest decision, whether parameters are governed, and failing rule names."""
    decision = evaluate_effective(effective, server, tool, virtual=virtual)
    if decision.action is DecisionAction.DENY:
        return decision, False, ()
    workspace_profile = effective.workspace_profile
    rule_groups = (
        (effective.user_profile.name, effective.user_profile.param_rules),
        (workspace_profile.name, workspace_profile.param_rules) if workspace_profile else (None, ()),
        (workspace_profile.name if workspace_profile else None, effective.extra_param_rules),
    )
    applicable = False
    failures = []
    for profile_name, rules in rule_groups:
        for rule in rules:
            if not match_tool_pattern(rule.tool, server, tool):
                continue
            applicable = True
            result = None if arguments is None else assertion(rule, arguments, workspace)
            if result is True:
                continue
            failures.append(rule.name)
            action = (
                DecisionAction.DENY
                if result is None or rule.on_failure == "deny"
                else DecisionAction.REQUIRE_APPROVAL
            )
            if decision.action is DecisionAction.ALLOW or (
                action is DecisionAction.DENY and decision.action is not DecisionAction.DENY
            ):
                decision = PolicyDecision(action, DecisionReason.PARAM_RULE, rule.name, profile_name)
    return decision, applicable, tuple(dict.fromkeys(failures))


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


def evaluate_target(effective: EffectivePolicy, method: str, server: str, params: object,
                    workspace: str) -> tuple[DecisionAction, str | None, tuple[TargetRule, ...]]:
    """Return the decision, canonical identity and matched rule material."""
    action, target, rules, _ = evaluate_target_details(effective, method, server, params, workspace)
    return action, target, rules


def evaluate_target_details(effective: EffectivePolicy, method: str, server: str, params: object,
                            workspace: str) -> tuple[DecisionAction, str | None, tuple[TargetRule, ...], tuple[str, ...]]:
    """Return policy results including the names of failing assertions."""
    operands = target_operands(method, server, params)
    if operands is None or server not in effective.effective_servers:
        return DecisionAction.DENY, None, (), ()
    target, values = operands
    resource = method == "resources/read"
    field = "resource_rules" if resource else "prompt_rules"
    extra = effective.extra_resource_rules if resource else effective.extra_prompt_rules
    profiles = (effective.user_profile, effective.workspace_profile)
    global_rules = getattr(effective, field)
    caps = ([global_rules] if global_rules else [])
    for profile in profiles:
        if profile is not None and (not global_rules or getattr(profile, field)):
            caps.append(getattr(profile, field))
    matched = [matching_rules(rules, server, target) for rules in caps]
    if not matched or not all(matched):
        return DecisionAction.DENY, target, (), ()
    rules = tuple(rule for layer in matched for rule in layer) + matching_rules(extra, server, target)
    failures = tuple(dict.fromkeys(
        check.name for rule in rules for check in rule.assertions
        if assertion(check, values, workspace) is not True
    ))
    if failures or any(rule.decision == "DENY" for rule in rules):
        return DecisionAction.DENY, target, rules, failures
    if any(rule.decision == "REQUIRE_APPROVAL" for rule in rules):
        return DecisionAction.REQUIRE_APPROVAL, target, rules, failures
    return DecisionAction.ALLOW, target, rules, failures
