"""GT-31: Tri-state precedence inside one profile (SPEC-v0.2 §10.1).

deny beats require_approval beats allow. require_approval is itself a conditional grant,
so a tool that only matches require_approval gets REQUIRE_APPROVAL without being repeated
in allow. Anything unmatched falls through to the built-in default DENY.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from drongo.config import EXIT_CONFIG_ERROR, ConfigError, load_config, resolve_effective_policy
from drongo.policy import DecisionAction, DecisionReason, PolicyEngine, ProfilePolicy

ALLOW = DecisionAction.ALLOW
REQUIRE_APPROVAL = DecisionAction.REQUIRE_APPROVAL
DENY = DecisionAction.DENY

PROFILES = {
    "coding": ProfilePolicy(
        "coding",
        frozenset({"github"}),
        allow=("github.*",),
        deny=("github.delete_*", "github.merge_pr"),
        require_approval=("github.write_*", "github.merge_pr", "github.open_pr"),
    ),
    # merge_pr is granted only through require_approval: it is not in allow.
    "gated": ProfilePolicy(
        "gated", frozenset({"github"}), allow=("github.read_*",), deny=(), require_approval=("github.merge_pr",)
    ),
    # ["*"] is a legitimate way to say "every call needs a human".
    "default": ProfilePolicy("default", frozenset({"github"}), allow=("*",), deny=(), require_approval=("*",)),
}

CONFIG_YAML = """schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers:
  github:
    transport: "stdio"
    command: "npx"
    args: ["-y", "@modelcontextprotocol/server-github@0.6.2"]
    integrity:
      guarantee: "version_pinned"
      package_manager: "npx"

profiles:
  default:
    description: "Everything needs a human"
    servers: ["github"]
    allow: ["*"]
    deny: []
    require_approval: ["*"]

  coding:
    description: "deny, require_approval and allow all overlap"
    servers: ["github"]
    allow: ["github.*"]
    deny:
      - "github.delete_*"
      - "github.merge_pr"
    require_approval:
      - "github.write_*"
      - "github.merge_pr"
      - "github.open_pr"

  gated:
    description: "merge_pr is granted only through require_approval"
    servers: ["github"]
    allow: ["github.read_*"]
    deny: []
    require_approval: ["github.merge_pr"]
"""

TOOLS = ("delete_branch", "merge_pr", "write_file", "open_pr", "read_file", "push_branch", "anything")


def _env(tmp_path: Path) -> dict[str, str]:
    return {"HOME": str(tmp_path), "DRONGO_STATE_DIR": str(tmp_path / "state")}


def _without_require_approval(text: str) -> str:
    """The same configuration as a v0.1 user would have written it."""
    kept: list[str] = []
    in_list = False
    for line in text.splitlines(keepends=True):
        if line.startswith("    require_approval:"):
            in_list = True
            continue
        if in_list and line.startswith("      - "):
            continue
        in_list = False
        kept.append(line)
    return "".join(kept)


@pytest.mark.parametrize(
    "profile, server, tool, action, reason, rule",
    [
        # deny beats allow
        ("coding", "github", "delete_branch", DENY, DecisionReason.EXPLICIT_DENY, "github.delete_*"),
        # deny beats require_approval and allow when all three match
        ("coding", "github", "merge_pr", DENY, DecisionReason.EXPLICIT_DENY, "github.merge_pr"),
        # require_approval beats allow
        ("coding", "github", "write_file", REQUIRE_APPROVAL, DecisionReason.EXPLICIT_REQUIRE_APPROVAL, "github.write_*"),
        ("coding", "github", "open_pr", REQUIRE_APPROVAL, DecisionReason.EXPLICIT_REQUIRE_APPROVAL, "github.open_pr"),
        # allow wins only when nothing stricter matches
        ("coding", "github", "read_file", ALLOW, DecisionReason.EXPLICIT_ALLOW, "github.*"),
        # a conditional grant does not need to be repeated in allow
        ("gated", "github", "merge_pr", REQUIRE_APPROVAL, DecisionReason.EXPLICIT_REQUIRE_APPROVAL, "github.merge_pr"),
        ("gated", "github", "read_file", ALLOW, DecisionReason.EXPLICIT_ALLOW, "github.read_*"),
        # nothing matched at all
        ("gated", "github", "push_branch", DENY, DecisionReason.DEFAULT_DENY, None),
        # the server check comes before any rule
        ("coding", "filesystem", "read_file", DENY, DecisionReason.SERVER_NOT_IN_PROFILE, None),
        ("default", "github", "anything", REQUIRE_APPROVAL, DecisionReason.EXPLICIT_REQUIRE_APPROVAL, "*"),
    ],
)
def test_gt31_single_profile_judges_deny_then_require_approval_then_allow(
    profile: str, server: str, tool: str, action: DecisionAction, reason: DecisionReason, rule: str | None
) -> None:
    decision = PolicyEngine.evaluate_profile(PROFILES[profile], server, tool)

    assert (decision.action, decision.reason, decision.matched_rule) == (action, reason, rule)


def test_gt31_loaded_profiles_reach_the_same_decisions(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    config_path = tmp_path / "drongo.yaml"
    config_path.write_text(CONFIG_YAML, encoding="utf-8")
    env = _env(tmp_path)

    for profile_name in PROFILES:
        config = load_config(config_path, cwd=ws, env=env)
        loaded = config.profiles[profile_name]
        assert loaded.require_approval == PROFILES[profile_name].require_approval
        effective = resolve_effective_policy(config, cwd=ws, cli_profile=profile_name, env=env).effective_policy
        for tool in TOOLS:
            through_config = PolicyEngine.evaluate(effective, "github", tool)
            expected = PolicyEngine.evaluate_profile(PROFILES[profile_name], "github", tool)
            assert through_config == expected, (profile_name, tool)


def test_gt31_without_the_field_the_same_rules_judge_as_in_v01(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    config_path = tmp_path / "drongo.yaml"
    config_path.write_text(_without_require_approval(CONFIG_YAML), encoding="utf-8")
    env = _env(tmp_path)

    for profile_name, expectations in {
        # In v0.1 a tool that is only granted through require_approval was simply not allowed.
        "gated": {"merge_pr": (DENY, DecisionReason.DEFAULT_DENY), "read_file": (ALLOW, DecisionReason.EXPLICIT_ALLOW)},
        "coding": {
            "write_file": (ALLOW, DecisionReason.EXPLICIT_ALLOW),
            "open_pr": (ALLOW, DecisionReason.EXPLICIT_ALLOW),
            "merge_pr": (DENY, DecisionReason.EXPLICIT_DENY),
        },
        "default": {"anything": (ALLOW, DecisionReason.EXPLICIT_ALLOW)},
    }.items():
        config = load_config(config_path, cwd=ws, env=env)
        assert config.profiles[profile_name].require_approval == ()
        effective = resolve_effective_policy(config, cwd=ws, cli_profile=profile_name, env=env).effective_policy
        for tool, expected in expectations.items():
            decision = PolicyEngine.evaluate(effective, "github", tool)
            assert (decision.action, decision.reason) == expected, (profile_name, tool)


@pytest.mark.parametrize("value", ['"github.*"', "null", "[42]", "[missing_dot]", "{a: 1}"])
def test_gt31_require_approval_is_strictly_validated(tmp_path: Path, value: str) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    config_path = tmp_path / "drongo.yaml"
    config_path.write_text(
        CONFIG_YAML.replace('    require_approval: ["github.merge_pr"]', f"    require_approval: {value}"),
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="require_approval") as exc_info:
        load_config(config_path, cwd=ws, env=_env(tmp_path))

    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR
