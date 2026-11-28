"""Offline discovery budgets, virtual policy and loopback endpoint validation."""

import re

import pytest
from conftest import DrongoSandbox

from drongo.integrity import canonicalize, estimate_tool_def_tokens
from drongo.policy import (
    DecisionAction,
    EffectivePolicy,
    ProfilePolicy,
    evaluate_effective,
)
from drongo.policy.discovery import DEFINITIONS, DESCRIBE
from drongo.sync.adapters.base import loopback_origin
from drongo.sync.errors import SyncValidationError


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://localhost:10000",
        "http://127.0.0.1",
        "http://localhost:0",
        "http://localhost:12345/mcp/mock",
        "http://example.test:12345",
        "http://localhost:12345?token=secret-fixture",
        "http://user@localhost:12345",
    ],
)
def test_sync_rejects_unsafe_or_ambiguous_endpoint(endpoint: str) -> None:
    with pytest.raises(SyncValidationError, match="loopback HTTP origin"):
        loopback_origin(endpoint)


def test_sync_normalizes_the_optional_trailing_slash() -> None:
    assert loopback_origin("http://localhost:12345/") == "http://localhost:12345"


def test_virtual_policy_applies_explicit_allow_and_workspace_restrictions() -> None:
    profile = ProfilePolicy("user", frozenset({"mock"}), ("drongo.*",), ())
    wildcard = ProfilePolicy("workspace", frozenset({"mock"}), ("*",), ())
    effective = EffectivePolicy(profile)
    assert (
        evaluate_effective(effective, "drongo", DESCRIBE).action is DecisionAction.DENY
    )
    assert (
        evaluate_effective(effective, "drongo", DESCRIBE, virtual=True).action
        is DecisionAction.ALLOW
    )
    assert (
        evaluate_effective(
            EffectivePolicy(profile, wildcard), "drongo", DESCRIBE, virtual=True
        ).action
        is DecisionAction.DENY
    )
    tightened = EffectivePolicy(profile, extra_require_approval=("drongo.*",))
    assert (
        evaluate_effective(tightened, "drongo", DESCRIBE, virtual=True).action
        is DecisionAction.REQUIRE_APPROVAL
    )


def test_tokens_compares_exact_eager_and_progressive_jcs_estimates(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    config = sandbox.config_path.read_text().replace(
        'allow: ["mock.read_*"]',
        'allow: ["mock.read_*", "drongo.*"]',
        1,
    )
    sandbox.config_path.write_text(config)
    locked = sandbox.run("lock", "--trust-new")
    assert locked.code == 0, locked.err
    spawn_log.clear()
    lock_sizes = sandbox.lock_json()["servers"]["mock"]["tool_def_jcs_bytes"]
    eager = estimate_tool_def_tokens([lock_sizes["read_file"]])
    progressive = estimate_tool_def_tokens(
        len(canonicalize(tool)) for tool in DEFINITIONS.values()
    )
    tokens = sandbox.run("tokens")
    assert tokens.code == 0
    assert re.search(rf"eager {eager} \| progressive {progressive}\b", tokens.out)
    assert "Full upstream verification still runs" in tokens.out
    assert spawn_log == []
