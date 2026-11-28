"""M07 milestone checks that are not tied to one GT number (SPEC-v0.2 §3.4).

The M07 policy groundwork, now under the M09 approval semantics: a `require_approval`
tool is visible and its call goes through the one-shot approval (refused by the watchdog
here, since these tests approve nothing). Policy rules never enter the lock, and a
workspace can only tighten.
"""

from __future__ import annotations

from conftest import APPROVAL_PROFILES_YAML, DrongoSandbox, error_code, lock_for_wrap, wrapped

APPROVAL_PROFILES = APPROVAL_PROFILES_YAML


def _workspace_config(sandbox: DrongoSandbox, text: str) -> None:
    (sandbox.root / ".drongo.yaml").write_text(text, encoding="utf-8")


async def test_m07_require_approval_tool_is_visible_and_needs_a_human(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES, approval_timeout_ms=200
    )
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:  # default profile: read_* allowed, write_* requires approval
        assert await proxy.reach_ready() == ["read_file", "write_file"]  # the gated tool is offered

        needs_approval = await proxy.call_tool("write_file")
        denied = await proxy.call_tool("delete_file")
        allowed = await proxy.call_tool("read_file")

        assert error_code(needs_approval) == -32006
        assert needs_approval.raw["error"]["data"]["reason"] == "APPROVAL_TIMEOUT"
        assert error_code(denied) == -32003  # a plain deny is still a plain deny
        assert allowed.error is None and allowed.result["tool"] == "read_file"

    assert proxy.exit_code == 0
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["read_file"]
    refusals = sandbox.audit_records("APPROVAL_DENIED")
    assert [record["reason"] for record in refusals] == ["watchdog_timeout"]
    assert [record["tool"] for record in refusals] == ["write_file"]
    assert [record["reason"] for record in sandbox.audit_records("POLICY_DENIED")] == ["default_deny"]


async def test_m07_a_profile_that_still_allows_the_tool_is_untouched(sandbox: DrongoSandbox, spawn_log: list) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES)
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox, profile="coding") as proxy:
        assert await proxy.reach_ready() == ["read_file", "write_file"]
        assert (await proxy.call_tool("write_file")).error is None

    assert proxy.exit_code == 0
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["write_file"]
    assert sandbox.audit_records("POLICY_DENIED") == []
    assert sandbox.audit_records("APPROVAL_DENIED") == []


async def test_m07_workspace_extra_require_approval_gates_a_tool_the_user_allows(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES, approval_timeout_ms=200
    )
    await lock_for_wrap(sandbox)
    _workspace_config(sandbox, 'schema_version: "0.1"\nextra_require_approval: ["mock.read_*"]\n')

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file", "write_file"]  # gated, not hidden
        gated = await proxy.call_tool("read_file")

        assert error_code(gated) == -32006
        assert gated.raw["error"]["data"]["reason"] == "APPROVAL_TIMEOUT"

    assert proxy.exit_code == 0
    assert sandbox.recorded_requests("tools/call") == []
    assert [record["reason"] for record in sandbox.audit_records("APPROVAL_DENIED")] == ["watchdog_timeout"]


async def test_m07_an_untrusted_workspace_cannot_ungate_or_widen_with_the_new_fields(
    sandbox: DrongoSandbox, spawn_log: list
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES, approval_timeout_ms=200
    )
    await lock_for_wrap(sandbox)
    _workspace_config(sandbox, 'schema_version: "0.1"\nprofile: "coding"\nextra_require_approval: ["*"]\n')

    async with wrapped(sandbox) as proxy:  # the user's cap is still defaults.profile
        assert await proxy.reach_ready() == ["read_file", "write_file"]
        codes = [error_code(await proxy.call_tool(name)) for name in ("read_file", "write_file", "delete_file")]

        assert codes == [-32006, -32006, -32003]  # both human-gated; the deny survives everything
        for refusal in sandbox.audit_records("APPROVAL_DENIED"):
            assert refusal["reason"] == "watchdog_timeout"

    assert proxy.exit_code == 0
    assert sandbox.recorded_requests("tools/call") == []


async def test_m07_policy_rules_never_enter_the_lock(sandbox: DrongoSandbox, spawn_log: list) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    locked = sandbox.lock_path.read_bytes()

    sandbox.write_config(sandbox.mock_server_yaml(), profiles_yaml=APPROVAL_PROFILES)
    verified = await sandbox.run_async("verify", "--offline")

    assert verified.code == 0, verified.err
    assert sandbox.lock_path.read_bytes() == locked
