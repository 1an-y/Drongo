"""M04 acceptance: the pre-launch offline gate and the three no-upstream stub modes.

`drongo wrap` must never start an upstream process for a server that is outside S_eff,
not locked, or drifted / unpinned. Each case serves the client locally with the
error code the spec assigns and records why in the audit log.
"""

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path

import pytest

from conftest import MOCK_MCP, error_code, lock_for_wrap, start_wrap, wrapped
from drongo.runtime import RuntimeState

TWO_SERVER_PROFILES = """  default:
    description: "Only the mock server is enabled"
    servers: ["mock"]
    allow: ["mock.read_*"]
    deny: []
"""


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _write_launcher(path: Path, sandbox, *, marker: str) -> Path:
    """A stand-in upstream 'binary': a shell launcher that runs the mock."""
    mock_args = " ".join(
        shlex.quote(arg)
        for arg in (
            sys.executable,
            str(MOCK_MCP),
            f"--behavior-file={sandbox.behavior_path}",
            f"--record-file={sandbox.record_path}",
            f"--tools-file={sandbox.tools_path}",
        )
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\n# launcher {marker}\nexec {mock_args} \"$@\"\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _assert_no_upstream(sandbox, spawn_log) -> None:
    assert spawn_log == []  # upstream process starts: 0
    # and therefore nothing was ever exchanged with it
    assert all(sandbox.recorded(event) == [] for event in ("request", "notification", "response", "hold"))


async def test_disabled_stub_exposes_no_tools_and_never_starts_the_upstream(sandbox, spawn_log) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(name="mock") + sandbox.mock_server_yaml(name="other"),
        profiles_yaml=TWO_SERVER_PROFILES,
    )
    sandbox.clear_record()

    async with wrapped(sandbox, server="other") as proxy:  # defined, but outside S_eff
        handshake = await proxy.initialize()
        assert handshake.error is None and handshake.result["protocolVersion"] == "2025-11-25"
        assert handshake.result["capabilities"] == {}
        assert (await proxy.request("ping")).result == {}
        listed = await proxy.list_tools()
        assert listed.error is None and listed.result == {"tools": []}
        assert error_code(await proxy.call_tool("read_file")) == -32003
        assert error_code(await proxy.request("resources/read", {"uri": "x"})) == -32008
        assert proxy.state is RuntimeState.STARTING  # no FSM activity: there is nothing to verify
        assert proxy.bridge is None

    assert proxy.exit_code == 0
    _assert_no_upstream(sandbox, spawn_log)
    start = sandbox.audit_records("SESSION_START")
    assert start[0]["mode"] == "disabled_stub"
    denied = sandbox.audit_records("POLICY_DENIED")
    assert [record["reason"] for record in denied] == ["server_not_in_effective_set"]
    assert [record["method"] for record in sandbox.audit_records("METHOD_BLOCKED")] == ["resources/read"]


async def test_lock_missing_stub_answers_32001_and_never_starts_the_upstream(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    sandbox.clear_record()

    async with wrapped(sandbox) as proxy:  # in S_eff, but there is no drongo.lock
        assert (await proxy.initialize()).error is None
        assert error_code(await proxy.list_tools()) == -32001
        assert error_code(await proxy.call_tool("read_file")) == -32001

    assert proxy.exit_code == 0
    _assert_no_upstream(sandbox, spawn_log)
    assert sandbox.audit_records("SESSION_START")[0]["mode"] == "lock_missing_stub"
    missing = sandbox.audit_records("LOCK_MISSING")
    assert [record.get("method") for record in missing] == [None, "tools/list", "tools/call"]
    assert missing[0]["state"] == "STARTING" and missing[0]["code"] == -32001


async def test_unpinned_machine_is_drift_locked_before_anything_starts(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    (sandbox.state_dir / "local-exec-pins.json").unlink()  # a machine that got drongo.lock via Git
    sandbox.clear_record()
    spawn_log.clear()

    async with wrapped(sandbox) as proxy:
        assert (await proxy.initialize()).error is None
        assert error_code(await proxy.list_tools()) == -32002
        assert error_code(await proxy.call_tool("read_file")) == -32002
        assert proxy.state is RuntimeState.DRIFT_LOCKED
        assert proxy.bridge is None

    assert proxy.exit_code == 0
    _assert_no_upstream(sandbox, spawn_log)
    assert sandbox.audit_records("SESSION_START")[0]["mode"] == "drift_locked_stub"
    reason = sandbox.audit_records("LOCK_DRIFT")[0]["reason"]
    assert reason.startswith("pre-launch drift:") and "local-exec unverified" in reason


async def test_launch_config_drift_is_detected_before_the_upstream_starts(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(env={"MCP_FS_READONLY": "true"}))
    await lock_for_wrap(sandbox)
    sandbox.write_config(sandbox.mock_server_yaml(env={"MCP_FS_READONLY": "false"}))  # L1 drift
    sandbox.clear_record()
    spawn_log.clear()

    async with wrapped(sandbox) as proxy:
        assert error_code(await proxy.list_tools()) == -32002
        assert error_code(await proxy.call_tool("read_file")) == -32002

    assert proxy.exit_code == 0
    _assert_no_upstream(sandbox, spawn_log)
    reason = sandbox.audit_records("LOCK_DRIFT")[0]["reason"]
    assert "L1" in reason and "launch config changed" in reason


async def test_replaced_executable_is_detected_before_the_upstream_starts(sandbox, spawn_log) -> None:
    launcher = _write_launcher(sandbox.root / "bin" / "launcher", sandbox, marker="v1")
    sandbox.write_config(sandbox.mock_server_yaml(command=str(launcher), raw_args=[]))
    await lock_for_wrap(sandbox)
    _write_launcher(launcher, sandbox, marker="v2")  # same path and behavior, different bytes
    sandbox.clear_record()
    spawn_log.clear()

    async with wrapped(sandbox) as proxy:
        assert error_code(await proxy.call_tool("read_file")) == -32002

    assert proxy.exit_code == 0
    _assert_no_upstream(sandbox, spawn_log)
    assert "local-exec drift: local executable replaced" in sandbox.audit_records("LOCK_DRIFT")[0]["reason"]


async def test_missing_secret_fails_closed_with_exit_3_before_the_upstream_starts(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(secrets={"API_TOKEN": "env:DRONGO_TEST_ABSENT_TOKEN"}))
    sandbox.env["DRONGO_TEST_ABSENT_TOKEN"] = "present-when-locked"
    await lock_for_wrap(sandbox)
    del sandbox.env["DRONGO_TEST_ABSENT_TOKEN"]  # gone by the time the proxy launches
    spawn_log.clear()

    proxy = await start_wrap(sandbox)
    exit_code = await proxy.finish()

    assert exit_code == 3  # the offline gate passed; the launch itself failed closed
    assert spawn_log == []
    assert "DRONGO_TEST_ABSENT_TOKEN" not in sandbox.audit_path.read_text(encoding="utf-8")
    assert [record["event"] for record in sandbox.audit_records()] == ["SESSION_START", "SESSION_CLOSED"]


@pytest.mark.parametrize("kind", ["undefined server", "unknown profile"])
async def test_wrap_configuration_errors_exit_with_code_3(sandbox, spawn_log, kind: str) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    kwargs = {"server": "ghost"} if kind == "undefined server" else {"profile": "ghost"}

    proxy = await start_wrap(sandbox, **kwargs)
    exit_code = await proxy.finish()

    assert exit_code == 3
    assert proxy.session is None  # nothing was created before the configuration check failed
    assert sandbox.audit_records() == []
    _assert_no_upstream(sandbox, spawn_log)


def test_cli_reports_undefined_server_and_invalid_config_with_code_3(sandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())

    undefined = sandbox.run("wrap", "ghost")
    assert undefined.code == 3 and "is not defined in drongo.yaml" in undefined.err

    sandbox.config_path.write_text("schema_version: \"0.1\"\n", encoding="utf-8")  # invalid config
    invalid = sandbox.run("wrap", "mock")
    assert invalid.code == 3
    assert spawn_log == []
