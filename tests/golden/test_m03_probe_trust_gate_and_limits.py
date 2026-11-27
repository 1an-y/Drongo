"""M03 acceptance: probe trust gate (Exit 6, zero processes), max_pages breaker,
offline verification, probe timeout, and protocol handling inside the probe."""

from __future__ import annotations

import os
import sys
import time

import pytest

from conftest import DrongoSandbox
from drongo.integrity import UntrustedProbeError

TWO_SERVER_PROFILES = """  default:
    description: "Both servers"
    servers: ["alpha", "bravo"]
    allow: ["alpha.read_*", "bravo.read_*"]
    deny: []
"""


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _write_two_servers(sandbox: DrongoSandbox, **bravo_options) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(name="alpha") + sandbox.mock_server_yaml(name="bravo", **bravo_options),
        profiles_yaml=TWO_SERVER_PROFILES,
    )


def test_untrusted_server_refuses_to_probe_with_exit_6_and_zero_processes(
    sandbox: DrongoSandbox, spawn_log
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())

    result = sandbox.run("lock")

    assert result.code == 6
    assert "refused to probe server 'mock'" in result.err
    assert "probing will execute the command" in result.err  # explicit execution warning
    assert f"`{sys.executable} " in result.err  # names the exact command that would run
    assert "drongo trust server mock" in result.err and "--trust-new" in result.err
    assert spawn_log == []  # upstream process starts: 0
    assert not sandbox.lock_path.exists()
    assert not sandbox.state_dir.exists()


def test_trust_new_is_the_explicit_consent_that_unlocks_probing(sandbox: DrongoSandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())

    locked = sandbox.run("lock", "--trust-new")

    assert locked.code == 0, locked.err
    assert len(spawn_log) == 1
    assert list(sandbox.lock_json()["servers"]) == ["mock"]
    assert "Local exec pin: recorded for this machine" in locked.out
    # From now on the lock itself authorizes probing the same launch config.
    spawn_log.clear()
    assert sandbox.run("lock").code == 0
    assert sandbox.run("verify").code == 0
    assert len(spawn_log) == 2


def test_trust_gate_covers_every_target_before_any_process_starts(sandbox: DrongoSandbox, spawn_log) -> None:
    _write_two_servers(sandbox)
    assert sandbox.run("lock", "--server", "alpha", "--trust-new").code == 0

    spawn_log.clear()
    refused = sandbox.run("lock")

    assert refused.code == 6
    assert "refused to probe server 'bravo'" in refused.err
    assert spawn_log == []  # alpha is trusted, but nothing runs until every target is authorized
    assert list(sandbox.lock_json()["servers"]) == ["alpha"]

    assert sandbox.run("lock", "--trust-new").code == 0
    assert sorted(sandbox.lock_json()["servers"]) == ["alpha", "bravo"]
    assert len(spawn_log) == 2


def test_one_servers_missing_secret_does_not_block_the_others(sandbox: DrongoSandbox) -> None:
    _write_two_servers(sandbox, secrets={"API_TOKEN": "env:DRONGO_TEST_ABSENT_TOKEN"})

    result = sandbox.run("lock", "--trust-new")

    assert result.code == 3  # Exit Code 3 for the server whose secret cannot be resolved
    assert "DRONGO_TEST_ABSENT_TOKEN" in result.err
    assert list(sandbox.lock_json()["servers"]) == ["alpha"]  # alpha was still locked


def test_verify_maps_an_untrusted_probe_to_exit_6_without_starting_anything(
    sandbox: DrongoSandbox, spawn_log, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    assert sandbox.run("lock", "--trust-new").code == 0

    def refuse(*args, **kwargs):
        raise UntrustedProbeError("refused to probe server 'mock': probing will execute the command `x`")

    # L1 drift is reported as drift before the gate can trigger, so force the gate itself.
    monkeypatch.setattr("drongo.cli.verify.authorize_probe", refuse)
    spawn_log.clear()
    result = sandbox.run("verify")

    assert result.code == 6
    assert "probing will execute the command" in result.err
    assert spawn_log == []


def test_infinite_pagination_trips_the_max_pages_100_breaker(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    assert sandbox.run("lock", "--trust-new").code == 0
    locked_bytes = sandbox.lock_path.read_bytes()

    sandbox.set_behavior(pages=0)  # nextCursor is never exhausted
    sandbox.clear_record()
    result = sandbox.run("lock")

    assert result.code == 4
    assert "max_pages=100" in result.err
    assert len(sandbox.recorded_requests("tools/list")) == 100  # stopped exactly at the cap
    assert sandbox.lock_path.read_bytes() == locked_bytes  # a failed probe never rewrites the lock

    sandbox.clear_record()
    assert sandbox.run("verify").code == 4
    assert len(sandbox.recorded_requests("tools/list")) == 100


def test_verify_offline_and_tokens_start_no_subprocess_and_missing_lock_is_exit_1(
    sandbox: DrongoSandbox, spawn_log
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())

    for argv in (("verify",), ("verify", "--offline"), ("tokens",)):
        result = sandbox.run(*argv)
        assert result.code == 1, argv
        assert "Missing drongo.lock" in result.err
    assert spawn_log == []

    assert sandbox.run("lock", "--trust-new").code == 0
    spawn_log.clear()

    offline = sandbox.run("verify", "--offline")
    tokens = sandbox.run("tokens")

    assert offline.code == 0, offline.err
    assert "(offline)" in offline.out and "verify: PASSED" in offline.out
    assert "L3 tools" not in offline.out and "L4 capabilities" not in offline.out
    assert tokens.code == 0
    assert spawn_log == []  # zero upstream processes for the whole offline sequence


def test_probe_timeout_returns_4_within_budget_and_reaps_the_upstream(sandbox: DrongoSandbox, spawn_log) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), probe_timeout_ms=300)
    sandbox.set_behavior(delay_method=["tools/list:5000"])

    start = time.monotonic()
    result = sandbox.run("lock", "--trust-new")
    elapsed_ms = (time.monotonic() - start) * 1000.0

    assert result.code == 4
    assert "exceeded its total budget of 300 ms" in result.err
    assert elapsed_ms < 300 + 1500
    assert not sandbox.lock_path.exists()
    assert len(spawn_log) == 1
    assert not _pid_alive(spawn_log[0].pid)  # zero orphan upstream processes


def test_slow_multi_page_probe_trips_the_total_deadline(sandbox: DrongoSandbox) -> None:
    """Each page answers well inside the old per-request budget; the shared budget still trips."""
    sandbox.write_config(sandbox.mock_server_yaml(), probe_timeout_ms=500)
    sandbox.set_tools([f"tool_{idx:02d}" for idx in range(12)])
    sandbox.set_behavior(pages=12, delay_method=["tools/list:150"])

    start = time.monotonic()
    result = sandbox.run("lock", "--trust-new")
    elapsed_ms = (time.monotonic() - start) * 1000.0

    assert result.code == 4
    assert "exceeded its total budget of 500 ms" in result.err
    assert elapsed_ms < 500 + 1500
    requested = len(sandbox.recorded_requests("tools/list"))
    assert 1 <= requested <= 5  # stopped early instead of paying 12 x 150 ms = 1800 ms
    assert not sandbox.lock_path.exists()


def test_unsupported_protocol_version_is_a_probe_failure(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    sandbox.set_behavior(protocol_version="2026-07-28")

    result = sandbox.run("lock", "--trust-new")

    assert result.code == 4
    assert "2026-07-28" in result.err and "outside the whitelist" in result.err
    assert not sandbox.lock_path.exists()


def test_upstream_closing_early_fails_the_probe_instead_of_waiting_for_the_timeout(
    sandbox: DrongoSandbox, spawn_log
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())  # probe_timeout_ms = 3000
    sandbox.set_behavior(close_after_initialize=True)

    start = time.monotonic()
    result = sandbox.run("lock", "--trust-new")
    elapsed_s = time.monotonic() - start

    assert result.code == 4
    # Either pipe can report the exit first.
    assert any(
        detail in result.err
        for detail in ("closed its stdout before the probe completed", "Connection lost", "Broken pipe")
    ), result.err
    assert elapsed_s < 2.0
    assert len(spawn_log) == 1 and not _pid_alive(spawn_log[0].pid)
    assert not sandbox.lock_path.exists()


def test_reverse_server_requests_are_refused_during_the_probe(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    sandbox.set_behavior(
        reverse_requests="sampling/createMessage,elicitation/create,roots/list",
        wait_for_reverse_responses=True,
    )

    result = sandbox.run("lock", "--trust-new")

    assert result.code == 0, result.err
    refused = sandbox.recorded("response")
    assert sorted(entry["error"]["code"] for entry in refused) == [-32008] * 3
    assert sorted(entry["id"] for entry in refused) == ["srv-rev-1", "srv-rev-2", "srv-rev-3"]
