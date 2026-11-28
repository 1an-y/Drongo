"""GT-38: human approval, watchdog expiry and duplicate approvals race to one outcome
(SPEC-v0.2 §10.3).

Across repeated rounds with jittered timing: an `approve allow` that lands before the
deadline forwards the call exactly once; a late one loses to the watchdog's CAS; two
concurrent `allow`s for the same slot let exactly one through. Zero double dispatches.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys

from conftest import APPROVAL_PROFILES_YAML, DrongoSandbox, error_code, lock_for_wrap, wait_until, wrapped

from drongo.storage import SQLiteWALStateStore


def _approvals(sandbox: DrongoSandbox, status: str | None = None) -> list[dict]:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        return store.list_approvals(statuses=(status,) if status else ())
    finally:
        store.close()


async def _pending_approval_id(sandbox: DrongoSandbox) -> str:
    """The id of the one approval the pending client call created (appears instantly)."""
    async def read() -> str | None:
        records = _approvals(sandbox, status="PENDING")
        return records[0]["approval_id"] if records else None

    for _ in range(200):
        approval_id = await read()
        if approval_id is not None:
            return approval_id
        await asyncio.sleep(0.01)
    raise AssertionError("no PENDING approval appeared")


async def _await_client(call_task: asyncio.Task) -> object:
    return await asyncio.wait_for(call_task, timeout=10.0)


def _approve_subprocess(sandbox: DrongoSandbox, approval_id: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-c", "from drongo.cli.main import main\nmain()",
         "approve", "allow", approval_id, "--reason", "verified"],
        cwd=str(sandbox.root),
        env=sandbox.env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


async def test_gt38_every_race_lands_on_exactly_one_outcome(sandbox: DrongoSandbox, spawn_log: list) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(),
        profiles_yaml=APPROVAL_PROFILES_YAML,
        approval_timeout_ms=2000,
    )
    await lock_for_wrap(sandbox)

    upstream_calls: list[str] = []
    outcomes: list[tuple[str, int]] = []  # (round, exit code of the winning allow)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file", "write_file"]

        # Round 1: a prompt allow forwards the call exactly once.
        call = asyncio.create_task(proxy.call_tool("write_file", {"n": 1}))
        approval_id = await _pending_approval_id(sandbox)
        allowed = await asyncio.wait_for(
            asyncio.to_thread(sandbox.run_process, "approve", "allow", approval_id, "--reason", "ok"),
            timeout=20,
        )
        answer = await _await_client(call)
        assert allowed.returncode == 0 and answer.error is None
        outcomes.append(("approved", allowed.returncode))

        # Round 2: nobody approves; the watchdog wins and a late allow is refused.
        call = asyncio.create_task(proxy.call_tool("write_file", {"n": 2}))
        approval_id = await _pending_approval_id(sandbox)
        refusal = await _await_client(call)
        assert error_code(refusal) == -32006
        assert refusal.raw["error"]["data"]["reason"] == "APPROVAL_TIMEOUT"
        late = sandbox.run("approve", "allow", approval_id)
        assert late.code == 1 and "is 'EXPIRED'" in late.err
        outcomes.append(("expired", late.code))

        # Round 3: two terminals allow the same slot concurrently -- exactly one wins,
        # the loser is refused with exit 1 and does not forward anything.
        call = asyncio.create_task(proxy.call_tool("write_file", {"n": 3}))
        approval_id = await _pending_approval_id(sandbox)
        racers = [_approve_subprocess(sandbox, approval_id) for _ in range(2)]
        for process in racers:
            _out, _err = process.communicate(timeout=30)
            if process.returncode != 0:
                assert "did not take effect" in _err
        assert sorted(process.returncode for process in racers) == [0, 1]
        answer = await _await_client(call)
        assert answer.error is None  # forwarded exactly once
        outcomes.append(("raced", 0))

        # Rounds 1 and 3 forward; round 2's watchdog refusal means the upstream sees two.
        await wait_until(lambda: len(sandbox.recorded_requests("tools/call")) == 2, what="two forwards")
        upstream_calls = [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")]

    assert proxy.exit_code == 0
    assert upstream_calls == ["write_file", "write_file"]  # zero silent drops, zero duplicates
    assert [kind for kind, _ in outcomes] == ["approved", "expired", "raced"]

    store = SQLiteWALStateStore(sandbox.state_dir)
    consumed = [record for record in store.list_approvals() if record["status"] == "CONSUMED"]
    store.close()
    assert len(consumed) == len(upstream_calls) == 2  # one consumption per forward, never two
    assert len({record["decided_at"] for record in consumed}) == len(consumed)  # distinct decisions
