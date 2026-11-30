"""Unit tests for drongo.process (env scrubbing and POSIX session isolation)."""

from __future__ import annotations

import asyncio
import errno
import os
import signal
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from drongo.process import build_clean_env, spawn_stdio_process
from drongo.process.manager import ManagedProcess


def test_build_clean_env_scrubs_host_environment() -> None:
    host = {
        "PATH": "/usr/bin",
        "LANG": "en_US.UTF-8",
        "AWS_SECRET_ACCESS_KEY": "super-secret-aws",
        "GITHUB_PAT": "ghp_hidden",
    }
    cleaned = build_clean_env(
        env_allowlist=("PATH", "MISSING_OPTIONAL"),
        env={"MCP_FS_READONLY": "true"},
        secrets={"GITHUB_PERSONAL_ACCESS_TOKEN": "resolved-token"},
        host_env=host,
    )
    assert cleaned == {
        "PATH": "/usr/bin",
        "MCP_FS_READONLY": "true",
        "GITHUB_PERSONAL_ACCESS_TOKEN": "resolved-token",
    }
    assert "AWS_SECRET_ACCESS_KEY" not in cleaned
    assert "LANG" not in cleaned


async def test_spawn_stdio_process_creates_independent_process_group() -> None:
    managed = await spawn_stdio_process(
        sys.executable,
        ["-c", "import os, sys; print(os.getpgid(0)); sys.stdout.flush()"],
        env_allowlist=("PATH",),
    )
    try:
        assert managed.stdout is not None
        line = await managed.stdout.readline()
        child_pgid = int(line.decode("utf-8").strip())
        assert child_pgid == managed.pid
        assert managed.pgid == managed.pid
        assert child_pgid != os.getpgid(0)
        rc = await managed.proc.wait()
        assert rc == 0
    finally:
        await managed.terminate_process_group()


async def test_termination_reaps_child_with_a_paused_stdout_pipe(tmp_path):
    managed = await spawn_stdio_process(
        sys.executable,
        ["-c", "import os; os.write(1, bytes(1024 * 1024))"],
        cwd=tmp_path,
        stream_limit=4096,
    )
    try:
        async with asyncio.timeout(5):
            while not managed.stdout._paused:
                await asyncio.sleep(0.01)
        assert os.getpgid(managed.pid) == managed.pgid == managed.pid
        assert managed.pgid > 1 and managed.pgid != os.getpgrp()
        await asyncio.wait_for(managed.terminate_process_group(grace_period_s=0), 5)
        assert managed.returncode is not None
    finally:
        await managed.terminate_process_group()


@pytest.mark.parametrize("outcome", ["gone-after-term", "gone-during-kill", "exiting", "denied"])
async def test_termination_handles_group_exit_between_signals(monkeypatch, outcome):
    pgid = os.getpgrp() + 1
    proc = SimpleNamespace(pid=pgid, returncode=-signal.SIGTERM, _transport=Mock())
    signals = []
    exit_probes = 0

    def killpg(target, sig):
        nonlocal exit_probes
        assert target == pgid
        if sig == 0:
            if not signals:
                return
            if outcome == "gone-after-term" or outcome == "gone-during-kill" and len(signals) == 2:
                raise ProcessLookupError(errno.ESRCH, "No such process")
            if len(signals) == 2:
                exit_probes += 1
                if outcome == "exiting" and exit_probes > 1:
                    raise ProcessLookupError(errno.ESRCH, "No such process")
                raise PermissionError(errno.EPERM, "Operation not permitted")
            return
        signals.append(sig)
        if sig == signal.SIGKILL:
            if outcome == "gone-during-kill":
                raise ProcessLookupError(errno.ESRCH, "No such process")
            raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(os, "killpg", killpg)
    managed = ManagedProcess(proc, pgid)
    if outcome == "denied":
        with pytest.raises(PermissionError, match=rf"SIGKILL.*{pgid}"):
            await managed.terminate_process_group(grace_period_s=0)
    else:
        assert await managed.terminate_process_group(grace_period_s=0) == -signal.SIGTERM
        proc._transport.close.assert_called_once()
    expected = [signal.SIGTERM]
    if outcome != "gone-after-term":
        expected.append(signal.SIGKILL)
    assert signals == expected


@pytest.mark.parametrize("pgid", [-1, 0, 1, os.getpgrp()])
async def test_termination_rejects_unsafe_process_groups(monkeypatch, pgid):
    killpg = Mock()
    monkeypatch.setattr(os, "killpg", killpg)
    with pytest.raises(ValueError, match="Unsafe process group"):
        await ManagedProcess(SimpleNamespace(pid=pgid), pgid).terminate_process_group()
    killpg.assert_not_called()


async def test_seatbelt_owner_reaps_wrapper_and_cleans_profile_before_readiness(tmp_path):
    from drongo.process.manager import _spawn_seatbelt

    directory = tmp_path / "seatbelt"
    directory.mkdir()
    profile = directory / "profile.sb"
    profile.write_text("test profile")
    script = tmp_path / "wrapper.py"
    script.write_text(
        "from pathlib import Path\n"
        "import signal, sys, time\n"
        "assert Path(sys.argv[1]).is_file()\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print('opened', flush=True)\n"
        "time.sleep(10)\n"
    )
    managed = await _spawn_seatbelt((sys.executable, str(script), str(profile)), {}, tmp_path)
    try:
        assert await asyncio.wait_for(managed.stdout.readline(), 5) == b"opened\n"
        assert profile.exists()
    finally:
        await asyncio.wait_for(managed.terminate_process_group(), 5)
    assert managed.returncode == 128 + signal.SIGKILL
    assert not directory.exists()
