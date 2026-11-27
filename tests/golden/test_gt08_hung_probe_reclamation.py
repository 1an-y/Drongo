"""GT-08: Hung probe ignoring SIGTERM is reaped with zero orphan grandchild processes."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from pathlib import Path

import pytest

from drongo.process import ProcessTimeoutError, run_with_watchdog, spawn_stdio_process
from drongo.transport import StdioFrameReader

MOCK_MCP = Path(__file__).resolve().parent.parent / "mock_mcp.py"


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


async def test_gt08_hung_probe_and_grandchild_reclaimed_within_budget(tmp_path: Path) -> None:
    grandchild_pid_file = tmp_path / "grandchild.pid"
    probe_timeout_ms = 300

    managed = await spawn_stdio_process(
        sys.executable,
        [
            str(MOCK_MCP),
            "--hang-ignore-sigterm",
            "--spawn-grandchild-pid-file",
            str(grandchild_pid_file),
        ],
        env_allowlist=("PATH",),
    )

    try:
        # Wait deterministically for the grandchild PID file to appear.
        deadline = time.monotonic() + 3.0
        while not grandchild_pid_file.exists():
            assert time.monotonic() < deadline, "Grandchild PID file was not created in time."
            await asyncio.sleep(0.02)

        grandchild_pid = int(grandchild_pid_file.read_text(encoding="utf-8").strip())
        assert _pid_exists(managed.pid)
        assert _pid_exists(grandchild_pid)

        assert managed.stdout is not None
        reader = StdioFrameReader(managed.stdout)

        start = time.monotonic()
        with pytest.raises(ProcessTimeoutError) as exc_info:
            await run_with_watchdog(
                managed,
                reader.read_message(),
                timeout_ms=probe_timeout_ms,
            )
        elapsed_ms = (time.monotonic() - start) * 1000.0

        assert exc_info.value.exit_code == 4
        assert elapsed_ms <= probe_timeout_ms + 1500
        assert not _pid_exists(managed.pid)
        assert not _pid_exists(grandchild_pid)
    finally:
        await managed.terminate_process_group()
