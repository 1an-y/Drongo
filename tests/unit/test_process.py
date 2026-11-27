"""Unit tests for drongo.process (env scrubbing and POSIX session isolation)."""

from __future__ import annotations

import os
import sys

from drongo.process import build_clean_env, spawn_stdio_process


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
