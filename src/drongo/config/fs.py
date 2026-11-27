"""Filesystem helpers enforcing atomic writes and 0700/0600 private permissions."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
CONFIG_FILE_MODE = 0o644


def ensure_private_dir(path: Path) -> Path:
    """Create directory if needed and enforce 0700 permissions."""
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, PRIVATE_DIR_MODE)
    return path


def enforce_private_file_mode(path: Path) -> None:
    """Enforce 0600 permissions on an existing file."""
    if path.exists():
        os.chmod(path, PRIVATE_FILE_MODE)


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    tmp_path: Path | None = None
    fd = -1
    try:
        fd, raw_tmp = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(raw_tmp)
        os.fchmod(fd, mode)
        view = memoryview(data)
        total_written = 0
        while total_written < len(view):
            total_written += os.write(fd, view[total_written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
        os.chmod(path, mode)
        tmp_path = None
    finally:
        if fd != -1:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def atomic_write_private_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text into a 0700 directory with 0600 file permissions."""
    ensure_private_dir(path.parent)
    _atomic_write_bytes(path, content.encode("utf-8"), mode=PRIVATE_FILE_MODE)


def atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text to a non-secret control-plane file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_bytes(path, content.encode("utf-8"), mode=CONFIG_FILE_MODE)
