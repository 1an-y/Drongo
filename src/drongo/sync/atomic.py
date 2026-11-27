"""Atomic file replacement: the on-disk core of the seven-step persist sequence.

The engine wraps this write with a compare-and-swap check before it and an atomic
update of sync-state.json after it (seven steps in total, see engine.py). On its own
the write is five steps, and nothing a reader could observe is ever half-written: the
new content is fully on disk under a temporary name before it replaces the target.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from drongo.config.fs import PRIVATE_DIR_MODE

#: A file that did not exist before is private by default.
DEFAULT_NEW_FILE_MODE = 0o600


def ensure_private_dir(path: Path) -> Path:
    """Create `path` if needed and force it to 0700 (like every directory under DRONGO_STATE_DIR)."""
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, PRIVATE_DIR_MODE)
    return path


def fsync_directory(directory: Path) -> None:
    """Flush a directory entry to disk so a rename survives a crash."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Replace `path` with `data`, atomically and durably.

    1. write a temporary file in the same directory (so the rename never crosses file systems)
    2. set its permissions: `mode`, or 0600 for a file that did not exist before
    3. fsync the file
    4. os.replace() it over the target
    5. fsync the parent directory

    The parent directory is not created here: the engine decides which directories
    may come into existence, and a directory that disappeared is an error, not a hint.
    """
    target_mode = DEFAULT_NEW_FILE_MODE if mode is None else mode
    fd, raw_tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(raw_tmp)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fchmod(fd, target_mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, path)
    finally:
        if fd != -1:
            os.close(fd)
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    fsync_directory(path.parent)
