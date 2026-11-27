"""The `sync.lock` mutual-exclusion lock: 0600, fcntl.flock, held for one whole command."""

from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from drongo.sync.atomic import ensure_private_dir
from drongo.sync.errors import SyncBlockedError

LOCK_FILENAME = "sync.lock"
_PRIVATE_FILE_MODE = 0o600


@contextmanager
def exclusive_sync_lock(state_dir: Path, *, read_only: bool = False) -> Iterator[None]:
    """Hold ${DRONGO_STATE_DIR}/sync.lock exclusively, or refuse if another sync has it.

    Two concurrent syncs must never interleave their preflight and write phases, so the
    lock is taken without waiting: a second sync fails with Exit Code 5 instead of
    queueing up behind the first one.
    """
    path = state_dir / LOCK_FILENAME
    if not read_only:
        ensure_private_dir(state_dir)
    try:
        fd = os.open(path, os.O_RDONLY if read_only else os.O_RDWR | os.O_CREAT, _PRIVATE_FILE_MODE)
    except FileNotFoundError:
        if not read_only:
            raise
        yield
        return
    try:
        if not read_only:
            os.fchmod(fd, _PRIVATE_FILE_MODE)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise SyncBlockedError(
                f"Another drongo sync is running (lock held: '{path}'); retry when it finishes."
            ) from exc
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
