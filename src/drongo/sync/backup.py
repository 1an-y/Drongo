"""Pre-write backups under ${DRONGO_STATE_DIR}/backups/<client>/ (0700 directories, 0600 files).

A backup may contain whatever the client file contained, including plaintext secrets
of unmanaged entries, which is why every backup is private. The newest `BACKUP_KEEP`
backups per client are kept once the transaction reaches a terminal state.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from drongo.config.fs import enforce_private_file_mode
from drongo.sync.atomic import DEFAULT_NEW_FILE_MODE, atomic_write_bytes, ensure_private_dir, fsync_directory
from drongo.sync.digest import sha256_hex

BACKUP_DIRNAME = "backups"
BACKUP_SUFFIX = ".bak"
BACKUP_KEEP = 10
_SHORT_DIGEST_CHARS = 12
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9_.-]")


def backup_component(name: str) -> str:
    """Turn a client name into one safe directory name (never empty, never a path separator)."""
    safe = _UNSAFE_CHARS.sub("_", name)
    if safe in {"", ".", ".."}:
        return "_"
    return safe


def client_backup_dir(state_dir: Path, client_id: str) -> Path:
    """`${DRONGO_STATE_DIR}/backups/<client>/`, created on demand with 0700 on every level."""
    ensure_private_dir(state_dir)
    backups = ensure_private_dir(state_dir / BACKUP_DIRNAME)
    return ensure_private_dir(backups / backup_component(client_id))


def create_backup(state_dir: Path, client_id: str, data: bytes) -> Path:
    """Store `data` as `backups/<client>/<UTC_TS>_<short_sha>.bak` (0600, fsync'd) and return its path."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    target = client_backup_dir(state_dir, client_id) / (
        f"{stamp}_{sha256_hex(data)[:_SHORT_DIGEST_CHARS]}{BACKUP_SUFFIX}"
    )
    atomic_write_bytes(target, data, mode=DEFAULT_NEW_FILE_MODE)
    return target


def rotate_backups(directory: Path, *, keep: int = BACKUP_KEEP) -> list[Path]:
    """Delete the oldest backups beyond `keep`.

    Backup names start with a UTC timestamp, so alphabetical order is chronological order.
    """
    backups = sorted(path for path in directory.iterdir() if path.is_file() and path.name.endswith(BACKUP_SUFFIX))
    removed: list[Path] = []
    for path in backups[: max(0, len(backups) - keep)]:
        path.unlink()
        removed.append(path)
    if removed:
        fsync_directory(directory)
    return removed


def read_backup(path: Path) -> bytes:
    enforce_private_file_mode(path)
    return path.read_bytes()
