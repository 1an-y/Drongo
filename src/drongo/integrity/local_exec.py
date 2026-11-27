"""Local executable fingerprinting: realpath(command) + sha256 of the launched file.

Per-machine evidence stored only in ${DRONGO_STATE_DIR}/local-exec-pins.json (0600).
It never enters l1_launch_hash or drongo.lock, which stay cross-platform.
"""

from __future__ import annotations

import hashlib
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from drongo.integrity.errors import LocalExecError

_HASH_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True, slots=True)
class LocalExecFingerprint:
    """Resolved on-disk identity of the file a logical command will execute."""

    command: str  # logical command exactly as configured (unexpanded)
    realpath: str
    sha256: str


def host_platform_key() -> str:
    """Return the '<os>/<arch>' key used by integrity.binary_digests (e.g. 'linux/amd64')."""
    uts = os.uname()
    machine = uts.machine.lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(machine, machine)
    return f"{uts.sysname.lower()}/{arch}"


def resolve_command_realpath(command: str, *, search_path: str) -> str:
    """Resolve `command` the way the child will (PATH lookup or direct path), then realpath."""
    found = shutil.which(command, path=search_path)
    if found is None:
        raise LocalExecError(
            f"Cannot resolve local executable for command '{command}' "
            f"(search path: {search_path!r})"
        )
    realpath = os.path.realpath(found)
    if not os.path.isfile(realpath):
        raise LocalExecError(
            f"Resolved command '{command}' to '{realpath}', which is not a regular file"
        )
    return realpath


def sha256_file(path: str | Path) -> str:
    """Stream-hash a file and return 'sha256:<hex>'."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while chunk := handle.read(_HASH_CHUNK_BYTES):
                digest.update(chunk)
    except OSError as exc:
        raise LocalExecError(f"Cannot hash local executable '{path}': {exc}") from exc
    return f"sha256:{digest.hexdigest()}"


def fingerprint_local_exec(
    command: str,
    *,
    search_path: str,
    logical_command: str | None = None,
) -> LocalExecFingerprint:
    """Fingerprint the executable that spawning `command` would actually launch."""
    realpath = resolve_command_realpath(command, search_path=search_path)
    return LocalExecFingerprint(
        command=command if logical_command is None else logical_command,
        realpath=realpath,
        sha256=sha256_file(realpath),
    )


def compare_exec_pin(
    *,
    pinned_realpath: str,
    pinned_sha256: str,
    fingerprint: LocalExecFingerprint,
) -> str | None:
    """Return a drift description when `fingerprint` no longer matches its pin, else None."""
    problems: list[str] = []
    if fingerprint.realpath != pinned_realpath:
        problems.append(f"realpath {pinned_realpath} -> {fingerprint.realpath}")
    if fingerprint.sha256 != pinned_sha256:
        problems.append(f"sha256 {pinned_sha256} -> {fingerprint.sha256}")
    return "; ".join(problems) if problems else None
