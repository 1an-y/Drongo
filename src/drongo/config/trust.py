"""Trusted workspace bindings and server probe authorization stores (0700/0600).

Pure state persistence and lookup only: hashes and fingerprints are computed by the
caller (integrity / cli) and passed in; nothing in this module derives them.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from drongo.config.errors import ConfigError
from drongo.config.fs import (
    atomic_write_private_text,
    enforce_private_file_mode,
    ensure_private_dir,
)
from drongo.config.models import DrongoConfig

TRUSTED_WORKSPACES_FILENAME = "trusted-workspaces.json"
TRUSTED_SERVERS_FILENAME = "trusted-servers.json"
LOCAL_EXEC_PINS_FILENAME = "local-exec-pins.json"


@dataclass(frozen=True, slots=True)
class LocalExecPin:
    """Per-machine record of the executable a trusted server command resolves to."""

    command: str
    realpath: str
    sha256: str
    pinned_at: str


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _load_private_json(state_dir: Path, filename: str, *, read_only: bool = False) -> dict[str, Any]:
    path = state_dir / filename
    if not path.exists():
        return {}
    if not read_only:
        ensure_private_dir(state_dir)
        enforce_private_file_mode(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Corrupted trust store '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Trust store '{path}' must be a JSON object.")
    return data


def _dump_deterministic_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def trust_workspace(
    state_dir: Path,
    workspace_path: Path,
    max_profile: str,
    config: DrongoConfig,
) -> Path:
    """Bind a canonicalized workspace directory to a maximum allowed user profile."""
    if not workspace_path.exists() or not workspace_path.is_dir():
        raise ConfigError(f"Workspace path must be an existing directory: {workspace_path}")
    if max_profile not in config.profiles:
        raise ConfigError(
            f"Unknown max-profile '{max_profile}'; defined profiles: {sorted(config.profiles)}."
        )

    real_ws = Path(os.path.realpath(workspace_path))
    store = _load_private_json(state_dir, TRUSTED_WORKSPACES_FILENAME)
    workspaces = store.get("workspaces", {})
    if not isinstance(workspaces, dict):
        raise ConfigError(
            f"Invalid 'workspaces' mapping in '{state_dir / TRUSTED_WORKSPACES_FILENAME}'."
        )

    updated = dict(workspaces)
    updated[str(real_ws)] = {
        "max_profile": max_profile,
        "trusted_at": _utc_now_iso(),
    }
    payload = {
        "schema_version": "0.1",
        "workspaces": updated,
    }
    atomic_write_private_text(
        state_dir / TRUSTED_WORKSPACES_FILENAME,
        _dump_deterministic_json(payload),
    )
    return real_ws


def lookup_trusted_workspace_profile(
    state_dir: Path,
    workspace_dir: Path,
    *,
    read_only: bool = False,
) -> str | None:
    """Return max_profile using longest directory-component prefix match via is_relative_to."""
    store = _load_private_json(state_dir, TRUSTED_WORKSPACES_FILENAME, read_only=read_only)
    if not store:
        return None
    workspaces = store.get("workspaces")
    if not isinstance(workspaces, dict):
        raise ConfigError(
            f"Invalid 'workspaces' mapping in '{state_dir / TRUSTED_WORKSPACES_FILENAME}'."
        )

    target = Path(os.path.realpath(workspace_dir))
    best_depth = -1
    best_profile: str | None = None

    for raw_entry_path, record in workspaces.items():
        if not isinstance(raw_entry_path, str) or not isinstance(record, dict):
            raise ConfigError("Malformed workspace trust entry.")
        max_profile = record.get("max_profile")
        if not isinstance(max_profile, str) or not max_profile:
            raise ConfigError(f"Malformed 'max_profile' for trusted workspace '{raw_entry_path}'.")
        candidate = Path(os.path.realpath(raw_entry_path))
        if target.is_relative_to(candidate):
            depth = len(candidate.parts)
            if depth > best_depth:
                best_depth = depth
                best_profile = max_profile

    return best_profile


def _load_server_records(state_dir: Path, filename: str, *, read_only: bool = False) -> dict[str, Any]:
    """Load the 'servers' mapping of a private per-server store, validating its shape."""
    store = _load_private_json(state_dir, filename, read_only=read_only)
    servers = store.get("servers", {})
    if not isinstance(servers, dict):
        raise ConfigError(f"Invalid 'servers' mapping in '{state_dir / filename}'.")
    return servers


def _write_server_record(state_dir: Path, filename: str, server_name: str, record: dict[str, Any]) -> None:
    """Atomically upsert one server record into a private store (0700 dir / 0600 file)."""
    updated = dict(_load_server_records(state_dir, filename))
    updated[server_name] = record
    atomic_write_private_text(
        state_dir / filename,
        _dump_deterministic_json({"schema_version": "0.1", "servers": updated}),
    )


def trust_server(
    state_dir: Path,
    server_name: str,
    config: DrongoConfig,
    *,
    l1_launch_hash: str,
) -> str:
    """Authorize online probing for a configured server under the given L1 launch hash."""
    if server_name not in config.servers:
        raise ConfigError(
            f"Unknown server '{server_name}'; defined servers: {sorted(config.servers)}."
        )
    _write_server_record(state_dir, TRUSTED_SERVERS_FILENAME, server_name, {
        "l1_launch_hash": l1_launch_hash,
        "trusted_at": _utc_now_iso(),
    })
    return l1_launch_hash


def lookup_trusted_server_hash(state_dir: Path, server_name: str, *, read_only: bool = False) -> str | None:
    """Return the trusted l1_launch_hash recorded for a server, or None when absent."""
    record = _load_server_records(state_dir, TRUSTED_SERVERS_FILENAME, read_only=read_only).get(server_name)
    if not isinstance(record, dict):
        return None
    recorded_hash = record.get("l1_launch_hash")
    return recorded_hash if isinstance(recorded_hash, str) else None


def pin_local_exec(
    state_dir: Path,
    server_name: str,
    *,
    command: str,
    realpath: str,
    sha256: str,
) -> None:
    """Record (or replace) the local executable fingerprint trusted for a server on this machine."""
    _write_server_record(state_dir, LOCAL_EXEC_PINS_FILENAME, server_name, {
        "command": command,
        "realpath": realpath,
        "sha256": sha256,
        "pinned_at": _utc_now_iso(),
    })


def lookup_local_exec_pin(state_dir: Path, server_name: str, *, read_only: bool = False) -> LocalExecPin | None:
    """Return the local-exec pin recorded for a server, or None (no silent TOFU happens here)."""
    record = _load_server_records(state_dir, LOCAL_EXEC_PINS_FILENAME, read_only=read_only).get(server_name)
    if not isinstance(record, dict):
        return None
    command = record.get("command")
    realpath = record.get("realpath")
    sha256 = record.get("sha256")
    if not (isinstance(command, str) and isinstance(realpath, str) and isinstance(sha256, str)):
        raise ConfigError(
            f"Malformed local-exec pin for server '{server_name}' in "
            f"'{state_dir / LOCAL_EXEC_PINS_FILENAME}'."
        )
    return LocalExecPin(
        command=command,
        realpath=realpath,
        sha256=sha256,
        pinned_at=str(record.get("pinned_at", "")),
    )
