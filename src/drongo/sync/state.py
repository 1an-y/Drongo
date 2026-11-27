"""sync-state.json: which (client, server) entries Drongo owns and the digest each had when written.

This is the "InState" half of the ownership matrix. It holds names and digests only,
never entry content, so it says nothing about a user's credentials.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from drongo.config.fs import PRIVATE_FILE_MODE, enforce_private_file_mode
from drongo.sync.atomic import atomic_write_bytes, ensure_private_dir
from drongo.sync.errors import SyncValidationError

STATE_FILENAME = "sync-state.json"
SCHEMA_VERSION = "0.1"
_DIGEST_LENGTH = len("sha256:") + 64


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(slots=True)
class ManagedEntry:
    """One owned entry: the JCS digest it had when Drongo last wrote it, and when that was."""

    hash: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {"hash": self.hash, "updated_at": self.updated_at}


@dataclass(slots=True)
class SyncState:
    """Per client, the set of server entries Drongo owns in that client's file."""

    clients: dict[str, dict[str, ManagedEntry]] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path, *, read_only: bool = False) -> SyncState:
        """Load sync-state.json; a missing file is an empty state, a damaged one is an error."""
        if not path.is_file():
            return cls()
        if not read_only:
            enforce_private_file_mode(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SyncValidationError(f"Corrupted sync state '{path}': {exc}") from exc
        if not isinstance(data, dict) or set(data) != {"schema_version", "clients"}:
            raise SyncValidationError(f"Malformed sync state '{path}'.")
        if data["schema_version"] != SCHEMA_VERSION:
            raise SyncValidationError(
                f"Unsupported sync-state schema_version {data['schema_version']!r} "
                f"(expected {SCHEMA_VERSION!r})"
            )
        if not isinstance(data["clients"], dict):
            raise SyncValidationError(f"Malformed sync state '{path}': 'clients' must be an object.")

        clients: dict[str, dict[str, ManagedEntry]] = {}
        for client, raw_client in data["clients"].items():
            if not isinstance(raw_client, dict) or set(raw_client) != {"servers"}:
                raise SyncValidationError(f"Malformed sync state entry for client '{client}'.")
            servers: dict[str, ManagedEntry] = {}
            raw_servers = raw_client["servers"]
            if not isinstance(raw_servers, dict):
                raise SyncValidationError(f"Malformed sync state entry for client '{client}'.")
            for server, raw_entry in raw_servers.items():
                if (
                    not isinstance(raw_entry, dict)
                    or set(raw_entry) != {"hash", "updated_at"}
                    or not isinstance(raw_entry["hash"], str)
                    or not isinstance(raw_entry["updated_at"], str)
                ):
                    raise SyncValidationError(
                        f"Malformed sync state entry for client '{client}', server '{server}'."
                    )
                if len(raw_entry["hash"]) != _DIGEST_LENGTH or not raw_entry["hash"].startswith("sha256:"):
                    raise SyncValidationError(
                        f"Malformed digest in sync state for client '{client}', server '{server}'."
                    )
                servers[server] = ManagedEntry(hash=raw_entry["hash"], updated_at=raw_entry["updated_at"])
            if servers:
                clients[client] = servers
        return cls(clients=clients)

    def save(self, path: Path) -> None:
        """Atomically replace sync-state.json (0600, under a 0700 directory)."""
        payload = {
            "schema_version": SCHEMA_VERSION,
            "clients": {
                client: {"servers": {server: entry.to_dict() for server, entry in sorted(servers.items())}}
                for client, servers in sorted(self.clients.items())
                if servers
            },
        }
        ensure_private_dir(path.parent)
        atomic_write_bytes(
            path,
            (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8"),
            mode=PRIVATE_FILE_MODE,
        )

    def entries(self, client: str) -> dict[str, ManagedEntry]:
        return self.clients.setdefault(client, {})

    def record(self, client: str, server: str, digest: str) -> ManagedEntry:
        entry = ManagedEntry(hash=digest, updated_at=_utc_now())
        self.entries(client)[server] = entry
        return entry

    def forget(self, client: str, server: str) -> ManagedEntry | None:
        """Drop ownership of one entry; returns the record that was removed, if any."""
        return self.entries(client).pop(server, None)

    def owned_servers(self) -> set[tuple[str, str]]:
        """Every (client, server) pair in the state."""
        return {(client, server) for client, servers in self.clients.items() for server in servers}
