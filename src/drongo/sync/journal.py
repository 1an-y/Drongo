"""sync-journal.json: the recoverable compensating transaction log (SPEC section 6.3).

    PREPARING ──(all prechecks and patches valid)──▶ APPLYING ──(everything written)──▶ COMMITTED
                                                      │
                                      (error or crash)│
                                                      ▼
                                              ROLLING_BACK ──(everything restored)──▶ ROLLED_BACK
                                                      │
                                   (a file was changed outside after the crash)
                                                      ▼
                                              RECOVERY_REQUIRED ──(--force / --abandon)──▶ ROLLING_BACK / ABANDONED

A transaction records, for every client it touches, the digest of the file before and
after, where its backup is, whether the write was applied, and what the sync state
looked like before. That is everything needed to put every file back after a crash.

Recovery never trusts the `applied` flag alone: a process can die between replacing a
file and recording that it did. It compares each file's current digest with the two the
transaction recorded (SPEC section 6.3, item 2).
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from drongo.config.fs import PRIVATE_FILE_MODE, enforce_private_file_mode
from drongo.sync.atomic import atomic_write_bytes, ensure_private_dir
from drongo.sync.errors import SyncValidationError

JOURNAL_FILENAME = "sync-journal.json"
SCHEMA_VERSION = "0.1"

PREPARING = "PREPARING"
APPLYING = "APPLYING"
COMMITTED = "COMMITTED"
ROLLING_BACK = "ROLLING_BACK"
ROLLED_BACK = "ROLLED_BACK"
RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
ABANDONED = "ABANDONED"

#: The states a transaction can be left in that block every new sync until it is recovered.
PENDING_STATES: frozenset[str] = frozenset({APPLYING, ROLLING_BACK, RECOVERY_REQUIRED})
TERMINAL_STATES: frozenset[str] = frozenset({COMMITTED, ROLLED_BACK, ABANDONED})

#: A sync ends as COMMITTED when its files and ownership records are in place. A rollback is a
#: transaction of its own and also ends as COMMITTED, once the committed sync it undoes has
#: been put back. Either kind ends as ROLLED_BACK when its own changes were undone again.
KIND_SYNC = "sync"
KIND_ROLLBACK = "rollback"

#: How many finished transactions are kept, so that `--rollback [--tx <id>]` stays possible.
HISTORY_KEEP = 30
_HEX_SHA256 = 64

_ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    PREPARING: frozenset({APPLYING, ROLLED_BACK, RECOVERY_REQUIRED}),
    APPLYING: frozenset({COMMITTED, ROLLING_BACK, RECOVERY_REQUIRED}),
    ROLLING_BACK: frozenset({ROLLED_BACK, RECOVERY_REQUIRED}),
    RECOVERY_REQUIRED: frozenset({ROLLING_BACK, ABANDONED, APPLYING}),
    COMMITTED: frozenset(),
    ROLLED_BACK: frozenset(),
    ABANDONED: frozenset(),
}


def new_tx_id() -> str:
    return uuid.uuid4().hex


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _require(condition: object, message: str) -> None:
    if not condition:
        raise SyncValidationError(message)


def _optional_digest(value: Any, what: str) -> str | None:
    _require(
        value is None or (isinstance(value, str) and len(value) == _HEX_SHA256),
        f"Malformed {what}.",
    )
    return value


def _optional_str(value: Any, what: str) -> str | None:
    _require(value is None or isinstance(value, str), f"Malformed {what}.")
    return value


@dataclass(slots=True)
class ClientRecord:
    """What the transaction does to one client file."""

    path: str
    existed_before: bool
    before_sha256: str | None
    after_sha256: str | None
    backup: str | None
    mode: int | None
    applied: bool
    #: Servers whose entries this transaction touches in that client.
    servers: list[str]
    #: Previous sync-state record for each of those servers (None when it had none).
    state_before: dict[str, dict[str, str] | None]
    #: For a committed transaction: the rollback that has already put this file back.
    restored_by: str | None = None
    #: None identifies records written before the pre-replacement marker was added.
    write_started: bool | None = None

    @property
    def file_changed(self) -> bool:
        """True when the transaction rewrites this file (rather than only its state records)."""
        return self.before_sha256 != self.after_sha256

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "existed_before": self.existed_before,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
            "backup": self.backup,
            "mode": None if self.mode is None else oct(self.mode),
            "applied": self.applied,
            "servers": list(self.servers),
            "state_before": dict(self.state_before),
            "restored_by": self.restored_by,
            "write_started": self.write_started,
        }

    @classmethod
    def from_dict(cls, client: str, raw: Any) -> ClientRecord:
        what = f"sync journal record for client '{client}'"
        _require(isinstance(raw, dict), f"Malformed {what}.")
        expected = {
            "path",
            "existed_before",
            "before_sha256",
            "after_sha256",
            "backup",
            "mode",
            "applied",
            "servers",
            "state_before",
            "restored_by",
        }
        _require(set(raw) - {"write_started"} == expected, f"Malformed {what}: unexpected or missing keys.")
        _require(isinstance(raw["path"], str) and raw["path"], f"Malformed {what}: 'path'.")
        _require(isinstance(raw["existed_before"], bool), f"Malformed {what}: 'existed_before'.")
        _require(isinstance(raw["applied"], bool), f"Malformed {what}: 'applied'.")
        started = raw.get("write_started")
        _require(started is None or isinstance(started, bool), f"Malformed {what}: 'write_started'.")
        servers = raw["servers"]
        _require(
            isinstance(servers, list) and all(isinstance(server, str) for server in servers),
            f"Malformed {what}: 'servers'.",
        )
        _require(
            isinstance(raw["state_before"], dict) and set(raw["state_before"]) == set(servers),
            f"Malformed {what}: 'state_before'.",
        )
        mode = raw["mode"]
        if mode is not None:
            _require(isinstance(mode, str) and mode.startswith("0o"), f"Malformed {what}: 'mode'.")
            mode = int(mode, 8)
        return cls(
            path=raw["path"],
            existed_before=raw["existed_before"],
            before_sha256=_optional_digest(raw["before_sha256"], f"{what}: 'before_sha256'"),
            after_sha256=_optional_digest(raw["after_sha256"], f"{what}: 'after_sha256'"),
            backup=_optional_str(raw["backup"], f"{what}: 'backup'"),
            mode=mode,
            applied=raw["applied"],
            servers=list(servers),
            state_before=dict(raw["state_before"]),
            restored_by=_optional_str(raw["restored_by"], f"{what}: 'restored_by'"),
            write_started=started,
        )


@dataclass(slots=True)
class Transaction:
    """One sync or rollback run and how far it got."""

    tx_id: str
    kind: str
    state: str
    created_at: str
    updated_at: str
    clients: dict[str, ClientRecord] = field(default_factory=dict)
    error: str | None = None
    #: For a rollback: the committed transaction it undoes.
    rollback_of: str | None = None
    waiting_for_rollback: bool = False

    def unrestored_clients(self) -> list[str]:
        """Clients with pending ownership or file changes to roll back."""
        return [
            name
            for name, record in self.clients.items()
            if record.restored_by is None
        ]

    def transition(self, new_state: str, *, error: str | None = None) -> None:
        """Move along the state machine; an edge it does not define is a programming error."""
        if new_state not in _ALLOWED_TRANSITIONS[self.state]:
            raise SyncValidationError(
                f"Illegal sync journal transition {self.state} -> {new_state} for tx {self.tx_id}."
            )
        self.state = new_state
        self.updated_at = utc_now()
        if error is not None:
            self.error = error

    def to_dict(self) -> dict[str, Any]:
        return {
            "tx_id": self.tx_id,
            "kind": self.kind,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "clients": {client: record.to_dict() for client, record in self.clients.items()},
            "error": self.error,
            "rollback_of": self.rollback_of,
            "waiting_for_rollback": self.waiting_for_rollback,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> Transaction:
        _require(isinstance(raw, dict), "Malformed sync journal transaction.")
        expected = {
            "tx_id", "kind", "state", "created_at", "updated_at",
            "clients", "error", "rollback_of",
        }
        _require(set(raw) - {"waiting_for_rollback"} == expected, "Malformed sync journal transaction: unexpected or missing keys.")
        _require(isinstance(raw["tx_id"], str) and raw["tx_id"], "Malformed sync journal transaction: 'tx_id'.")
        _require(raw["kind"] in {KIND_SYNC, KIND_ROLLBACK}, "Malformed sync journal transaction: 'kind'.")
        _require(raw["state"] in _ALLOWED_TRANSITIONS, "Malformed sync journal transaction: 'state'.")
        _require(isinstance(raw["clients"], dict), "Malformed sync journal transaction: 'clients'.")
        for key in ("created_at", "updated_at"):
            _require(isinstance(raw[key], str), f"Malformed sync journal transaction: '{key}'.")
        waiting = raw.get("waiting_for_rollback", False)
        _require(
            isinstance(waiting, bool)
            and (not waiting or (raw["kind"] == KIND_ROLLBACK and raw["state"] == RECOVERY_REQUIRED)),
            "Malformed pending rollback in sync journal.",
        )
        return cls(
            tx_id=raw["tx_id"],
            kind=raw["kind"],
            state=raw["state"],
            created_at=raw["created_at"],
            updated_at=raw["updated_at"],
            clients={
                client: ClientRecord.from_dict(client, record)
                for client, record in raw["clients"].items()
            },
            error=_optional_str(raw["error"], "Malformed sync journal transaction: 'error'."),
            rollback_of=_optional_str(raw["rollback_of"], "Malformed sync journal transaction: 'rollback_of'."),
            waiting_for_rollback=waiting,
        )


@dataclass(slots=True)
class Journal:
    """The retained transactions, oldest first."""

    transactions: list[Transaction] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path, *, read_only: bool = False) -> Journal:
        """Load sync-journal.json; missing means empty, damaged is an error (never guess here)."""
        if not path.exists():
            return cls()
        if not read_only:
            enforce_private_file_mode(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise SyncValidationError(f"Corrupted sync journal '{path}': {exc}") from exc
        _require(isinstance(data, dict) and set(data) == {"schema_version", "transactions"}, f"Malformed sync journal '{path}'.")
        _require(data["schema_version"] == SCHEMA_VERSION, f"Unsupported sync journal schema_version {data['schema_version']!r}.")
        _require(isinstance(data["transactions"], list), f"Malformed sync journal '{path}': 'transactions'.")
        journal = cls(transactions=[Transaction.from_dict(raw) for raw in data["transactions"]])
        ids = [tx.tx_id for tx in journal.transactions]
        _require(len(ids) == len(set(ids)), f"Malformed sync journal '{path}': duplicate transaction ids.")
        return journal

    def save(self, path: Path) -> None:
        """Atomically replace sync-journal.json (0600), keeping pending transactions and recent history."""
        self._prune()
        payload = {
            "schema_version": SCHEMA_VERSION,
            "transactions": [tx.to_dict() for tx in self.transactions],
        }
        ensure_private_dir(path.parent)
        atomic_write_bytes(
            path,
            (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8"),
            mode=PRIVATE_FILE_MODE,
        )

    def _prune(self) -> None:
        finished = [tx for tx in self.transactions if tx.state in TERMINAL_STATES]
        stale = {tx.tx_id for tx in finished[: max(0, len(finished) - HISTORY_KEEP)]}
        self.transactions = [tx for tx in self.transactions if tx.tx_id not in stale]

    # -- queries ---------------------------------------------------------------

    def pending(self) -> Transaction | None:
        """The transaction that blocks new syncs, if any."""
        return next((tx for tx in self.transactions if tx.state in PENDING_STATES), None)

    def stale_preparing(self) -> list[Transaction]:
        """Transactions interrupted before anything was written; they are closed automatically."""
        return [tx for tx in self.transactions if tx.state == PREPARING]

    def get(self, tx_id: str) -> Transaction | None:
        return next((tx for tx in self.transactions if tx.tx_id == tx_id), None)

    def latest_committed(self) -> Transaction | None:
        """The most recent committed sync that still has changes left to roll back.

        A rollback is a transaction of its own and also ends as COMMITTED; it is not a
        rollback target.
        """
        return next(
            (
                tx
                for tx in reversed(self.transactions)
                if tx.state == COMMITTED and tx.kind == KIND_SYNC and tx.unrestored_clients()
            ),
            None,
        )

    # -- mutation --------------------------------------------------------------

    def append(self, transaction: Transaction) -> None:
        self.transactions.append(transaction)
