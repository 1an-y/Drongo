"""Unit tests for the sync control-plane kernel: atomic writes, the flock, backups and
rotation, sync-state.json and the sync-journal.json state machine."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from drongo.config import EXIT_CONFIG_ERROR, EXIT_CONFLICT
from drongo.sync.atomic import DEFAULT_NEW_FILE_MODE, atomic_write_bytes, ensure_private_dir
from drongo.sync.backup import BACKUP_KEEP, client_backup_dir, create_backup, read_backup, rotate_backups
from drongo.sync.digest import jcs_sha256, sha256_hex
from drongo.sync.errors import (
    ERR_CONCURRENT_MODIFICATION,
    ConcurrentModificationError,
    SyncBlockedError,
    SyncConflictError,
    SyncValidationError,
)
from drongo.sync.journal import (
    ABANDONED,
    APPLYING,
    COMMITTED,
    PREPARING,
    RECOVERY_REQUIRED,
    ROLLING_BACK,
    ROLLED_BACK,
    ClientRecord,
    Journal,
    Transaction,
    new_tx_id,
    utc_now,
)
from drongo.sync.lock import exclusive_sync_lock
from drongo.sync.state import ManagedEntry, SyncState

# -- errors and digests ----------------------------------------------------------


def test_sync_errors_carry_their_contracted_exit_codes() -> None:
    assert SyncValidationError("x").exit_code == EXIT_CONFIG_ERROR == 3
    assert SyncConflictError("x").exit_code == EXIT_CONFLICT == 5
    assert SyncBlockedError("x").exit_code == EXIT_CONFLICT == 5
    error = ConcurrentModificationError(Path("/tmp/config.toml"))
    assert error.exit_code == 5
    assert ERR_CONCURRENT_MODIFICATION in str(error) and "modified by another writer" in str(error)


def test_jcs_digest_ignores_key_order_and_whitespace_but_not_content() -> None:
    first = json.loads('{"b": 1, "a": {"y": [1, 2], "x": "s"}}')
    second = json.loads('{ "a" : { "x":"s", "y":[1,2] } , "b":1 }')
    assert jcs_sha256(first) == jcs_sha256(second)
    assert jcs_sha256(first) != jcs_sha256({"b": 1, "a": {"y": [1, 3], "x": "s"}})
    assert jcs_sha256(first).startswith("sha256:") and len(jcs_sha256(first)) == 71
    with pytest.raises(SyncValidationError):
        jcs_sha256({"n": float("inf")})


def test_sha256_hex_is_the_plain_digest_of_bytes() -> None:
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


# -- atomic writes -----------------------------------------------------------------


def test_atomic_write_creates_private_files_and_replaces_content(tmp_path: Path) -> None:
    target = tmp_path / "sync-state.json"
    atomic_write_bytes(target, b"first")
    assert target.read_bytes() == b"first"
    assert stat.S_IMODE(target.stat().st_mode) == DEFAULT_NEW_FILE_MODE == 0o600

    atomic_write_bytes(target, b"second")
    assert target.read_bytes() == b"second"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert [entry.name for entry in tmp_path.iterdir()] == ["sync-state.json"]  # no temp file left


def test_atomic_write_restores_the_previous_mode_of_an_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "config.toml"
    target.write_bytes(b"old")
    target.chmod(0o644)
    original_inode = target.stat().st_ino

    atomic_write_bytes(target, b"new", mode=0o644)

    assert target.read_bytes() == b"new"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert target.stat().st_ino != original_inode  # replaced, not rewritten in place


def test_atomic_write_never_creates_the_parent_directory(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        atomic_write_bytes(tmp_path / "missing" / "state.json", b"x")
    assert not (tmp_path / "missing").exists()
    assert list(tmp_path.iterdir()) == []


def test_ensure_private_dir_forces_0700(tmp_path: Path) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a").chmod(0o755)
    ensure_private_dir(tmp_path / "a" / "b")
    ensure_private_dir(tmp_path / "a" / "c")
    assert stat.S_IMODE((tmp_path / "a" / "b").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "a" / "c").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "a").stat().st_mode) == 0o755  # only what was asked for


# -- the lock ----------------------------------------------------------------------


def test_sync_lock_is_private_and_refuses_a_second_holder(tmp_path: Path) -> None:
    with exclusive_sync_lock(tmp_path):
        lock = tmp_path / "sync.lock"
        assert stat.S_IMODE(lock.stat().st_mode) == 0o600
        assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
        with pytest.raises(SyncBlockedError, match="Another drongo sync is running"):
            with exclusive_sync_lock(tmp_path):
                pass
    with exclusive_sync_lock(tmp_path):  # released: it can be taken again
        pass


def test_sync_lock_tightens_a_lock_file_left_world_readable(tmp_path: Path) -> None:
    (tmp_path / "sync.lock").write_bytes(b"")
    (tmp_path / "sync.lock").chmod(0o666)
    with exclusive_sync_lock(tmp_path):
        pass
    assert stat.S_IMODE((tmp_path / "sync.lock").stat().st_mode) == 0o600


# -- backups ------------------------------------------------------------------------


def test_backup_is_private_named_by_time_and_digest_and_keeps_content(tmp_path: Path) -> None:
    content = b'{"mcpServers": {"a": {"env": {"TOKEN": "secret"}}}}'
    path = create_backup(tmp_path, "claude_code", content)

    assert path.parent == tmp_path / "backups" / "claude_code"
    assert path.name.endswith(f"_{sha256_hex(content)[:12]}.bak")
    assert read_backup(path) == content
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "backups").stat().st_mode) == 0o700


@pytest.mark.parametrize("client", ["../evil", "..", ".", "a/b", "", "with space", "codex"])
def test_backup_directory_names_cannot_escape_the_backup_root(tmp_path: Path, client: str) -> None:
    directory = client_backup_dir(tmp_path, client)

    assert directory.parent == tmp_path / "backups"
    assert directory.name not in {".", "..", ""}


def test_rotation_keeps_the_newest_ten_and_leaves_other_files_alone(tmp_path: Path) -> None:
    directory = tmp_path / "backups" / "codex"
    directory.mkdir(parents=True)
    # Names start with a UTC timestamp, so alphabetical order is chronological order.
    paths = []
    for index in range(12):
        path = directory / f"20260101T000000{index:06d}Z_00000000000{index % 10}.bak"
        path.write_bytes(b"x")
        paths.append(path)
    (directory / "notes.txt").write_text("not a backup", encoding="utf-8")

    removed = rotate_backups(directory, keep=BACKUP_KEEP)

    assert removed == paths[:2]
    assert all(path.exists() for path in paths[2:])
    assert (directory / "notes.txt").exists()
    assert rotate_backups(directory, keep=BACKUP_KEEP) == []


# -- sync-state.json ------------------------------------------------------------------


def test_sync_state_round_trips_and_starts_empty(tmp_path: Path) -> None:
    path = tmp_path / "sync-state.json"
    state = SyncState.load(path)
    assert state.clients == {}

    state.record("codex", "filesystem", "sha256:" + "a" * 64)
    state.record("codex", "github", "sha256:" + "b" * 64)
    state.record("claude_code", "filesystem", "sha256:" + "c" * 64)
    state.forget("codex", "ghost")
    state.forget("codex", "github")
    state.save(path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == "0.1"
    assert set(raw["clients"]) == {"codex", "claude_code"}
    assert set(raw["clients"]["codex"]["servers"]) == {"filesystem"}

    loaded = SyncState.load(path)
    assert loaded.owned_servers() == {("codex", "filesystem"), ("claude_code", "filesystem")}
    entry = loaded.entries("codex")["filesystem"]
    assert isinstance(entry, ManagedEntry) and entry.hash == "sha256:" + "a" * 64 and entry.updated_at.endswith("Z")


def _entry(**overrides) -> dict:
    entry = {"hash": "sha256:" + "a" * 64, "updated_at": "2026-01-01T00:00:00.000000Z"}
    entry.update(overrides)
    return entry


@pytest.mark.parametrize(
    "label, payload",
    [
        ("wrong top-level keys", {"schema_version": "0.1"}),
        ("unknown schema", {"schema_version": "0.2", "clients": {}}),
        ("clients not object", {"schema_version": "0.1", "clients": []}),
        ("entry without servers", {"schema_version": "0.1", "clients": {"codex": {}}}),
        ("servers not object", {"schema_version": "0.1", "clients": {"codex": {"servers": []}}}),
        ("bad digest", {"schema_version": "0.1", "clients": {"codex": {"servers": {"a": _entry(hash="deadbeef")}}}}),
        ("extra key", {"schema_version": "0.1", "clients": {"codex": {"servers": {"a": _entry(x=1)}}}}),
    ],
)
def test_damaged_sync_state_is_refused(tmp_path: Path, label: str, payload: dict) -> None:
    path = tmp_path / "sync-state.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(SyncValidationError) as exc_info:
        SyncState.load(path)
    assert exc_info.value.exit_code == 3, label


def test_sync_state_that_is_not_json_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sync-state.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(SyncValidationError, match="Corrupted"):
        SyncState.load(path)


# -- sync-journal.json -----------------------------------------------------------------


def _record(path: Path, *, before: str | None, after: str | None, backup: Path | None = None, servers=("filesystem",)) -> ClientRecord:
    return ClientRecord(
        path=str(path),
        existed_before=before is not None,
        before_sha256=before,
        after_sha256=after,
        backup=str(backup) if backup else None,
        mode=0o644 if before else None,
        applied=False,
        servers=list(servers),
        state_before={server: None for server in servers},
    )


def test_transaction_follows_the_state_machine_and_rejects_other_edges() -> None:
    tx = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
    for step in (APPLYING, COMMITTED):
        tx.transition(step)
    for illegal in (PREPARING, APPLYING, ROLLING_BACK):
        with pytest.raises(SyncValidationError, match="Illegal sync journal transition"):
            tx.transition(illegal)

    crashed = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
    crashed.transition(APPLYING)
    crashed.transition(RECOVERY_REQUIRED, error="file changed outside")
    assert crashed.error == "file changed outside"
    crashed.transition(ROLLING_BACK)
    crashed.transition(ROLLED_BACK)

    abandoned = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
    abandoned.transition(APPLYING)
    abandoned.transition(RECOVERY_REQUIRED)
    abandoned.transition(ABANDONED)
    with pytest.raises(SyncValidationError):
        abandoned.transition(ROLLING_BACK)  # abandoned is terminal


def test_journal_round_trip_pending_detection_and_history(tmp_path: Path) -> None:
    path = tmp_path / "sync-journal.json"
    journal = Journal.load(path)
    assert journal.transactions == [] and journal.pending() is None

    done = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
    done.transition(APPLYING)
    done.transition(COMMITTED)
    done.clients["codex"] = _record(tmp_path / "config.toml", before="a" * 64, after="b" * 64)
    done.clients["vscode"] = _record(tmp_path / "mcp.json", before="c" * 64, after="d" * 64)
    unfinished = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
    unfinished.transition(APPLYING)
    never_started = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
    record = _record(tmp_path / "config.toml", before="a" * 64, after="b" * 64, backup=tmp_path / "backups" / "codex" / "x.bak")
    unfinished.clients["codex"] = record
    for tx in (done, unfinished, never_started):
        journal.append(tx)
    journal.save(path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
    loaded = Journal.load(path)
    assert [tx.tx_id for tx in loaded.transactions] == [done.tx_id, unfinished.tx_id, never_started.tx_id]
    assert loaded.pending() is not None and loaded.pending().tx_id == unfinished.tx_id
    assert [tx.tx_id for tx in loaded.stale_preparing()] == [never_started.tx_id]
    assert loaded.latest_committed() is not None and loaded.latest_committed().tx_id == done.tx_id
    assert loaded.get(unfinished.tx_id).clients["codex"].path == str(tmp_path / "config.toml")
    assert loaded.get(done.tx_id).clients["codex"].restored_by is None

    # A rollback limited to one client leaves the transaction's other clients rollback-able.
    done.clients["codex"].restored_by = "later"
    journal.save(path)
    reloaded = Journal.load(path)
    assert reloaded.latest_committed().unrestored_clients() == ["vscode"]
    done.clients["vscode"].restored_by = "later"
    journal.save(path)
    assert Journal.load(path).latest_committed() is None


def test_journal_keeps_pending_transactions_however_old_and_prunes_finished_history(tmp_path: Path) -> None:
    journal = Journal()
    pending = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
    pending.transition(APPLYING)
    journal.append(pending)
    finished_ids = []
    for _ in range(40):
        tx = Transaction(new_tx_id(), "sync", PREPARING, utc_now(), utc_now())
        tx.transition(APPLYING)
        tx.transition(COMMITTED)
        journal.append(tx)
        finished_ids.append(tx.tx_id)

    path = tmp_path / "sync-journal.json"
    journal.save(path)

    loaded = Journal.load(path)
    assert pending.tx_id in [tx.tx_id for tx in loaded.transactions]
    assert [tx.tx_id for tx in loaded.transactions if tx.state == COMMITTED] == finished_ids[-30:]


def _tx(**overrides) -> dict:
    transaction = {
        "tx_id": "t",
        "kind": "sync",
        "state": PREPARING,
        "created_at": "2026-01-01T00:00:00.000000Z",
        "updated_at": "2026-01-01T00:00:00.000000Z",
        "clients": {},
        "error": None,
        "rollback_of": None,
    }
    transaction.update(overrides)
    return transaction


def _record_payload(**overrides) -> dict:
    record = {
        "path": "/x",
        "existed_before": True,
        "before_sha256": "a" * 64,
        "after_sha256": "b" * 64,
        "backup": None,
        "mode": "0o644",
        "applied": True,
        "servers": ["a"],
        "state_before": {"a": None},
        "restored_by": None,
    }
    record.update(overrides)
    return record


@pytest.mark.parametrize(
    "label, transactions",
    [
        ("wrong top-level keys", None),
        ("unknown state", [_tx(state="DONE")]),
        ("unknown kind", [_tx(kind="merge")]),
        ("missing field", [{key: value for key, value in _tx().items() if key != "error"}]),
        ("duplicate ids", [_tx(), _tx()]),
        ("record with unknown key", [_tx(state=APPLYING, clients={"codex": _record_payload(extra=1)})]),
        ("record with a short digest", [_tx(state=APPLYING, clients={"codex": _record_payload(after_sha256="abc")})]),
        ("record whose state_before misses a server", [_tx(state=APPLYING, clients={"codex": _record_payload(state_before={})})]),
        ("record with an invalid mode", [_tx(state=APPLYING, clients={"codex": _record_payload(mode="644")})]),
    ],
)
def test_damaged_journal_is_refused(tmp_path: Path, label: str, transactions: list[dict] | None) -> None:
    path = tmp_path / "sync-journal.json"
    payload = {"schema_version": "0.1"} if transactions is None else {"schema_version": "0.1", "transactions": transactions}
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(SyncValidationError) as exc_info:
        Journal.load(path)
    assert exc_info.value.exit_code == 3, label


def test_journal_that_is_not_json_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "sync-journal.json"
    path.write_text("[", encoding="utf-8")
    with pytest.raises(SyncValidationError, match="Corrupted"):
        Journal.load(path)
