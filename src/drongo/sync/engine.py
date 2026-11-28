"""The sync engine: preflight (phase one, zero writes) and the journaled apply (phase two).

Every client file goes through the same sequence:

  1. compare-and-swap: the file on disk must still hash to what the preflight read
  2. back the file up (0600, fsync'd) and put where that backup is into the journal
  3. write a temporary file in the same directory
  4. set its permissions: the file's previous mode, or 0600 for a new file
  5. fsync it, os.replace() it over the target, fsync the directory
  6. record the write in sync-journal.json and move on to the next client
  7. atomically update sync-state.json and commit the transaction

The journal is saved before and after every file replacement, so a crash at any point
leaves a journal that, together with the backups, puts every file back.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from drongo.config import (
    ClientConfig,
    DrongoConfig,
    build_placeholder_context,
    expand_placeholders,
)
from drongo.storage import (
    OUTCOME_DENIED,
    OUTCOME_INFO,
    AuditSink,
    register_secrets_in,
    scrub_text,
)
from drongo.sync.adapters.base import (
    ClientAdapter,
    loopback_origin,
    make_adapter,
    proxy_env_vars,
)
from drongo.sync.atomic import atomic_write_bytes, fsync_directory
from drongo.sync.backup import (
    BACKUP_DIRNAME,
    backup_component,
    create_backup,
    read_backup,
    rotate_backups,
)
from drongo.sync.digest import file_sha256_hex, jcs_sha256, sha256_hex
from drongo.sync.errors import (
    ConcurrentModificationError,
    SyncBlockedError,
    SyncValidationError,
)
from drongo.sync.journal import (
    ABANDONED,
    APPLYING,
    COMMITTED,
    JOURNAL_FILENAME,
    KIND_ROLLBACK,
    KIND_SYNC,
    PREPARING,
    RECOVERY_REQUIRED,
    ROLLED_BACK,
    ROLLING_BACK,
    ClientRecord,
    Journal,
    Transaction,
    new_tx_id,
    utc_now,
)
from drongo.sync.lock import exclusive_sync_lock
from drongo.sync.matrix import (
    ACQUIRING,
    CONFLICTS,
    FILE_CHANGING,
    RELEASING,
    STATE_CHANGING,
    ActionKind,
    Facts,
    SyncFlags,
    settle,
)
from drongo.sync.state import STATE_FILENAME, ManagedEntry, SyncState

PLATFORM = "darwin" if sys.platform == "darwin" else "linux"
RECOVER_HINT = "run 'drongo sync --recover'"
FORCE_OR_ABANDON_HINT = (
    "run 'drongo sync --recover --force' to overwrite it from the backup, "
    "or 'drongo sync --recover --abandon' to keep the file as it is now"
)


# -- results ----------------------------------------------------------------------


@dataclass(slots=True)
class PlannedAction:
    """What will happen to one entry, and why."""

    server: str
    kind: ActionKind
    reason: str
    declared: dict[str, Any] | None = None
    entry: Any | None = None
    settles_with: tuple[str, ...] = ()
    #: True when a --force overwrites a tampered entry whole.
    overwrites: bool = False


@dataclass(slots=True)
class ClientPlan:
    """The preflight result for one client file."""

    client: str
    path: Path
    adapter: ClientAdapter
    existed: bool
    before_sha256: str | None
    mode: int | None
    before_data: bytes | None = None
    actions: list[PlannedAction] = field(default_factory=list)
    after_data: bytes | None = None
    #: Digest each state-changing entry will have after the write.
    after_hashes: dict[str, str] = field(default_factory=dict)

    @property
    def file_change(self) -> bool:
        return self.after_data is not None and self.after_data != self.before_data

    @property
    def changed_actions(self) -> list[PlannedAction]:
        return [action for action in self.actions if action.kind in STATE_CHANGING]


@dataclass(slots=True)
class SyncPlan:
    """Phase one: everything that is known before a single byte is written."""

    clients: list[ClientPlan]

    @property
    def conflicts(self) -> list[tuple[ClientPlan, PlannedAction]]:
        return [
            (client, action)
            for client in self.clients
            for action in client.actions
            if action.kind in CONFLICTS
        ]

    @property
    def has_changes(self) -> bool:
        return any(client.file_change or client.changed_actions for client in self.clients)


@dataclass(slots=True)
class SyncOutcome:
    """Phase two, as it happened."""

    tx: Transaction
    written: list[str]
    created: list[str]
    backups: dict[str, Path]
    state_updates: int


@dataclass(slots=True)
class _Report:
    """What undoing a transaction did to each file."""

    restored: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    #: Files holding content the transaction never completed writing; they were not touched.
    left_alone: list[str] = field(default_factory=list)
    #: Content that was neither what the transaction wrote nor what it replaced, kept
    #: as a backup right before --force overwrote or removed it.
    preserved: dict[str, Path] = field(default_factory=dict)


@dataclass(slots=True)
class RecoverOutcome:
    """What a recover or rollback did. `tx` is None when there was nothing to recover."""

    tx: Transaction | None
    restored: list[str]
    unchanged: list[str]
    removed: list[str]
    left_alone: list[str] = field(default_factory=list)
    preserved: dict[str, Path] = field(default_factory=dict)
    abandoned: bool = False


# -- engine --------------------------------------------------------------------------


class SyncEngine:
    """Plans and applies sync for the clients in `config`."""

    def __init__(
        self,
        *,
        config: DrongoConfig,
        state_dir: Path,
        env: Mapping[str, str] | None = None,
        cwd: Path | None = None,
        audit: AuditSink | None = None,
        endpoint: str | None = None,
    ) -> None:
        self.config = config
        self.state_dir = state_dir
        self.env = env
        self.cwd = cwd
        self.audit = audit
        self.endpoint = loopback_origin(endpoint) if endpoint is not None else None
        self.state_path = state_dir / STATE_FILENAME
        self.journal_path = state_dir / JOURNAL_FILENAME

    def _emit(self, event: str, *, outcome: str = OUTCOME_INFO, **fields: Any) -> None:
        if self.audit is not None:
            self.audit.record(event, outcome=outcome, **fields)

    # -- configuration ----------------------------------------------------------------

    def _clients(self, only: str | None) -> list[ClientConfig]:
        """The clients to work on: one named client, or every enabled one."""
        if only is not None:
            client = self.config.clients.get(only)
            if client is None:
                raise SyncValidationError(
                    f"Unknown client '{only}'; defined clients: {sorted(self.config.clients)}."
                )
            if not client.enabled:
                raise SyncValidationError(f"Client '{only}' is disabled in drongo.yaml.")
            return [client]
        return [
            self.config.clients[name]
            for name in sorted(self.config.clients)
            if self.config.clients[name].enabled
        ]

    def client_path(self, client: ClientConfig) -> Path:
        template = client.config_path.get(PLATFORM)
        if template is None:
            raise SyncValidationError(
                f"Client '{client.name}' has no config_path for platform '{PLATFORM}'."
            )
        context = build_placeholder_context(cwd=self.cwd, env=self.env)
        return Path(
            expand_placeholders(
                template, context, field_name=f"clients.{client.name}.config_path.{PLATFORM}"
            )
        )

    # -- phase one: preflight (no writes) -----------------------------------------------

    def plan(self, *, only: str | None = None, flags: SyncFlags = SyncFlags()) -> SyncPlan:
        """Look at every client file and decide everything, before anything is written."""
        return self._plan(self._clients(only), flags, SyncState.load(self.state_path, read_only=True))

    def _plan(self, clients: Sequence[ClientConfig], flags: SyncFlags, state: SyncState) -> SyncPlan:
        try:
            return SyncPlan(clients=[self._plan_client(client, state, flags) for client in clients])
        except (SyncValidationError, OSError) as exc:
            raise SyncBlockedError(f"Client preflight failed: {exc}") from exc

    @staticmethod
    def _read(adapter: ClientAdapter, path: Path, data: bytes) -> Any:
        """A client file Drongo cannot read is left alone: nothing is written."""
        try:
            return adapter.parse(data)
        except SyncValidationError as exc:
            raise SyncBlockedError(
                f"'{path}' cannot be read, so nothing was written: {exc}"
            ) from exc

    @staticmethod
    def _serialize(adapter: ClientAdapter, path: Path, document: Any) -> bytes:
        """The same for a patch Drongo cannot make: nothing is written."""
        try:
            return adapter.serialize(document)
        except SyncValidationError as exc:
            raise SyncBlockedError(
                f"'{path}' cannot be patched, so nothing was written: {exc}"
            ) from exc

    def _plan_client(self, client: ClientConfig, state: SyncState, flags: SyncFlags) -> ClientPlan:
        adapter = make_adapter(client)
        path = self.client_path(client)
        existed = path.is_file()
        if not existed and path.exists():
            raise SyncBlockedError(f"'{path}' exists but is not a regular file.")

        before_data = path.read_bytes() if existed else None
        document = None if before_data is None else self._read(adapter, path, before_data)
        entries = {} if document is None else adapter.entries(document)
        register_secrets_in(entries, all_env=True)
        plan = ClientPlan(
            client=client.name,
            path=path,
            adapter=adapter,
            existed=existed,
            before_sha256=None if before_data is None else sha256_hex(before_data),
            mode=path.stat().st_mode & 0o777 if existed else None,
            before_data=before_data,
        )

        managed = state.clients.get(client.name, {})
        declared_forms: dict[str, dict[str, Any]] = {}
        for name in sorted(set(self.config.servers) | set(managed)):
            server = self.config.servers.get(name)
            entry = entries.get(name)
            record = managed.get(name)
            if server is not None:
                url = f"{self.endpoint}/mcp/{quote(name, safe='')}" if self.endpoint is not None else None
                declared_forms[name] = adapter.declared_entry(name, proxy_env_vars(server), url=url)
            decision = settle(
                Facts(
                    in_config=server is not None,
                    in_state=record is not None,
                    entry=entry,
                    state_hash=None if record is None else record.hash,
                    current_hash=jcs_sha256(entry) if name in entries else None,
                    is_proxy=adapter.is_proxy(entry),
                ),
                flags,
            )
            kind, reason = decision.kind, decision.reason
            if kind is ActionKind.UPDATE and adapter.entry_matches(entry, declared_forms.get(name)):
                # Already exactly what Drongo writes; another entry may still change the file.
                kind, reason = ActionKind.NOOP, "already up to date"
            plan.actions.append(
                PlannedAction(
                    server=name,
                    kind=kind,
                    reason=reason,
                    declared=declared_forms.get(name),
                    entry=entry,
                    settles_with=decision.settles_with,
                    overwrites=decision.overwrites,
                )
            )

        file_actions = [action for action in plan.actions if action.kind in FILE_CHANGING]
        if any(action.kind in CONFLICTS for action in plan.actions) or not file_actions:
            return plan  # a file with a conflict is never patched

        if not existed:
            self._require_creation_allowed(client, adapter, path, flags)

        work = document if document is not None else adapter.empty_document()
        for action in file_actions:
            if action.kind is ActionKind.REMOVE:
                adapter.remove_entry(work, action.server)
            else:
                adapter.set_entry(
                    work, action.server, declared_forms[action.server], replace=action.overwrites
                )

        plan.after_data = self._serialize(adapter, path, work)
        if plan.after_data == plan.before_data:
            # The file is already what Drongo writes. An entry whose ownership record
            # is in place needs nothing; one without it only needs that record.
            for action in plan.actions:
                if action.kind is ActionKind.UPDATE:
                    action.kind, action.reason = ActionKind.NOOP, "already up to date"
        after_document = self._read(adapter, path, plan.after_data)
        for action in plan.changed_actions:
            if action.kind in ACQUIRING:
                plan.after_hashes[action.server] = jcs_sha256(
                    adapter.get_entry(after_document, action.server)
                )
        return plan

    def _require_creation_allowed(
        self, client: ClientConfig, adapter: ClientAdapter, path: Path, flags: SyncFlags
    ) -> None:
        if not flags.create_missing:
            raise SyncBlockedError(
                f"'{path}' does not exist; pass --create-missing to create it. Nothing was written."
            )
        if adapter.create_needs_parent and not path.parent.is_dir():
            raise SyncBlockedError(
                f"'{path.parent}' does not exist, so {client.name} does not seem to be "
                "installed here; Drongo only creates the file inside an existing directory. "
                "Nothing was written."
            )

    # -- phase two: journaled apply -------------------------------------------------------

    def sync(
        self,
        *,
        only: str | None = None,
        flags: SyncFlags = SyncFlags(),
        dry_run: bool = False,
    ) -> tuple[SyncPlan, SyncOutcome | None]:
        """Preflight without writing, then serialize the transaction and recheck its inputs."""
        with exclusive_sync_lock(self.state_dir, read_only=True):
            self.check_pending()
            clients = self._clients(only)
            try:
                snapshot = SyncState.load(self.state_path, read_only=True)
            except (SyncValidationError, OSError) as exc:
                raise SyncBlockedError(f"Sync state cannot be read: {exc}") from exc
            plan = self._plan(clients, flags, snapshot)
        if dry_run or plan.conflicts or not plan.has_changes:
            return plan, None
        with exclusive_sync_lock(self.state_dir):
            journal = Journal.load(self.journal_path)
            self._refuse_pending(journal)
            state = SyncState.load(self.state_path)
            if state != snapshot:
                raise ConcurrentModificationError(self.state_path)
            self._close_stale_preparing(journal)
            return plan, self._apply(plan, journal, state)

    def check_pending(self) -> None:
        try:
            journal = Journal.load(self.journal_path, read_only=True)
        except (SyncValidationError, OSError) as exc:
            raise SyncBlockedError(f"Sync journal cannot be read: {exc}") from exc
        self._refuse_pending(journal)

    def _refuse_pending(self, journal: Journal) -> None:
        pending = journal.pending()
        if pending is not None:
            raise SyncBlockedError(
                f"Transaction {pending.tx_id} is unfinished (state {pending.state}); no new "
                f"sync can start until it has been recovered. {RECOVER_HINT}."
            )

    def _close_stale_preparing(self, journal: Journal) -> None:
        """A transaction interrupted before its first write changed nothing; close it."""
        stale = journal.stale_preparing()
        if not stale:
            return
        for tx in stale:
            tx.transition(ROLLED_BACK, error="interrupted before any file was written")
        journal.save(self.journal_path)

    @staticmethod
    def _state_before(
        state: SyncState, client: str, servers: Sequence[str]
    ) -> dict[str, dict[str, str] | None]:
        """The ownership records of `servers` as they are now (None where there is none)."""
        entries = state.entries(client)
        return {
            server: None if (record := entries.get(server)) is None else record.to_dict()
            for server in servers
        }

    def _apply(self, plan: SyncPlan, journal: Journal, state: SyncState) -> SyncOutcome:
        tx = Transaction(new_tx_id(), KIND_SYNC, PREPARING, utc_now(), utc_now())
        for client in plan.clients:
            if not (client.file_change or client.changed_actions):
                continue
            servers = [action.server for action in client.changed_actions]
            tx.clients[client.client] = ClientRecord(
                path=str(client.path),
                existed_before=client.existed,
                before_sha256=client.before_sha256,
                after_sha256=(
                    sha256_hex(client.after_data) if client.file_change else client.before_sha256
                ),
                backup=None,
                mode=client.mode,
                applied=False,
                write_started=False,
                servers=servers,
                state_before=self._state_before(state, client.client, servers),
            )

        journal.append(tx)
        journal.save(self.journal_path)  # PREPARING: no client file has changed yet
        tx.transition(APPLYING)
        journal.save(self.journal_path)

        written: list[str] = []
        created: list[str] = []
        backups: dict[str, Path] = {}
        plans_by_name = {client.client: client for client in plan.clients}
        try:
            for name, record in tx.clients.items():
                client = plans_by_name[name]
                self._check_unchanged(client)
                if not client.file_change:
                    continue
                if client.existed:
                    record.backup = str(create_backup(self.state_dir, name, client.before_data))
                    backups[name] = Path(record.backup)
                # Recovery needs the backup and the intent to replace, including for new files.
                record.write_started = True
                journal.save(self.journal_path)
                self._check_digest(client.path, client.before_sha256)
                record.applied = True
                atomic_write_bytes(client.path, client.after_data, mode=client.mode)
                self._require_digest(client.path, record.after_sha256)
                written.append(name)
                if not client.existed:
                    created.append(name)
                journal.save(self.journal_path)
            state_updates = self._record_state_changes(plan, state)
        except Exception as exc:
            self._roll_back(tx, journal, report=_Report(), cause=exc)
            raise SyncBlockedError(
                f"Sync failed and every change it had made was rolled back: {exc}"
            ) from exc
        except BaseException as exc:
            # Interrupted (for example by Ctrl-C): undo, then let the interrupt through.
            self._roll_back(tx, journal, report=_Report(), cause=exc)
            raise

        tx.transition(COMMITTED)
        journal.save(self.journal_path)
        self._rotate_backups(tx)
        self._emit(
            "SYNC_COMMITTED",
            tx=tx.tx_id,
            written=written,
            created=created,
            state_updates=state_updates,
        )
        return SyncOutcome(
            tx=tx, written=written, created=created, backups=backups, state_updates=state_updates
        )

    def _check_unchanged(self, client: ClientPlan) -> None:
        """Compare-and-swap: the file must be exactly what the preflight read."""
        self._check_digest(client.path, client.before_sha256)

    def _rotate_backups(self, tx: Transaction) -> None:
        for name in tx.clients:
            directory = self.state_dir / BACKUP_DIRNAME / backup_component(name)
            if directory.is_dir():
                rotate_backups(directory)

    @staticmethod
    def _check_digest(path: Path, expected: str | None) -> None:
        current = file_sha256_hex(path) if path.is_file() else None
        if current != expected or (current is None and (path.exists() or path.is_symlink())):
            raise ConcurrentModificationError(path)

    @staticmethod
    def _require_digest(path: Path, expected: str | None) -> None:
        current = file_sha256_hex(path) if path.is_file() else None
        if current != expected:
            raise SyncBlockedError(f"'{path}' does not hold what was just written to it.")

    def _record_state_changes(self, plan: SyncPlan, state: SyncState) -> int:
        updates = 0
        for client in plan.clients:
            for action in client.changed_actions:
                if action.kind in RELEASING:
                    state.forget(client.client, action.server)
                else:
                    state.record(client.client, action.server, client.after_hashes[action.server])
                updates += 1
        if updates:
            state.save(self.state_path)
        return updates

    # -- undo -----------------------------------------------------------------------------

    def _roll_back(
        self,
        tx: Transaction,
        journal: Journal,
        *,
        report: _Report,
        cause: BaseException | None = None,
        force: bool = False,
        after_crash: bool = False,
    ) -> None:
        """Put every file this transaction rewrote back to what it was, or ask the user.

        Which files those are is decided by what is on disk, not by the journal's `applied`
        flags alone: a process can die between replacing a file and recording that it did.
        A file that holds neither its original nor its written content was changed
        afterwards. When the transaction may have written it, the file is left alone and
        the user decides (`force` says the backup wins); when it certainly did not (the
        compare-and-swap refused it, or the run never got that far), the content is not
        Drongo's to replace and the file is simply left as it is.

        After a crash, a journaled write intent covers the window before the replacement
        result was saved. While the process is alive, use the in-memory replacement flag.
        """
        if tx.state in {APPLYING, RECOVERY_REQUIRED}:
            tx.transition(ROLLING_BACK, error=None if cause is None else scrub_text(str(cause)))
        elif tx.state != ROLLING_BACK:
            raise SyncValidationError(f"Transaction {tx.tx_id} cannot be rolled back from {tx.state}.")
        journal.save(self.journal_path)

        problems: list[str] = []
        for name in reversed([name for name, record in tx.clients.items() if record.file_changed]):
            record = tx.clients[name]
            path = Path(record.path)
            current = file_sha256_hex(path) if path.is_file() else None
            if current == record.before_sha256:
                record.applied = False  # already what it was, or never replaced
                report.unchanged.append(name)
                continue
            started = record.write_started
            if started is None:
                started = record.backup is not None or not record.existed_before
            if not (record.applied or (after_crash and started)):
                report.left_alone.append(name)
                continue
            if current != record.after_sha256:
                if not force:
                    problems.append(
                        f"'{path}' was changed after the transaction "
                        f"(current sha256 {current}, backup of the original: {record.backup})"
                    )
                    continue

            if not record.existed_before:
                # The transaction created this file; undoing it removes the file again.
                if path.is_file() and current != record.after_sha256:
                    report.preserved[name] = create_backup(self.state_dir, name, path.read_bytes())
                self._check_digest(path, current)
                path.unlink(missing_ok=True)
                fsync_directory(path.parent)
                report.removed.append(name)
            else:
                backup = Path(record.backup) if record.backup is not None else None
                if backup is None or not backup.is_file():
                    problems.append(f"'{path}': the backup of its previous content is missing.")
                    continue
                if path.is_file() and current != record.after_sha256:
                    report.preserved[name] = create_backup(self.state_dir, name, path.read_bytes())
                previous = self._read_original(record)
                self._check_digest(path, current)
                atomic_write_bytes(path, previous, mode=record.mode)
                report.restored.append(name)
            record.applied = False

        if problems:
            tx.transition(RECOVERY_REQUIRED, error="; ".join(problems))
            journal.save(self.journal_path)
            self._emit("SYNC_RECOVERY_REQUIRED", outcome=OUTCOME_DENIED, tx=tx.tx_id, problems=problems)
            raise SyncBlockedError(
                f"Transaction {tx.tx_id} cannot be finished automatically: "
                + "; ".join(problems)
                + f". {FORCE_OR_ABANDON_HINT}.",
                drift=self.drift(tx),
            )

        self._restore_state(tx, SyncState.load(self.state_path))
        tx.transition(ROLLED_BACK)
        journal.save(self.journal_path)
        self._rotate_backups(tx)
        self._emit("SYNC_ROLLED_BACK", tx=tx.tx_id, restored=report.restored, removed=report.removed)

    @staticmethod
    def _read_original(record: ClientRecord) -> bytes:
        backup = Path(record.backup)
        data = read_backup(backup)
        if sha256_hex(data) != record.before_sha256:
            raise SyncBlockedError(f"Backup '{backup}' has changed and cannot be restored.")
        return data

    def _restore_state(self, tx: Transaction, state: SyncState) -> None:
        """Put the ownership records back to what each transaction recorded beforehand."""
        changed = False
        for name, record in tx.clients.items():
            changed = self._put_back(state, name, record.state_before) or changed
        if changed:
            state.save(self.state_path)

    @staticmethod
    def _put_back(
        state: SyncState, client: str, before: Mapping[str, Mapping[str, str] | None]
    ) -> bool:
        """Return the ownership records of `client` to `before`; tells whether anything moved."""
        changed = False
        entries = state.entries(client)
        for server, record in before.items():
            if record is None:
                changed = entries.pop(server, None) is not None or changed
            else:
                restored = ManagedEntry(hash=record["hash"], updated_at=record["updated_at"])
                if entries.get(server) != restored:
                    entries[server] = restored
                    changed = True
        return changed

    # -- recover and rollback ---------------------------------------------------------------

    def recover(self, *, force: bool = False, abandon: bool = False) -> RecoverOutcome:
        """Finish a transaction an earlier run left behind. Nothing pending is not an error."""
        with exclusive_sync_lock(self.state_dir):
            journal = Journal.load(self.journal_path)
            state = SyncState.load(self.state_path)
            tx = journal.pending()
            if tx is None:
                return RecoverOutcome(tx=None, restored=[], unchanged=[], removed=[])

            if abandon and tx.state == RECOVERY_REQUIRED:
                # The files stay as they are now; Drongo's own records go back to where
                # they were, and the next sync reconciles the files with them.
                tx.waiting_for_rollback = False
                tx.transition(ABANDONED, error="recovery abandoned: the files stay as they are now")
                self._restore_state(tx, state)
                journal.save(self.journal_path)
                self._rotate_backups(tx)
                self._emit("SYNC_ABANDONED", outcome=OUTCOME_DENIED, tx=tx.tx_id)
                return RecoverOutcome(
                    tx=tx, restored=[], unchanged=[], removed=[], abandoned=True
                )
            if tx.state == RECOVERY_REQUIRED and not force:
                raise SyncBlockedError(
                    f"Transaction {tx.tx_id} is waiting for a decision: {tx.error} "
                    f"{FORCE_OR_ABANDON_HINT}.",
                    drift=self.drift(tx),
                )

            if tx.waiting_for_rollback:
                target = journal.get(tx.rollback_of)
                if target is None:
                    raise SyncBlockedError(f"Transaction {tx.rollback_of} is missing from the journal.")
                return self._execute_rollback(tx, target, list(tx.clients), journal, state, force=True)

            report = _Report()
            self._roll_back(tx, journal, report=report, force=force, after_crash=True)
            return RecoverOutcome(
                tx=tx,
                restored=report.restored,
                unchanged=report.unchanged,
                removed=report.removed,
                left_alone=report.left_alone,
                preserved=report.preserved,
            )

    def rollback(
        self,
        *,
        tx_id: str | None = None,
        only: str | None = None,
        force: bool = False,
    ) -> RecoverOutcome:
        """Undo a committed transaction, putting its files and ownership records back.

        `only` limits it to one client of that transaction; the others stay rollback-able.
        """
        if only is not None and only not in self.config.clients:
            raise SyncValidationError(
                f"Unknown client '{only}'; defined clients: {sorted(self.config.clients)}."
            )
        with exclusive_sync_lock(self.state_dir):
            journal = Journal.load(self.journal_path)
            self._refuse_pending(journal)
            target = journal.get(tx_id) if tx_id is not None else journal.latest_committed()
            if target is None:
                raise SyncValidationError(
                    "There is no committed transaction left to roll back."
                    if tx_id is None
                    else f"Transaction '{tx_id}' does not exist."
                )
            if target.state != COMMITTED or target.kind != KIND_SYNC:
                raise SyncValidationError(
                    f"Transaction '{target.tx_id}' is not a committed sync that can be rolled back."
                )
            names = [name for name in target.unrestored_clients() if only is None or name == only]
            if not names:
                raise SyncValidationError(
                    f"Nothing left to roll back for '{only}' in transaction {target.tx_id}."
                    if only is not None
                    else f"Nothing left to roll back in transaction {target.tx_id}."
                )

            state = SyncState.load(self.state_path)
            undo = Transaction(
                new_tx_id(), KIND_ROLLBACK, PREPARING, utc_now(), utc_now(),
                rollback_of=target.tx_id,
            )
            return self._execute_rollback(undo, target, names, journal, state, force=force)

    def _execute_rollback(
        self, undo: Transaction, target: Transaction, names: Sequence[str],
        journal: Journal, state: SyncState, *, force: bool,
    ) -> RecoverOutcome:
        problems = self._plan_rollback(undo, target, names, state, force=force)
        if problems:
            undo.waiting_for_rollback = True
            undo.transition(RECOVERY_REQUIRED, error="; ".join(problems))
            journal.append(undo)
            journal.save(self.journal_path)
            raise SyncBlockedError(
                f"Transaction {undo.tx_id}: " + "; ".join(problems)
                + f". {FORCE_OR_ABANDON_HINT}.",
                drift=self.drift(target),
            )

        if undo.state == PREPARING:
            journal.append(undo)
            journal.save(self.journal_path)
        undo.waiting_for_rollback = False
        # From here on the journal's rule applies as to any transaction: if this
        # rollback is interrupted, --recover puts the files back to how the
        # committed transaction left them, which cancels the rollback.
        undo.transition(APPLYING)
        journal.save(self.journal_path)
        report = _Report()
        try:
            for name, record in undo.clients.items():
                source = target.clients[name]
                path = Path(record.path)
                self._check_digest(path, record.before_sha256)
                if not source.file_changed:
                    continue
                foreign = record.before_sha256 != source.after_sha256  # only under --force
                if record.existed_before:
                    # The rollback can itself be interrupted: keep what it replaces.
                    record.backup = str(create_backup(self.state_dir, name, path.read_bytes()))
                    if foreign:
                        report.preserved[name] = Path(record.backup)
                elif foreign and path.is_file():
                    report.preserved[name] = create_backup(
                        self.state_dir, name, path.read_bytes()
                    )
                previous = self._read_original(source) if source.existed_before else None
                record.write_started = True
                journal.save(self.journal_path)
                self._check_digest(path, record.before_sha256)
                record.applied = True
                if previous is not None:
                    atomic_write_bytes(path, previous, mode=source.mode)
                else:
                    path.unlink(missing_ok=True)
                    fsync_directory(path.parent)
                self._require_digest(path, record.after_sha256)
                journal.save(self.journal_path)
            changed = False
            for name in names:
                changed = self._put_back(state, name, target.clients[name].state_before) or changed
            if changed:
                state.save(self.state_path)
        except Exception as exc:
            self._roll_back(undo, journal, report=_Report(), cause=exc)
            raise SyncBlockedError(
                f"Rollback failed and every change it had made was undone: {exc}"
            ) from exc
        except BaseException as exc:
            self._roll_back(undo, journal, report=_Report(), cause=exc)
            raise

        for name in names:
            target.clients[name].restored_by = undo.tx_id
        undo.transition(COMMITTED)  # the rollback itself is complete
        journal.save(self.journal_path)
        self._rotate_backups(undo)
        self._emit("SYNC_ROLLED_BACK", tx=undo.tx_id, rollback_of=target.tx_id, clients=names)
        changed_files = [name for name in names if target.clients[name].file_changed]
        removed = [name for name in changed_files if not target.clients[name].existed_before]
        return RecoverOutcome(
            tx=undo,
            restored=[name for name in changed_files if name not in removed],
            unchanged=[name for name in names if name not in changed_files],
            removed=removed,
            preserved=report.preserved,
        )

    def _plan_rollback(
        self, undo: Transaction, target: Transaction, names: Sequence[str], state: SyncState, *, force: bool
    ) -> list[str]:
        """Describe what the rollback will do to each file; reports files changed since
        the commit, unless `force` already decided that the backup wins."""
        problems: list[str] = []
        for name in names:
            source = target.clients[name]
            path = Path(source.path)
            exists = path.is_file()
            current = file_sha256_hex(path) if exists else None
            if current != source.after_sha256 and not force:
                problems.append(
                    f"'{path}' was changed after transaction {target.tx_id} "
                    f"(current sha256 {current}, backup of the original: {source.backup})"
                )
            if source.file_changed and source.existed_before:
                backup = Path(source.backup) if source.backup is not None else None
                if backup is None or not backup.is_file():
                    # Nothing can replace a lost backup, so --force does not help here.
                    raise SyncBlockedError(
                        f"'{path}' cannot be put back: the backup of the content before "
                        f"transaction {target.tx_id} is missing."
                    )
            undo.clients[name] = ClientRecord(
                path=str(path),
                existed_before=exists,
                before_sha256=current,
                after_sha256=source.before_sha256 if source.file_changed else current,
                backup=None,
                mode=path.stat().st_mode & 0o777 if exists else None,
                applied=False,
                write_started=False,
                servers=list(source.servers),
                state_before=self._state_before(state, name, source.servers),
            )
        return problems

    def drift(self, tx: Transaction) -> dict[str, list[str]]:
        """For each file of `tx` that holds neither its original nor its written content:
        what differs, named by entry and key. Values are never part of it."""
        result: dict[str, list[str]] = {}
        for name, record in tx.clients.items():
            if not record.file_changed or record.backup is None:
                continue
            path = Path(record.path)
            current = file_sha256_hex(path) if path.is_file() else None
            if current in {record.before_sha256, record.after_sha256}:
                continue
            client = self.config.clients.get(name)
            if client is None or not path.is_file():
                result[name] = ["the file can no longer be compared entry by entry"]
                continue
            adapter = make_adapter(client)
            try:
                before = adapter.entries(adapter.parse(read_backup(Path(record.backup))))
                after = adapter.entries(adapter.parse(path.read_bytes()))
            except (SyncValidationError, OSError):
                result[name] = ["the file can no longer be compared entry by entry"]
                continue
            register_secrets_in(after, all_env=True)
            lines = [
                line
                for key in sorted(set(before) | set(after))
                for line in _entry_drift(key, before.get(key), after.get(key))
            ]
            result[name] = lines or ["only whitespace or comments outside the entries changed"]
        return result


def _entry_drift(key: str, before: Any, after: Any) -> list[str]:
    """How entry `key` differs between two files: which keys changed, never their values."""
    if before is None:
        return [f"entry '{key}' was added"]
    if after is None:
        return [f"entry '{key}' was removed"]
    if before == after:
        return []
    if not (isinstance(before, dict) and isinstance(after, dict)):
        return [f"entry '{key}' was replaced"]
    changed = sorted(
        sub_key for sub_key in set(before) | set(after) if before.get(sub_key) != after.get(sub_key)
    )
    return [f"entry '{key}': {', '.join(changed)} changed"]
