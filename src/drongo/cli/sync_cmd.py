"""`drongo sync`: apply the client sync plan, or recover or roll back a journaled transaction.

Exit codes: 0 success (also when there was nothing to do), 3 invalid arguments or
configuration, 5 blocked -- an ownership conflict only the user can settle, a transaction
waiting to be recovered, a file changed underneath the run, or a write that failed and
was rolled back. `--dry-run` prints the plan and writes nothing.

Sensitive values never reach the terminal: entries are shown through `redact`, and the
secrets a client file holds are registered with `storage.redact` when the engine reads it,
so they are masked in free text as well.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from drongo.config import EXIT_CONFLICT, EXIT_OK, ConfigError, DrongoConfig, load_config
from drongo.runtime.egress import mask_audit_fields
from drongo.storage import OUTCOME_INFO, AuditSink, redact, scrub_text
from drongo.sync.adapters.base import UPSTREAM_FIELDS
from drongo.sync.engine import ClientPlan, PlannedAction, SyncEngine
from drongo.sync.errors import SyncBlockedError
from drongo.sync.matrix import DETACH_FLAG, ActionKind, SyncFlags

MODE_SYNC, MODE_RECOVER, MODE_ROLLBACK = "sync", "recover", "rollback"


class SyncOptions:
    """The `drongo sync` arguments, after they have been checked against each other."""

    def __init__(
        self,
        *,
        client: str | None,
        all_clients: bool,
        dry_run: bool,
        create_missing: bool,
        adopt: bool,
        force: bool,
        detach: bool,
        recover: bool,
        abandon: bool,
        rollback: bool,
        tx_id: str | None,
        endpoint: str | None = None,
    ) -> None:
        self.client = client
        self.endpoint = endpoint
        self.force = force
        self.abandon = abandon
        self.tx_id = tx_id
        self.dry_run = False
        self.flags = SyncFlags()

        if abandon and not recover:
            raise ConfigError(
                "--abandon settles a recovery that is waiting for a decision; pass it with --recover."
            )
        if tx_id is not None and not rollback:
            raise ConfigError("--tx names the transaction to roll back; pass it with --rollback.")
        if recover and rollback:
            raise ConfigError("--recover and --rollback undo different things; pass only one of them.")

        if recover or rollback:
            sync_only = {
                "--dry-run": dry_run,
                "--create-missing": create_missing,
                "--adopt": adopt,
                "--detach": detach,
                "--endpoint": endpoint is not None,
            }
            wrong = [flag for flag, given in sync_only.items() if given]
            if wrong:
                raise ConfigError(
                    f"{', '.join(wrong)} only apply to a sync, not to --recover or --rollback."
                )
            if all_clients:
                scope = (
                    "--recover finishes the whole pending transaction"
                    if recover
                    else "--rollback covers every client of its transaction unless --client limits it"
                )
                raise ConfigError(f"{scope}; do not pass --all.")
            if recover and client is not None:
                raise ConfigError("--recover finishes the whole pending transaction; --client does not apply.")
            if abandon and force:
                raise ConfigError(
                    "--force restores the backup and --abandon keeps the file; pass only one of them."
                )
            self.mode = MODE_RECOVER if recover else MODE_ROLLBACK
            return

        if client is not None and all_clients:
            raise ConfigError("Pass only one of --client <name> or --all.")
        self.mode = MODE_SYNC
        self.dry_run = dry_run
        self.flags = SyncFlags(create_missing=create_missing, adopt=adopt, force=force, detach=detach)


# -- printing the plan ------------------------------------------------------------------------


def format_action(action: PlannedAction, *, verbose: bool = False) -> list[str]:
    """The lines for one planned action; with `verbose`, the entries too (values masked)."""
    line = f"{action.kind.value:<15}{action.server:<20}{action.reason}"
    if action.settles_with:
        line += "  -> settle with " + " or ".join(action.settles_with)
    lines = [line]
    if verbose and action.kind is not ActionKind.NOOP:
        pad = " " * 35
        if action.entry is not None:
            lines.append(f"{pad}current:  {json.dumps(redact(action.entry), sort_keys=True)}")
        if action.declared is not None:
            lines.append(f"{pad}declared: {json.dumps(redact(action.declared), sort_keys=True)}")
    return lines


def format_client(client: ClientPlan, *, verbose: bool, show_noop: bool = False) -> list[str]:
    """The lines for one client file: its path, then every action that changes something."""
    lines = [f"  {client.client}  {client.path}" + ("" if client.existed else "  (missing)")]
    shown = [
        action
        for action in client.actions
        if show_noop or verbose or action.kind is not ActionKind.NOOP
    ]
    if not shown:
        lines.append("      up to date")
    for action in shown:
        lines.extend("    " + line for line in format_action(action, verbose=verbose))
    return lines


def print_sync_plan(
    clients: Sequence[ClientPlan], *, header: str, verbose: bool, show_noop: bool = False
) -> None:
    print(header)
    for client in clients:
        print("\n".join(format_client(client, verbose=verbose, show_noop=show_noop)))


def conflict_hint(clients: Sequence[ClientPlan]) -> str:
    """Which flags would settle the conflicts in these client plans."""
    meanings = {
        "--adopt": "take over the entries that exist but were not written by Drongo "
        "(or import them first: drongo import --client <name>)",
        "--force": "overwrite the entries that were changed outside Drongo",
        DETACH_FLAG: "stop managing the entries that were changed outside Drongo, leaving them in the file",
    }
    needed = sorted({flag for client in clients for action in client.actions for flag in action.settles_with})
    return "; ".join(f"{flag} {meanings[flag]}" for flag in needed)


# -- running ------------------------------------------------------------------------------------


class _LazyAudit:
    """The audit log, opened on its first event: a sync with nothing to do leaves no empty file."""

    def __init__(self, config: DrongoConfig) -> None:
        self._config = config
        self._sink: AuditSink | None = None

    def record(self, event: str, *, outcome: str = OUTCOME_INFO, **fields: Any) -> dict[str, Any]:
        if self._sink is None:
            self._sink = AuditSink(
                self._config.defaults.audit_log,
                mask_fields=lambda fields: mask_audit_fields(fields, self._config.redaction),
            )
        return self._sink.record(event, outcome=outcome, **fields)

    def close(self) -> None:
        if self._sink is not None:
            self._sink.close()


def _print_recovered(result: Any, verb: str) -> None:
    tx = result.tx
    if tx is None:
        print(f"sync: nothing to {verb}")
        return
    print(f"sync: {verb} transaction {tx.tx_id} (a {tx.kind}, now {tx.state})")
    for label, names in (
        ("restored", result.restored),
        ("removed again", result.removed),
        ("left as they were found", result.left_alone),
    ):
        if names:
            print(f"  {label}: {', '.join(names)}")
    if result.unchanged:
        print(f"  never replaced: {', '.join(result.unchanged)}")
    for name, kept in sorted(result.preserved.items()):
        print(f"  {name}: what was there before --force replaced it is kept at {kept}")
    if result.abandoned:
        print("  the files stay as they are now; the next 'drongo sync' reconciles them")


def _run_sync(engine: SyncEngine, options: SyncOptions) -> int:
    plan, outcome = engine.sync(only=options.client, flags=options.flags, dry_run=options.dry_run)
    print_sync_plan(
        plan.clients,
        header="Client sync plan (dry run):" if options.dry_run else "Client sync plan:",
        verbose=False,
        show_noop=options.dry_run,
    )
    if plan.conflicts:
        print(
            f"sync: BLOCKED - {len(plan.conflicts)} conflict(s); nothing was written. "
            f"To settle them: {conflict_hint(plan.clients)}",
            file=sys.stderr,
        )
        return EXIT_CONFLICT
    if outcome is None:
        print("sync: dry run - nothing was written" if options.dry_run else "sync: nothing to do")
        return EXIT_OK

    if options.flags.adopt:
        for client in plan.clients:
            for action in client.actions:
                if action.kind is not ActionKind.ADOPT_UPDATE or not isinstance(action.entry, Mapping):
                    continue
                removed = sorted(UPSTREAM_FIELDS.intersection(action.entry))
                if removed:
                    print(
                        scrub_text(
                            f"sync: warning: --adopt removed old launch and connection fields "
                            f"from {client.client}/{action.server}: {', '.join(removed)}. "
                            "Configure upstream settings in drongo.yaml."
                        ),
                        file=sys.stderr,
                    )

    for name, backup in sorted(outcome.backups.items()):
        print(f"  backup of {name}: {backup}")
    done = [f"{len(outcome.written)} client file(s) written"]
    if outcome.created:
        done.append(f"{len(outcome.created)} created ({', '.join(outcome.created)})")
    if outcome.state_updates:
        done.append(f"{outcome.state_updates} ownership record(s) updated")
    print(f"sync: {', '.join(done)} (tx {outcome.tx.tx_id})")
    return EXIT_OK


def run_sync(
    *,
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    options: SyncOptions,
) -> int:
    """Run a sync, a recovery or a rollback; errors keep their exit code (`SyncError.exit_code`)."""
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    # Only a dry run leaves no audit trace; a recovery and a rollback are audited like a sync.
    audit = _LazyAudit(config) if not options.dry_run else None
    engine = SyncEngine(config=config, state_dir=state_dir, env=env, cwd=cwd, audit=audit, endpoint=options.endpoint)
    try:
        if options.mode == MODE_RECOVER:
            _print_recovered(engine.recover(force=options.force, abandon=options.abandon), "recover")
        elif options.mode == MODE_ROLLBACK:
            _print_recovered(
                engine.rollback(tx_id=options.tx_id, only=options.client, force=options.force),
                "roll back",
            )
        else:
            return _run_sync(engine, options)
        return EXIT_OK
    except OSError as exc:
        raise SyncBlockedError(f"Sync could not finish: {exc}. Check the journal before retrying.") from exc
    finally:
        if audit is not None:
            audit.close()
