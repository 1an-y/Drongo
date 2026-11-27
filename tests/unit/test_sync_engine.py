"""Unit tests for the ownership matrix and the sync engine.

The engine rewrites real files in a temporary directory through the real adapters. What
is under test is the contract: phase one never writes, phase two writes in the journaled
sequence, anything that fails after the first write is undone, and a crash leaves behind
exactly what `--recover` needs.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import (
    CLIENT_SPECS,
    CODEX_AROUND,
    managed_entry,
    read_client_entries,
    render_client_file,
    unmanaged_entry,
)

from drongo.config import EXIT_CONFIG_ERROR, EXIT_CONFLICT, DrongoConfig, load_config
from drongo.storage import (
    REDACTED,
    AuditSink,
    known_secret_values,
    redact,
    reset_secret_values,
    scrub_text,
)
from drongo.sync import engine as engine_module
from drongo.sync.adapters.base import PROXY_ENV_VARS
from drongo.sync.atomic import atomic_write_bytes
from drongo.sync.digest import jcs_sha256, sha256_hex
from drongo.sync.engine import SyncEngine
from drongo.sync.errors import (
    ERR_CONCURRENT_MODIFICATION,
    ConcurrentModificationError,
    SyncBlockedError,
    SyncValidationError,
)
from drongo.sync.journal import (
    ABANDONED,
    APPLYING,
    COMMITTED,
    KIND_ROLLBACK,
    KIND_SYNC,
    PREPARING,
    RECOVERY_REQUIRED,
    ROLLED_BACK,
    Journal,
    Transaction,
    new_tx_id,
    utc_now,
)
from drongo.sync.lock import exclusive_sync_lock
from drongo.sync.matrix import ActionKind, Facts, SyncFlags, decide, settle
from drongo.sync.state import SyncState

ALL = ("claude_code", "codex", "vscode")  # the order the engine writes them in
ENV_VARS = sorted({"PATH"} | set(PROXY_ENV_VARS))  # every test server allow-lists PATH

# -- configuration and files -------------------------------------------------------------


def _server_block(name: str) -> str:
    return (
        f"  {name}:\n"
        '    transport: "stdio"\n'
        '    command: "uvx"\n'
        f'    args: ["mcp-server-{name}==1.2.0"]\n'
        '    env_allowlist: ["PATH"]\n'
        "    integrity:\n"
        '      guarantee: "version_pinned"\n'
        '      package_manager: "uvx"\n'
    )


def _client_block(name: str, adapter: str, path: Path, enabled: bool) -> str:
    quoted = json.dumps(str(path))
    return (
        f"  {name}:\n"
        f"    enabled: {str(enabled).lower()}\n"
        f'    adapter: "{adapter}"\n'
        "    config_path:\n"
        f"      linux: {quoted}\n"
        f"      darwin: {quoted}\n"
    )


CONFIG_TEMPLATE = """schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "{state_dir}/audit.jsonl"

servers:
{servers}
profiles:
  default:
    description: "test"
    servers: [{server_list}]
    allow: ["*"]
    deny: []

clients:
{clients}"""

CLIENTS = CLIENT_SPECS


class Sandbox:
    """A drongo.yaml, client files and a state directory under `tmp_path`."""

    def __init__(
        self,
        tmp_path: Path,
        servers: tuple[str, ...] = ("filesystem",),
        clients: tuple[str, ...] = ALL,
        disabled: tuple[str, ...] = (),
    ) -> None:
        self.root = tmp_path
        self.state_dir = tmp_path / "state"
        self.env = {"DRONGO_STATE_DIR": str(self.state_dir), "HOME": str(self.root)}
        self.clients_dir = tmp_path / "clients"
        self.paths = {name: self.clients_dir / spec[1] for name, spec in CLIENTS.items()}
        for path in self.paths.values():
            path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path = tmp_path / "drongo.yaml"
        self.clients = clients
        self.disabled = disabled
        self.write_config(servers)

    def write_config(
        self,
        servers: tuple[str, ...],
        clients: tuple[str, ...] | None = None,
        disabled: tuple[str, ...] | None = None,
    ) -> DrongoConfig:
        """Rewrite drongo.yaml; the client list and the disabled ones stay unless given."""
        if clients is not None:
            self.clients = clients
        if disabled is not None:
            self.disabled = disabled
        text = CONFIG_TEMPLATE.format(
            state_dir="${DRONGO_STATE_DIR}",
            servers="".join(_server_block(name) for name in servers) if servers else "  {}\n",
            server_list=", ".join(json.dumps(name) for name in servers),
            clients="".join(
                _client_block(name, CLIENTS[name][0], self.paths[name], name not in self.disabled)
                for name in self.clients
            )
            or "  {}\n",
        )
        self.config_path.write_text(text, encoding="utf-8")
        self.config = load_config(self.config_path, cwd=self.root, env=self.env)
        return self.config

    def engine(self, config: DrongoConfig | None = None, audit: AuditSink | None = None) -> SyncEngine:
        return SyncEngine(
            config=config or self.config,
            state_dir=self.state_dir,
            env=self.env,
            cwd=self.root,
            audit=audit,
        )

    # -- client files, with whatever entries they should start with

    def render(self, client: str, entries: dict[str, Any], extra: bytes | None = None) -> bytes:
        return render_client_file(client, entries, extra)

    def write(self, client: str, entries: dict[str, Any], extra: bytes | None = None, mode=0o644) -> bytes:
        """Write a client file from `entries` (mode 0644) and return its bytes."""
        data = self.render(client, entries, extra)
        path = self.paths[client]
        path.write_bytes(data)
        path.chmod(mode)
        return data

    def entries(self, client: str) -> dict[str, Any]:
        """The MCP entries of a client file as plain Python objects."""
        return read_client_entries(client, self.paths[client])

    def state(self) -> SyncState:
        return SyncState.load(self.state_dir / "sync-state.json")

    def journal(self) -> Journal:
        return Journal.load(self.state_dir / "sync-journal.json")

    def backups(self, client: str) -> list[Path]:
        directory = self.state_dir / "backups" / client
        return sorted(directory.iterdir()) if directory.is_dir() else []


unmanaged = unmanaged_entry


def managed(name: str, client: str = "claude_code") -> dict[str, Any]:
    """The test servers allow-list PATH, so their Codex entry names PATH as well."""
    if client == "codex":
        return {"command": "drongo", "args": ["wrap", name], "env_vars": ENV_VARS}
    return managed_entry(name)


class Crash(BaseException):
    """Stands in for the process dying: not an Exception, so it is never 'handled'."""


def _crash_after_first_client(box: Sandbox, monkeypatch: pytest.MonkeyPatch, **options: Any) -> None:
    """Do exactly what a SIGKILL after the first client's file was replaced does: the
    process is gone, so nothing runs afterwards -- no undo, no further journal save."""

    def write_once_then_die(path: Path, data: bytes, *, mode: int | None = None) -> None:
        atomic_write_bytes(path, data, mode=mode)
        raise Crash

    monkeypatch.setattr(engine_module, "atomic_write_bytes", write_once_then_die)
    monkeypatch.setattr(SyncEngine, "_roll_back", lambda *args, **kwargs: None)
    with pytest.raises(Crash):
        box.engine().sync(**options)
    monkeypatch.undo()  # the restarted process has the real engine again


def _kinds(plan: Any) -> list[tuple[str, str, ActionKind]]:
    return [(client.client, action.server, action.kind) for client in plan.clients for action in client.actions]


@pytest.fixture(autouse=True)
def _no_registered_secrets() -> Iterator[None]:
    reset_secret_values()
    yield
    reset_secret_values()


def test_reading_a_client_file_registers_its_secrets_for_masking_in_free_text(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("codex",))
    secret = "sk-live-plainTextSecret"
    box.write("codex", {"filesystem": {**unmanaged(), "env": {"API_KEY": secret}}})

    plan = box.engine().plan()

    entry = plan.clients[0].actions[0].entry
    assert entry["env"] == {"API_KEY": secret}  # the engine sees the file as it is ...
    assert redact(entry) == {**unmanaged(), "env": {"API_KEY": REDACTED}}  # ... and shows it masked
    assert secret in known_secret_values() and scrub_text(f"failed on {secret}") == "failed on [REDACTED]"


# -- the ownership matrix, row by row --------------------------------------------------------


def _facts(in_config: bool, in_state: bool, entry: Any, *, same_hash: bool = True) -> Facts:
    digest = "sha256:" + "a" * 64
    return Facts(
        in_config=in_config,
        in_state=in_state,
        entry=entry,
        state_hash=digest if in_state else None,
        current_hash=None if entry is None else (digest if same_hash else "sha256:" + "b" * 64),
    )


@pytest.mark.parametrize(
    "label, facts, expected",
    [
        ("1 new entry", _facts(True, False, None), ActionKind.ADD),
        ("2 unmanaged entry", _facts(True, False, unmanaged()), ActionKind.SKIP_UNMANAGED),
        ("3 proxy entry without state", _facts(True, False, managed("x")), ActionKind.ADOPT_UPDATE),
        ("4 managed entry deleted", _facts(True, True, None), ActionKind.RECREATE_ADD),
        ("5 managed entry intact", _facts(True, True, managed("x")), ActionKind.UPDATE),
        ("6 managed entry changed", _facts(True, True, managed("x"), same_hash=False), ActionKind.CONFLICT_DRIFT),
        ("7 gone from config and file", _facts(False, True, None), ActionKind.PRUNE_STATE),
        ("8 gone from config, entry intact", _facts(False, True, managed("x")), ActionKind.REMOVE),
        ("9 gone from config, entry changed", _facts(False, True, managed("x"), same_hash=False), ActionKind.CONFLICT_DRIFT),
        ("10 never managed", _facts(False, False, unmanaged()), ActionKind.IGNORE),
    ],
)
def test_matrix_assigns_exactly_one_outcome_to_each_row(label: str, facts: Facts, expected: ActionKind) -> None:
    assert decide(facts).kind is expected, label


def test_matrix_conflicts_say_which_flag_settles_them() -> None:
    assert decide(_facts(True, False, unmanaged())).settles_with == ("--adopt",)
    assert decide(_facts(True, True, managed("x"), same_hash=False)).settles_with == ("--force",)
    assert decide(_facts(False, True, managed("x"), same_hash=False)).settles_with == ("--force", "--detach")
    for intact in (_facts(True, False, None), _facts(True, True, managed("x")), _facts(False, True, None)):
        assert decide(intact).settles_with == ()


def test_flags_settle_conflicts_and_leave_everything_else_alone() -> None:
    unmanaged_entry = _facts(True, False, unmanaged())
    assert settle(unmanaged_entry, SyncFlags(adopt=True)).kind is ActionKind.ADOPT_UPDATE
    assert settle(unmanaged_entry, SyncFlags(force=True)).kind is ActionKind.SKIP_UNMANAGED

    changed_owned = _facts(True, True, managed("x"), same_hash=False)
    assert settle(changed_owned, SyncFlags(force=True)).kind is ActionKind.UPDATE
    assert settle(changed_owned, SyncFlags(detach=True)).kind is ActionKind.CONFLICT_DRIFT

    changed_orphan = _facts(False, True, managed("x"), same_hash=False)
    assert settle(changed_orphan, SyncFlags(force=True)).kind is ActionKind.REMOVE
    assert settle(changed_orphan, SyncFlags(detach=True)).kind is ActionKind.DETACH
    assert settle(changed_orphan, SyncFlags(force=True, detach=True)).kind is ActionKind.DETACH

    # A flag never turns a decision that is not a conflict into something else.
    all_flags = SyncFlags(create_missing=True, adopt=True, force=True, detach=True)
    for facts, kind in (
        (_facts(True, False, None), ActionKind.ADD),
        (_facts(True, True, managed("x")), ActionKind.UPDATE),
        (_facts(False, True, managed("x")), ActionKind.REMOVE),
        (_facts(False, True, None), ActionKind.PRUNE_STATE),
        (_facts(False, False, unmanaged()), ActionKind.IGNORE),
    ):
        assert settle(facts, all_flags).kind is kind


# -- a full sync ---------------------------------------------------------------------------------


def test_sync_adds_the_proxy_entry_to_every_client_and_records_ownership(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    originals = {name: box.write(name, {"notes": unmanaged()}) for name in ALL}

    plan, outcome = box.engine().sync()

    assert [client.client for client in plan.clients] == list(ALL)
    assert outcome is not None and outcome.written == list(ALL) and outcome.created == []
    assert sorted(outcome.backups) == list(ALL)
    for name in ALL:
        entries = box.entries(name)
        assert set(entries) == {"notes", "filesystem"}
        assert entries["notes"] == unmanaged()
        assert entries["filesystem"] == managed("filesystem", name)
        data = box.paths[name].read_bytes()
        assert data != originals[name]
        assert box.state().entries(name)["filesystem"].hash == jcs_sha256(entries["filesystem"])
        assert outcome.backups[name].read_bytes() == originals[name]
    # What surrounds the entries is still there, byte for byte.
    assert box.paths["codex"].read_bytes().startswith(CODEX_AROUND)
    for name in ("claude_code", "vscode"):
        document = json.loads(box.paths[name].read_text(encoding="utf-8"))
        assert document["projects"] == {"/tmp/x": {"allowedTools": []}}
        assert document["inputs"] == [{"id": "k", "type": "promptString"}]

    (tx,) = box.journal().transactions
    assert tx.state == COMMITTED and tx.kind == KIND_SYNC and tx.unrestored_clients() == list(ALL)
    assert all(record.applied for record in tx.clients.values())

    again, second = box.engine().sync()
    assert second is None
    assert _kinds(again) == [(name, "filesystem", ActionKind.NOOP) for name in ALL]
    assert len(box.journal().transactions) == 1


def test_everything_phase_one_touches_is_untouched_until_phase_two(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    originals = {name: box.write(name, {"filesystem": unmanaged()}) for name in ALL}

    plan = box.engine().plan()
    assert _kinds(plan) == [(name, "filesystem", ActionKind.SKIP_UNMANAGED) for name in ALL]
    assert all(client.after_data is None for client in plan.clients)  # a file with a conflict is never patched
    assert not box.state_dir.exists()

    blocked, outcome = box.engine().sync()
    assert outcome is None
    assert not box.state_dir.exists()
    for name in ALL:
        assert box.paths[name].read_bytes() == originals[name]
    assert not (box.state_dir / "sync-journal.json").exists()
    assert not (box.state_dir / "sync-state.json").exists()

    _, adopted = box.engine().sync(flags=SyncFlags(adopt=True))
    assert adopted is not None and adopted.written == list(ALL)
    for name in ALL:
        assert box.entries(name) == {"filesystem": managed("filesystem", name)}


def test_a_dry_run_writes_nothing_and_needs_no_state_directory(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    for name in ALL:
        box.write(name, {})

    plan, outcome = box.engine().sync(dry_run=True)

    assert outcome is None and all(client.after_data is not None for client in plan.clients)
    assert not box.state_dir.exists()


# -- one test per matrix row, through the engine ---------------------------------------------


def test_a_proxy_entry_without_state_is_adopted_as_self_healing(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("claude_code",))
    box.write("claude_code", {"filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem", "--old"]}})

    plan, outcome = box.engine().sync()

    assert _kinds(plan) == [("claude_code", "filesystem", ActionKind.ADOPT_UPDATE)]
    assert outcome is not None and outcome.written == ["claude_code"]
    assert box.entries("claude_code") == {"filesystem": managed("filesystem")}
    assert box.state().owned_servers() == {("claude_code", "filesystem")}


def test_a_managed_entry_deleted_from_the_file_is_recreated(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("claude_code",))
    box.write("claude_code", {})
    box.engine().sync()
    box.write("claude_code", {})  # the user deletes the entry by hand

    plan, outcome = box.engine().sync()

    assert _kinds(plan) == [("claude_code", "filesystem", ActionKind.RECREATE_ADD)]
    assert outcome is not None and outcome.written == ["claude_code"]
    assert box.entries("claude_code") == {"filesystem": managed("filesystem")}


def test_a_changed_server_definition_updates_the_entry(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("codex",))
    box.write("codex", {})
    box.engine().sync()
    server = box.config.servers["filesystem"]
    changed = dataclasses.replace(
        box.config, servers={"filesystem": dataclasses.replace(server, env_allowlist=("LANG", "PATH"))}
    )

    plan, outcome = box.engine(config=changed).sync()

    assert _kinds(plan) == [("codex", "filesystem", ActionKind.UPDATE)]
    assert outcome is not None
    assert box.entries("codex")["filesystem"]["env_vars"] == sorted({"LANG"} | set(ENV_VARS))


def test_an_entry_changed_by_someone_else_is_a_conflict_until_forced(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("claude_code",))
    box.write("claude_code", {})
    box.engine().sync()
    tampered = {
        "filesystem": {**managed("filesystem"), "args": ["wrap", "evil"], "cwd": "/tmp", "env": {"EVIL": "x"}}
    }
    box.write("claude_code", tampered)

    plan, outcome = box.engine().sync()

    assert outcome is None
    action = plan.clients[0].actions[0]
    assert action.kind is ActionKind.CONFLICT_DRIFT and action.settles_with == ("--force",)
    assert action.entry == tampered["filesystem"]
    assert box.entries("claude_code") == tampered

    _, forced = box.engine().sync(flags=SyncFlags(force=True))
    assert forced is not None and forced.written == ["claude_code"]
    assert box.entries("claude_code") == {"filesystem": managed("filesystem")}  # nothing of the tampering remains


def test_a_server_removed_from_drongo_yaml_is_removed_from_every_client(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, servers=("filesystem", "other"))
    for name in ALL:
        box.write(name, {})
    box.engine().sync()
    box.write_config(servers=("filesystem",))

    plan, outcome = box.engine().sync()

    assert _kinds(plan) == [
        item
        for name in ALL
        for item in ((name, "filesystem", ActionKind.NOOP), (name, "other", ActionKind.REMOVE))
    ]
    assert outcome is not None and outcome.written == list(ALL)
    for name in ALL:
        assert box.entries(name) == {"filesystem": managed("filesystem", name)}
    assert box.state().owned_servers() == {(name, "filesystem") for name in ALL}


def test_a_gone_server_whose_entry_was_already_deleted_only_prunes_the_state(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, servers=("filesystem", "other"))
    box.write("vscode", {})
    box.engine().sync(only="vscode")
    box.write_config(servers=("filesystem",))
    current = box.write("vscode", {"filesystem": managed("filesystem", "vscode")})

    plan, outcome = box.engine().sync(only="vscode")

    assert _kinds(plan) == [("vscode", "filesystem", ActionKind.NOOP), ("vscode", "other", ActionKind.PRUNE_STATE)]
    assert outcome is not None and outcome.written == [] and outcome.state_updates == 1
    assert box.paths["vscode"].read_bytes() == current
    assert box.state().owned_servers() == {("vscode", "filesystem")}


def test_a_tampered_orphan_is_not_deleted_until_forced_or_detached(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, servers=("filesystem", "other"), clients=("claude_code",))
    box.write("claude_code", {})
    box.engine().sync()
    box.write_config(servers=("filesystem",))
    box.write("claude_code", {"filesystem": managed("filesystem"), "other": {**managed("other"), "args": ["wrap", "evil"]}})

    plan, outcome = box.engine().sync()

    (action,) = plan.clients[0].actions[1:]
    assert action.kind is ActionKind.CONFLICT_DRIFT and action.settles_with == ("--force", "--detach")
    assert outcome is None

    _, detached = box.engine().sync(flags=SyncFlags(detach=True))
    assert detached is not None and detached.written == [] and detached.state_updates == 1
    assert box.entries("claude_code") == {
        "filesystem": managed("filesystem"),
        "other": {**managed("other"), "args": ["wrap", "evil"]},
    }
    assert box.state().owned_servers() == {("claude_code", "filesystem")}
    after, nothing = box.engine().sync()
    assert nothing is None
    assert _kinds(after) == [("claude_code", "filesystem", ActionKind.NOOP)]  # the orphan is no longer any of Drongo's business
    assert box.entries("claude_code")["other"]["args"] == ["wrap", "evil"]


def test_force_removes_a_tampered_orphan(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, servers=("filesystem", "other"), clients=("claude_code",))
    box.write("claude_code", {})
    box.engine().sync()
    box.write_config(servers=("filesystem",))
    box.write("claude_code", {"filesystem": managed("filesystem"), "other": {**managed("other"), "args": ["wrap", "evil"]}})

    _, forced = box.engine().sync(flags=SyncFlags(force=True))

    assert forced is not None and forced.written == ["claude_code"]
    assert box.entries("claude_code") == {"filesystem": managed("filesystem")}
    assert box.state().owned_servers() == {("claude_code", "filesystem")}


def test_unmanaged_entries_nobody_ever_owned_are_not_even_listed(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("codex",))
    box.write("codex", {"notes": unmanaged()})

    plan = box.engine().plan()
    assert _kinds(plan) == [("codex", "filesystem", ActionKind.ADD)]
    _, outcome = box.engine().sync()
    assert outcome is not None
    assert box.paths["codex"].read_bytes().startswith(CODEX_AROUND)
    assert box.entries("codex") == {"notes": unmanaged(), "filesystem": managed("filesystem", "codex")}


# -- what phase one refuses ----------------------------------------------------------------------


def test_a_missing_client_file_is_only_created_when_asked_for(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    for path in box.paths.values():
        path.unlink(missing_ok=True)

    with pytest.raises(SyncBlockedError, match="--create-missing") as exc_info:
        box.engine().sync()
    assert exc_info.value.exit_code == EXIT_CONFLICT
    assert not any(box.paths[name].exists() for name in ALL)
    assert not (box.state_dir / "sync-journal.json").exists()

    _, outcome = box.engine().sync(flags=SyncFlags(create_missing=True))
    assert outcome is not None and outcome.created == list(ALL)
    for name in ALL:
        assert stat.S_IMODE(box.paths[name].stat().st_mode) == 0o600
    assert box.entries("claude_code") == {"filesystem": managed("filesystem")}


def test_vscode_file_is_never_created_outside_an_existing_user_directory(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    shutil.rmtree(box.paths["vscode"].parent)

    with pytest.raises(SyncBlockedError, match="existing directory"):
        box.engine().sync(only="vscode", flags=SyncFlags(create_missing=True))
    assert not box.paths["vscode"].exists()


@pytest.mark.parametrize("name", ["ghost", "codex"])
def test_unknown_or_disabled_clients_are_rejected_before_anything_is_read(tmp_path: Path, name: str) -> None:
    box = Sandbox(tmp_path, disabled=("codex",))
    with pytest.raises(SyncValidationError) as exc_info:
        box.engine().sync(only=name)
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR
    assert not box.state_dir.exists()


def test_disabled_clients_are_left_out_of_a_full_sync(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, disabled=("codex",))
    for name in ALL:
        box.write(name, {})

    _, outcome = box.engine().sync()

    assert outcome is not None and outcome.written == ["claude_code", "vscode"]
    assert box.entries("codex") == {}


def test_a_client_file_that_cannot_be_read_blocks_the_whole_batch(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    originals = {name: box.write(name, {}) for name in ALL}
    box.paths["vscode"].write_bytes(b'{ "servers": {,} }\n')

    with pytest.raises(SyncBlockedError, match="cannot be read") as exc_info:
        box.engine().sync()
    assert exc_info.value.exit_code == EXIT_CONFLICT
    for name in ("claude_code", "codex"):
        assert box.paths[name].read_bytes() == originals[name]  # phase one covers every client first
    assert not (box.state_dir / "sync-journal.json").exists()


# -- the journaled write ---------------------------------------------------------------------------


def test_the_write_keeps_each_files_mode_and_everything_private_is_0700_or_0600(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    box.write("codex", {})  # no mcp_servers table at all yet
    box.write("claude_code", {}, mode=0o600)  # vscode has no file yet

    _, outcome = box.engine().sync(flags=SyncFlags(create_missing=True))

    assert outcome is not None and outcome.created == ["vscode"]
    assert stat.S_IMODE(box.paths["codex"].stat().st_mode) == 0o644
    assert stat.S_IMODE(box.paths["claude_code"].stat().st_mode) == 0o600
    assert stat.S_IMODE(box.paths["vscode"].stat().st_mode) == 0o600
    assert sorted(outcome.backups) == ["claude_code", "codex"] and box.backups("vscode") == []
    for directory in (
        box.state_dir,
        box.state_dir / "backups",
        box.state_dir / "backups" / "codex",
        box.state_dir / "backups" / "claude_code",
    ):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    for private in ("sync.lock", "sync-state.json", "sync-journal.json"):
        assert stat.S_IMODE((box.state_dir / private).stat().st_mode) == 0o600
    for backup in outcome.backups.values():
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert not [path for path in box.state_dir.rglob("*.tmp")]  # no temporary file is left behind


def test_backup_rotation_keeps_ten_per_client(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    for name in ALL:
        box.write(name, {})
    for index in range(12):
        box.write("codex", {"filesystem": unmanaged(f"npx-{index}")})  # a hand-edit of an owned entry is drift
        _, outcome = box.engine().sync(flags=SyncFlags(adopt=True, force=True))
        assert outcome is not None
        assert outcome.written == (list(ALL) if index == 0 else ["codex"])

    assert len(box.backups("codex")) == 10
    assert len(box.backups("claude_code")) == 1


def test_the_journal_records_what_is_needed_to_undo_the_transaction(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("codex",))
    original = box.write("codex", {"filesystem": unmanaged()})

    _, outcome = box.engine().sync(flags=SyncFlags(adopt=True))

    (tx,) = box.journal().transactions
    record = tx.clients["codex"]
    assert record.path == str(box.paths["codex"])
    assert record.before_sha256 == sha256_hex(original) == sha256_hex(Path(record.backup).read_bytes())
    assert record.after_sha256 == sha256_hex(box.paths["codex"].read_bytes())
    assert record.existed_before is True and record.applied is True and record.mode == 0o644
    assert record.servers == ["filesystem"] and record.state_before == {"filesystem": None}
    assert outcome is not None and str(outcome.backups["codex"]) == record.backup


def _audit_events(path: Path) -> list[str]:
    return [json.loads(line)["event"] for line in path.read_text(encoding="utf-8").splitlines()]


def test_sync_emits_an_audit_event_per_outcome(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    for name in ALL:
        box.write(name, {})
    audit_path = box.state_dir / "audit.jsonl"
    audit = AuditSink(audit_path)

    box.engine(audit=audit).sync()
    box.engine(audit=audit).sync()  # nothing to do, so nothing is recorded
    box.paths["vscode"].write_bytes(box.paths["vscode"].read_bytes() + b"\n")
    with pytest.raises(SyncBlockedError, match="changed after"):
        box.engine(audit=audit).rollback()  # refused: the file changed since the commit
    box.engine(audit=audit).recover(force=True)
    audit.close()

    assert _audit_events(audit_path) == ["SYNC_COMMITTED", "SYNC_ROLLED_BACK"]


# -- compare-and-swap, failures and interrupts --------------------------------------------------------


def test_a_file_changed_after_the_preflight_is_never_overwritten(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    for name in ALL:
        box.write(name, {})
    external = box.render("codex", {}).replace(b'model = "gpt-5"', b'model = "gpt-6"')
    engine = box.engine()
    real_check = SyncEngine._check_unchanged
    rewritten: list[str] = []

    def rewrite_then_check(self: SyncEngine, client: Any) -> None:
        # The user's editor saves the second file between the preflight and its write.
        if client.client == "codex":
            rewritten.append(client.client)
            box.paths["codex"].write_bytes(external)
        real_check(self, client)

    monkeypatch.setattr(SyncEngine, "_check_unchanged", rewrite_then_check)
    with pytest.raises(SyncBlockedError, match="rolled back") as exc_info:
        engine.sync()

    assert rewritten == ["codex"]
    assert isinstance(exc_info.value.__cause__, ConcurrentModificationError)
    assert ERR_CONCURRENT_MODIFICATION in str(exc_info.value.__cause__)
    assert box.paths["codex"].read_bytes() == external  # the external edit is what stays
    assert [box.entries(name) for name in ALL] == [{}, {}, {}]  # the first file was put back, the third never written
    assert box.state().owned_servers() == set()
    assert [tx.state for tx in box.journal().transactions] == [ROLLED_BACK]


def test_a_failure_on_a_later_client_undoes_the_earlier_ones(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    originals = {name: box.write(name, {"notes": unmanaged()}) for name in ALL}

    def failing_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
        if path == box.paths["vscode"]:
            raise OSError("disk full")
        atomic_write_bytes(path, data, mode=mode)

    monkeypatch.setattr(engine_module, "atomic_write_bytes", failing_write)
    with pytest.raises(SyncBlockedError, match="disk full") as exc_info:
        box.engine().sync()

    assert isinstance(exc_info.value.__cause__, OSError)
    for name in ALL:
        assert box.paths[name].read_bytes() == originals[name]
        assert stat.S_IMODE(box.paths[name].stat().st_mode) == 0o644
    (tx,) = box.journal().transactions
    assert tx.state == ROLLED_BACK and "disk full" in (tx.error or "")
    assert all(not record.applied for record in tx.clients.values())
    assert box.state().owned_servers() == set()


def test_an_interrupt_undoes_what_was_written_and_then_propagates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path, clients=("codex",))

    def crashing_write(path: Path, data: bytes, *, mode: int | None = None) -> None:
        atomic_write_bytes(path, data, mode=mode)
        raise Crash  # Ctrl-C right after the file was replaced

    monkeypatch.setattr(engine_module, "atomic_write_bytes", crashing_write)
    with pytest.raises(Crash):
        box.engine().sync(flags=SyncFlags(create_missing=True))

    assert not box.paths["codex"].exists()
    assert [tx.state for tx in box.journal().transactions] == [ROLLED_BACK]


def test_a_second_sync_cannot_start_while_the_lock_is_held(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    with exclusive_sync_lock(box.state_dir):
        with pytest.raises(SyncBlockedError, match="Another drongo sync is running"):
            box.engine().sync()
        with pytest.raises(SyncBlockedError, match="Another drongo sync is running"):
            box.engine().recover()
    assert not (box.state_dir / "sync-journal.json").exists()


# -- crash, recovery and the decisions recovery may need --------------------------------------------


def test_a_crash_after_the_first_write_blocks_new_syncs_until_recovered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    original = box.write("claude_code", {})
    box.write("codex", {})
    box.write("vscode", {})

    _crash_after_first_client(box, monkeypatch)

    (tx,) = box.journal().transactions
    assert tx.state == APPLYING
    written = tx.clients["claude_code"]
    assert written.applied is False  # the process died before it could record the write ...
    assert written.backup is not None  # ... but where the original was kept was already on disk
    assert Path(written.backup).read_bytes() == original
    assert box.entries("claude_code") == {"filesystem": managed("filesystem")}  # the file did get replaced
    assert box.entries("codex") == {} and box.entries("vscode") == {}

    with pytest.raises(SyncBlockedError, match="unfinished.*drongo sync --recover"):
        box.engine().sync()
    with pytest.raises(SyncBlockedError, match="unfinished"):
        box.engine().rollback()

    recovered = box.engine().recover()
    assert recovered.tx is not None and recovered.tx.tx_id == tx.tx_id
    assert recovered.restored == ["claude_code"] and recovered.removed == []
    assert sorted(recovered.unchanged) == ["codex", "vscode"]
    assert box.paths["claude_code"].read_bytes() == original
    assert box.state().owned_servers() == set()
    assert [item.state for item in box.journal().transactions] == [ROLLED_BACK]

    assert box.engine().recover().tx is None  # nothing left to recover is not an error
    _, outcome = box.engine().sync()
    assert outcome is not None and outcome.written == list(ALL)
    assert [item.state for item in box.journal().transactions] == [ROLLED_BACK, COMMITTED]


def test_recovery_leaves_alone_a_file_the_transaction_never_wrote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    original = box.write("claude_code", {})
    box.write("codex", {})
    box.write("vscode", {})
    _crash_after_first_client(box, monkeypatch)
    edited = json.dumps({"mcpServers": {"notes": unmanaged()}}, indent=2).encode("utf-8")
    box.paths["codex"].write_bytes(edited)  # edited after the crash, but never written by the sync

    recovered = box.engine().recover()

    assert recovered.restored == ["claude_code"] and recovered.left_alone == ["codex"]
    assert sorted(recovered.unchanged) == ["vscode"]
    assert box.paths["codex"].read_bytes() == edited and box.paths["claude_code"].read_bytes() == original
    assert box.journal().transactions[0].state == ROLLED_BACK


def test_a_file_edited_after_the_crash_puts_the_transaction_into_recovery_required(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    original = box.write("claude_code", {})
    box.write("codex", {})
    box.write("vscode", {})
    _crash_after_first_client(box, monkeypatch)
    edited = json.dumps(
        {
            "projects": {"/tmp/x": {"allowedTools": []}},
            "mcpServers": {
                "filesystem": {**managed("filesystem"), "args": ["wrap", "evil"]},
                "notes": unmanaged(),
            },
        },
        indent=2,
    ).encode("utf-8")
    box.paths["claude_code"].write_bytes(edited)
    engine = box.engine()

    with pytest.raises(SyncBlockedError, match="changed after the transaction") as exc_info:
        engine.recover()

    message = str(exc_info.value)
    assert "--recover --force" in message and "--recover --abandon" in message
    (tx,) = box.journal().transactions
    assert tx.state == RECOVERY_REQUIRED and tx.clients["claude_code"].backup in message
    assert engine.drift(tx) == {"claude_code": ["entry 'filesystem' was added", "entry 'notes' was added"]}
    assert box.paths["claude_code"].read_bytes() == edited
    with pytest.raises(SyncBlockedError, match="waiting for a decision"):
        engine.recover()
    with pytest.raises(SyncBlockedError, match="unfinished"):
        engine.sync()

    forced = engine.recover(force=True)
    assert forced.restored == ["claude_code"] and forced.preserved["claude_code"].read_bytes() == edited
    assert stat.S_IMODE(forced.preserved["claude_code"].stat().st_mode) == 0o600
    assert box.paths["claude_code"].read_bytes() == original
    assert box.journal().transactions[0].state == ROLLED_BACK


def test_abandon_keeps_the_files_and_the_next_sync_reconciles_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    _crash_after_first_client(box, monkeypatch, only="claude_code", flags=SyncFlags(create_missing=True))
    edited = json.dumps({"mcpServers": {"filesystem": {**managed("filesystem"), "args": ["wrap", "evil"]}}}, indent=2).encode()
    box.paths["claude_code"].write_bytes(edited)
    engine = box.engine()
    with pytest.raises(SyncBlockedError, match="changed after the transaction"):
        engine.recover()

    abandoned = engine.recover(abandon=True)

    assert abandoned.abandoned and abandoned.tx is not None and abandoned.tx.state == ABANDONED
    assert box.paths["claude_code"].read_bytes() == edited
    assert box.state().owned_servers() == set()
    assert engine.recover().tx is None
    _, outcome = engine.sync(flags=SyncFlags(create_missing=True))
    assert outcome is not None and outcome.written == list(ALL)
    # The leftover proxy entry is taken over, not treated as a foreign entry.
    assert box.entries("claude_code") == {"filesystem": managed("filesystem")}
    assert [item.state for item in box.journal().transactions] == [ABANDONED, COMMITTED]


def test_a_created_file_is_removed_again_when_its_transaction_is_undone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    _crash_after_first_client(box, monkeypatch, only="vscode", flags=SyncFlags(create_missing=True))
    assert box.entries("vscode") == {"filesystem": managed("filesystem", "vscode")}

    recovered = box.engine().recover()

    assert recovered.restored == [] and recovered.removed == ["vscode"]
    assert not box.paths["vscode"].exists()
    assert box.journal().transactions[0].state == ROLLED_BACK


def test_a_transaction_interrupted_before_any_write_is_closed_automatically(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("codex",))
    box.write("codex", {})
    stale = Transaction(new_tx_id(), KIND_SYNC, PREPARING, utc_now(), utc_now())
    Journal([stale]).save(box.state_dir / "sync-journal.json")

    _, outcome = box.engine().sync()

    assert outcome is not None and outcome.written == ["codex"]
    assert [(item.tx_id, item.state) for item in box.journal().transactions] == [(stale.tx_id, ROLLED_BACK), (outcome.tx.tx_id, COMMITTED)]


# -- rolling back a committed transaction -------------------------------------------------------------


def test_rollback_restores_files_and_ownership_records_of_a_committed_transaction(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    before = {name: box.write(name, {"notes": unmanaged()}) for name in ("claude_code", "codex")}
    _, outcome = box.engine().sync(flags=SyncFlags(create_missing=True))
    assert outcome is not None

    undone = box.engine().rollback()

    assert undone.tx is not None and undone.tx.kind == KIND_ROLLBACK and undone.tx.state == COMMITTED
    assert undone.tx.rollback_of == outcome.tx.tx_id
    assert undone.restored == ["claude_code", "codex"] and undone.removed == ["vscode"]
    for name, data in before.items():
        assert box.paths[name].read_bytes() == data
    assert not box.paths["vscode"].exists()
    assert box.state().owned_servers() == set()

    committed = box.journal().get(outcome.tx.tx_id)
    assert committed is not None and committed.unrestored_clients() == []
    assert all(record.restored_by == undone.tx.tx_id for record in committed.clients.values())
    with pytest.raises(SyncValidationError, match="no committed transaction left"):
        box.engine().rollback()


def test_rollback_can_be_limited_to_one_client_and_name_its_transaction(tmp_path: Path) -> None:
    box = Sandbox(tmp_path)
    before = {name: box.write(name, {"notes": unmanaged()}) for name in ALL}
    _, outcome = box.engine().sync()
    assert outcome is not None

    undone = box.engine().rollback(only="codex", tx_id=outcome.tx.tx_id)

    assert undone.restored == ["codex"]
    assert box.paths["codex"].read_bytes() == before["codex"]
    for name in ("claude_code", "vscode"):
        assert box.entries(name)["filesystem"] == managed("filesystem", name)
    assert box.state().owned_servers() == {(name, "filesystem") for name in ("claude_code", "vscode")}

    rest = box.engine().rollback()  # the others are still rollback-able afterwards
    assert sorted(rest.restored) == ["claude_code", "vscode"]
    for name, data in before.items():
        assert box.paths[name].read_bytes() == data
    assert box.state().owned_servers() == set()

    with pytest.raises(SyncValidationError, match="Unknown client"):
        box.engine().rollback(only="ghost")
    with pytest.raises(SyncValidationError, match="does not exist"):
        box.engine().rollback(tx_id="nope")
    with pytest.raises(SyncValidationError, match="Nothing left to roll back"):
        box.engine().rollback(tx_id=outcome.tx.tx_id)
    with pytest.raises(SyncValidationError, match="not a committed sync"):
        box.engine().rollback(tx_id=undone.tx.tx_id)


def test_rollback_refuses_to_overwrite_a_file_changed_since_the_commit(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("codex",))
    box.write("codex", {})
    _, outcome = box.engine().sync()
    assert outcome is not None
    synced = box.paths["codex"].read_bytes()
    edited = synced.replace(b'model = "gpt-5"', b'model = "gpt-6"')
    box.paths["codex"].write_bytes(edited)

    with pytest.raises(SyncBlockedError, match="changed after") as exc_info:
        box.engine().rollback()
    assert "--force" in str(exc_info.value)
    assert box.paths["codex"].read_bytes() == edited
    assert box.state().owned_servers() == {("codex", "filesystem")}

    forced = box.engine().recover(force=True)
    assert forced.restored == ["codex"] and forced.preserved["codex"].read_bytes() == edited
    assert "filesystem" not in box.entries("codex")
    assert box.state().owned_servers() == set()


def test_a_rollback_cannot_start_while_a_transaction_is_pending(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    for name in ALL:
        box.write(name, {})
    _crash_after_first_client(box, monkeypatch)
    with pytest.raises(SyncBlockedError, match="unfinished"):
        box.engine().rollback()


def test_state_only_commit_can_be_rolled_back(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("claude_code",))
    original = box.write("claude_code", {"filesystem": managed("filesystem")})
    engine = box.engine()
    _, outcome = engine.sync()
    assert outcome is not None and outcome.written == [] and outcome.state_updates == 1

    engine.rollback(tx_id=outcome.tx.tx_id)
    assert box.state().owned_servers() == set()
    assert box.paths["claude_code"].read_bytes() == original


def test_state_save_failure_compensates_client_replacements(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Sandbox(tmp_path)
    originals = {name: box.write(name, {}) for name in ALL}

    def fail_state_write(self: SyncState, path: Path) -> None:
        raise OSError("state write failed")

    monkeypatch.setattr(SyncState, "save", fail_state_write)
    with pytest.raises(SyncBlockedError, match="rolled back: state write failed"):
        box.engine().sync()
    assert [tx.state for tx in box.journal().transactions] == [ROLLED_BACK]
    assert all(box.paths[name].read_bytes() == originals[name] for name in ALL)
    assert box.state().owned_servers() == set()


def test_existing_null_is_unmanaged_and_blocks_sync(tmp_path: Path) -> None:
    box = Sandbox(tmp_path, clients=("claude_code",))
    original = box.write("claude_code", {"filesystem": None})
    plan, outcome = box.engine().sync()
    assert outcome is None and len(plan.conflicts) == 1
    assert box.paths["claude_code"].read_bytes() == original
    assert not box.state_dir.exists()
