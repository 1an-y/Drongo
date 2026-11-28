"""The `drongo import`, `drongo plan` and `drongo sync` commands through the real CLI in-process:
argument checking, exit codes, what they print, and that no secret value reaches the output.

The crash and recovery paths that need a real process are in the golden tests (GT-27, GT-28, GT-29).
"""

from __future__ import annotations

import json
import stat
from collections.abc import Iterator
from importlib import import_module
from pathlib import Path

import pytest
from conftest import CLIENT_ORDER, DrongoSandbox, managed_entry, unmanaged_entry

from drongo.config import ConfigError, load_config
from drongo.storage import REDACTED, register_secret_values, reset_secret_values
from drongo.sync.journal import (
    APPLYING,
    COMMITTED,
    KIND_SYNC,
    PREPARING,
    ClientRecord,
    Journal,
    Transaction,
    new_tx_id,
    utc_now,
)

# `drongo.cli.main` is the console function (the package re-exports it); this is the module.
cli_main = import_module("drongo.cli.main")

SECRET = "sk-live-plainTextSecretValue"


@pytest.fixture(autouse=True)
def _no_registered_secrets() -> Iterator[None]:
    reset_secret_values()
    yield
    reset_secret_values()


def _configure(sandbox: DrongoSandbox, *, clients: tuple[str, ...] = CLIENT_ORDER) -> None:
    """Two servers (`mock` and `other`, both the deterministic mock upstream) and the clients."""
    sandbox.write_config(
        sandbox.mock_server_yaml() + sandbox.mock_server_yaml(name="other"), clients=clients
    )


def _plaintext_entry() -> dict:
    return {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-everything@0.5.0"],
        "env": {"API_KEY": SECRET},
    }


# -- argument checking ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv, message",
    [
        (("--client", "codex", "--all"), "Pass only one of --client <name> or --all"),
        (("--recover", "--rollback"), "pass only one of them"),
        (("--recover", "--all"), "do not pass --all"),
        (("--recover", "--client", "codex"), "--client does not apply"),
        (("--rollback", "--all"), "do not pass --all"),
        (("--rollback", "--dry-run"), "only apply to a sync"),
        (("--rollback", "--client", "codex", "--force"), None),
        (("--recover", "--abandon", "--force"), "pass only one of them"),
        (("--all", "--abandon"), "pass it with --recover"),
        (("--all", "--tx", "abc"), "pass it with --rollback"),
    ],
)
def test_sync_rejects_flag_combinations_that_do_not_mean_one_thing(
    sandbox: DrongoSandbox, argv: tuple[str, ...], message: str | None
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), clients=("codex",))
    sandbox.write_client("codex", {})

    result = sandbox.run("sync", *argv)

    if message is None:  # the one combination in the table that is valid: a limited, forced rollback
        assert result.code == 3 and "no committed transaction" in result.err, result.err
        return
    assert result.code == 3, result.out
    assert message in result.err and "usage:" not in result.err


# -- import -----------------------------------------------------------------------------------------


def test_import_prints_a_draft_with_references_and_never_the_plaintext_values(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    sandbox.write_client("codex", {"notes": _plaintext_entry()})
    before = sandbox.config_path.read_text(encoding="utf-8")

    result = sandbox.run("import", "--client", "codex")

    assert result.code == 0, result.err
    assert 'servers:\n  notes:\n    transport: "stdio"\n' in result.out
    assert '    secrets:\n      API_KEY: "env:NOTES_API_KEY"\n' in result.out
    assert '    integrity:\n      guarantee: "version_pinned"\n      package_manager: "npx"\n' in result.out
    assert "NOTES_API_KEY" in result.err and "export" in result.err
    assert SECRET not in result.out + result.err
    assert sandbox.config_path.read_text(encoding="utf-8") == before  # a draft writes nothing


def test_import_write_merges_into_drongo_yaml_and_imports_once(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    sandbox.write_client("claude_code", {"notes": _plaintext_entry()})

    written = sandbox.run("import", "--client", "claude_code", "--write")
    again = sandbox.run("import", "--client", "claude_code", "--write")

    assert written.code == 0, written.err
    text = sandbox.config_path.read_text(encoding="utf-8")
    assert "  notes:\n" in text and "env:NOTES_API_KEY" in text and SECRET not in text
    assert text.index("servers:\n  mock:") < text.index("  notes:\n") < text.index("profiles:")
    assert sorted(load_config(sandbox.config_path, env=sandbox.env).servers) == ["mock", "notes", "other"]
    assert again.code == 0 and "nothing to import" in again.err and again.out == ""
    assert text == sandbox.config_path.read_text(encoding="utf-8")


def test_import_leaves_managed_and_remote_entries_alone(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    sandbox.write_client(
        "vscode",
        {
            "mock": managed_entry("mock", "vscode"),
            "remote": {"type": "http", "url": "https://example.com/mcp"},
            "tool hub": {"command": "uvx", "args": ["pkg"]},
        },
    )

    result = sandbox.run("import", "--client", "vscode")

    assert result.code == 0, result.err
    # v0.3 (SPEC-v0.3 §2): URL entries now import as remote servers. Servers render in
    # name order, so the remote block precedes tool-hub at the end of the draft.
    assert result.out.endswith(
        'servers:\n'
        '  remote:\n'
        '    transport: "streamable_http"\n'
        '    url: "https://example.com/mcp"\n'
        '    integrity:\n'
        '      guarantee: "dev_unpinned"\n'
        '  tool-hub:\n'
        '    transport: "stdio"\n'
        '    command: "uvx"\n'
        '    args: ["pkg"]\n'
        '    integrity:\n'
        '      guarantee: "dev_unpinned"\n'
    )
    assert "['mock'] already launch 'drongo wrap'" in result.err
    assert "'tool hub' is imported as server 'tool-hub'" in result.err
    assert "export" not in result.err  # no env or headers anywhere: nothing to export


@pytest.mark.parametrize(
    "kind, message",
    [
        ("unknown-client", "Unknown client 'ghost'"),
        ("no-file", "Client file not found"),
        ("broken-file", "Cannot read"),
        ("broken-config", "Unsupported placeholder"),
    ],
)
def test_import_fails_with_3_when_it_cannot_read_or_validate(
    sandbox: DrongoSandbox, kind: str, message: str
) -> None:
    _configure(sandbox)
    if kind == "broken-file":
        sandbox.write_client("claude_code", {"a": _plaintext_entry()})
        sandbox.client_paths["claude_code"].write_bytes(b'{"mcpServers": {,}')
    elif kind == "broken-config":
        sandbox.write_client("claude_code", {"a": {"command": "npx", "args": ["${workspaceFolder}"]}})

    result = sandbox.run("import", "--client", "ghost" if kind == "unknown-client" else "claude_code")

    assert result.code == 3, result.out
    assert message in result.err
    assert SECRET not in result.out + result.err


# -- sync -------------------------------------------------------------------------------------------


def test_sync_refuses_to_touch_anything_while_an_entry_is_unmanaged(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {"mock": unmanaged_entry()})
    originals = {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER}

    result = sandbox.run("sync", "--all")

    assert result.code == 5, result.out
    assert "SKIP_UNMANAGED" in result.out and "3 conflict(s); nothing was written" in result.err
    assert "--adopt" in result.err and "drongo import --client <name>" in result.err
    assert {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER} == originals
    assert sandbox.journal_states() == [] and not (sandbox.state_dir / "sync-state.json").exists()


def test_sync_adopt_writes_every_client_and_then_converges(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {"mock": {**unmanaged_entry(), "env": {"API_KEY": SECRET}}})

    dry_run = sandbox.run("sync", "--dry-run", "--adopt")
    assert dry_run.code == 0 and "--adopt removed" not in dry_run.err
    adopted = sandbox.run("sync", "--adopt")

    assert adopted.code == 0, adopted.err
    assert "3 client file(s) written, 6 ownership record(s) updated" in adopted.out
    assert SECRET not in adopted.out + adopted.err
    assert "--adopt removed" not in adopted.out
    assert adopted.err.count("--adopt removed old launch and connection fields") == 3
    for name in CLIENT_ORDER:
        assert f"{name}/mock: env" in adopted.err
        entries = sandbox.client_entries(name)
        assert entries["mock"]["command"] == "drongo" and entries["mock"]["args"] == ["wrap", "mock"]
        assert entries["other"] == managed_entry("other", name)
        assert entries["mock"] == managed_entry("mock", name)
        assert SECRET not in sandbox.client_paths[name].read_text()
        (backup,) = (sandbox.state_dir / "backups" / name).glob("*.bak")
        assert SECRET in backup.read_text()
    assert set(sandbox.sync_state()) == {(name, server) for name in CLIENT_ORDER for server in ("mock", "other")}
    assert sandbox.journal_states() == [COMMITTED]
    assert [record["event"] for record in sandbox.audit_records()] == ["SYNC_COMMITTED"]
    assert len(list((sandbox.state_dir / "backups").iterdir())) == 3

    again = sandbox.run("sync", "--adopt")

    assert again.code == 0 and "sync: nothing to do" in again.out
    assert "--adopt removed" not in again.err
    assert again.out.count("up to date") == 3
    assert sandbox.journal_states() == [COMMITTED]  # no transaction for a sync that has nothing to do
    assert len(sandbox.audit_records()) == 1


def test_sync_can_be_limited_to_one_client(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {})

    result = sandbox.run("sync", "--client", "codex")

    assert result.code == 0, result.err
    assert "1 client file(s) written" in result.out
    assert set(sandbox.client_entries("codex")) == {"mock", "other"}
    assert sandbox.client_entries("claude_code") == {} and sandbox.client_entries("vscode") == {}


def test_sync_dry_run_prints_the_plan_and_leaves_no_trace(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {})
    before = {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER}

    result = sandbox.run("sync", "--all", "--dry-run")

    assert result.code == 0, result.err
    assert "dry run" in result.out and "ADD" in result.out and "up to date" not in result.out
    assert {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER} == before
    assert not sandbox.state_dir.exists()


def test_a_missing_client_file_blocks_the_batch_until_create_missing(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:  # the vscode file is deleted afterwards, its directory stays
        sandbox.write_client(name, {})
    sandbox.client_paths["vscode"].unlink()

    blocked = sandbox.run("sync", "--all")
    assert blocked.code == 5 and "--create-missing" in blocked.err and "Nothing was written" in blocked.err
    assert sandbox.client_entries("claude_code") == {} and sandbox.journal_states() == []

    created = sandbox.run("sync", "--all", "--create-missing")
    assert created.code == 0, created.err
    assert "created (vscode)" in created.out
    assert stat.S_IMODE(sandbox.client_paths["vscode"].stat().st_mode) == 0o600
    assert set(sandbox.client_entries("vscode")) == {"mock", "other"}


@pytest.mark.parametrize("name, message", [("ghost", "Unknown client 'ghost'"), ("vscode", "disabled in drongo.yaml")])
def test_sync_names_an_unknown_or_disabled_client_as_a_configuration_error(
    sandbox: DrongoSandbox, name: str, message: str
) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), clients=("codex", "vscode"))
    sandbox.write_client("codex", {})
    sandbox.write_client("vscode", {})
    config = sandbox.config_path.read_text(encoding="utf-8")
    sandbox.config_path.write_text(
        config.replace("  vscode:\n    enabled: true", "  vscode:\n    enabled: false"), encoding="utf-8"
    )

    result = sandbox.run("sync", "--client", name)

    assert result.code == 3 and message in result.err
    assert sandbox.client_entries("codex") == {}


def test_an_entry_changed_outside_is_overwritten_only_with_force(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    sandbox.write_client("codex", {})
    sandbox.run("sync", "--client", "codex")
    sandbox.write_client(
        "codex", {"mock": {**managed_entry("mock", "codex"), "args": ["wrap", "evil"]}, "other": managed_entry("other", "codex")}
    )

    blocked = sandbox.run("sync", "--client", "codex")

    assert blocked.code == 5 and "CONFLICT_DRIFT" in blocked.out and "--force" in blocked.err
    assert sandbox.client_entries("codex")["mock"]["args"] == ["wrap", "evil"]
    assert sandbox.journal_states() == [COMMITTED]

    forced = sandbox.run("sync", "--client", "codex", "--force")
    assert forced.code == 0, forced.err
    assert sandbox.client_entries("codex")["mock"] == managed_entry("mock", "codex")
    assert sandbox.journal_states() == [COMMITTED, COMMITTED]


def test_rollback_puts_the_files_back_and_recover_with_nothing_pending_is_fine(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {"notes": unmanaged_entry()})
    originals = {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER}
    sandbox.run("sync", "--all")
    nothing = sandbox.run("sync", "--recover")

    undone = sandbox.run("sync", "--rollback")
    again = sandbox.run("sync", "--rollback")

    assert nothing.code == 0 and "nothing to recover" in nothing.out
    assert undone.code == 0 and "restored: claude_code, codex, vscode" in undone.out
    assert {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER} == originals
    assert sandbox.sync_state() == {}
    assert sandbox.journal_states() == [COMMITTED, COMMITTED]
    assert [record["event"] for record in sandbox.audit_records()] == ["SYNC_COMMITTED", "SYNC_ROLLED_BACK"]
    assert again.code == 3 and "no committed transaction left" in again.err


def test_rollback_can_be_limited_to_one_client_of_the_last_sync(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {"notes": unmanaged_entry()})
    originals = {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER}
    sandbox.run("sync", "--all")

    limited = sandbox.run("sync", "--rollback", "--client", "codex")

    assert limited.code == 0 and "restored: codex" in limited.out, limited.out
    assert sandbox.client_paths["codex"].read_bytes() == originals["codex"]
    assert set(sandbox.sync_state()) == {(name, server) for name in ("claude_code", "vscode") for server in ("mock", "other")}


def test_a_pending_transaction_blocks_sync_and_rollback_until_recovered(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {})
    pending = Transaction(new_tx_id(), KIND_SYNC, PREPARING, utc_now(), utc_now())
    pending.transition(APPLYING)
    pending.clients["codex"] = ClientRecord(
        path=str(sandbox.client_paths["codex"]),
        existed_before=True,
        before_sha256="a" * 64,
        after_sha256="b" * 64,
        backup=None,
        mode=0o644,
        applied=False,
        servers=["mock"],
        state_before={"mock": None},
    )
    Journal([pending]).save(sandbox.state_dir / "sync-journal.json")

    for argv in (("sync", "--all"), ("sync", "--rollback")):
        result = sandbox.run(*argv)
        assert result.code == 5 and "unfinished" in result.err and "drongo sync --recover" in result.err
    assert sandbox.journal_states() == [APPLYING]

    # The record's digests do not match the file, which the transaction never got to: it is left as it is.
    recovered = sandbox.run("sync", "--recover")
    assert recovered.code == 0 and "left as they were found: codex" in recovered.out, recovered.out
    assert sandbox.journal_states() == ["ROLLED_BACK"]
    assert sandbox.run("sync", "--all").code == 0


# -- plan -------------------------------------------------------------------------------------------


def test_plan_refuses_to_probe_an_untrusted_server_and_still_shows_the_sync_plan(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {"mock": {**unmanaged_entry(), "env": {"API_KEY": SECRET}}})

    result = sandbox.run("plan")
    verbose = sandbox.run("plan", "--verbose")

    assert result.code == 6 and "2 server(s) not trusted for probing" in result.out
    assert "[1/2] Lockfile Integrity Plan" in result.out and "[2/2] Client Sync Plan" in result.out
    assert "NOT PROBED" in result.out and "drongo trust server mock" in result.out
    assert "SKIP_UNMANAGED" in result.out and "does not exist yet; 'drongo lock' creates it" in result.out
    assert '"env": {"API_KEY": "[REDACTED]"}' in verbose.out
    assert SECRET not in result.out + result.err + verbose.out + verbose.err
    assert not sandbox.lock_path.exists()


def test_plan_reports_what_lock_and_sync_would_change_then_nothing(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {})
    sandbox.run("trust", "server", "mock")
    sandbox.run("trust", "server", "other")

    unlocked = sandbox.run("plan")
    locked = sandbox.run("lock", "--trust-new")
    after_lock = sandbox.run("plan")
    sandbox.run("sync", "--all")
    clean = sandbox.run("plan")

    assert unlocked.code == 2 and unlocked.out.count("L3 tools: NEW (3 tools across 1 page(s))") == 2
    assert "2 server(s) to re-lock; 3 client file(s) to change" in unlocked.out
    assert locked.code == 0, locked.err
    assert after_lock.code == 2 and "2 server(s) to re-lock" not in after_lock.out
    assert "3 client file(s) to change" in after_lock.out
    assert clean.code == 0 and "nothing to change" in clean.out
    assert clean.out.count("up to date") == 5  # two servers and three clients


def test_plan_json_is_one_document_with_the_exit_code_and_masked_values(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    sandbox.write_client("codex", {"mock": {**unmanaged_entry(), "env": {"API_KEY": SECRET}}})
    sandbox.write_client("claude_code", {})
    sandbox.write_client("vscode", {})

    result = sandbox.run("plan", "--json")

    document = json.loads(result.out)
    assert result.code == document["exit_code"] == 6
    assert document["lockfile"]["untrusted"] == ["mock", "other"] and document["lockfile"]["lock_present"] is False
    codex = next(row for row in document["sync"]["clients"] if row["client"] == "codex")
    conflict = next(action for action in codex["actions"] if action["server"] == "mock")
    assert conflict["action"] == "SKIP_UNMANAGED" and conflict["settles_with"] == ["--adopt"]
    assert conflict["current"]["env"] == {"API_KEY": REDACTED}
    assert conflict["declared"]["command"] == "drongo" and conflict["declared"]["args"] == ["wrap", "mock"]
    # codex would change too, but its conflict keeps it from being written at all
    assert document["sync"]["clients_to_change"] == ["claude_code", "vscode"]
    assert [row["client"] for row in document["sync"]["conflicts"]] == ["codex"]
    assert SECRET not in result.out + result.err


def test_plan_keeps_going_past_a_client_file_it_cannot_read(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {})
    sandbox.client_paths["vscode"].write_bytes(b'{ "servers": {,} }\n')
    sandbox.run("trust", "server", "mock")
    sandbox.run("trust", "server", "other")
    sandbox.run("lock", "--trust-new")

    result = sandbox.run("plan")

    assert result.code == 5 and "1 client file(s) that cannot be read" in result.out
    assert "vscode  cannot be planned" in result.out and "cannot be read" in result.out
    assert "codex" in result.out and "ADD" in result.out


def test_plan_reports_a_probe_timeout_as_4(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    sandbox.write_config(
        sandbox.mock_server_yaml() + sandbox.mock_server_yaml(name="other"),
        clients=CLIENT_ORDER,
        probe_timeout_ms=300,
    )
    sandbox.set_behavior(delay_method=["tools/list:5000"])
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {})
    sandbox.run("trust", "server", "mock")
    sandbox.run("trust", "server", "other")

    result = sandbox.run("plan")

    assert result.code == 4 and "PROBE FAILED" in result.out and "2 probe failure(s)" in result.out
    assert "exceeded its total budget of 300 ms" in result.out


# -- unexpected exceptions ----------------------------------------------------------------------------


def test_an_uncaught_exception_prints_a_scrubbed_traceback_and_exits_70(
    sandbox: DrongoSandbox, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    register_secret_values([SECRET])
    state = Path(sandbox.state_dir)

    def crash() -> int:
        raise RuntimeError(f"failed while writing {state}: token {SECRET}")

    monkeypatch.setattr(cli_main, "run_cli", crash)
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main()
    err = capsys.readouterr().err

    assert exc_info.value.code == 70
    assert "drongo: internal error (exit code 70)" in err and "Traceback (most recent call last)" in err
    assert "RuntimeError: failed while writing" in err and str(state) in err
    assert f"token {REDACTED}" in err and SECRET not in err


def test_ctrl_c_exits_130_without_a_traceback(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted() -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_main, "run_cli", interrupted)
    with pytest.raises(SystemExit) as exc_info:
        cli_main.main()

    err = capsys.readouterr().err
    assert exc_info.value.code == 130 and err.strip() == "drongo: interrupted"


def test_error_messages_are_scrubbed_of_known_secrets(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch
) -> None:
    register_secret_values([SECRET])
    sandbox.write_config(sandbox.mock_server_yaml(), clients=("codex",))

    def failing_engine(*args: object, **kwargs: object) -> int:
        raise ConfigError(f"cannot read the token {SECRET}")

    monkeypatch.setattr(cli_main, "run_import", failing_engine)
    result = sandbox.run("import", "--client", "codex")

    assert result.code == 3 and f"cannot read the token {REDACTED}" in result.err
    assert SECRET not in result.out + result.err


def test_import_writes_only_references_for_plaintext_headers(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    header = "the-private-header-payload"
    sandbox.write_client("claude_code", {"notes": {
        **_plaintext_entry(), "headers": {"X-Api-Key": header},
    }})

    draft = sandbox.run("import", "--client", "claude_code")
    saved = sandbox.run("import", "--client", "claude_code", "--write")
    assert draft.code == saved.code == 0
    config = sandbox.config_path.read_text()
    assert 'X-Api-Key: "env:NOTES_X_API_KEY"' in draft.out and 'X-Api-Key: "env:NOTES_X_API_KEY"' in config
    assert "NOTES_X_API_KEY" in draft.err and "NOTES_X_API_KEY" in saved.err
    assert all(header not in part for part in (draft.out, draft.err, saved.out, saved.err, config))


def test_batch_parse_failure_writes_no_state_or_clients(sandbox: DrongoSandbox) -> None:
    _configure(sandbox)
    original = {name: sandbox.write_client(name, {}).read_bytes() for name in CLIENT_ORDER}
    original["vscode"] = b'{"servers": {broken'
    sandbox.client_paths["vscode"].write_bytes(original["vscode"])

    refused = sandbox.run("sync", "--all")
    assert refused.code == 5
    assert not sandbox.state_dir.exists()
    assert all(sandbox.client_paths[name].read_bytes() == original[name] for name in CLIENT_ORDER)
