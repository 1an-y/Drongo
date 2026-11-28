"""`drongo import --client <name> [--write]`: a client's MCP entries as a drongo.yaml draft.

Exit codes: 0 success, 3 the client file cannot be read, or the draft is not a valid
configuration. Nothing that was plaintext in the client file is written anywhere:
environment variables become `env:<SERVER>_<KEY>` secret references and the values are
dropped; stderr names the variables the user has to export.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from drongo.config import (
    EXIT_OK,
    ConfigError,
    DrongoConfig,
    IntegrityConfig,
    ServerConfig,
    draft_servers,
    load_config,
    merge_servers,
    render_servers,
    secret_references,
    validate_servers,
    write_merged_config,
)
from drongo.integrity import assess_l2
from drongo.storage import register_secrets_in
from drongo.sync.adapters import make_adapter
from drongo.sync.engine import SyncEngine
from drongo.sync.errors import SyncValidationError

_PACKAGE_MANAGERS = ("uvx", "npx")


def _raise_substantiated_pins(drafts: dict[str, dict[str, Any]]) -> list[str]:
    """Raise `dev_unpinned` to `version_pinned` where M03's L2 assessment finds an exact pin
    in the arguments; returns the servers that were raised."""
    raised: list[str] = []
    for name, server in drafts.items():
        if "command" not in server:
            # Remote drafts have no launch arguments to pin (SPEC-v0.3 §2.4).
            continue
        for manager in _PACKAGE_MANAGERS:
            trial = ServerConfig(
                name=name,
                transport="stdio",
                command=server["command"],
                args=tuple(server["args"]),
                env_allowlist=(),
                env={},
                secrets={},
                integrity=IntegrityConfig(guarantee="version_pinned", package_manager=manager),
            )
            if assess_l2(trial).substantiated:
                server["integrity"] = {"guarantee": "version_pinned", "package_manager": manager}
                raised.append(name)
                break
    return raised


def run_import(
    *,
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    client_name: str,
    write: bool,
) -> int:
    """Print a `servers:` draft for the client's unmanaged entries, or merge it into drongo.yaml."""
    config_path = drongo_home / "drongo.yaml"
    config: DrongoConfig = load_config(config_path, cwd=cwd, env=env)
    client = config.clients.get(client_name)
    if client is None:
        raise ConfigError(
            f"Unknown client '{client_name}'; defined clients: {sorted(config.clients)}."
        )
    adapter = make_adapter(client)
    engine = SyncEngine(config=config, state_dir=state_dir, env=env, cwd=cwd)
    path = engine.client_path(client)
    if not path.is_file():
        raise ConfigError(f"Client file not found: {path}")

    try:
        entries = adapter.entries(adapter.parse(path.read_bytes()))
    except SyncValidationError as exc:
        raise ConfigError(f"Cannot read '{path}': {exc}") from exc
    # First of all: whatever the file holds is masked from here on, wherever it shows up.
    register_secrets_in(entries, all_env=True)

    managed = sorted(name for name, entry in entries.items() if adapter.is_proxy(entry))
    if managed:
        print(
            f"drongo import: note: {managed} already launch 'drongo wrap'; "
            "Drongo manages them, so there is nothing to import",
            file=sys.stderr,
        )
    drafts, notes = draft_servers(
        {name: adapter.import_entry(entry) for name, entry in entries.items() if name not in managed}
    )
    for note in notes:
        print(f"drongo import: note: {note}", file=sys.stderr)

    existing = sorted(name for name in drafts if name in config.servers)
    if existing:
        print(
            f"drongo import: note: {existing} already defined in drongo.yaml; left unchanged",
            file=sys.stderr,
        )
    new = {name: server for name, server in drafts.items() if name not in config.servers}
    if not new:
        print("drongo import: nothing to import", file=sys.stderr)
        return EXIT_OK

    raised = _raise_substantiated_pins(new)
    if raised:
        print(
            f"drongo import: note: {raised} drafted as version_pinned: their arguments pin an "
            "exact package version. Check that this is the guarantee you want before 'drongo lock'",
            file=sys.stderr,
        )

    references = secret_references(new)
    if references:
        print(
            f"drongo import: note: {len(references)} plaintext value(s) were replaced by secret "
            "references and were not written anywhere; export these variables before using them:",
            file=sys.stderr,
        )
        for server, variable, reference in references:
            print(f"  {reference}  (server '{server}', variable '{variable}')", file=sys.stderr)

    if write:
        merged = merge_servers(config_path.read_text(encoding="utf-8"), new)
        write_merged_config(config_path, merged, cwd=cwd, env=env)
        print(f"Wrote {config_path}: added {sorted(new)}")
        return EXIT_OK

    validate_servers(new, cwd=cwd, env=env)
    print(
        f"# drongo import --client {client_name}: {len(new)} server(s) from {path}\n"
        "# Paste this block under `servers:` in drongo.yaml (replacing an empty `servers: {}`),\n"
        "# or run the same command with --write to merge it. Nothing plaintext was copied."
    )
    print(render_servers(new), end="")
    return EXIT_OK
