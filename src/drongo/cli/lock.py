"""`drongo lock`: probe trusted servers and atomically update drongo.lock.

Exit codes: 0 success, 2 local-exec pin drift (that server is never started), 3 config
error (unknown server, unbacked L2 claim, missing secret), 4 probe failure or timeout
(including the max_pages circuit breaker), 6 untrusted probe (zero processes started).
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from drongo.cli.probe import ProbeFailureError, ProbeResult, probe_server
from drongo.cli.servers import (
    LocalExecStatus,
    ServerStatus,
    compute_server_status,
    evaluate_local_exec,
    print_warnings,
    worst_exit_code,
)
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_DRIFT,
    EXIT_OK,
    EXIT_PROBE_TIMEOUT,
    ConfigError,
    load_config,
    lookup_local_exec_pin,
    lookup_trusted_server_hash,
    pin_local_exec,
)
from drongo.integrity import (
    LOCK_FILENAME,
    STATE_DRIFT,
    STATE_OK,
    STATE_UNVERIFIED,
    IntegrityError,
    LocalExecDriftError,
    LocalExecFingerprint,
    LockEntry,
    LockFile,
    authorize_probe,
    build_lock_entry,
    check_host_binary_digest,
    describe_l2,
    ensure_lockable,
    host_platform_key,
    load_lock_if_present,
    write_lock,
)
from drongo.process import ProcessTimeoutError

_PER_SERVER_FAILURE_ORDER: tuple[int, ...] = (EXIT_DRIFT, EXIT_PROBE_TIMEOUT, EXIT_CONFIG_ERROR)


@contextmanager
def _lock_operation(operation: str) -> Iterator[None]:
    try:
        yield
    except OSError as exc:
        raise ConfigError(f"drongo lock: cannot {operation}: {exc}") from exc


def _print_locked_server(
    status: ServerStatus,
    entry: LockEntry,
    result: ProbeResult,
    local_status: LocalExecStatus | None,
    *,
    digest_check: tuple[str, str] | None,
    pin_recorded: bool,
) -> None:
    print(f"Locked server '{status.server.name}' (L1 {entry.l1_launch_hash})")
    print(f"  L2 guarantee: {describe_l2(status.l2)}")
    if digest_check is not None:
        print(f"  L2 artifact digest: {digest_check[0].upper()} - {digest_check[1]}")
    print(f"  L3 tools: {len(entry.l3_tools)} locked across {result.pages} page(s)")
    capabilities = entry.l4_capabilities["capabilities"]
    advertised = sorted(capabilities) if capabilities else "none"
    print(f"  L4 protocol: {result.protocol_version}; capabilities: {advertised}")
    print(f"  Estimated Tool Definition Tokens: {entry.estimated_tool_def_tokens}")
    if local_status is None:
        print("  Local exec pin: not applicable (remote transport)")
    elif local_status.state == STATE_OK:
        print(f"  Local exec pin: OK ({local_status.detail})")
    elif pin_recorded:
        local = status.local
        print(
            f"  Local exec pin: recorded for this machine "
            f"({local.realpath}, {local.sha256})"
        )
    else:
        print(f"  Local exec pin: UNPINNED - {local_status.detail}")
    print_warnings(entry.static_warnings)


def run_lock(
    *,
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    server_name: str | None,
    trust_new: bool,
) -> int:
    """Probe each target server and atomically rewrite drongo.lock."""
    config_path = drongo_home / "drongo.yaml"
    with _lock_operation(f"load configuration '{config_path}'"):
        config = load_config(config_path, cwd=cwd, env=env)
    if server_name is not None and server_name not in config.servers:
        raise ConfigError(
            f"Unknown server '{server_name}'; defined servers: {sorted(config.servers)}."
        )
    target_names = (
        (server_name,) if server_name is not None else tuple(sorted(config.servers))
    )
    lock_path = drongo_home / LOCK_FILENAME
    with _lock_operation(f"read existing lock '{lock_path}'"):
        existing = load_lock_if_present(lock_path)
    locked_servers = dict(existing.servers) if existing is not None else {}
    with _lock_operation("inspect server launch configuration"):
        statuses = [compute_server_status(config.servers[name], env=env, cwd=cwd) for name in target_names]

    # Trust gate for every target before a single upstream process is started (Exit 6).
    for status in statuses:
        locked_entry = locked_servers.get(status.server.name)
        with _lock_operation(f"read trust record for server '{status.server.name}'"):
            trusted_hash = lookup_trusted_server_hash(state_dir, status.server.name)
        authorize_probe(
            status.server,
            current_l1_launch_hash=status.l1_launch_hash,
            locked_l1_launch_hash=(
                locked_entry.l1_launch_hash if locked_entry is not None else None
            ),
            trusted_l1_launch_hash=trusted_hash,
            trust_new=trust_new,
        )

    if server_name is None:
        # A full re-lock also drops entries of servers removed from drongo.yaml.
        locked_servers = {
            name: entry for name, entry in locked_servers.items() if name in config.servers
        }

    failures: list[tuple[str, BaseException]] = []
    locked_now: list[str] = []
    to_pin: list[tuple[str, LocalExecFingerprint]] = []
    unpinned: list[str] = []
    host_platform = host_platform_key()
    for status in statuses:
        name = status.server.name
        if status.server.is_remote:
            # Remote upstreams (SPEC-v0.3 §2.4): no local executable, so the local-exec
            # pin and binary digests do not apply; only the L2 channel evidence does.
            local_status = None
            digest_check = None
        else:
            with _lock_operation(f"read local-exec pin for server '{name}'"):
                local_status = evaluate_local_exec(status, lookup_local_exec_pin(state_dir, name))
            digest_check = check_host_binary_digest(
                status.l2,
                host_platform=host_platform,
                local_sha256=status.local.sha256 if status.local is not None else None,
                local_error=status.local_error,
            )
        try:
            if local_status is not None and local_status.state == STATE_DRIFT:
                raise LocalExecDriftError(
                    f"{local_status.detail}; if this change is intentional run "
                    f"'drongo trust server {name}' to re-pin"
                )
            if digest_check is not None and digest_check[0] == STATE_DRIFT:
                raise LocalExecDriftError(
                    f"server '{name}': {digest_check[1]}; refusing to lock from an "
                    "executable that does not match its pinned digest"
                )
            if digest_check is not None and digest_check[0] == STATE_UNVERIFIED:
                raise ConfigError(
                    f"Server '{name}' declares artifact_pinned but {digest_check[1]}; "
                    "the guarantee cannot be verified on this machine"
                )
            ensure_lockable(status.l2, server_name=name)
            result = asyncio.run(
                probe_server(
                    status.server,
                    env=env,
                    cwd=cwd,
                    timeout_ms=config.defaults.probe_timeout_ms,
                    audit_path=config.defaults.audit_log,
                )
            )
        except (IntegrityError, ConfigError, ProbeFailureError, ProcessTimeoutError) as exc:
            failures.append((name, exc))
            continue
        except OSError as exc:
            raise ConfigError(f"drongo lock: cannot probe server '{name}': {exc}") from exc

        # The upstream-declared serverInfo from the probe becomes remote channel
        # evidence in the L2 record (SPEC-v0.3 §8); stdio probes report None.
        entry_l2 = (
            replace(status.l2, server_info=result.server_info)
            if result.server_info is not None
            else status.l2
        )
        entry = build_lock_entry(
            l1_launch_hash=status.l1_launch_hash,
            l2=entry_l2,
            protocol_version=result.protocol_version,
            capabilities=result.capabilities,
            tools=result.tools,
        )
        locked_servers[name] = entry
        locked_now.append(name)
        if local_status is not None and local_status.state == STATE_UNVERIFIED:
            unpinned.append(name)
        # --trust-new is the explicit consent that records a missing pin; an existing
        # mismatching pin is drift (above) and is only re-pinned by `drongo trust server`.
        # (A pin can only be taken when the executable could actually be fingerprinted.)
        pin_recorded = (
            trust_new
            and local_status is not None
            and local_status.state == STATE_UNVERIFIED
            and status.local is not None
        )
        if pin_recorded:
            to_pin.append((name, status.local))
        _print_locked_server(
            status,
            entry,
            result,
            local_status,
            digest_check=digest_check,
            pin_recorded=pin_recorded,
        )

    if locked_now:
        with _lock_operation(f"write lock '{lock_path}'"):
            write_lock(lock_path, LockFile(servers=locked_servers))
        print(f"Wrote {lock_path} ({len(locked_servers)} server(s) locked)")
    for name, local in to_pin:
        with _lock_operation(f"record local-exec pin for server '{name}'"):
            pin_local_exec(
                state_dir,
                name,
                command=local.command,
                realpath=local.realpath,
                sha256=local.sha256,
            )
    still_unpinned = [name for name in unpinned if name not in dict(to_pin)]
    if still_unpinned:
        print(
            "drongo lock: note: no local-exec pin on this machine for "
            f"{still_unpinned}; 'drongo verify' will not pass until you run "
            "'drongo trust server <name>' or 'drongo verify --trust-local-exec'",
            file=sys.stderr,
        )

    failures = list(failures)
    if failures:
        for name, exc in failures:
            print(f"drongo: error: server '{name}' was not locked: {exc}", file=sys.stderr)
        print(
            f"drongo lock: {len(failures)} of {len(statuses)} server(s) failed",
            file=sys.stderr,
        )
        return worst_exit_code([exc for _, exc in failures], _PER_SERVER_FAILURE_ORDER)
    return EXIT_OK
