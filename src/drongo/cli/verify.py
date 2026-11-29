"""`drongo verify`: L1 offline consistency plus L2/L3/L4 integrity.

Exit codes: 0 pass, 1 missing drongo.lock, 2 drift or a layer that could not be
verified, 3 config error (e.g. a missing secret), 4 probe failure or timeout,
6 untrusted probe. `--offline` never starts a configured upstream.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from drongo.cli.doctor import check_sandboxes
from drongo.cli.probe import ProbeFailureError, probe_server
from drongo.cli.servers import (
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
    STATE_UNVERIFIED,
    IntegrityError,
    LocalExecFingerprint,
    authorize_probe,
    build_lock_entry,
    check_host_binary_digest,
    describe_l2,
    diff_capabilities,
    diff_launch,
    host_platform_key,
    load_lock,
)
from drongo.process import ProcessTimeoutError

_PROBE_FAILURE_ORDER: tuple[int, ...] = (EXIT_PROBE_TIMEOUT, EXIT_CONFIG_ERROR)


def run_verify(
    *,
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    offline: bool,
    trust_local_exec: bool,
) -> int:
    """Verify every server against drongo.lock; offline skips all L3/L4 probing."""
    lock_path = drongo_home / LOCK_FILENAME
    lock = load_lock(lock_path)
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    print(f"Verifying {lock_path} ({'offline' if offline else 'online'})")

    sandbox_ready = (
        asyncio.run(check_sandboxes(config))
        if any(server.sandbox and server.sandbox.enabled for server in config.servers.values())
        else True
    )

    host_platform = host_platform_key()
    drifted_layers = 0
    unverified_layers = 0
    probe_failures: list[tuple[str, BaseException]] = []
    to_pin: list[tuple[str, LocalExecFingerprint]] = []

    for name in sorted(set(config.servers) | set(lock.servers)):
        print(f"[{name}]")
        if name not in lock.servers or name not in config.servers:
            reason = (
                "server is not locked"
                if name not in lock.servers
                else "locked server is no longer defined in drongo.yaml"
            )
            print(f"  L1 launch config: DRIFT - {reason}; run 'drongo lock'")
            drifted_layers += 1
            continue

        locked = lock.servers[name]
        status = compute_server_status(config.servers[name], env=env, cwd=cwd)

        launch_drifts = diff_launch(
            locked, l1_launch_hash=status.l1_launch_hash, l2=status.l2.payload
        )
        drifted_layers += len(launch_drifts)
        l1_drift = next((d for d in launch_drifts if d.layer == "L1"), None)
        l2_drift = next((d for d in launch_drifts if d.layer == "L2"), None)
        if l1_drift is not None:
            print(f"  L1 launch config: DRIFT - {l1_drift.detail}")
        else:
            print(f"  L1 launch config: OK ({status.l1_launch_hash})")
        l2_line = f"  L2 guarantee: {describe_l2(status.l2)}"
        if l2_drift is not None:
            l2_line += f" | DRIFT - {l2_drift.detail}"
        print(l2_line)

        digest_check = check_host_binary_digest(
            status.l2,
            host_platform=host_platform,
            local_sha256=status.local.sha256 if status.local is not None else None,
            local_error=status.local_error,
        )
        if digest_check is not None:
            digest_state, digest_detail = digest_check
            print(f"  L2 artifact digest: {digest_state.upper()} - {digest_detail}")
            if digest_state == STATE_DRIFT:
                drifted_layers += 1
            elif digest_state == STATE_UNVERIFIED:
                unverified_layers += 1

        if launch_drifts:
            # Never probe while the config and the lock disagree.
            continue

        if status.server.is_remote:
            # Remote upstreams have no local executable: the offline L1/L2 check above
            # (with its TLS channel evidence) is the whole offline story, and the
            # local-exec pin / binary digests do not apply (SPEC-v0.3 §2.4).
            if offline:
                continue
        else:
            local_status = evaluate_local_exec(status, lookup_local_exec_pin(state_dir, name))
            if local_status.state == STATE_DRIFT:
                print(
                    f"  Local exec: DRIFT - {local_status.detail}; if this change is "
                    f"intentional run 'drongo trust server {name}' to re-pin"
                )
                drifted_layers += 1
                # Never execute a binary that no longer matches its pin.
                continue

            if (
                local_status.state == STATE_UNVERIFIED
                and trust_local_exec
                and status.local is not None
            ):
                print(
                    "  Local exec: UNPINNED - will be recorded by --trust-local-exec "
                    "if verification passes"
                )
                to_pin.append((name, status.local))
            else:
                label = "UNVERIFIED" if local_status.state == STATE_UNVERIFIED else "OK"
                print(f"  Local exec: {label} - {local_status.detail}")
                if local_status.state == STATE_UNVERIFIED:
                    unverified_layers += 1

            if offline:
                continue

        if not sandbox_ready:
            continue

        # Formal gate before the spawn; at this point L1 equals the lock entry.
        authorize_probe(
            status.server,
            current_l1_launch_hash=status.l1_launch_hash,
            locked_l1_launch_hash=locked.l1_launch_hash,
            trusted_l1_launch_hash=lookup_trusted_server_hash(state_dir, name),
        )
        try:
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
            print(f"  L3 tools / L4 capabilities: PROBE FAILED - {exc}")
            probe_failures.append((name, exc))
            continue

        observed_l2 = (
            replace(status.l2, server_info=result.server_info)
            if result.server_info is not None
            else status.l2
        )
        observed = build_lock_entry(
            l1_launch_hash=status.l1_launch_hash,
            l2=observed_l2,
            protocol_version=result.protocol_version,
            capabilities=result.capabilities,
            tools=result.tools,
        )
        online_drifts = diff_capabilities(locked, observed)
        drifted_layers += len(online_drifts)
        l3_drift = next((d for d in online_drifts if d.layer == "L3"), None)
        l4_drift = next((d for d in online_drifts if d.layer == "L4"), None)
        if l3_drift is not None:
            print(f"  L3 tools: DRIFT - {l3_drift.detail}")
        else:
            print(
                f"  L3 tools: OK ({len(observed.l3_tools)} tools across "
                f"{result.pages} page(s))"
            )
        if l4_drift is not None:
            print(f"  L4 capabilities: DRIFT - {l4_drift.detail}")
        else:
            print(f"  L4 capabilities: OK (protocol {result.protocol_version})")
        print_warnings(observed.static_warnings)

    if to_pin:
        if drifted_layers or unverified_layers or probe_failures or not sandbox_ready:
            print(
                "drongo: note: --trust-local-exec recorded nothing because "
                "verification failed",
                file=sys.stderr,
            )
        else:
            for name, local in to_pin:
                pin_local_exec(
                    state_dir,
                    name,
                    command=local.command,
                    realpath=local.realpath,
                    sha256=local.sha256,
                )
                print(f"Pinned local executable for '{name}': {local.realpath} ({local.sha256})")

    if drifted_layers:
        print(f"verify: FAILED - drift detected in {drifted_layers} layer(s)")
        return EXIT_DRIFT
    if not sandbox_ready:
        return EXIT_CONFIG_ERROR
    if unverified_layers:
        print(
            f"verify: FAILED - {unverified_layers} layer(s) could not be verified "
            "(run 'drongo trust server <name>' or 'drongo verify --trust-local-exec')"
        )
        return EXIT_DRIFT
    if probe_failures:
        for name, exc in probe_failures:
            print(f"drongo: error: server '{name}' could not be probed: {exc}", file=sys.stderr)
        print(f"verify: FAILED - {len(probe_failures)} probe(s) failed", file=sys.stderr)
        return worst_exit_code(
            [exc for _, exc in probe_failures], _PROBE_FAILURE_ORDER
        )
    print("verify: PASSED")
    return EXIT_OK
