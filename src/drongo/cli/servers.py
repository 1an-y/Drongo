"""Per-server integrity status shared by trust server / lock / verify, plus report helpers.

The CLI never hashes or pins anything itself: L1/L2 and the local-exec fingerprint come
from `integrity`, and every state file is written through `config.trust` (0700/0600).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from drongo.config import (
    EXIT_OK,
    ConfigError,
    LocalExecPin,
    ServerConfig,
    build_placeholder_context,
    expand_placeholders,
    load_config,
    lookup_local_exec_pin,
    lookup_trusted_server_hash,
    pin_local_exec,
    trust_server,
)
from drongo.integrity import (
    HEURISTIC_WARNING_LABEL,
    STATE_DRIFT,
    STATE_OK,
    STATE_UNVERIFIED,
    L2Assessment,
    LocalExecFingerprint,
    assess_l2,
    compare_exec_pin,
    compute_l1_launch_hash,
    describe_l2,
    fingerprint_local_exec,
    sha256_file,
)
from drongo.integrity.errors import LocalExecError
from drongo.process import build_clean_env

HEURISTIC_WARNING_BANNER = (
    "Heuristic Warning (heuristic only: may be a false positive or a false negative; "
    "NOT a security proof)"
)

_UNPINNED_HINT = (
    "no local-exec pin recorded on this machine (no silent TOFU); run "
    "'drongo trust server {name}' or 'drongo verify --trust-local-exec'"
)


@dataclass(frozen=True, slots=True)
class ServerStatus:
    """Config-derived L1/L2 plus the on-disk identity of the local executable."""

    server: ServerConfig
    l1_launch_hash: str
    l2: L2Assessment
    local: LocalExecFingerprint | None
    local_error: str | None


@dataclass(frozen=True, slots=True)
class LocalExecStatus:
    """Outcome of comparing the current local executable against its pin."""

    state: str  # ok | drift | unverified
    detail: str


def compute_server_status(
    server: ServerConfig,
    *,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
) -> ServerStatus:
    """Compute L1, L2, and the local executable fingerprint for one server.

    Remote upstreams (v0.3) have no local executable: `local` stays None with a
    descriptive error, and the ca_bundle content digest is computed here (I/O) for
    the L2 channel-evidence record.
    """
    context = build_placeholder_context(cwd=cwd, env=env)

    local: LocalExecFingerprint | None
    local_error: str | None
    if server.is_remote:
        local = None
        local_error = (
            f"remote transport '{server.transport}' has no local executable "
            "(local-exec pinning does not apply)"
        )
    else:
        expanded_command = server.expand_command(context)
        # Mirror the PATH the scrubbed child will actually use (absent PATH -> os.defpath).
        clean_env = build_clean_env(
            env_allowlist=server.env_allowlist,
            env=server.expand_env(context),
            host_env=env,
        )
        search_path = clean_env["PATH"] if "PATH" in clean_env else os.defpath

        try:
            local = fingerprint_local_exec(
                expanded_command, search_path=search_path, logical_command=server.command
            )
            local_error = None
        except LocalExecError as exc:
            local = None
            local_error = str(exc)

    ca_bundle_sha256: str | None = None
    if server.is_remote and server.ca_bundle is not None:
        expanded_bundle = expand_placeholders(
            server.ca_bundle,
            context,
            field_name=f"servers.{server.name}.ca_bundle",
        )
        try:
            ca_bundle_sha256 = sha256_file(Path(expanded_bundle))
        except (OSError, LocalExecError):
            # Missing/unreadable bundle: record no digest; the L2 diff reports drift.
            ca_bundle_sha256 = None

    return ServerStatus(
        server=server,
        l1_launch_hash=compute_l1_launch_hash(server),
        l2=assess_l2(server, ca_bundle_sha256=ca_bundle_sha256),
        local=local,
        local_error=local_error,
    )


def evaluate_local_exec(status: ServerStatus, pin: LocalExecPin | None) -> LocalExecStatus:
    """Compare the current local executable to its pin; a missing pin is 'unverified', never OK."""
    name = status.server.name
    if pin is None:
        return LocalExecStatus(
            STATE_UNVERIFIED,
            _UNPINNED_HINT.format(name=name),
        )
    if status.local is None:
        return LocalExecStatus(
            STATE_DRIFT,
            f"pinned {pin.realpath} ({pin.sha256}) but the command can no longer be "
            f"resolved: {status.local_error}",
        )
    drift = compare_exec_pin(
        pinned_realpath=pin.realpath,
        pinned_sha256=pin.sha256,
        fingerprint=status.local,
    )
    if drift is not None:
        return LocalExecStatus(STATE_DRIFT, f"local executable replaced: {drift}")
    return LocalExecStatus(
        STATE_OK,
        f"{status.local.realpath} ({status.local.sha256})",
    )


def run_trust_server(*, drongo_home: Path, state_dir: Path, env: Mapping[str, str] | None, server_name: str) -> int:
    """`drongo trust server <name>`: record the current L1 hash (and the local-exec pin
    for stdio servers; remote upstreams have no local executable to pin)."""
    config = load_config(drongo_home / "drongo.yaml", env=env)
    if server_name not in config.servers:
        raise ConfigError(
            f"Unknown server '{server_name}'; defined servers: {sorted(config.servers)}."
        )
    server = config.servers[server_name]
    status = compute_server_status(server, env=env)

    if server.is_remote:
        # Remote upstreams (SPEC-v0.3 §2.4): trust authorizes probing; there is no
        # local executable, so no local-exec pin and no TOFU fingerprint.
        previous_hash = lookup_trusted_server_hash(state_dir, server_name)
        if previous_hash is not None and previous_hash != status.l1_launch_hash:
            print(
                f"drongo: note: l1_launch_hash of server '{server_name}' changed: "
                f"{previous_hash} -> {status.l1_launch_hash}",
                file=sys.stderr,
            )
        l1_launch_hash = trust_server(
            state_dir, server_name, config, l1_launch_hash=status.l1_launch_hash
        )
        print(f"Trusted server '{server_name}' ({l1_launch_hash})")
        print(f"  L2 guarantee: {describe_l2(status.l2)}")
        print("  Local exec pin: not applicable (remote transport)")
        return EXIT_OK

    if status.local is None:
        raise ConfigError(
            f"Cannot record a local-exec pin for server '{server_name}': {status.local_error}"
        )

    # Re-trusting is explicit, so say exactly what the new record replaces.
    previous_hash = lookup_trusted_server_hash(state_dir, server_name)
    previous_pin = lookup_local_exec_pin(state_dir, server_name)
    if previous_hash is not None and previous_hash != status.l1_launch_hash:
        print(
            f"drongo: note: l1_launch_hash of server '{server_name}' changed: "
            f"{previous_hash} -> {status.l1_launch_hash}",
            file=sys.stderr,
        )
    if previous_pin is not None and (
        previous_pin.realpath != status.local.realpath
        or previous_pin.sha256 != status.local.sha256
    ):
        print(
            f"drongo: note: re-pinning local executable of server '{server_name}': "
            f"{previous_pin.realpath} ({previous_pin.sha256}) -> "
            f"{status.local.realpath} ({status.local.sha256})",
            file=sys.stderr,
        )

    l1_launch_hash = trust_server(
        state_dir, server_name, config, l1_launch_hash=status.l1_launch_hash
    )
    pin_local_exec(
        state_dir,
        server_name,
        command=status.local.command,
        realpath=status.local.realpath,
        sha256=status.local.sha256,
    )

    print(f"Trusted server '{server_name}' ({l1_launch_hash})")
    print(f"  L2 guarantee: {describe_l2(status.l2)}")
    print(f"  Local exec pin: {status.local.realpath} ({status.local.sha256})")
    return EXIT_OK


def format_warnings(warnings: Sequence[Mapping[str, Any]], *, indent: str = "  ") -> list[str]:
    """The lines `print_warnings` shows, for callers that collect their output first."""
    if not warnings:
        return [f"{indent}Static warnings: none"]
    return [
        f"{indent}Static warnings: {len(warnings)} {HEURISTIC_WARNING_BANNER}",
        *(
            f"{indent}  - {HEURISTIC_WARNING_LABEL} [{warning['code']}] "
            f"tool '{warning['tool']}' {warning['path']}: {warning['detail']}"
            for warning in warnings
        ),
    ]


def print_warnings(warnings: Sequence[Mapping[str, Any]], *, indent: str = "  ") -> None:
    """Print static warnings; every line carries the explicit Heuristic Warning label."""
    for line in format_warnings(warnings, indent=indent):
        print(line)


def worst_exit_code(errors: Sequence[BaseException], order: Sequence[int]) -> int:
    """Return the first exit code in `order` that any error carries (default: first error's)."""
    codes = [getattr(exc, "exit_code", None) for exc in errors]
    for code in order:
        if code in codes:
            return code
    return codes[0]
