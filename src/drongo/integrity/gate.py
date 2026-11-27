"""Probe trust gate: never start an upstream process for a launch config that is not trusted.

Online `lock` / `verify` probe by executing the configured command, so the current
l1_launch_hash must already be recorded in drongo.lock or trusted-servers.json, or the
caller must pass an explicit --trust-new consent. Otherwise probing aborts (Exit Code 6)
before any subprocess is started.
"""

from __future__ import annotations

from drongo.config import ServerConfig
from drongo.integrity.errors import UntrustedProbeError


def is_probe_authorized(
    *,
    current_l1_launch_hash: str,
    locked_l1_launch_hash: str | None,
    trusted_l1_launch_hash: str | None,
) -> bool:
    """True when the current L1 hash is locked or explicitly trusted."""
    return current_l1_launch_hash in {locked_l1_launch_hash, trusted_l1_launch_hash}


def authorize_probe(
    server: ServerConfig,
    *,
    current_l1_launch_hash: str,
    locked_l1_launch_hash: str | None,
    trusted_l1_launch_hash: str | None,
    trust_new: bool = False,
) -> None:
    """Raise UntrustedProbeError unless the server's current L1 hash may be probed."""
    if trust_new:
        return
    if is_probe_authorized(
        current_l1_launch_hash=current_l1_launch_hash,
        locked_l1_launch_hash=locked_l1_launch_hash,
        trusted_l1_launch_hash=trusted_l1_launch_hash,
    ):
        return
    command_line = " ".join([server.command, *server.args])
    raise UntrustedProbeError(
        f"refused to probe server '{server.name}': probing will execute the command "
        f"`{command_line}` but its current l1_launch_hash ({current_l1_launch_hash}) is "
        "neither in drongo.lock nor in trusted-servers.json; run "
        f"'drongo trust server {server.name}' first, or pass --trust-new"
    )
