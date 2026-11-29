"""Report host sandbox capabilities without resolving secrets or starting an upstream."""

from __future__ import annotations

import sys
from collections.abc import Mapping
from pathlib import Path

from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_OK,
    ConfigError,
    DrongoConfig,
    load_config,
)
from drongo.process import probe_sandbox
from drongo.process.linux_limits import probe_resource_limits


async def check_sandboxes(config: DrongoConfig, *, optional: bool = False) -> bool:
    enabled = [
        (name, server.isolation, server.sandbox)
        for name, server in sorted(config.servers.items())
        if server.sandbox is not None and server.sandbox.enabled
    ]
    if not enabled and not optional:
        return True
    required = config.defaults.require_sandbox
    print(f"Sandbox platform: {sys.platform}; require_sandbox: {str(required).lower()}")
    networks = {policy.network for _, _, policy in enabled} or {"none"}
    checks = {}
    for network in sorted(networks):
        try:
            backend = await probe_sandbox(network)
        except ConfigError as exc:
            checks[network] = False
            print(f"  {network}: UNAVAILABLE - {exc}")
        else:
            checks[network] = True
            print(f"  {network}: READY - {backend}")
    resources_ok = True
    for name, isolation, policy in enabled:
        result = "READY" if checks[policy.network] else "UNAVAILABLE"
        if result == "READY" and policy.resources:
            try:
                probe_resource_limits(policy.resources)
            except ConfigError as exc:
                resources_ok = False
                result = f"UNAVAILABLE - {exc}"
        print(f"  [{name}] {result} (network={policy.network}, isolation={isolation})")
    return resources_ok and (all(checks.values()) or not (enabled or required))


async def run_doctor(*, drongo_home: Path, env: Mapping[str, str] | None) -> int:
    config = load_config(drongo_home / "drongo.yaml", env=env)
    return EXIT_OK if await check_sandboxes(config, optional=True) else EXIT_CONFIG_ERROR
