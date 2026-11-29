"""Strict environment scrubbing via env_allowlist for upstream MCP subprocesses."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from sys import platform

from drongo.config import ConfigError, ServerConfig


def build_clean_env(
    *,
    env_allowlist: Sequence[str] = (),
    env: Mapping[str, str] | None = None,
    secrets: Mapping[str, str] | None = None,
    host_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build an isolated subprocess environment starting from an empty dict.

    Only variables explicitly named in `env_allowlist` are copied from `host_env`,
    then explicit `env` and lazily resolved `secrets` entries are overlaid.
    """
    source = os.environ if host_env is None else host_env
    cleaned: dict[str, str] = {}

    for var_name in env_allowlist:
        if var_name in source:
            cleaned[var_name] = source[var_name]

    if env:
        for key, value in env.items():
            cleaned[key] = value

    if secrets:
        for key, value in secrets.items():
            cleaned[key] = value

    return cleaned


def build_server_env(
    server: ServerConfig,
    context: Mapping[str, str],
    *,
    host_env: Mapping[str, str] | None,
    secrets: Mapping[str, str] | None = None,
) -> dict[str, str]:
    overrides = server.expand_env(context)
    if server.sandbox is None or not server.sandbox.enabled:
        return build_clean_env(
            env_allowlist=server.env_allowlist,
            env=overrides,
            secrets=secrets,
            host_env=host_env,
        )

    if secrets and {"PATH", "HOME", "TMPDIR"} & secrets.keys():
        raise ConfigError(
            "Sandbox PATH, HOME and TMPDIR cannot be targets of secret references."
        )
    cleaned = {"PATH": os.defpath, "HOME": "/tmp", "TMPDIR": "/tmp"}
    cleaned.update(
        build_clean_env(
            env_allowlist=server.sandbox.env_passthrough,
            env=overrides,
            secrets=secrets,
            host_env=host_env,
        )
    )
    # The wrapper itself is dynamically linked and starts outside the sandbox.
    if any(
        key.startswith("LD_")
        or key in {"GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH", "NLSPATH"}
        for key in cleaned
    ):
        raise ConfigError(
            "Sandbox environment cannot include host loader or locale overrides."
        )
    if platform == "darwin" and any(
        key.startswith(("DYLD_", "__XPC_DYLD_", "BASH_FUNC_"))
        or key in {"ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS"}
        for key in cleaned
    ):
        raise ConfigError(
            "Seatbelt environment cannot override the loader or bootstrap shell."
        )
    return cleaned
