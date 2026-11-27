"""Strict environment scrubbing via env_allowlist for upstream MCP subprocesses."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence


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
