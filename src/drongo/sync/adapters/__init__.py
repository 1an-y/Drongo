"""Client configuration adapters: Codex (tomlkit CST), Claude Code (strict JSON), VS Code (JSONC)."""

from drongo.sync.adapters.base import (
    PROXY_COMMAND,
    PROXY_ENV_VARS,
    PROXY_SUBCOMMAND,
    ClientAdapter,
    looks_managed,
    make_adapter,
    proxy_args,
    proxy_env_vars,
)
from drongo.sync.adapters.codex_toml import CodexTomlAdapter
from drongo.sync.adapters.json_clients import ClaudeCodeAdapter, JsonDocument, VscodeMcpJsonAdapter

__all__ = [
    "ClaudeCodeAdapter",
    "ClientAdapter",
    "CodexTomlAdapter",
    "JsonDocument",
    "PROXY_COMMAND",
    "PROXY_ENV_VARS",
    "PROXY_SUBCOMMAND",
    "VscodeMcpJsonAdapter",
    "looks_managed",
    "make_adapter",
    "proxy_args",
    "proxy_env_vars",
]
