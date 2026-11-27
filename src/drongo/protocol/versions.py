"""MCP protocol version whitelist and initialize capabilities pruning."""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from drongo.protocol.errors import UnsupportedProtocolVersionError

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
)

ALLOWED_SERVER_CAPABILITIES: frozenset[str] = frozenset({"tools", "logging"})


def is_supported_protocol_version(version: Any) -> bool:
    """Return True if version is an exact match in SUPPORTED_PROTOCOL_VERSIONS."""
    return isinstance(version, str) and version in SUPPORTED_PROTOCOL_VERSIONS


def validate_protocol_version(version: Any) -> str:
    """Validate protocolVersion against v0.1 whitelist or raise UnsupportedProtocolVersionError."""
    if not is_supported_protocol_version(version):
        raise UnsupportedProtocolVersionError(version)
    return version


def prune_initialize_result(result: Mapping[str, Any]) -> dict[str, Any]:
    """Validate negotiated protocolVersion and strip unauthorized capabilities (resources/prompts/etc.)."""
    validate_protocol_version(result.get("protocolVersion"))
    pruned = copy.deepcopy(dict(result))
    caps = pruned.get("capabilities")
    if isinstance(caps, dict):
        pruned["capabilities"] = {
            key: val
            for key, val in caps.items()
            if key in ALLOWED_SERVER_CAPABILITIES
        }
    return pruned
