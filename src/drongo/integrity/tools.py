"""Full-pagination tools/list collection, complete-object JCS L3 hashing, L4 snapshot,
and offline Estimated Tool Definition Tokens computation.

The pagination loop lives here but performs no I/O: the caller injects an async
`fetch_page(cursor)` transport callable (cli composes process + transport), so the
max_pages circuit breaker and page validation are enforceable without subprocesses.
"""

from __future__ import annotations

import math
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, TypeAlias

from drongo.integrity.canonical import canonicalize, jcs_round_trip, jcs_sha256, sha256_digest
from drongo.integrity.errors import PaginationLimitError, UpstreamDataError
from drongo.protocol import (
    SUPPORTED_PROTOCOL_VERSIONS,
    UnsupportedProtocolVersionError,
    validate_protocol_version,
)

# Hard cap on tools/list pages per traversal; exceeding it trips the circuit breaker.
MAX_PAGES = 100


@dataclass(frozen=True, slots=True)
class ToolCollection:
    """Complete tool objects gathered from every tools/list page, sorted by name."""

    tools: list[dict[str, Any]]
    pages: int


#: Async transport capability injected by the caller: cursor -> tools/list `result`.
FetchPage: TypeAlias = Callable[[str | None], Awaitable[Mapping[str, Any]]]


def validate_tools_list_result(result: Any, *, page: int) -> tuple[list[dict[str, Any]], str | None]:
    """Validate one tools/list page and return (tools, next_cursor or None when exhausted)."""
    if not isinstance(result, Mapping):
        raise UpstreamDataError(
            f"tools/list page {page}: 'result' must be a JSON object, got {type(result).__name__}"
        )
    raw_tools = result.get("tools")
    if not isinstance(raw_tools, list):
        raise UpstreamDataError(f"tools/list page {page}: 'tools' must be an array")

    tools: list[dict[str, Any]] = []
    for idx, tool in enumerate(raw_tools):
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"]:
            raise UpstreamDataError(
                f"tools/list page {page}: tools[{idx}] must be an object with a "
                "non-empty string 'name'"
            )
        tools.append(tool)

    cursor = result.get("nextCursor")
    if cursor is None or (isinstance(cursor, str) and cursor == ""):
        return tools, None
    if isinstance(cursor, str):
        return tools, cursor
    raise UpstreamDataError(
        f"tools/list page {page}: 'nextCursor' must be a string, got {type(cursor).__name__}"
    )


async def collect_all_tools(
    fetch_page: FetchPage,
    *,
    max_pages: int = MAX_PAGES,
) -> ToolCollection:
    """Follow nextCursor until exhausted, then return every tool sorted by name.

    Raises PaginationLimitError after `max_pages` pages when the upstream still returns a
    cursor (infinite-pagination DoS breaker) and UpstreamDataError on malformed pages or
    duplicate tool names.
    """
    cursor: str | None = None
    collected: dict[str, dict[str, Any]] = {}
    pages = 0
    while True:
        result = await fetch_page(cursor)
        pages += 1
        tools, next_cursor = validate_tools_list_result(result, page=pages)
        for tool in tools:
            name = tool["name"]
            if name in collected:
                raise UpstreamDataError(
                    f"duplicate tool name {name!r} returned on tools/list page {pages}"
                )
            collected[name] = tool
        if next_cursor is None:
            break
        if pages >= max_pages:
            raise PaginationLimitError(
                f"tools/list pagination exceeded max_pages={max_pages}: upstream kept "
                "returning nextCursor (possible infinite-pagination DoS)"
            )
        cursor = next_cursor
    return ToolCollection(tools=[collected[name] for name in sorted(collected)], pages=pages)


@dataclass(frozen=True, slots=True)
class ToolSnapshot:
    """L3 (per-tool complete-object JCS hashes) plus the inputs of the token estimate."""

    l3_tools: dict[str, str]
    tool_def_jcs_bytes: dict[str, int]
    estimated_tool_def_tokens: int


def estimate_tool_def_tokens(jcs_byte_lengths: Iterable[int]) -> int:
    """Estimated Tool Definition Tokens: sum over tools of math.ceil(len(jcs_bytes) / 4)."""
    return sum(math.ceil(length / 4) for length in jcs_byte_lengths)


def snapshot_tools(tools: Sequence[Mapping[str, Any]]) -> ToolSnapshot:
    """Hash each *complete* tool object (RFC 8785 JCS -> sha256:<hex>), sorted by name."""
    l3_tools: dict[str, str] = {}
    tool_def_jcs_bytes: dict[str, int] = {}
    for tool in sorted(tools, key=lambda item: str(item["name"])):
        # No projection: every key, including unknown extension keys, is part of the hash.
        jcs_bytes = canonicalize(tool)
        l3_tools[str(tool["name"])] = sha256_digest(jcs_bytes)
        tool_def_jcs_bytes[str(tool["name"])] = len(jcs_bytes)
    return ToolSnapshot(
        l3_tools=l3_tools,
        tool_def_jcs_bytes=tool_def_jcs_bytes,
        estimated_tool_def_tokens=estimate_tool_def_tokens(tool_def_jcs_bytes.values()),
    )


def build_l4_capabilities(
    protocol_version: str,
    capabilities: Mapping[str, Any],
    l3_tools: Mapping[str, str],
) -> dict[str, Any]:
    """Build the L4 snapshot: whitelisted protocolVersion, complete normalized capabilities,
    and the digest of the sorted name -> L3 hash mapping."""
    try:
        validate_protocol_version(protocol_version)
    except UnsupportedProtocolVersionError as exc:
        raise UpstreamDataError(
            f"Negotiated MCP protocolVersion {protocol_version!r} is outside the whitelist "
            f"{list(SUPPORTED_PROTOCOL_VERSIONS)}"
        ) from exc
    return {
        "protocolVersion": protocol_version,
        "capabilities": jcs_round_trip(dict(capabilities)),
        "tools_manifest_sha256": jcs_sha256(dict(sorted(l3_tools.items()))),
    }
