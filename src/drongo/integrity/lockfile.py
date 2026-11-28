"""drongo.lock model: deterministic serialization, atomic persistence, strict loading, drift diff.

The lock is cross-platform control-plane state (Git-synced, no secrets, no host paths).
Serialization is fixed: JSON with indent=2, sort_keys=True, UTF-8, trailing newline.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from drongo.config import atomic_write_text
from drongo.integrity.canonical import canonicalize
from drongo.integrity.errors import LockFileError, LockMissingError
from drongo.integrity.heuristics import scan_tools
from drongo.integrity.l2 import L2Assessment
from drongo.integrity.tools import (
    ToolSnapshot,
    build_l4_capabilities,
    estimate_tool_def_tokens,
    snapshot_tools,
)
from drongo.protocol import is_supported_protocol_version

LOCK_SCHEMA_VERSION = "0.1"
LOCK_FILENAME = "drongo.lock"

_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "l1_launch_hash",
        "l2",
        "l3_tools",
        "l4_capabilities",
        "static_warnings",
        "tool_def_jcs_bytes",
        "estimated_tool_def_tokens",
    }
)
_L4_KEYS: frozenset[str] = frozenset({"protocolVersion", "capabilities", "tools_manifest_sha256"})


@dataclass(frozen=True, slots=True)
class LockEntry:
    """One server's four-layer lock record (L1 hash, L2 payload, L3 tool hashes, L4 snapshot)."""

    l1_launch_hash: str
    l2: dict[str, Any]
    l3_tools: dict[str, str]
    l4_capabilities: dict[str, Any]
    static_warnings: list[dict[str, Any]]
    tool_def_jcs_bytes: dict[str, int]
    estimated_tool_def_tokens: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "l1_launch_hash": self.l1_launch_hash,
            "l2": self.l2,
            "l3_tools": self.l3_tools,
            "l4_capabilities": self.l4_capabilities,
            "static_warnings": self.static_warnings,
            "tool_def_jcs_bytes": self.tool_def_jcs_bytes,
            "estimated_tool_def_tokens": self.estimated_tool_def_tokens,
        }


@dataclass(frozen=True, slots=True)
class LockFile:
    """Parsed drongo.lock: server name -> LockEntry."""

    servers: dict[str, LockEntry]


@dataclass(frozen=True, slots=True)
class LayerDrift:
    """One drifted integrity layer with a human-readable, tool-precise description."""

    layer: str
    detail: str


def _fail(server_name: str, problem: str) -> LockFileError:
    where = f"servers.{server_name}" if server_name else "top level"
    return LockFileError(f"Malformed drongo.lock entry '{where}': {problem}")


def _require_mapping(value: Any, *, server_name: str, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _fail(server_name, f"'{field}' must be a JSON object")
    for key in value:
        if not isinstance(key, str):
            raise _fail(server_name, f"keys of '{field}' must be strings")
    return value


def _require_digest(value: Any, *, server_name: str, field: str) -> str:
    if not isinstance(value, str) or not _DIGEST_RE.match(value):
        raise _fail(server_name, f"'{field}' must be a 'sha256:<64-hex>' digest")
    return value


def _parse_lock_entry(server_name: str, raw: Any) -> LockEntry:
    entry = _require_mapping(raw, server_name=server_name, field="entry")
    unknown = sorted(set(entry) - _ENTRY_KEYS)
    missing = sorted(_ENTRY_KEYS - set(entry))
    if unknown or missing:
        raise _fail(server_name, f"unknown keys {unknown}, missing keys {missing}")

    l2 = _require_mapping(entry["l2"], server_name=server_name, field="l2")
    if not isinstance(l2.get("guarantee"), str):
        raise _fail(server_name, "'l2.guarantee' must be a string")
    # v0.3 remote channel evidence (SPEC-v0.3 §8): optional, so v0.1/v0.2 stdio
    # entries parse unchanged. When present, digests must be well-formed.
    for evidence_key in ("tls_spki_sha256", "ca_bundle_sha256"):
        if evidence_key in l2:
            _require_digest(
                l2[evidence_key], server_name=server_name, field=f"l2.{evidence_key}"
            )
    if "server_info" in l2:
        raw_info = _require_mapping(
            l2["server_info"], server_name=server_name, field="l2.server_info"
        )
        for info_key, info_val in raw_info.items():
            if not isinstance(info_val, str):
                raise _fail(
                    server_name,
                    f"'l2.server_info.{info_key}' must be a string",
                )

    raw_l3 = _require_mapping(entry["l3_tools"], server_name=server_name, field="l3_tools")
    l3_tools = {
        name: _require_digest(digest, server_name=server_name, field=f"l3_tools.{name}")
        for name, digest in raw_l3.items()
    }

    l4 = _require_mapping(
        entry["l4_capabilities"], server_name=server_name, field="l4_capabilities"
    )
    if set(l4) != _L4_KEYS:
        raise _fail(server_name, f"'l4_capabilities' keys must be exactly {sorted(_L4_KEYS)}")
    protocol_version = l4["protocolVersion"]
    if not is_supported_protocol_version(protocol_version):
        raise _fail(
            server_name,
            f"'l4_capabilities.protocolVersion' {protocol_version!r} is outside the whitelist",
        )
    _require_mapping(l4["capabilities"], server_name=server_name, field="l4_capabilities.capabilities")
    _require_digest(
        l4["tools_manifest_sha256"],
        server_name=server_name,
        field="l4_capabilities.tools_manifest_sha256",
    )

    raw_warnings = entry["static_warnings"]
    if not isinstance(raw_warnings, list):
        raise _fail(server_name, "'static_warnings' must be an array")
    static_warnings = [
        _require_mapping(item, server_name=server_name, field=f"static_warnings[{idx}]")
        for idx, item in enumerate(raw_warnings)
    ]

    raw_sizes = _require_mapping(
        entry["tool_def_jcs_bytes"], server_name=server_name, field="tool_def_jcs_bytes"
    )
    tool_def_jcs_bytes: dict[str, int] = {}
    for name, size in raw_sizes.items():
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise _fail(server_name, f"'tool_def_jcs_bytes.{name}' must be a non-negative integer")
        tool_def_jcs_bytes[name] = size
    if set(tool_def_jcs_bytes) != set(l3_tools):
        raise _fail(server_name, "'tool_def_jcs_bytes' must cover exactly the locked tools")

    tokens = entry["estimated_tool_def_tokens"]
    if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0:
        raise _fail(server_name, "'estimated_tool_def_tokens' must be a non-negative integer")
    if tokens != estimate_tool_def_tokens(tool_def_jcs_bytes.values()):
        raise _fail(
            server_name,
            "'estimated_tool_def_tokens' does not equal sum(math.ceil(len(jcs_bytes) / 4))",
        )

    return LockEntry(
        l1_launch_hash=_require_digest(
            entry["l1_launch_hash"], server_name=server_name, field="l1_launch_hash"
        ),
        l2=l2,
        l3_tools=l3_tools,
        l4_capabilities=l4,
        static_warnings=static_warnings,
        tool_def_jcs_bytes=tool_def_jcs_bytes,
        estimated_tool_def_tokens=tokens,
    )


def build_lock_entry(
    *,
    l1_launch_hash: str,
    l2: L2Assessment,
    protocol_version: str,
    capabilities: Mapping[str, Any],
    tools: list[dict[str, Any]] | None = None,
) -> LockEntry:
    """Assemble a complete lock entry from a launch hash, L2 assessment, and probe output."""
    tool_list: list[dict[str, Any]] = [] if tools is None else tools
    snapshot: ToolSnapshot = snapshot_tools(tool_list)
    return LockEntry(
        l1_launch_hash=l1_launch_hash,
        l2=l2.payload,
        l3_tools=snapshot.l3_tools,
        l4_capabilities=build_l4_capabilities(
            protocol_version, capabilities, snapshot.l3_tools
        ),
        static_warnings=scan_tools(tool_list),
        tool_def_jcs_bytes=snapshot.tool_def_jcs_bytes,
        estimated_tool_def_tokens=snapshot.estimated_tool_def_tokens,
    )


def serialize_lock(lock: LockFile) -> str:
    """Deterministic lock text: indent=2, sort_keys=True, ASCII-safe UTF-8, trailing newline."""
    payload = {
        "schema_version": LOCK_SCHEMA_VERSION,
        "servers": {name: lock.servers[name].to_dict() for name in sorted(lock.servers)},
    }
    # ensure_ascii=True keeps raw bidi/zero-width characters out of a Git-diffed file.
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def write_lock(path: Path, lock: LockFile) -> None:
    """Atomically persist drongo.lock (temp file + fsync + os.replace)."""
    atomic_write_text(path, serialize_lock(lock))


def load_lock_if_present(path: Path) -> LockFile | None:
    """Parse drongo.lock, returning None only when the file does not exist."""
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise LockFileError(f"Cannot read drongo.lock '{path}': {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LockFileError(f"Malformed drongo.lock '{path}': {exc}") from exc

    if not isinstance(data, dict) or set(data) != {"schema_version", "servers"}:
        raise LockFileError(
            f"Malformed drongo.lock '{path}': top level must contain exactly "
            "'schema_version' and 'servers'"
        )
    if data["schema_version"] != LOCK_SCHEMA_VERSION:
        raise LockFileError(
            f"Unsupported drongo.lock schema_version {data['schema_version']!r} "
            f"(expected {LOCK_SCHEMA_VERSION!r})"
        )
    raw_servers = data["servers"]
    if not isinstance(raw_servers, dict):
        raise LockFileError(f"Malformed drongo.lock '{path}': 'servers' must be a JSON object")
    return LockFile(
        servers={
            str(name): _parse_lock_entry(str(name), raw)
            for name, raw in raw_servers.items()
        }
    )


def load_lock(path: Path) -> LockFile:
    """Parse drongo.lock or raise LockMissingError (Exit Code 1) when it does not exist."""
    lock = load_lock_if_present(path)
    if lock is None:
        raise LockMissingError(
            f"Missing drongo.lock at '{path}'; run 'drongo lock' to create it"
        )
    return lock


def _offline_l2_view(payload: Mapping[str, Any]) -> dict[str, Any]:
    """The config-derivable L2 subset the offline diff compares.

    `server_info` is upstream-declared evidence collected by the online probe; it is
    not derivable from drongo.yaml, so the offline comparison ignores it on both
    sides (SPEC-v0.3 §8). stdio entries never carry the key and are unaffected.
    """
    return {key: value for key, value in payload.items() if key != "server_info"}


def diff_launch(
    locked: LockEntry,
    *,
    l1_launch_hash: str,
    l2: Mapping[str, Any],
) -> list[LayerDrift]:
    """Offline layers: compare the current config-derived L1 hash and L2 payload to the lock."""
    drifts: list[LayerDrift] = []
    if locked.l1_launch_hash != l1_launch_hash:
        drifts.append(
            LayerDrift(
                "L1",
                f"launch config changed (locked {locked.l1_launch_hash}, "
                f"current {l1_launch_hash})",
            )
        )
    locked_view = _offline_l2_view(locked.l2)
    current_view = _offline_l2_view(dict(l2))
    if locked_view != current_view:
        drifts.append(
            LayerDrift(
                "L2",
                f"supply-chain guarantee changed (locked {json.dumps(locked_view, sort_keys=True)}, "
                f"current {json.dumps(current_view, sort_keys=True)})",
            )
        )
    return drifts


def _capability_signature(capabilities: Mapping[str, Any], key: str) -> tuple[bool, bytes | None]:
    """Distinguish a missing capability key from one explicitly set to null."""
    if key not in capabilities:
        return False, None
    return True, canonicalize(capabilities[key])


def diff_capabilities(locked: LockEntry, observed: LockEntry) -> list[LayerDrift]:
    """Online layers: compare a freshly probed L3 tool manifest and L4 snapshot to the lock."""
    drifts: list[LayerDrift] = []

    locked_tools, observed_tools = locked.l3_tools, observed.l3_tools
    if locked_tools != observed_tools:
        added = sorted(set(observed_tools) - set(locked_tools))
        removed = sorted(set(locked_tools) - set(observed_tools))
        changed = sorted(
            name
            for name in set(locked_tools) & set(observed_tools)
            if locked_tools[name] != observed_tools[name]
        )
        parts: list[str] = []
        if added:
            parts.append(f"added {added}")
        if removed:
            parts.append(f"removed {removed}")
        for name in changed:
            parts.append(
                f"changed '{name}' (locked {locked_tools[name]}, live {observed_tools[name]})"
            )
        drifts.append(LayerDrift("L3", "tool manifest drift: " + "; ".join(parts)))

    locked_l4, observed_l4 = locked.l4_capabilities, observed.l4_capabilities
    if locked_l4 != observed_l4:
        parts = []
        if locked_l4["protocolVersion"] != observed_l4["protocolVersion"]:
            parts.append(
                f"protocolVersion {locked_l4['protocolVersion']} -> {observed_l4['protocolVersion']}"
            )
        if canonicalize(locked_l4["capabilities"]) != canonicalize(observed_l4["capabilities"]):
            differing = [
                key
                for key in sorted(set(locked_l4["capabilities"]) | set(observed_l4["capabilities"]))
                if _capability_signature(locked_l4["capabilities"], key)
                != _capability_signature(observed_l4["capabilities"], key)
            ]
            parts.append(f"capabilities changed for keys {differing}")
        if locked_l4["tools_manifest_sha256"] != observed_l4["tools_manifest_sha256"]:
            parts.append("tools_manifest_sha256 changed")
        drifts.append(LayerDrift("L4", "capability snapshot drift: " + "; ".join(parts)))
    return drifts
