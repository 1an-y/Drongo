"""Unit tests for drongo.lock: deterministic serialization, atomic write, strict loading, drift diff."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from conftest import make_tool
from drongo.integrity import (
    LOCK_SCHEMA_VERSION,
    IntegrityError,
    L2Assessment,
    LockEntry,
    LockFile,
    LockFileError,
    LockMissingError,
    build_lock_entry,
    diff_capabilities,
    diff_launch,
    load_lock,
    load_lock_if_present,
    serialize_lock,
    write_lock,
)
from drongo.config import EXIT_CONFIG_ERROR, EXIT_MISSING_LOCK

_L1 = "sha256:" + "1" * 64
_L2 = "sha256:" + "2" * 64


def _entry(
    *,
    l1_launch_hash: str = _L1,
    l2: L2Assessment | None = None,
    protocol_version: str = "2025-11-25",
    capabilities: dict[str, Any] | None = None,
    tools: list[dict[str, Any]] | None = None,
) -> LockEntry:
    return build_lock_entry(
        l1_launch_hash=l1_launch_hash,
        l2=l2 or L2Assessment(guarantee="dev_unpinned"),
        protocol_version=protocol_version,
        capabilities=capabilities if capabilities is not None else {"tools": {"listChanged": True}},
        tools=tools if tools is not None else [make_tool("read_file"), make_tool("write_file")],
    )


def _lock(*entries: tuple[str, LockEntry]) -> LockFile:
    return LockFile(servers=dict(entries))


def test_serialization_is_deterministic_sorted_ascii_and_newline_terminated(tmp_path: Path) -> None:
    lock = _lock(("zeta", _entry()), ("alpha", _entry()))
    text = serialize_lock(lock)

    assert text == json.dumps(
        {"schema_version": LOCK_SCHEMA_VERSION, "servers": {"alpha": _entry().to_dict(), "zeta": _entry().to_dict()}},
        indent=2,
        sort_keys=True,
    ) + "\n"
    assert text.isascii()
    assert text.endswith("}\n")
    assert text.index('"alpha"') < text.index('"zeta"')
    assert serialize_lock(_lock(("alpha", _entry()), ("zeta", _entry()))) == text


def test_serialization_escapes_invisible_characters_in_tool_names() -> None:
    entry = _entry(tools=[make_tool("read\u202efile"), make_tool("a\u200bb")])
    text = serialize_lock(_lock(("srv", entry)))
    assert "\u202e" not in text and "\u200b" not in text
    assert "read\\u202efile" in text and "a\\u200bb" in text


def test_entry_contains_exactly_the_specified_lock_fields() -> None:
    entry = _entry().to_dict()
    assert set(entry) == {
        "l1_launch_hash",
        "l2",
        "l3_tools",
        "l4_capabilities",
        "static_warnings",
        "tool_def_jcs_bytes",
        "estimated_tool_def_tokens",
    }
    assert entry["l1_launch_hash"] == _L1
    assert entry["l2"] == {"guarantee": "dev_unpinned"}
    assert list(entry["l3_tools"]) == ["read_file", "write_file"]
    assert set(entry["l4_capabilities"]) == {"protocolVersion", "capabilities", "tools_manifest_sha256"}
    assert entry["static_warnings"] == []
    assert entry["estimated_tool_def_tokens"] == sum(
        -(-size // 4) for size in entry["tool_def_jcs_bytes"].values()
    )


def test_write_is_atomic_with_standard_control_plane_permissions(tmp_path: Path) -> None:
    lock_path = tmp_path / "drongo.lock"
    write_lock(lock_path, _lock(("srv", _entry())))

    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o644
    assert [path.name for path in tmp_path.iterdir()] == ["drongo.lock"]
    assert load_lock(lock_path) == _lock(("srv", _entry()))

    write_lock(lock_path, _lock(("srv", _entry(tools=[make_tool("other")]))))
    assert [path.name for path in tmp_path.iterdir()] == ["drongo.lock"]
    assert list(load_lock(lock_path).servers["srv"].l3_tools) == ["other"]


def test_missing_lock_is_exit_1_and_only_missing(tmp_path: Path) -> None:
    lock_path = tmp_path / "drongo.lock"
    assert load_lock_if_present(lock_path) is None
    with pytest.raises(LockMissingError) as exc_info:
        load_lock(lock_path)
    assert exc_info.value.exit_code == EXIT_MISSING_LOCK
    assert not lock_path.exists()


@pytest.mark.parametrize(
    "label, text",
    [
        ("not json", "{not json"),
        ("array root", "[]"),
        ("unknown top-level key", '{"schema_version": "0.1", "servers": {}, "extra": 1}'),
        ("missing servers", '{"schema_version": "0.1"}'),
        ("bad schema", '{"schema_version": "0.2", "servers": {}}'),
        ("servers not object", '{"schema_version": "0.1", "servers": []}'),
    ],
)
def test_malformed_lock_files_are_rejected(tmp_path: Path, label: str, text: str) -> None:
    lock_path = tmp_path / "drongo.lock"
    lock_path.write_text(text, encoding="utf-8")
    with pytest.raises(LockFileError) as exc_info:
        load_lock(lock_path)
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR, label


def _corrupted(mutate: Any) -> str:
    data = json.loads(serialize_lock(_lock(("srv", _entry()))))
    mutate(data["servers"]["srv"])
    return json.dumps(data)


@pytest.mark.parametrize(
    "label, mutate",
    [
        ("unknown entry key", lambda entry: entry.update({"surprise": 1})),
        ("missing entry key", lambda entry: entry.pop("l3_tools")),
        ("bad l1 digest", lambda entry: entry.update({"l1_launch_hash": "sha256:zz"})),
        ("l2 not object", lambda entry: entry.update({"l2": "version_pinned"})),
        ("l2 without guarantee", lambda entry: entry.update({"l2": {"package": "x"}})),
        ("bad tool digest", lambda entry: entry["l3_tools"].update({"read_file": "deadbeef"})),
        ("protocol outside whitelist", lambda entry: entry["l4_capabilities"].update({"protocolVersion": "2026-07-28"})),
        ("l4 missing key", lambda entry: entry["l4_capabilities"].pop("capabilities")),
        ("warnings not array", lambda entry: entry.update({"static_warnings": {}})),
        ("negative byte count", lambda entry: entry["tool_def_jcs_bytes"].update({"read_file": -1})),
        ("sizes do not cover tools", lambda entry: entry["tool_def_jcs_bytes"].pop("write_file")),
        ("token count mismatch", lambda entry: entry.update({"estimated_tool_def_tokens": 999999})),
    ],
)
def test_corrupted_entries_are_rejected(tmp_path: Path, label: str, mutate: Any) -> None:
    lock_path = tmp_path / "drongo.lock"
    lock_path.write_text(_corrupted(mutate), encoding="utf-8")
    with pytest.raises(LockFileError, match="servers.srv"):
        load_lock(lock_path)


def test_integrity_errors_carry_their_cli_exit_codes() -> None:
    assert issubclass(LockMissingError, IntegrityError)
    assert issubclass(LockFileError, IntegrityError)


def test_diff_launch_reports_l1_and_l2_drift_precisely() -> None:
    locked = _entry(l2=L2Assessment(guarantee="version_pinned", package_manager="uvx", package="pkg", version="1.0.0"))
    same = L2Assessment(guarantee="version_pinned", package_manager="uvx", package="pkg", version="1.0.0")
    assert diff_launch(locked, l1_launch_hash=_L1, l2=same.payload) == []

    drifts = diff_launch(
        locked,
        l1_launch_hash=_L2,
        l2=L2Assessment(guarantee="version_pinned", package_manager="uvx", package="pkg", version="1.1.0").payload,
    )
    assert [drift.layer for drift in drifts] == ["L1", "L2"]
    assert f"locked {_L1}, current {_L2}" in drifts[0].detail
    assert "1.0.0" in drifts[1].detail and "1.1.0" in drifts[1].detail


def test_diff_capabilities_names_added_removed_and_changed_tools() -> None:
    locked = _entry(tools=[make_tool("keep"), make_tool("gone"), make_tool("changed", "before")])
    assert diff_capabilities(locked, _entry(tools=[make_tool("gone"), make_tool("changed", "before"), make_tool("keep")])) == []

    observed = _entry(tools=[make_tool("keep"), make_tool("changed", "after"), make_tool("new")])
    drifts = diff_capabilities(locked, observed)
    layers = [drift.layer for drift in drifts]
    assert layers == ["L3", "L4"]
    assert "added ['new']" in drifts[0].detail
    assert "removed ['gone']" in drifts[0].detail
    assert f"changed 'changed' (locked {locked.l3_tools['changed']}, live {observed.l3_tools['changed']})" in drifts[0].detail
    assert "tools_manifest_sha256 changed" in drifts[1].detail


def test_diff_capabilities_reports_protocol_and_capability_changes() -> None:
    locked = _entry(protocol_version="2025-06-18", capabilities={"tools": {"listChanged": True}, "logging": {}})
    observed = _entry(protocol_version="2025-11-25", capabilities={"tools": {"listChanged": False}})
    detail = diff_capabilities(locked, observed)[0].detail
    assert "protocolVersion 2025-06-18 -> 2025-11-25" in detail
    assert "capabilities changed for keys ['logging', 'tools']" in detail
