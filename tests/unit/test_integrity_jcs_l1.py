"""Unit tests for RFC 8785 (JCS) canonicalization and the single-source L1 launch hash."""

from __future__ import annotations

import hashlib
import json
import os
import random
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
import rfc8785
import yaml

from conftest import make_tool
from drongo.config import EXIT_PROBE_TIMEOUT, ServerConfig, load_config
from drongo.integrity import (
    L1_PAYLOAD_FIELDS,
    UpstreamDataError,
    build_l1_launch_payload,
    canonicalize,
    compute_l1_launch_hash,
    jcs_sha256,
    sha256_digest,
    snapshot_tools,
)

_A = "sha256:" + "a" * 64
_B = "sha256:" + "b" * 64
_C = "sha256:" + "c" * 64


def _server(**overrides: Any) -> dict[str, Any]:
    server: dict[str, Any] = {
        "transport": "stdio",
        "command": "uvx",
        "args": ["mcp-server-filesystem==1.2.0", "${WORKSPACE}"],
        "env_allowlist": ["PATH", "LANG"],
        "env": {"MCP_FS_READONLY": "true"},
        "secrets": {"GITHUB_PERSONAL_ACCESS_TOKEN": "env:GITHUB_PAT"},
        "integrity": {"guarantee": "version_pinned", "package_manager": "uvx"},
    }
    server.update(overrides)
    return server


def _write_config(path: Path, server: dict[str, Any]) -> Path:
    path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "0.1",
                "defaults": {
                    "profile": "default",
                    "on_unknown_tool": "deny",
                    "on_drift": "block",
                    "on_list_changed": "reverify",
                    "probe_timeout_ms": 8000,
                    "audit_log": "${DRONGO_STATE_DIR}/audit.jsonl",
                },
                "servers": {"filesystem": server},
                "profiles": {
                    "default": {
                        "description": "baseline",
                        "servers": ["filesystem"],
                        "allow": ["filesystem.read_*"],
                        "deny": [],
                    }
                },
                "clients": {},
            }
        ),
        encoding="utf-8",
    )
    return path


def _load(
    tmp_path: Path,
    server: dict[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> ServerConfig:
    config_path = _write_config(tmp_path / "config", server)
    return load_config(config_path, cwd=cwd or tmp_path, env=env).servers["filesystem"]


def _shuffle_keys(value: Any, rng: random.Random) -> Any:
    if isinstance(value, dict):
        items = [(key, _shuffle_keys(item, rng)) for key, item in value.items()]
        rng.shuffle(items)
        return dict(items)
    if isinstance(value, list):
        return [_shuffle_keys(item, rng) for item in value]
    return value


def test_jcs_hash_is_stable_across_key_order_and_whitespace_variants() -> None:
    tool = make_tool("read_file", "Read a file: caf\u00e9 / \u2713.")
    tool["inputSchema"]["properties"]["limit"] = {"type": "integer", "maximum": 10, "minimum": 1.0}
    tool["inputSchema"]["properties"]["ratio"] = {"type": "number", "default": 0.5}
    reference = jcs_sha256(tool)

    for seed in range(100):
        rng = random.Random(seed)
        text = json.dumps(
            _shuffle_keys(tool, rng),
            separators=rng.choice([(",", ":"), (", ", ": "), (",", " : ")]),
            indent=rng.choice([None, 2, 4]),
            ensure_ascii=rng.choice([True, False]),
        )
        decoded = json.loads(text)
        assert jcs_sha256(decoded) == reference
        assert jcs_sha256(_shuffle_keys(decoded, rng)) == reference

    assert reference == sha256_digest(rfc8785.dumps(tool))
    assert reference == f"sha256:{hashlib.sha256(canonicalize(tool)).hexdigest()}"


def test_jcs_orders_keys_by_utf16_code_units_not_by_code_point() -> None:
    # UTF-16 code units: D83D DE00 (surrogate pair) < E000 < FFFD.
    value = {"\U0001F600": 1, "\uFFFD": 2, "\uE000": 3}
    assert canonicalize(value) == b'{"\xf0\x9f\x98\x80":1,"\xee\x80\x80":3,"\xef\xbf\xbd":2}'
    # Code-point order (json.dumps sort_keys) would put E000 first: a different byte stream.
    naive = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    assert naive.startswith(b'{"\xee\x80\x80":3,"\xef\xbf\xbd":2,"\xf0\x9f\x98\x80":1}')
    assert jcs_sha256(value) != "sha256:" + hashlib.sha256(naive).hexdigest()


@pytest.mark.parametrize(
    "value",
    [2**53, float("inf"), float("nan"), "\ud800", {1: "non-string key"}, object()],
)
def test_unrepresentable_values_are_rejected_as_probe_failures(value: Any) -> None:
    with pytest.raises(UpstreamDataError) as exc_info:
        canonicalize({"bad": value})
    assert exc_info.value.exit_code == EXIT_PROBE_TIMEOUT


def test_snapshot_hashes_the_complete_tool_object_without_projection() -> None:
    tool = make_tool("read_file")
    baseline = snapshot_tools([tool]).l3_tools["read_file"]

    extended = dict(tool, x_vendor_extension={"anything": [1, 2, 3]})
    assert snapshot_tools([extended]).l3_tools["read_file"] != baseline

    retitled = dict(tool, title="Read a file")
    assert snapshot_tools([retitled]).l3_tools["read_file"] != baseline
    shuffled = _shuffle_keys(tool, random.Random(5))
    assert snapshot_tools([shuffled]).l3_tools["read_file"] == baseline


def test_l1_hash_is_the_jcs_digest_of_the_cross_platform_payload(tmp_path: Path) -> None:
    server = _load(tmp_path, _server())
    payload = build_l1_launch_payload(server)

    assert sorted(payload) == sorted(L1_PAYLOAD_FIELDS)
    assert payload["args"] == ["mcp-server-filesystem==1.2.0", "${WORKSPACE}"]
    assert payload["secrets"] == {"GITHUB_PERSONAL_ACCESS_TOKEN": "env:GITHUB_PAT"}
    assert compute_l1_launch_hash(server) == sha256_digest(rfc8785.dumps(payload))
    assert len(compute_l1_launch_hash(server)) == len("sha256:") + 64


@pytest.mark.parametrize(
    "label, mutation",
    [
        ("command", {"command": "uvx-other"}),
        ("args version", {"args": ["mcp-server-filesystem==1.2.1", "${WORKSPACE}"]}),
        ("args order", {"args": ["${WORKSPACE}", "mcp-server-filesystem==1.2.0"]}),
        ("env_allowlist", {"env_allowlist": ["PATH", "LANG", "LC_ALL"]}),
        ("env value", {"env": {"MCP_FS_READONLY": "false"}}),
        ("env extra key", {"env": {"MCP_FS_READONLY": "true", "EXTRA": "1"}}),
        ("secrets reference", {"secrets": {"GITHUB_PERSONAL_ACCESS_TOKEN": "env:OTHER_TOKEN"}}),
        ("secrets target key", {"secrets": {"OTHER_TARGET": "env:GITHUB_PAT"}}),
        ("integrity guarantee", {"integrity": {"guarantee": "dev_unpinned"}}),
        ("integrity package_manager", {"integrity": {"guarantee": "version_pinned"}}),
        ("integrity oci_digest", {"integrity": {"guarantee": "artifact_pinned", "oci_digest": _A}}),
        (
            "integrity binary_digests",
            {"integrity": {"guarantee": "artifact_pinned", "binary_digests": {"linux/amd64": _B}}},
        ),
        (
            "integrity binary_digests value",
            {
                "integrity": {
                    "guarantee": "artifact_pinned",
                    "binary_digests": {"linux/amd64": _B, "darwin/arm64": _C},
                }
            },
        ),
    ],
)
def test_every_l1_field_change_flips_the_hash(tmp_path: Path, label: str, mutation: dict) -> None:
    baseline = compute_l1_launch_hash(_load(tmp_path, _server()))
    assert compute_l1_launch_hash(_load(tmp_path, _server(**mutation))) != baseline, label


@pytest.mark.parametrize(
    "label, first, second",
    [
        ("env_allowlist order", {"env_allowlist": ["PATH", "LANG"]}, {"env_allowlist": ["LANG", "PATH"]}),
        ("env key order", {"env": {"A": "1", "B": "2"}}, {"env": {"B": "2", "A": "1"}}),
        ("isolation is not part of L1", {}, {"isolation": "per-workspace"}),
        (
            "binary_digests key order",
            {"integrity": {"guarantee": "artifact_pinned", "binary_digests": {"linux/amd64": _B, "darwin/arm64": _C}}},
            {"integrity": {"guarantee": "artifact_pinned", "binary_digests": {"darwin/arm64": _C, "linux/amd64": _B}}},
        ),
    ],
)
def test_irrelevant_changes_keep_the_hash(tmp_path: Path, label: str, first: dict, second: dict) -> None:
    assert compute_l1_launch_hash(_load(tmp_path, _server(**first))) == compute_l1_launch_hash(
        _load(tmp_path, _server(**second))
    ), label


def test_l1_hash_ignores_resolved_secret_values_and_host_paths(tmp_path: Path) -> None:
    home_a, home_b = tmp_path / "alice", tmp_path / "bob"
    workspace_a, workspace_b = tmp_path / "repo-a", tmp_path / "repo-b"
    for directory in (home_a, home_b, workspace_a, workspace_b):
        directory.mkdir()

    def env(home: Path, token: str) -> dict[str, str]:
        return {
            **os.environ,
            "HOME": str(home),
            "DRONGO_STATE_DIR": str(home / "state"),
            "GITHUB_PAT": token,
        }

    server_a = _load(tmp_path, _server(), env=env(home_a, "ghp_first"), cwd=workspace_a)
    server_b = _load(tmp_path, _server(), env=env(home_b, "ghp_second"), cwd=workspace_b)
    assert compute_l1_launch_hash(server_a) == compute_l1_launch_hash(server_b)

    payload_text = canonicalize(build_l1_launch_payload(server_a)).decode("utf-8")
    assert "env:GITHUB_PAT" in payload_text
    assert "ghp_first" not in payload_text and "ghp_second" not in payload_text
    for host_path in (home_a, home_b, workspace_a, workspace_b, tmp_path):
        assert str(host_path) not in payload_text


def test_l1_hash_is_byte_identical_across_two_platform_environments(tmp_path: Path) -> None:
    """GT-06 (unit half): only ${HOME} differs between the two environments."""
    config_path = _write_config(tmp_path / "config", _server())
    mac_env = {**os.environ, "HOME": "/Users/alice", "XDG_CONFIG_HOME": "/Users/alice/.config"}
    linux_env = {**os.environ, "HOME": "/home/bob", "XDG_CONFIG_HOME": "/home/bob/.config"}

    mac_hash = compute_l1_launch_hash(load_config(config_path, env=mac_env).servers["filesystem"])
    linux_hash = compute_l1_launch_hash(load_config(config_path, env=linux_env).servers["filesystem"])
    assert mac_hash.encode("ascii") == linux_hash.encode("ascii")


def test_l1_sandbox_normalizes_defaults_sets_and_raw_placeholders(tmp_path: Path) -> None:
    first = {
        "enabled": True,
        "ro_paths": ["${WORKSPACE}", "${HOME}/runtime", "${WORKSPACE}"],
        "rw_paths": ["/output", "/output"],
        "deny_paths": ["${DRONGO_STATE_DIR}", "${HOME}/.ssh", "${DRONGO_STATE_DIR}"],
        "env_passthrough": ["Z", "A", "A"],
    }
    expected = {
        "enabled": True,
        "network": "none",
        "ro_paths": ["${HOME}/runtime", "${WORKSPACE}"],
        "rw_paths": ["/output"],
        "deny_paths": ["${DRONGO_STATE_DIR}", "${HOME}/.ssh"],
        "env_passthrough": ["A", "Z"],
    }
    local_env = {"HOME": "/home/first", "A": "first-value", "GITHUB_PAT": "first-secret"}
    other_env = {"HOME": "/Users/second", "A": "second-value", "GITHUB_PAT": "second-secret"}
    server = _load(tmp_path, _server(sandbox=first), env=local_env)
    other = _load(
        tmp_path, _server(sandbox=expected), env=other_env, cwd=tmp_path / "other"
    )
    payload = build_l1_launch_payload(server)
    assert payload["sandbox"] == expected
    assert set(payload) == {*L1_PAYLOAD_FIELDS, "sandbox"}
    assert compute_l1_launch_hash(server) == compute_l1_launch_hash(other)
    assert compute_l1_launch_hash(server) == jcs_sha256(payload)


@pytest.mark.parametrize(
    "changes",
    [
        {"enabled": True},
        {"network": "outbound"},
        {"ro_paths": ["/runtime"]},
        {"rw_paths": ["/output"]},
        {"deny_paths": ["${HOME}/private"]},
        {"env_passthrough": ["NODE_ENV"]},
    ],
)
def test_each_sandbox_l1_field_changes_hash(tmp_path: Path, changes: dict) -> None:
    server = _load(tmp_path, _server(sandbox={}))
    modified = _load(tmp_path, _server(sandbox=changes))
    assert compute_l1_launch_hash(server) != compute_l1_launch_hash(modified)


def test_l1_distinguishes_explicitly_disabled_sandbox_from_omission(tmp_path: Path) -> None:
    omitted = _load(tmp_path, _server())
    empty = _load(tmp_path, _server(sandbox={}))
    disabled = _load(tmp_path, _server(sandbox={"enabled": False, "network": "none"}))
    assert "sandbox" not in build_l1_launch_payload(omitted)
    assert compute_l1_launch_hash(omitted) != compute_l1_launch_hash(empty)
    assert compute_l1_launch_hash(empty) == compute_l1_launch_hash(disabled)
