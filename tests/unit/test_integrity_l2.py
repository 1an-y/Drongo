"""Unit tests for the L2 four-level guarantee model (honest reporting, never overclaimed)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

from drongo.config import EXIT_CONFIG_ERROR, ConfigError, ServerConfig, load_config
from drongo.integrity import (
    GUARANTEE_ARTIFACT_PINNED,
    GUARANTEE_DEV_UNPINNED,
    GUARANTEE_ENVIRONMENT_PINNED,
    GUARANTEE_LEVELS,
    GUARANTEE_VERSION_PINNED,
    STATE_DRIFT,
    STATE_OK,
    STATE_UNVERIFIED,
    L2Assessment,
    assess_l2,
    check_host_binary_digest,
    describe_l2,
    ensure_lockable,
)

_A = "sha256:" + "a" * 64
_B = "sha256:" + "b" * 64


def _load(tmp_path: Path, **server: object) -> ServerConfig:
    config_path = tmp_path / "drongo.yaml"
    config_path.write_text(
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
                "servers": {"srv": {"transport": "stdio", "command": "tool", **server}},
                "profiles": {"default": {"description": "d", "servers": ["srv"], "allow": [], "deny": []}},
                "clients": {},
            }
        ),
        encoding="utf-8",
    )
    return load_config(config_path, cwd=tmp_path, env={**os.environ, "DRONGO_STATE_DIR": str(tmp_path)}).servers["srv"]


def _assess(tmp_path: Path, **server: object) -> L2Assessment:
    return assess_l2(_load(tmp_path, **server))


def test_level_order_is_weakest_to_strongest() -> None:
    assert GUARANTEE_LEVELS == (
        GUARANTEE_DEV_UNPINNED,
        GUARANTEE_VERSION_PINNED,
        GUARANTEE_ARTIFACT_PINNED,
        GUARANTEE_ENVIRONMENT_PINNED,
    )


def test_four_levels_are_reported_as_four_distinct_honest_states(tmp_path: Path) -> None:
    dev = _assess(tmp_path, integrity={"guarantee": "dev_unpinned"})
    version = _assess(
        tmp_path,
        command="uvx",
        args=["mcp-server-filesystem==1.2.0"],
        integrity={"guarantee": "version_pinned", "package_manager": "uvx"},
    )
    artifact = _assess(
        tmp_path,
        integrity={"guarantee": "artifact_pinned", "binary_digests": {"linux/amd64": _A}},
    )
    reserved = _assess(tmp_path, integrity={"guarantee": "environment_pinned"})

    descriptions = {describe_l2(level) for level in (dev, version, artifact, reserved)}
    assert len(descriptions) == 4
    assert describe_l2(dev).startswith("dev_unpinned - LOWEST")
    assert describe_l2(version).startswith("version_pinned (uvx) - WEAK")
    assert "NOT an artifact hash" in describe_l2(version)
    assert "'mcp-server-filesystem' == '1.2.0'" in describe_l2(version)
    assert describe_l2(artifact).startswith("artifact_pinned - STRONGER")
    assert "immutable sha256 digest(s)" in describe_l2(artifact)
    assert "environment_pinned - RESERVED" in describe_l2(reserved)

    assert dev.payload == {"guarantee": "dev_unpinned"}
    assert version.payload == {
        "guarantee": "version_pinned",
        "package_manager": "uvx",
        "package": "mcp-server-filesystem",
        "version": "1.2.0",
    }
    assert artifact.payload == {"guarantee": "artifact_pinned", "binary_digests": {"linux/amd64": _A}}
    assert reserved.payload == {"guarantee": "environment_pinned"}


@pytest.mark.parametrize(
    "package_manager, args, expected",
    [
        ("uvx", ["mcp-server-filesystem==1.2.0", "${WORKSPACE}"], ("mcp-server-filesystem", "1.2.0")),
        ("uvx", ["mcp_server@1.2.3", "--flag"], ("mcp_server", "1.2.3")),
        ("uvx", ["--from", "pkg==0.9.1", "${WORKSPACE}"], ("pkg", "0.9.1")),
        ("uvx", ["--from=pkg==1.0.0rc1"], ("pkg", "1.0.0rc1")),
        ("uvx", ["pkg[extra]==1.0.0"], ("pkg", "1.0.0")),
        ("uvx", ["pkg==1.0.0.post1"], ("pkg", "1.0.0.post1")),
        ("npx", ["-y", "@modelcontextprotocol/server-github@0.6.2"], ("@modelcontextprotocol/server-github", "0.6.2")),
        ("npx", ["--package", "typescript@5.0.4", "tsc"], ("typescript", "5.0.4")),
        ("npx", ["-p=cowsay@1.5.0", "cowsay"], ("cowsay", "1.5.0")),
        ("npx", ["server-github@1.2.3-beta.1+build.5"], ("server-github", "1.2.3-beta.1+build.5")),
    ],
)
def test_exact_uvx_and_npx_pins_are_parsed(
    tmp_path: Path, package_manager: str, args: list[str], expected: tuple[str, str]
) -> None:
    assessment = _assess(
        tmp_path,
        command=package_manager,
        args=args,
        integrity={"guarantee": "version_pinned", "package_manager": package_manager},
    )
    assert (assessment.package, assessment.version) == expected
    assert assessment.substantiated


@pytest.mark.parametrize(
    "label, server",
    [
        ("npm range ^", {"command": "npx", "args": ["-y", "pkg@^1.0.0"], "integrity": {"guarantee": "version_pinned", "package_manager": "npx"}}),
        ("npm range x", {"command": "npx", "args": ["pkg@1.x"], "integrity": {"guarantee": "version_pinned", "package_manager": "npx"}}),
        ("npm latest", {"command": "npx", "args": ["pkg@latest"], "integrity": {"guarantee": "version_pinned", "package_manager": "npx"}}),
        ("npm no version", {"command": "npx", "args": ["-y", "pkg"], "integrity": {"guarantee": "version_pinned", "package_manager": "npx"}}),
        ("npm two packages", {"command": "npx", "args": ["-p", "a@1.0.0", "-p", "b@2.0.0"], "integrity": {"guarantee": "version_pinned", "package_manager": "npx"}}),
        ("uvx wildcard", {"command": "uvx", "args": ["pkg==1.2.*"], "integrity": {"guarantee": "version_pinned", "package_manager": "uvx"}}),
        ("uvx range", {"command": "uvx", "args": ["pkg>=1.0"], "integrity": {"guarantee": "version_pinned", "package_manager": "uvx"}}),
        ("uvx no version", {"command": "uvx", "args": ["pkg"], "integrity": {"guarantee": "version_pinned", "package_manager": "uvx"}}),
        ("unknown manager", {"command": "pip", "args": ["pkg==1.0.0"], "integrity": {"guarantee": "version_pinned", "package_manager": "pip"}}),
        ("no manager", {"command": "uvx", "args": ["pkg==1.0.0"], "integrity": {"guarantee": "version_pinned"}}),
    ],
)
def test_version_pinned_without_an_exact_pin_is_unsubstantiated(
    tmp_path: Path, label: str, server: dict
) -> None:
    assessment = _assess(tmp_path, **server)
    assert not assessment.substantiated, label
    assert assessment.guarantee == GUARANTEE_VERSION_PINNED  # never silently downgraded
    assert "UNSUBSTANTIATED" in describe_l2(assessment)
    with pytest.raises(ConfigError) as exc_info:
        ensure_lockable(assessment, server_name="srv")
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


def test_artifact_pinned_needs_a_digest(tmp_path: Path) -> None:
    oci = _assess(tmp_path, integrity={"guarantee": "artifact_pinned", "oci_digest": _A})
    binary = _assess(tmp_path, integrity={"guarantee": "artifact_pinned", "binary_digests": {"linux/amd64": _A}})
    empty = _assess(tmp_path, integrity={"guarantee": "artifact_pinned"})

    assert oci.substantiated and oci.payload["oci_digest"] == _A
    assert binary.substantiated and "detects binary content replacement" in describe_l2(binary)
    assert "image content is resolved by the container runtime" in describe_l2(oci)
    assert not empty.substantiated
    with pytest.raises(ConfigError, match="neither oci_digest nor binary_digests"):
        ensure_lockable(empty, server_name="srv")


def test_environment_pinned_is_reserved_and_cannot_be_locked(tmp_path: Path) -> None:
    reserved = _assess(tmp_path, integrity={"guarantee": "environment_pinned"})
    assert not reserved.substantiated
    with pytest.raises(ConfigError, match="reserved for a future version"):
        ensure_lockable(reserved, server_name="srv")


def test_dev_unpinned_and_substantiated_levels_are_lockable(tmp_path: Path) -> None:
    ensure_lockable(_assess(tmp_path, integrity={"guarantee": "dev_unpinned"}), server_name="srv")
    ensure_lockable(
        _assess(
            tmp_path,
            command="uvx",
            args=["pkg==1.0.0"],
            integrity={"guarantee": "version_pinned", "package_manager": "uvx"},
        ),
        server_name="srv",
    )


def test_host_binary_digest_check_states(tmp_path: Path) -> None:
    none_mapped = _assess(tmp_path, integrity={"guarantee": "artifact_pinned", "oci_digest": _A})
    assert check_host_binary_digest(none_mapped, host_platform="linux/amd64", local_sha256=_B) is None

    pinned = _assess(
        tmp_path,
        integrity={"guarantee": "artifact_pinned", "binary_digests": {"linux/amd64": _A}},
    )
    assert check_host_binary_digest(pinned, host_platform="linux/amd64", local_sha256=_A) == (
        STATE_OK,
        "host binary digest matches binary_digests['linux/amd64'] (" + _A + ")",
    )
    drift = check_host_binary_digest(pinned, host_platform="linux/amd64", local_sha256=_B)
    assert drift[0] == STATE_DRIFT and "binary_digests['linux/amd64'] is" in drift[1]
    missing_platform = check_host_binary_digest(pinned, host_platform="darwin/arm64", local_sha256=_A)
    assert missing_platform[0] == STATE_UNVERIFIED and "no binary_digests entry" in missing_platform[1]
    no_local = check_host_binary_digest(
        pinned, host_platform="linux/amd64", local_sha256=None, local_error="not found"
    )
    assert no_local[0] == STATE_UNVERIFIED and "not found" in no_local[1]


def test_assessment_payload_is_order_independent_for_digest_mappings(tmp_path: Path) -> None:
    first = _assess(
        tmp_path,
        integrity={"guarantee": "artifact_pinned", "binary_digests": {"linux/amd64": _A, "darwin/arm64": _B}},
    )
    second = _assess(
        tmp_path,
        integrity={"guarantee": "artifact_pinned", "binary_digests": {"darwin/arm64": _B, "linux/amd64": _A}},
    )
    assert first.payload == second.payload
    assert list(first.payload["binary_digests"]) == ["darwin/arm64", "linux/amd64"]
