"""GT-47: pool-key anti-cross-authorization invariant (SPEC-v0.3 §4.2).

Pool keys are forced to bind (server_name, l1_launch_hash, secret_fingerprint_sha256)
plus the isolation dimension — even under `isolation: shared`, a different secret
value or any L1 change must produce a different pool key.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from drongo.config import load_config, resolve_server_secrets
from drongo.integrity import (
    ISOLATION_PER_PROFILE,
    ISOLATION_PER_SESSION,
    ISOLATION_PER_WORKSPACE,
    ISOLATION_SHARED,
    compute_l1_launch_hash,
    derive_pool_key,
    fingerprint_secrets,
)

CONFIG_YAML = """\
schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers:
  local:
    transport: "stdio"
    command: "uvx"
    args: ["mcp-server-filesystem==1.2.0"]
    secrets:
      GITHUB_PERSONAL_ACCESS_TOKEN: "env:GITHUB_PAT"
    integrity:
      guarantee: "version_pinned"
      package_manager: "uvx"
    isolation: "shared"

  remote:
    transport: "streamable_http"
    url: "https://mcp.example.com/mcp"
    secrets:
      Authorization: "env:WEB_TOKEN"
    integrity:
      guarantee: "dev_unpinned"

profiles:
  default:
    servers: ["local", "remote"]
    allow: ["*"]
    deny: []

clients: {}
"""


def _load(tmp_path: Path):
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(CONFIG_YAML, encoding="utf-8")
    return load_config(cfg_path, cwd=tmp_path, env={"HOME": str(tmp_path)})


def _keys_for(server_name: str, fp: str, l1: str) -> dict[str, str]:
    """Pool keys for one (fingerprint, L1) pair under every isolation mode."""
    return {
        ISOLATION_PER_SESSION: derive_pool_key(
            server_name=server_name, l1_launch_hash=l1,
            secret_fingerprint_sha256=fp, isolation=ISOLATION_PER_SESSION, session_id="s-1",
        ),
        ISOLATION_PER_WORKSPACE: derive_pool_key(
            server_name=server_name, l1_launch_hash=l1,
            secret_fingerprint_sha256=fp, isolation=ISOLATION_PER_WORKSPACE, workspace_path="/repo",
        ),
        ISOLATION_PER_PROFILE: derive_pool_key(
            server_name=server_name, l1_launch_hash=l1,
            secret_fingerprint_sha256=fp, isolation=ISOLATION_PER_PROFILE, profile_name="coding",
        ),
        ISOLATION_SHARED: derive_pool_key(
            server_name=server_name, l1_launch_hash=l1,
            secret_fingerprint_sha256=fp, isolation=ISOLATION_SHARED,
        ),
    }


def test_gt47_local_stdio_pool_keys_bind_l1_and_secrets(tmp_path: Path) -> None:
    cfg = _load(tmp_path)
    server = cfg.servers["local"]
    env = {"HOME": str(tmp_path), "GITHUB_PAT": "ghp_local_secret_value"}

    resolved = resolve_server_secrets(server, env=env)
    fp = fingerprint_secrets(resolved)
    l1 = compute_l1_launch_hash(server)
    keys = _keys_for("local", fp, l1)

    # Four modes produce four distinct, stable keys
    assert len(set(keys.values())) == 4
    assert all(k.startswith("sha256:") for k in keys.values())
    assert keys == _keys_for("local", fp, l1)

    # Same env: reference, different resolved VALUE -> different fingerprint -> different pool
    fp_rotated = fingerprint_secrets(resolve_server_secrets(server, env={**env, "GITHUB_PAT": "ghp_rotated_value"}))
    assert fp_rotated != fp
    rotated = _keys_for("local", fp_rotated, l1)
    for mode in keys:
        assert rotated[mode] != keys[mode], f"shared-style pool leak via secret value for {mode}"

    # L1 change (secrets untouched) -> different pool in every mode
    mutated = cfg.servers["local"]
    from dataclasses import replace
    from drongo.config import IntegrityConfig

    l1_changed = compute_l1_launch_hash(
        replace(mutated, args=("mcp-server-filesystem==1.2.1",))
    )
    assert l1_changed != l1
    after_l1 = _keys_for("local", fp, l1_changed)
    for mode in keys:
        assert after_l1[mode] != keys[mode], f"pool leak across L1 change for {mode}"

    # Server rename -> different pool in every mode
    renamed = _keys_for("local2", fp, l1)
    for mode in keys:
        assert renamed[mode] != keys[mode]


def test_gt47_remote_pool_keys_bind_l1_and_secrets(tmp_path: Path) -> None:
    cfg = _load(tmp_path)
    server = cfg.servers["remote"]
    env = {"HOME": str(tmp_path), "WEB_TOKEN": "remote-token-v1"}

    fp = fingerprint_secrets(resolve_server_secrets(server, env=env))
    l1 = compute_l1_launch_hash(server)
    keys = _keys_for("remote", fp, l1)
    assert len(set(keys.values())) == 4

    # Remote L1 change: URL endpoint drift splits the pool even under shared
    from dataclasses import replace

    l1_new_url = compute_l1_launch_hash(replace(server, url="https://mcp.example.com/v2"))
    after = _keys_for("remote", fp, l1_new_url)
    for mode in keys:
        assert after[mode] != keys[mode]

    # Rotated remote credential value (same env: reference) splits the pool
    fp_new = fingerprint_secrets(resolve_server_secrets(server, env={**env, "WEB_TOKEN": "remote-token-v2"}))
    assert fp_new != fp
    after_secret = _keys_for("remote", fp_new, l1)
    for mode in keys:
        assert after_secret[mode] != keys[mode]


def test_gt47_shared_isolation_never_merges_different_servers_or_secrets(tmp_path: Path) -> None:
    """Even with isolation: shared on every server, nothing may share a pool key."""
    cfg = _load(tmp_path)
    env = {"HOME": str(tmp_path), "GITHUB_PAT": "v1", "WEB_TOKEN": "t1"}

    fps = {
        name: fingerprint_secrets(resolve_server_secrets(cfg.servers[name], env=env))
        for name in ("local", "remote")
    }
    l1s = {name: compute_l1_launch_hash(cfg.servers[name]) for name in ("local", "remote")}

    shared_keys = {
        name: derive_pool_key(
            server_name=name,
            l1_launch_hash=l1s[name],
            secret_fingerprint_sha256=fps[name],
            isolation=ISOLATION_SHARED,
        )
        for name in ("local", "remote")
    }
    assert shared_keys["local"] != shared_keys["remote"]

    # Same server, same L1, different secret VALUE (rotation) -> must not merge
    fps_rotated = dict(fps)
    fps_rotated["local"] = fingerprint_secrets(
        resolve_server_secrets(cfg.servers["local"], env={**env, "GITHUB_PAT": "v2"})
    )
    assert derive_pool_key(
        server_name="local", l1_launch_hash=l1s["local"],
        secret_fingerprint_sha256=fps_rotated["local"], isolation=ISOLATION_SHARED,
    ) != shared_keys["local"]


def test_gt47_missing_dimension_is_programming_error_and_no_plaintext_leaks(tmp_path: Path) -> None:
    cfg = _load(tmp_path)
    server = cfg.servers["local"]
    env = {"HOME": str(tmp_path), "GITHUB_PAT": "ghp_plain_value"}

    fp = fingerprint_secrets(resolve_server_secrets(server, env=env))
    key = derive_pool_key(
        server_name="local", l1_launch_hash=compute_l1_launch_hash(server),
        secret_fingerprint_sha256=fp, isolation=ISOLATION_SHARED,
    )
    assert "ghp_plain_value" not in key
    assert "ghp_plain_value" not in fp

    with pytest.raises(ValueError):
        derive_pool_key(
            server_name="local", l1_launch_hash="sha256:" + "0" * 64,
            secret_fingerprint_sha256=fp, isolation=ISOLATION_PER_SESSION,
        )
    # shared ignores session_id: extra kwargs must not raise or change the key
    assert derive_pool_key(
        server_name="local", l1_launch_hash="sha256:" + "0" * 64,
        secret_fingerprint_sha256=fp, isolation=ISOLATION_SHARED,
    ) == derive_pool_key(
        server_name="local", l1_launch_hash="sha256:" + "0" * 64,
        secret_fingerprint_sha256=fp, isolation=ISOLATION_SHARED, session_id="ignored",
    )
