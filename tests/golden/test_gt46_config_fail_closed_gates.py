"""GT-46: configuration Fail-Closed gates (SPEC-v0.3 §7, §2.1).

Non-loopback daemon bind hosts, plaintext http:// remote URLs and every other
v0.3 field violation must be rejected at load time with Exit Code 3 — never
accepted and never left dormant.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from drongo.config import EXIT_CONFIG_ERROR, ConfigError, load_config


def _write_and_load(tmp_path: Path, config: dict[str, Any]):
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return load_config(cfg_path, cwd=tmp_path, env={"HOME": str(tmp_path)})


def _base_config(servers: dict[str, Any], daemon: Any = None, profiles: Any = None) -> dict[str, Any]:
    config: dict[str, Any] = {
        "schema_version": "0.1",
        "defaults": {
            "profile": "default",
            "on_unknown_tool": "deny",
            "on_drift": "block",
            "on_list_changed": "reverify",
            "probe_timeout_ms": 8000,
            "audit_log": "${DRONGO_STATE_DIR}/audit.jsonl",
        },
        "servers": servers,
        "profiles": profiles
        or {
            "default": {"servers": list(servers), "allow": ["*"], "deny": []},
        },
        "clients": {},
    }
    if daemon is not None:
        config["daemon"] = daemon
    return config


_STDIO = {
    "transport": "stdio",
    "command": "uvx",
    "args": ["mcp-server-filesystem==1.2.0"],
    "integrity": {"guarantee": "version_pinned", "package_manager": "uvx"},
}

_REMOTE = {
    "transport": "streamable_http",
    "url": "https://mcp.example.com/mcp",
    "integrity": {"guarantee": "dev_unpinned"},
}


@pytest.mark.parametrize(
    "daemon",
    [
        {"http": {"enabled": True, "bind_host": "0.0.0.0", "bind_port": 8901}},
        {"http": {"enabled": False, "bind_host": "0.0.0.0"}},
        {"http": {"enabled": False, "bind_host": "192.168.1.10"}},
        {"http": {"enabled": False, "bind_host": "10.0.0.7"}},
        {"http": {"enabled": False, "bind_host": "example.com"}},
        {"http": {"enabled": True, "bind_host": "127.0.0.1"}},  # port required
        {"http": {"enabled": True, "bind_host": "127.0.0.1", "bind_port": 0}},
        {"http": {"enabled": True, "bind_host": "127.0.0.1", "bind_port": 65536}},
        {"http": {"enabled": True, "bind_host": "127.0.0.1", "bind_port": -1}},
        {"idle_ttl_ms": 0},
        {"idle_ttl_ms": -100},
        {"idle_ttl_ms": 2.5},
        {"http": {"enabled": True, "bind_host": "127.0.0.1", "bind_port": 8901, "tls": True}},
    ],
)
def test_gt46_non_loopback_or_invalid_daemon_bind_fails_exit_3(tmp_path: Path, daemon: dict) -> None:
    with pytest.raises(ConfigError) as exc_info:
        _write_and_load(tmp_path, _base_config({"filesystem": _STDIO}, daemon=daemon))
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


@pytest.mark.parametrize(
    "url, extra",
    [
        ("http://mcp.example.com/mcp", {}),  # plaintext, no exemption
        ("http://mcp.example.com/mcp", {"allow_insecure_http": True}),  # exemption, non-loopback
        ("http://192.168.1.10:9000/mcp", {"allow_insecure_http": True}),  # non-loopback LAN
        ("http://10.0.0.5/mcp", {"allow_insecure_http": True}),
        ("https://token@mcp.example.com/mcp", {}),  # userinfo
        ("https://user:pass@mcp.example.com/mcp", {}),  # userinfo with password
        ("gopher://mcp.example.com/mcp", {}),  # unknown scheme
        ("https://", {}),  # missing host
        ("https://mcp.example.com:99999/mcp", {}),  # out-of-range port
    ],
)
def test_gt46_remote_url_fail_closed_exit_3(tmp_path: Path, url: str, extra: dict) -> None:
    server = dict(_REMOTE, url=url, **extra)
    with pytest.raises(ConfigError) as exc_info:
        _write_and_load(tmp_path, _base_config({"web": server}))
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


@pytest.mark.parametrize(
    "server",
    [
        # stdio carrying remote-only fields
        dict(_STDIO, url="https://mcp.example.com/mcp"),
        dict(_STDIO, tls_spki_sha256="sha256:" + "a" * 64),
        dict(_STDIO, ca_bundle="/tmp/ca.pem"),
        dict(_STDIO, allow_insecure_http=True),
        # remote carrying stdio-only fields
        dict(_REMOTE, command="uvx"),
        dict(_REMOTE, args=["x"]),
        dict(_REMOTE, env={"A": "1"}),
        dict(_REMOTE, env_allowlist=["PATH"]),
        # invalid enum values
        dict(_STDIO, isolation="per_identity"),
        dict(_STDIO, isolation="session"),
    ],
)
def test_gt46_field_domain_violations_fail_exit_3(tmp_path: Path, server: dict) -> None:
    with pytest.raises(ConfigError) as exc_info:
        _write_and_load(tmp_path, _base_config({"srv": server}))
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


def test_gt46_discovery_mode_violation_fails_exit_3(tmp_path: Path) -> None:
    profiles = {"default": {"servers": ["filesystem"], "allow": ["*"], "deny": [], "discovery_mode": "lazy"}}
    with pytest.raises(ConfigError) as exc_info:
        _write_and_load(tmp_path, _base_config({"filesystem": _STDIO}, profiles=profiles))
    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


def test_gt46_valid_loopback_and_https_configs_load_with_defaults(tmp_path: Path) -> None:
    # https remote (default posture) loads fine
    cfg = _write_and_load(tmp_path, _base_config({"filesystem": _STDIO, "web": _REMOTE}))
    assert cfg.daemon.http.enabled is False
    assert cfg.daemon.http.bind_host == "127.0.0.1"
    assert cfg.daemon.idle_ttl_ms > 0
    assert cfg.servers["web"].isolation == "per-session"
    assert cfg.profiles["default"].discovery_mode == "eager"

    # loopback plaintext http under explicit exemption loads fine
    exempted = dict(
        _REMOTE,
        url="http://127.0.0.1:8080/mcp",
        allow_insecure_http=True,
    )
    cfg = _write_and_load(tmp_path, _base_config({"web": exempted}))
    assert cfg.servers["web"].url == "http://127.0.0.1:8080/mcp"

    # loopback daemon bind with explicit port loads fine
    cfg = _write_and_load(
        tmp_path,
        _base_config(
            {"filesystem": _STDIO},
            daemon={"http": {"enabled": True, "bind_host": "localhost", "bind_port": 8901}, "idle_ttl_ms": 1500},
        ),
    )
    assert cfg.daemon.http.enabled is True
    assert cfg.daemon.http.bind_host == "localhost"
    assert cfg.daemon.http.bind_port == 8901
    assert cfg.daemon.idle_ttl_ms == 1500
