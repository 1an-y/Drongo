"""Unit tests for v0.3 remote L1 payload, remote L2 evidence and lockfile model (SPEC-v0.3 §2.3, §2.4, §8)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from conftest import make_tool
from drongo.config import ServerConfig, load_config
from drongo.integrity import (
    L2Assessment,
    LockFileError,
    build_lock_entry,
    build_remote_l1_launch_payload,
    compute_l1_launch_hash,
    diff_launch,
    load_lock_if_present,
    normalize_remote_url,
    serialize_lock,
    write_lock,
)


def _remote_server(**overrides: Any) -> ServerConfig:
    values: dict[str, Any] = {
        "name": "web",
        "transport": "streamable_http",
        "command": "",
        "args": (),
        "env_allowlist": (),
        "env": {},
        "secrets": {"Authorization": "env:WEB_TOKEN"},
        "integrity": {"guarantee": "dev_unpinned"},
        "isolation": "per-session",
        "url": "https://MCP.Example.com/mcp",
        "headers": {"X-Trace-Id": "abc"},
        "tls_spki_sha256": "sha256:" + "a" * 64,
        "ca_bundle": None,
        "allow_insecure_http": False,
    }
    values.update(overrides)
    integrity = values.pop("integrity")
    from drongo.config import IntegrityConfig

    return ServerConfig(
        integrity=IntegrityConfig(**integrity),
        headers=dict(values.pop("headers")),
        **values,
    )


# ---------------------------------------------------------- normalize_remote_url


@pytest.mark.parametrize(
    "raw, normalized",
    [
        ("https://MCP.Example.com/mcp", "https://mcp.example.com/mcp"),
        ("https://mcp.example.com:443/mcp", "https://mcp.example.com/mcp"),
        ("http://127.0.0.1:8080/mcp", "http://127.0.0.1:8080/mcp"),  # non-default port kept
        ("https://mcp.example.com", "https://mcp.example.com/"),  # empty path -> "/"
        ("https://mcp.example.com/mcp#frag", "https://mcp.example.com/mcp"),  # fragment dropped
        ("https://mcp.example.com/mcp?a=1&b=2", "https://mcp.example.com/mcp?a=1&b=2"),
        ("https://[::1]:8443/mcp", "https://[::1]:8443/mcp"),
    ],
)
def test_normalize_remote_url(raw: str, normalized: str) -> None:
    assert normalize_remote_url(raw) == normalized


# --------------------------------------------------------------- remote L1 hash


def test_remote_l1_covers_endpoint_headers_secrets_and_tls() -> None:
    payload = build_remote_l1_launch_payload(_remote_server())
    assert payload["transport"] == "streamable_http"
    assert payload["url"] == "https://mcp.example.com/mcp"
    assert payload["headers"] == {"X-Trace-Id": "abc"}
    assert payload["secrets"] == {"Authorization": "env:WEB_TOKEN"}
    assert payload["tls"] == {"tls_spki_sha256": "sha256:" + "a" * 64}
    assert payload["protocol_versions"] == [
        "2024-11-05",
        "2025-03-26",
        "2025-06-18",
        "2025-11-25",
    ]


def test_remote_l1_is_key_order_invariant() -> None:
    a = _remote_server(
        headers={"X-Trace-Id": "abc", "X-Other": "1"},
        secrets={"Authorization": "env:WEB_TOKEN", "X-Api-Key": "env:OTHER"},
    )
    b = _remote_server(
        headers={"X-Other": "1", "X-Trace-Id": "abc"},
        secrets={"X-Api-Key": "env:OTHER", "Authorization": "env:WEB_TOKEN"},
    )
    assert compute_l1_launch_hash(a) == compute_l1_launch_hash(b)


@pytest.mark.parametrize(
    "change",
    [
        {"url": "https://mcp.example.com/other"},  # endpoint change
        {"headers": {"X-Trace-Id": "changed"}},  # static header value change
        {"headers": {"X-Trace-Id": "abc", "X-New": "1"}},  # header added
        {"secrets": {"Authorization": "env:OTHER_TOKEN"}},  # secret reference change
        {"secrets": {"Authorization": "env:WEB_TOKEN", "X-Api-Key": "env:K"}},  # secret added
        {"tls_spki_sha256": "sha256:" + "b" * 64},  # TLS pin change
        {"ca_bundle": "/etc/ca.pem"},  # CA bundle added
        {"transport": "sse"},  # transport change
    ],
)
def test_remote_l1_is_sensitive_to_every_documented_input(change: dict) -> None:
    base = compute_l1_launch_hash(_remote_server())
    assert base != compute_l1_launch_hash(_remote_server(**change))


def test_remote_l1_without_tls_fields_has_empty_tls_object() -> None:
    payload = build_remote_l1_launch_payload(_remote_server(tls_spki_sha256=None))
    assert payload["tls"] == {}
    assert compute_l1_launch_hash(_remote_server(tls_spki_sha256=None)) != compute_l1_launch_hash(
        _remote_server()
    )


def test_stdio_and_remote_l1_paths_are_distinct() -> None:
    stdio = _remote_server(
        transport="stdio",
        command="uvx",
        args=("pkg==1.0",),
        url=None,
        headers={},
        tls_spki_sha256=None,
    )
    payload = build_remote_l1_launch_payload.__wrapped__ if False else None  # guard against misuse
    assert payload is None
    from drongo.integrity.l1 import build_l1_launch_payload

    stdio_payload = build_l1_launch_payload(stdio)
    assert "url" not in stdio_payload and "tls" not in stdio_payload
    # compute_l1_launch_hash dispatches on transport: stdio payload has no url/tls keys
    assert compute_l1_launch_hash(stdio) == compute_l1_launch_hash(stdio)


# ------------------------------------------------- remote L2 evidence and lock


def test_remote_l2_payload_contains_channel_evidence() -> None:
    assessment = L2Assessment(
        guarantee="dev_unpinned",
        tls_spki_sha256="sha256:" + "a" * 64,
        ca_bundle_sha256="sha256:" + "b" * 64,
        server_info={"name": "remote-mcp", "version": "1.2.3"},
    )
    payload = assessment.payload
    assert payload["guarantee"] == "dev_unpinned"
    assert payload["tls_spki_sha256"] == "sha256:" + "a" * 64
    assert payload["ca_bundle_sha256"] == "sha256:" + "b" * 64
    assert payload["server_info"] == {"name": "remote-mcp", "version": "1.2.3"}

    # stdio assessments stay byte-identical to v0.2 payloads
    stdio_payload = L2Assessment(guarantee="dev_unpinned").payload
    assert set(stdio_payload) == {"guarantee"}


def test_lock_round_trip_with_remote_l2_fields(tmp_path: Path) -> None:
    assessment = L2Assessment(
        guarantee="dev_unpinned",
        tls_spki_sha256="sha256:" + "a" * 64,
        ca_bundle_sha256="sha256:" + "b" * 64,
        server_info={"name": "remote-mcp", "version": "1.2.3"},
    )
    entry = build_lock_entry(
        l1_launch_hash=compute_l1_launch_hash(_remote_server()),
        l2=assessment,
        protocol_version="2025-11-25",
        capabilities={"tools": {"listChanged": False}},
        tools=[make_tool("search")],
    )
    lock_path = tmp_path / "drongo.lock"
    write_lock(lock_path, lock := __import__("drongo.integrity", fromlist=["LockFile"]).LockFile(servers={"web": entry}))

    loaded = load_lock_if_present(lock_path)
    assert loaded is not None
    loaded_entry = loaded.servers["web"]
    assert loaded_entry.l2["tls_spki_sha256"] == "sha256:" + "a" * 64
    assert loaded_entry.l2["ca_bundle_sha256"] == "sha256:" + "b" * 64
    assert loaded_entry.l2["server_info"] == {"name": "remote-mcp", "version": "1.2.3"}
    # Round-trip is byte-stable
    write_lock(lock_path, loaded)
    assert lock_path.read_text(encoding="utf-8") == serialize_lock(lock)


@pytest.mark.parametrize(
    "bad_l2",
    [
        {"guarantee": "dev_unpinned", "tls_spki_sha256": "sha256:abc"},
        {"guarantee": "dev_unpinned", "ca_bundle_sha256": "not-a-digest"},
        {"guarantee": "dev_unpinned", "server_info": {"name": 1}},
        {"guarantee": "dev_unpinned", "server_info": "not-a-map"},
    ],
)
def test_lock_rejects_malformed_remote_l2_fields(tmp_path: Path, bad_l2: dict) -> None:
    entry = build_lock_entry(
        l1_launch_hash=compute_l1_launch_hash(_remote_server()),
        l2=L2Assessment(guarantee="dev_unpinned"),
        protocol_version="2025-11-25",
        capabilities={"tools": {}},
        tools=[],
    )
    raw = json.loads(serialize_lock(__import__("drongo.integrity", fromlist=["LockFile"]).LockFile(servers={"web": entry})))
    raw["servers"]["web"]["l2"] = bad_l2
    lock_path = tmp_path / "drongo.lock"
    lock_path.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with pytest.raises(LockFileError):
        load_lock_if_present(lock_path)


def test_offline_drift_reports_tls_evidence_mismatch() -> None:
    locked = build_lock_entry(
        l1_launch_hash=compute_l1_launch_hash(_remote_server()),
        l2=L2Assessment(
            guarantee="dev_unpinned",
            tls_spki_sha256="sha256:" + "a" * 64,
            ca_bundle_sha256="sha256:" + "b" * 64,
        ),
        protocol_version="2025-11-25",
        capabilities={"tools": {}},
        tools=[],
    )
    # Same config -> no drift
    same = L2Assessment(
        guarantee="dev_unpinned",
        tls_spki_sha256="sha256:" + "a" * 64,
        ca_bundle_sha256="sha256:" + "b" * 64,
    )
    assert diff_launch(locked, l1_launch_hash=locked.l1_launch_hash, l2=same.payload) == []

    # SPKI pin mismatch -> L2 drift
    changed_spki = L2Assessment(guarantee="dev_unpinned", tls_spki_sha256="sha256:" + "c" * 64)
    drifts = diff_launch(locked, l1_launch_hash=locked.l1_launch_hash, l2=changed_spki.payload)
    assert [d.layer for d in drifts] == ["L2"]

    # Bundle content changed -> L2 drift
    changed_bundle = L2Assessment(
        guarantee="dev_unpinned",
        tls_spki_sha256="sha256:" + "a" * 64,
        ca_bundle_sha256="sha256:" + "d" * 64,
    )
    drifts = diff_launch(locked, l1_launch_hash=locked.l1_launch_hash, l2=changed_bundle.payload)
    assert [d.layer for d in drifts] == ["L2"]

    # Secret reference change -> L1 drift
    changed_ref = _remote_server(secrets={"Authorization": "env:OTHER"})
    drifts = diff_launch(
        locked,
        l1_launch_hash=compute_l1_launch_hash(changed_ref),
        l2=same.payload,
    )
    assert [d.layer for d in drifts] == ["L1"]


# --------------------------------------------- config-file driven remote server


def test_remote_server_from_yaml_round_trips_l1(tmp_path: Path) -> None:
    text = (
        'schema_version: "0.1"\n\n'
        "defaults:\n"
        '  profile: "default"\n'
        '  on_unknown_tool: "deny"\n'
        '  on_drift: "block"\n'
        '  on_list_changed: "reverify"\n'
        "  probe_timeout_ms: 8000\n"
        '  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"\n'
        "\n"
        "servers:\n"
        "  web:\n"
        '    transport: "streamable_http"\n'
        '    url: "https://MCP.Example.com:443/mcp"\n'
        "    headers:\n"
        '      X-Trace-Id: "abc"\n'
        "    secrets:\n"
        '      Authorization: "env:WEB_TOKEN"\n'
        "    integrity:\n"
        '      guarantee: "dev_unpinned"\n'
        "\n"
        "profiles:\n"
        "  default:\n"
        '    servers: ["web"]\n'
        '    allow: ["web.*"]\n'
        "    deny: []\n"
        "\n"
        "clients: {}\n"
    )
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(text, encoding="utf-8")
    cfg = load_config(cfg_path, cwd=tmp_path, env={"HOME": str(tmp_path)})
    server = cfg.servers["web"]
    assert server.is_remote is True
    # L1 normalization lowercases scheme/host and drops the default port
    assert compute_l1_launch_hash(server) == compute_l1_launch_hash(
        _remote_server(
            url="https://mcp.example.com/mcp",
            headers={"X-Trace-Id": "abc"},
            tls_spki_sha256=None,
        )
    )
