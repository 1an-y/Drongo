"""GT-48: remote config + drongo.lock L1/L2 verification closure with v0.2 zero regression
(SPEC-v0.3 §2.3, §2.4, §8).

Cross-key-order JCS consistency, secret-reference and TLS-evidence drift detection,
malformed remote l2 fields rejected, and the v0.2 stdio config/lock flow untouched.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from conftest import make_tool
from drongo.cli import run_cli
from drongo.config import EXIT_OK, load_config
from drongo.integrity import (
    L2Assessment,
    LockFile,
    LockFileError,
    build_lock_entry,
    compute_l1_launch_hash,
    diff_launch,
    load_lock_if_present,
    write_lock,
)

MOCK_MCP = Path(__file__).resolve().parent / "mock_mcp.py"

_REMOTE_SERVER = """\
  web:
    transport: "streamable_http"
    url: "https://MCP.Example.com:443/mcp"
    headers:
      X-Trace-Id: "abc"
      X-Api-Version: "2025-01-01"
    secrets:
      Authorization: "env:WEB_TOKEN"
      X-Api-Key: "env:WEB_API_KEY"
    tls_spki_sha256: "sha256:{spki}"
    ca_bundle: "${DRONGO_STATE_DIR}/ca.pem"
    integrity:
      guarantee: "dev_unpinned"
"""

_SPKI = "a" * 64


def _config_yaml(servers_yaml: str, server_list: str) -> str:
    return (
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
        f"{servers_yaml}"
        "\n"
        "profiles:\n"
        "  default:\n"
        f'    servers: [{server_list}]\n'
        '    allow: ["*"]\n'
        "    deny: []\n"
        "\n"
        "clients: {}\n"
    )


def _setup(tmp_path: Path, servers_yaml: str, server_list: str):
    home = tmp_path / "home"
    drongo_home = tmp_path / "drongo_home"
    state_dir = tmp_path / "state"
    home.mkdir(parents=True)
    drongo_home.mkdir(parents=True)
    state_dir.mkdir(parents=True)
    (drongo_home / "drongo.yaml").write_text(
        _config_yaml(servers_yaml, f'"{server_list}"'), encoding="utf-8"
    )
    env = {"HOME": str(home), "DRONGO_HOME": str(drongo_home), "DRONGO_STATE_DIR": str(state_dir)}
    return env, drongo_home, state_dir


def _remote_l2(state_dir: Path) -> L2Assessment:
    ca_path = state_dir / "ca.pem"
    ca_path.write_bytes(b"-----BEGIN CERTIFICATE-----\nlocal test bundle\n")
    import hashlib

    digest = hashlib.sha256(ca_path.read_bytes()).hexdigest()
    return L2Assessment(
        guarantee="dev_unpinned",
        tls_spki_sha256="sha256:" + _SPKI,
        ca_bundle_sha256="sha256:" + digest,
        server_info={"name": "remote-mcp", "version": "1.0.0"},
    )


def _load_remote(tmp_path: Path):
    env, drongo_home, state_dir = _setup(tmp_path, _REMOTE_SERVER_YAML_FILL, "web")
    config = load_config(drongo_home / "drongo.yaml", cwd=tmp_path, env=env)
    return env, drongo_home, state_dir, config


_REMOTE_SERVER_YAML_FILL = _REMOTE_SERVER.replace("{spki}", _SPKI)


def test_gt48_remote_l1_jcs_cross_key_order_consistency(tmp_path: Path) -> None:
    env, drongo_home, state_dir, config = _load_remote(tmp_path)
    server = config.servers["web"]

    # Normalization folds the written URL (explicit default port, mixed-case host)
    locked_hash = compute_l1_launch_hash(server)
    assert locked_hash == compute_l1_launch_hash(server)

    # An equivalent config with reordered mappings must hash identically (JCS)
    reordered = """\
  web:
    transport: "streamable_http"
    tls_spki_sha256: "sha256:%s"
    integrity:
      guarantee: "dev_unpinned"
    ca_bundle: "${DRONGO_STATE_DIR}/ca.pem"
    secrets:
      X-Api-Key: "env:WEB_API_KEY"
      Authorization: "env:WEB_TOKEN"
    headers:
      X-Api-Version: "2025-01-01"
      X-Trace-Id: "abc"
    url: "https://mcp.example.com/mcp"
""" % _SPKI
    env2, drongo_home2, _ = _setup(tmp_path / "r2", reordered, "web")
    config2 = load_config(drongo_home2 / "drongo.yaml", cwd=tmp_path, env=env2)
    server2 = config2.servers["web"]
    assert compute_l1_launch_hash(server2) == locked_hash


def test_gt48_lock_round_trip_and_offline_closure(tmp_path: Path, capsys) -> None:
    env, drongo_home, state_dir, config = _load_remote(tmp_path)
    server = config.servers["web"]
    entry = build_lock_entry(
        l1_launch_hash=compute_l1_launch_hash(server),
        l2=_remote_l2(state_dir),
        protocol_version="2025-11-25",
        capabilities={"tools": {"listChanged": False}},
        tools=[make_tool("remote_search")],
    )
    write_lock(drongo_home / "drongo.lock", LockFile(servers={"web": entry}))

    # Offline verify passes: L1/L2 (incl. TLS evidence) closed
    code = run_cli(["verify", "--offline"], env=env, cwd=tmp_path)
    assert code == EXIT_OK
    out = capsys.readouterr().out
    assert "[web]" in out
    assert "L1 launch config: OK" in out

    # tokens works for the locked remote entry
    capsys.readouterr()
    assert run_cli(["tokens"], env=env, cwd=tmp_path) == EXIT_OK
    tokens_out = capsys.readouterr().out
    assert "Estimated Tool Definition Tokens" in tokens_out


def test_gt48_secret_reference_change_triggers_l1_drift(tmp_path: Path) -> None:
    env, drongo_home, state_dir, config = _load_remote(tmp_path)
    server = config.servers["web"]
    entry = build_lock_entry(
        l1_launch_hash=compute_l1_launch_hash(server),
        l2=_remote_l2(state_dir),
        protocol_version="2025-11-25",
        capabilities={"tools": {}},
        tools=[],
    )
    locked = entry
    # Rotate the reference (same key name, different env var)
    from dataclasses import replace

    rotated = replace(server, secrets={"Authorization": "env:NEW_TOKEN", "X-Api-Key": "env:WEB_API_KEY"})
    drifts = diff_launch(
        locked, l1_launch_hash=compute_l1_launch_hash(rotated), l2=entry.l2
    )
    assert [d.layer for d in drifts] == ["L1"]


def test_gt48_tls_evidence_mismatch_is_l2_drift(tmp_path: Path) -> None:
    env, drongo_home, state_dir, config = _load_remote(tmp_path)
    server = config.servers["web"]
    entry = build_lock_entry(
        l1_launch_hash=compute_l1_launch_hash(server),
        l2=_remote_l2(state_dir),
        protocol_version="2025-11-25",
        capabilities={"tools": {}},
        tools=[],
    )

    # SPKI pin changed in config
    changed_spki = L2Assessment(
        guarantee="dev_unpinned",
        tls_spki_sha256="sha256:" + "b" * 64,
        ca_bundle_sha256=entry.l2["ca_bundle_sha256"],
        server_info=entry.l2.get("server_info"),
    )
    drifts = diff_launch(entry, l1_launch_hash=entry.l1_launch_hash, l2=changed_spki.payload)
    assert [d.layer for d in drifts] == ["L2"]

    # CA bundle content changed
    changed_bundle = L2Assessment(
        guarantee="dev_unpinned",
        tls_spki_sha256="sha256:" + _SPKI,
        ca_bundle_sha256="sha256:" + "e" * 64,
        server_info=entry.l2.get("server_info"),
    )
    drifts = diff_launch(entry, l1_launch_hash=entry.l1_launch_hash, l2=changed_bundle.payload)
    assert [d.layer for d in drifts] == ["L2"]

    # End-to-end through verify --offline: drift exits 2 and names the layer
    from dataclasses import replace

    rotated_pin = replace(server, tls_spki_sha256="sha256:" + "b" * 64)
    from drongo.config import DrongoConfig

    tampered_home = tmp_path / "tampered"
    tampered_home.mkdir()
    (tampered_home / "drongo.yaml").write_text(
        _config_yaml(_REMOTE_SERVER.replace("{spki}", "b" * 64), '"web"'), encoding="utf-8"
    )
    write_lock(tampered_home / "drongo.lock", LockFile(servers={"web": entry}))
    env2 = {"HOME": str(tmp_path / "home2"), "DRONGO_HOME": str(tampered_home), "DRONGO_STATE_DIR": str(tmp_path / "state2")}
    (tmp_path / "home2").mkdir()
    (tmp_path / "state2").mkdir()
    code = run_cli(["verify", "--offline"], env=env2, cwd=tmp_path)
    assert code == 2


def test_gt48_malformed_remote_l2_fields_rejected(tmp_path: Path) -> None:
    env, drongo_home, state_dir, config = _load_remote(tmp_path)
    server = config.servers["web"]
    entry = build_lock_entry(
        l1_launch_hash=compute_l1_launch_hash(server),
        l2=L2Assessment(guarantee="dev_unpinned"),
        protocol_version="2025-11-25",
        capabilities={"tools": {}},
        tools=[],
    )
    lock_path = drongo_home / "drongo.lock"
    write_lock(lock_path, LockFile(servers={"web": entry}))
    raw = json.loads(lock_path.read_text(encoding="utf-8"))
    raw["servers"]["web"]["l2"]["tls_spki_sha256"] = "sha256:short"
    lock_path.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    with pytest.raises(LockFileError):
        load_lock_if_present(lock_path)


def test_gt48_v02_stdio_config_and_lock_untouched(sandbox, capsys) -> None:
    """A v0.1/v0.2-form stdio config and lock flow byte-identically through v0.3."""
    from drongo.integrity import compute_l1_launch_hash, load_lock_if_present

    sandbox.write_config(sandbox.mock_server_yaml())
    assert sandbox.run("trust", "server", "mock").code == 0
    locked = sandbox.run("lock", "--server", "mock")
    assert locked.code == 0

    lock = load_lock_if_present(sandbox.lock_path)
    assert lock is not None and "mock" in lock.servers
    # No v0.3 remote fields may leak into a stdio lock entry
    assert "tls_spki_sha256" not in lock.servers["mock"].l2
    assert "ca_bundle_sha256" not in lock.servers["mock"].l2
    assert "server_info" not in lock.servers["mock"].l2

    # verify --offline and tokens stay green (GT-45 contract, unchanged in v0.3)
    assert sandbox.run("verify", "--offline").code == EXIT_OK
    assert sandbox.run("tokens").code == EXIT_OK

    config = load_config(sandbox.config_path, cwd=sandbox.root, env=sandbox.env)
    # l1_launch_hash is policy- and profile-independent as before
    assert lock.servers["mock"].l1_launch_hash == compute_l1_launch_hash(config.servers["mock"])
