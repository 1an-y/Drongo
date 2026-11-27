"""GT-06: cross-platform L1 has no drift.

Two machines that differ only in ${HOME} and ${WORKSPACE} must compute a byte-identical
l1_launch_hash, because L1 hashes the raw unexpanded config, never resolved host paths.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from conftest import DrongoSandbox
from drongo.config import load_config
from drongo.integrity import build_l1_launch_payload, canonicalize, compute_l1_launch_hash

# The same drongo.yaml on both machines; only the environment differs.
MACHINES = {
    "macos": {"home": "/Users/alice", "workspace": "Projects/repo"},
    "linux": {"home": "/home/bob", "workspace": "work/repo"},
}


def test_gt06_l1_launch_hash_is_identical_when_only_home_and_workspace_differ(
    sandbox: DrongoSandbox, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml(
            env={"CONFIG_DIR": "${HOME}/.config/tool", "ROOT": "${WORKSPACE}"},
            extra_args=["--launch-spec", "${HOME}/data", "--launch-spec", "${WORKSPACE}/src"],
        )
    )

    hashes: dict[str, str] = {}
    payloads: dict[str, bytes] = {}
    expanded: dict[str, tuple[str, ...]] = {}
    recorded: dict[str, str] = {}
    for machine, paths in MACHINES.items():
        sandbox.env["HOME"] = paths["home"]
        workspace_dir = tmp_path / machine / paths["workspace"]
        workspace_dir.mkdir(parents=True)
        monkeypatch.chdir(workspace_dir)

        server = load_config(sandbox.config_path, cwd=workspace_dir, env=sandbox.env).servers["mock"]
        hashes[machine] = compute_l1_launch_hash(server)
        payloads[machine] = canonicalize(build_l1_launch_payload(server))
        expanded[machine] = server.expand_args(
            {"HOME": paths["home"], "WORKSPACE": str(workspace_dir.resolve())}
        )

        trusted = sandbox.run("trust", "server", "mock")
        assert trusted.code == 0, trusted.err
        recorded[machine] = sandbox.state_json("trusted-servers.json")["servers"]["mock"]["l1_launch_hash"]

    assert hashes["macos"].encode("ascii") == hashes["linux"].encode("ascii")
    assert payloads["macos"] == payloads["linux"]
    assert expanded["macos"] != expanded["linux"]  # the environments really do resolve differently
    assert recorded == {"macos": hashes["macos"], "linux": hashes["linux"]}


def test_gt06_a_literal_host_path_would_drift(sandbox: DrongoSandbox) -> None:
    """Control: the equality above comes from hashing raw placeholders, not from ignoring args."""
    hashes = {}
    for machine, paths in MACHINES.items():
        sandbox.write_config(
            sandbox.mock_server_yaml(extra_args=["--launch-spec", f"{paths['home']}/data"])
        )
        hashes[machine] = compute_l1_launch_hash(
            load_config(sandbox.config_path, env=sandbox.env).servers["mock"]
        )
    assert hashes["macos"] != hashes["linux"]
