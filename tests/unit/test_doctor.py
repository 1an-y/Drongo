"""Sandbox health reporting never spawns a configured upstream."""

import json

import pytest
import yaml

from drongo.cli import doctor
from drongo.config import ConfigError


@pytest.mark.parametrize("required", [False, True])
def test_doctor_reports_missing_backend_without_enabled_servers(sandbox, monkeypatch, required):
    sandbox.write_config(" {}\n", profiles_yaml="  default: {servers: [], allow: [], deny: []}\n")
    current = yaml.safe_load(sandbox.config_path.read_text())
    current["defaults"]["require_sandbox"] = required
    sandbox.config_path.write_text(json.dumps(current))

    async def missing(network):
        assert network == "none"
        raise ConfigError("fixture backend absent")

    monkeypatch.setattr(doctor, "probe_sandbox", missing)
    output = sandbox.run("doctor")
    assert output.code == (3 if required else 0)
    assert "UNAVAILABLE - fixture backend absent" in output.out
