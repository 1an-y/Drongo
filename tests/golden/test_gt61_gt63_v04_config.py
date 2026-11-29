"""M17 configuration acceptance for the v0.4 increment."""

import json
from pathlib import Path

import pytest
import yaml

from drongo.config import ConfigError, EXIT_CONFIG_ERROR, load_config, load_workspace_config
from drongo.config.loader import MINIMAL_CONFIG_YAML


def rule(**changes):
    return {
        "name": "workspace_path",
        "tool": "files.read_*",
        "argument": "input.path",
        "operator": "path_under",
        "value": "${WORKSPACE}/docs",
        "on_failure": "deny",
        **changes,
    }


def config_file(tmp_path):
    data = yaml.safe_load(MINIMAL_CONFIG_YAML)
    return tmp_path / "drongo.yaml", data


@pytest.mark.parametrize("ttl", [0, -1, False, None, 1.5, "60000"])
def test_gt61_rejects_invalid_lease_ttl(tmp_path: Path, ttl):
    path, data = config_file(tmp_path)
    data["defaults"]["max_lease_ttl_ms"] = ttl
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigError) as error:
        load_config(path)
    assert error.value.exit_code == EXIT_CONFIG_ERROR


@pytest.mark.parametrize("bad_rule", [
    rule(on_failure="allow"), rule(argument="input..path"), rule(tool="read"),
    rule(operator="exec"), rule(value="${HOME}/docs"), rule(value="/safe/../escape"),
    rule(operator="max_length", value=True), rule(operator="host_in", value=["https://example.test"]),
    rule(operator="in", value=[{}]), rule(operator="equals", value=[]),
])
def test_gt61_rejects_invalid_parameter_rule(tmp_path: Path, bad_rule):
    path, data = config_file(tmp_path)
    data["profiles"]["default"]["param_rules"] = [bad_rule]
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigError) as error:
        load_config(path)
    assert error.value.exit_code == EXIT_CONFIG_ERROR


@pytest.mark.parametrize("operator,value", [
    ("path_under", "${WORKSPACE}/docs"), ("host_in", ["example.test"]),
    ("host_not_in", ["example.test"]), ("equals", None), ("in", ["read", "list"]),
    ("not_in", ["write"]), ("glob", "report-*.txt"), ("max_length", 40),
])
def test_gt61_loads_parameter_operator(tmp_path: Path, operator, value):
    path, data = config_file(tmp_path)
    data["defaults"]["max_lease_ttl_ms"] = 5000
    data["profiles"]["default"]["param_rules"] = [rule(operator=operator, value=value)]
    path.write_text(json.dumps(data))
    config = load_config(path)
    assert config.defaults.max_lease_ttl_ms == 5000
    loaded, = config.profiles["default"].param_rules
    assert loaded.operator == operator and loaded.argument == ("input", "path")
    assert loaded.value == (tuple(value) if isinstance(value, list) else value)


def test_gt62_workspace_only_accepts_restrictions(tmp_path: Path):
    path = tmp_path / ".drongo.yaml"
    base = {"schema_version": "0.1"}
    path.write_text(json.dumps({**base, "extra_param_rules": [rule(on_failure="require_approval")]}))
    loaded, = load_workspace_config(path).extra_param_rules
    assert loaded.on_failure == "require_approval"
    for addition in (
        {"allow": ["*"]}, {"param_rules": [rule()]},
        {"extra_param_rules": [rule(on_failure="allow")]},
        {"extra_param_rules": [rule(), rule()]},
    ):
        path.write_text(json.dumps({**base, **addition}))
        with pytest.raises(ConfigError):
            load_workspace_config(path)


def test_gt63_v03_defaults_and_new_client_adapter_names(tmp_path: Path):
    path, data = config_file(tmp_path)
    path.write_text(MINIMAL_CONFIG_YAML)
    config = load_config(path)
    assert config.schema_version == "0.1"
    assert config.defaults.max_lease_ttl_ms == 3600000
    assert not config.profiles["default"].param_rules
    assert config.clients["pi"].enabled is False
    workspace = tmp_path / ".drongo.yaml"
    workspace.write_text('schema_version: "0.1"\n')
    assert not load_workspace_config(workspace).extra_param_rules
    for name in ("opencode", "antigravity", "zcode", "qoder", "pi", "hermes"):
        data["clients"][name] = {"adapter": name, "enabled": False, "config_path": {"linux": "/tmp/settings"}}
    path.write_text(json.dumps(data))
    assert set(load_config(path).clients) == set(data["clients"])
    data["clients"]["pi"]["adapter"] = "unknown-client"
    path.write_text(json.dumps(data))
    with pytest.raises(ConfigError):
        load_config(path)
