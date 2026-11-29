"""GT-70 through GT-73: native client layouts through the shared CLI transaction."""

import json

import pytest
import yaml

import drongo.sync.engine as engine_module
from drongo.sync.engine import SyncEngine
from drongo.sync.errors import ERR_CONCURRENT_MODIFICATION

LAYOUTS = {
    "antigravity": ("mcpServers",),
    "hermes": ("mcp_servers",),
    "opencode": ("mcp",),
    "qoder": ("mcpServers",),
    "zcode": ("mcp", "servers"),
    "pi": ("mcpServers",),
}
SUPPORTED = tuple(LAYOUTS)
ENDPOINT = "http://127.0.0.1:43450"
SECRET = "m20-fixture-credential-never-in-output"


def _configure(sandbox, names, *, enabled=True):
    sandbox.write_config(sandbox.mock_server_yaml())
    path_map = {name: sandbox.root / f"{name}.{'yaml' if name == 'hermes' else 'json'}" for name in names}
    clients = {
        name: {
            "adapter": name, "enabled": enabled,
            "config_path": {"linux": str(path), "darwin": str(path)},
        }
        for name, path in path_map.items()
    }
    config = sandbox.config_path.read_text().removesuffix("clients: {}\n")
    sandbox.config_path.write_text(config + yaml.safe_dump({"clients": clients}))
    return path_map


def _write(path, name, entries):
    if name == "hermes":
        header = b'# comment and formatting\nmodel: {default: "test-model"}  # keep\n'
        data = header + yaml.safe_dump({"mcp_servers": entries}, sort_keys=False).encode()
    else:
        header = b'{\n "setting" : [ 1, 2 ],\n'
        tree = entries
        for key in reversed(LAYOUTS[name]):
            tree = {key: tree}
        if name == "zcode":
            tree["mcp"]["enabled"] = True
        data = header + json.dumps(tree, indent=2).encode()[1:]
    path.write_bytes(data)
    return header


def _entries(path, name):
    data = path.read_text()
    value = yaml.safe_load(data) if name == "hermes" else json.loads(data)
    if name == "zcode":
        assert value["mcp"]["enabled"] is True
    for key in LAYOUTS[name]:
        value = value[key]
    return value


@pytest.mark.parametrize("name", SUPPORTED)
def test_gt70_lossless_sync_and_cas(sandbox, monkeypatch, name):
    path = _configure(sandbox, [name])[name]
    other = {"command": "unrelated", "args": ["keep"]}
    header = _write(path, name, {"other": other})
    original = path.read_bytes()
    external = original + b"\n"
    real_check = SyncEngine._check_unchanged

    def save_then_check(self, plan):
        path.write_bytes(external)
        real_check(self, plan)

    monkeypatch.setattr(SyncEngine, "_check_unchanged", save_then_check)
    failed = sandbox.run("sync", "--client", name)
    assert failed.code == 5 and ERR_CONCURRENT_MODIFICATION in failed.err
    assert path.read_bytes() == external
    assert sandbox.sync_state() == {}

    monkeypatch.undo()
    result = sandbox.run("sync", "--client", name)
    assert result.code == 0, result.err
    assert path.read_bytes().startswith(header)
    entries = _entries(path, name)
    assert entries["other"] == other
    expected = {"command": "drongo", "args": ["wrap", "mock"]}
    if name in {"qoder", "zcode"}:
        expected["type"] = "stdio"
    if name == "opencode":
        expected = {"type": "local", "command": ["drongo", "wrap", "mock"]}
    assert entries["mock"] == expected


def test_gt71_endpoint_round_trip_and_private_token(sandbox):
    paths = _configure(sandbox, SUPPORTED)
    for name, path in paths.items():
        _write(path, name, {})
    sandbox.state_dir.mkdir(exist_ok=True, mode=0o700)
    (sandbox.state_dir / "drongod.token").write_text(SECRET)
    first = sandbox.run("sync", "--all")
    assert first.code == 0, first.err
    originals = {name: path.read_bytes() for name, path in paths.items()}
    result = sandbox.run("sync", "--all", "--endpoint", ENDPOINT)
    assert result.code == 0, result.err
    assert SECRET not in result.out + result.err
    for name, path in paths.items():
        expected = {"url": ENDPOINT + "/mcp/mock"}
        if name in {"qoder", "zcode"}:
            expected["type"] = "http"
        elif name == "opencode":
            expected["type"] = "remote"
        assert _entries(path, name)["mock"] == expected
        assert SECRET.encode() not in path.read_bytes()
    back = sandbox.run("sync", "--all")
    assert back.code == 0, back.err
    for name, path in paths.items():
        assert _entries(path, name) == _entries_from_bytes(originals[name], name)


def _entries_from_bytes(data, name):
    tree = yaml.safe_load(data)
    for key in LAYOUTS[name]:
        tree = tree[key]
    return tree


def test_gt72_mixed_format_batch_rolls_back(sandbox, monkeypatch):
    paths = _configure(sandbox, SUPPORTED)
    for name, path in paths.items():
        _write(path, name, {"other": {"command": "untouched"}})
    before = {name: path.read_bytes() for name, path in paths.items()}
    actual = engine_module.atomic_write_bytes
    applied = []

    def fail_last(path, data, *, mode=None):
        if path == paths["zcode"]:
            raise OSError(28, "fixture write failed")
        if path in paths.values():
            applied.append(path)
        return actual(path, data, mode=mode)

    monkeypatch.setattr(engine_module, "atomic_write_bytes", fail_last)
    failed = sandbox.run("sync", "--all", "--endpoint", ENDPOINT)
    assert failed.code == 5 and "rolled back" in failed.err
    assert set(applied) == {path for name, path in paths.items() if name != "zcode"}
    assert {name: path.read_bytes() for name, path in paths.items()} == before
    assert sandbox.sync_state() == {}
    assert sandbox.journal_states() == ["ROLLED_BACK"]


@pytest.mark.parametrize("name", SUPPORTED)
def test_gt73_import_native_transports_and_redact(sandbox, name):
    path = _configure(sandbox, [name])[name]
    local = {"command": "example", "args": ["--stdio"], "env": {"KEY": SECRET}}
    remote = {"url": "https://example.org/mcp", "headers": {"Authorization": SECRET}}
    if name == "opencode":
        local = {"type": "local", "command": ["example", "--stdio"], "environment": {"KEY": SECRET}}
        remote["type"] = "remote"
    elif name == "antigravity":
        remote["serverUrl"] = remote.pop("url")
    elif name == "qoder":
        remote["httpUrl"] = remote.pop("url")
        remote["type"] = "streamableHttp"
    elif name == "zcode":
        remote["type"] = "http"
    elif name == "hermes":
        remote["transport"] = "sse"
    _write(path, name, {"local": local, "remote": remote})
    original = path.read_bytes()

    preview = sandbox.run("import", "--client", name)
    assert preview.code == 0, preview.err
    assert SECRET not in preview.out + preview.err
    result = sandbox.run("import", "--client", name, "--write")
    assert result.code == 0, result.err
    draft = yaml.safe_load(sandbox.config_path.read_text())["servers"]
    assert draft["local"]["args"] == ["--stdio"]
    assert draft["local"]["secrets"] == {"KEY": "env:LOCAL_KEY"}
    assert draft["remote"]["secrets"] == {"Authorization": "env:REMOTE_AUTHORIZATION"}
    assert draft["remote"]["transport"] == ("sse" if name == "hermes" else "streamable_http")
    assert SECRET not in sandbox.config_path.read_text() + result.out + result.err
    assert path.read_bytes() == original


def test_gt120_pi_disabled_is_untouched(sandbox):
    path = _configure(sandbox, ["pi"], enabled=False)["pi"]
    _write(path, "pi", {"unmanaged": {"command": "preserve"}})
    before = path.read_bytes()
    assert sandbox.run("sync", "--all", "--endpoint", ENDPOINT).code == 0
    denied = sandbox.run("sync", "--client", "pi")
    assert denied.code != 0 and "disabled" in denied.err
    assert path.read_bytes() == before
    assert sandbox.sync_state() == {}


def test_gt120_pi_batch_plan_dry_run_adopt_and_rollback(sandbox):
    paths = _configure(sandbox, ["pi", "opencode"])
    _write(paths["pi"], "pi", {"mock": {"command": "external", "env": {"TOKEN": SECRET}}})
    _write(paths["opencode"], "opencode", {})
    before = {name: path.read_bytes() for name, path in paths.items()}
    planned = sandbox.run("plan", "--json")
    assert "pi" in planned.out and SECRET not in planned.out + planned.err
    dry = sandbox.run("sync", "--all", "--dry-run", "--adopt")
    assert dry.code == 0, dry.err
    assert SECRET not in dry.out + dry.err
    assert {name: path.read_bytes() for name, path in paths.items()} == before
    applied = sandbox.run("sync", "--all", "--adopt")
    assert applied.code == 0, applied.err
    assert _entries(paths["pi"], "pi")["mock"] == {"command": "drongo", "args": ["wrap", "mock"]}
    rolled_back = sandbox.run("sync", "--rollback")
    assert rolled_back.code == 0, rolled_back.err
    assert {name: path.read_bytes() for name, path in paths.items()} == before


def test_gt70_zcode_creates_missing_nested_mapping(sandbox):
    path = _configure(sandbox, ["zcode"])["zcode"]
    path.write_text('{"unrelated" : 1}')
    result = sandbox.run("sync", "--all")
    assert result.code == 0, result.err
    assert '"unrelated" : 1' in path.read_text()
    assert json.loads(path.read_text())["mcp"]["servers"]["mock"]["command"] == "drongo"


def test_gt73_url_with_opaque_credentials_is_rejected_without_echo(sandbox):
    path = _configure(sandbox, ["antigravity"])["antigravity"]
    _write(path, "antigravity", {"remote": {"url": f"https://example.org/mcp?token={SECRET}"}})
    before = sandbox.config_path.read_bytes()
    result = sandbox.run("import", "--client", "antigravity", "--write")
    assert result.code == 3 and "userinfo, query or fragment" in result.err
    assert SECRET not in result.out + result.err
    assert sandbox.config_path.read_bytes() == before
