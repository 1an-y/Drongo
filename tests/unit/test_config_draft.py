"""Unit tests for `config.draft`: server drafts for `drongo import`, their rendering, and the
comment-preserving merge into drongo.yaml."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
import yaml

from drongo.config import (
    ConfigError,
    draft_servers,
    env_reference,
    load_config,
    merge_servers,
    render_servers,
    secret_references,
    validate_servers,
    write_merged_config,
)

SECRET = "sk-live-plainTextSecretValue"
ENTRY = {
    "command": "npx",
    "args": ["-y", "@modelcontextprotocol/server-everything@0.5.0", "/tmp"],
    "env": {"API_KEY": SECRET, "PORT": 8080, "ENABLED": True},
}
REMOTE = {"type": "http", "url": "https://example.com/mcp", "headers": {"Authorization": "Bearer x"}}


def _load(text: str, tmp_path: Path):
    path = tmp_path / "drongo.yaml"
    path.write_text(text, encoding="utf-8")
    return load_config(path, env={"DRONGO_STATE_DIR": str(tmp_path), "HOME": str(tmp_path)})


# -- drafts ----------------------------------------------------------------------------------


def test_entries_become_servers_with_references_instead_of_values() -> None:
    drafts, notes = draft_servers({"filesystem": ENTRY})

    (filesystem,) = drafts.values()
    assert filesystem == {
        "transport": "stdio",
        "command": "npx",
        "args": ENTRY["args"],
        "secrets": {
            "API_KEY": "env:FILESYSTEM_API_KEY",
            "ENABLED": "env:FILESYSTEM_ENABLED",
            "PORT": "env:FILESYSTEM_PORT",
        },
        "integrity": {"guarantee": "dev_unpinned"},
    }
    assert notes == []
    assert secret_references(drafts) == [
        ("filesystem", "API_KEY", "FILESYSTEM_API_KEY"),
        ("filesystem", "ENABLED", "FILESYSTEM_ENABLED"),
        ("filesystem", "PORT", "FILESYSTEM_PORT"),
    ]
    assert SECRET not in json.dumps(drafts)  # the value is gone, not merely hidden


def test_names_are_made_safe_and_named_host_variables_become_the_allow_list() -> None:
    drafts, notes = draft_servers(
        {
            "github.com/x/y": {"command": "uvx", "args": ["mcp-server-y==1.2.0"]},
            "7z": {
                "command": "npx",
                "args": [],
                "env": {"TOKEN": "t"},
                "env_vars": ["PATH", "HOME", "PATH"],
            },
        }
    )

    assert sorted(drafts) == ["7z", "github-com-x-y"]
    assert notes == ["MCP entry 'github.com/x/y' is imported as server 'github-com-x-y'"]
    assert drafts["7z"]["secrets"] == {"TOKEN": "env:_7Z_TOKEN"}  # a reference never starts with a digit
    assert drafts["7z"]["env_allowlist"] == ["HOME", "PATH"]
    assert "secrets" not in drafts["github-com-x-y"]
    assert env_reference("a-b", "x.y") == "env:A_B_X_Y"

    with pytest.raises(ConfigError, match="no usable name"):
        draft_servers({"---": {"command": "npx", "args": []}})
    with pytest.raises(ConfigError, match="both be imported as server"):
        draft_servers({"a.b": {"command": "x", "args": []}, "a b": {"command": "x", "args": []}})


def test_entries_that_launch_nothing_are_left_out_and_bad_ones_stop_the_import() -> None:
    drafts, notes = draft_servers(
        {
            "remote": REMOTE,
            "local": {"command": "npx", "args": [], "headers": {"X-A": "1"}},
            "mystery": {"neither": "command nor url"},
        }
    )

    # v0.3 (SPEC-v0.3 §2): URL entries import as remote servers; the plaintext
    # Authorization header becomes a secret reference and the value is dropped.
    assert sorted(drafts) == ["local", "remote"]
    # Entries are processed in sorted key order: local, mystery, remote.
    assert notes == [
        "MCP entry 'local': header values were converted to secret environment references",
        "MCP entry 'mystery' was left out: it has neither a 'command' (stdio) nor a "
        "'url' (remote); nothing was imported.",
        "MCP entry 'remote': header values were converted to secret environment references",
    ]
    # Zero plaintext echo: the header value must not survive anywhere in the draft.
    assert "Bearer x" not in json.dumps(drafts)
    assert drafts["remote"] == {
        "transport": "streamable_http",
        "url": "https://example.com/mcp",
        "secrets": {"Authorization": "env:REMOTE_AUTHORIZATION"},
        "integrity": {"guarantee": "dev_unpinned"},
    }
    assert drafts["local"]["secrets"] == {"X-A": "env:LOCAL_X_A"}

    for broken, message in (
        ({"a": "npx"}, "is not an object"),
        ({"a": {"command": "npx", "args": "-y"}}, "'args' must be an array"),
        ({"a": {"command": "npx", "args": [None]}}, "must be a string"),
        ({"a": {"command": ""}}, "'command' is empty"),
        ({"a": {"command": "npx", "env": ["A=1"]}}, "'env' must be an object"),
        ({"a": {"command": "npx", "env_vars": "PATH"}}, "'env_vars' must be an array of names"),
    ):
        with pytest.raises(ConfigError, match=message):
            draft_servers(broken)


# -- rendering and merging ------------------------------------------------------------------------


CONFIG = '''schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

# servers live here
servers: {}   # none yet

profiles:
  default:
    description: "Minimal fail-closed baseline"
    servers: []
    allow: []
    deny: []

clients: {}
'''
TAIL = "   # none yet\n\nprofiles:\n  default:\n    description: \"Minimal fail-closed baseline\"\n    servers: []\n    allow: []\n    deny: []\n\nclients: {}\n"
INDENTED = '''servers:
    other:
        command: "uvx"
        args: []
        integrity:
            guarantee: "dev_unpinned"

# profiles
profiles:
    default:
        description: "x"
'''


def test_drafts_render_like_the_rest_of_drongo_yaml() -> None:
    drafts, _ = draft_servers({"notes": ENTRY, "true": {"command": "npx", "args": []}})
    text = render_servers(drafts)

    assert text.startswith('servers:\n  notes:\n    transport: "stdio"\n    command: "npx"\n')
    assert '    secrets:\n      API_KEY: "env:NOTES_API_KEY"\n' in text
    assert '  "true":\n' in text  # a word YAML would read as a boolean is quoted
    assert SECRET not in text
    validate_servers(drafts, cwd=None, env={})


def test_merge_replaces_an_empty_servers_pair_and_keeps_every_other_byte(tmp_path: Path) -> None:
    drafts, _ = draft_servers({"notes": ENTRY})

    merged = merge_servers(CONFIG, drafts)

    assert merged.startswith(CONFIG[: CONFIG.index("servers:")])
    assert "# servers live here\nservers: \n  notes:\n" in merged
    assert merged.endswith(TAIL)
    assert sorted(_load(merged, tmp_path).servers) == ["notes"]


def test_merge_appends_after_the_last_entry_of_a_populated_block(tmp_path: Path) -> None:
    first, _ = draft_servers({"notes": ENTRY})
    populated = merge_servers(CONFIG, first)
    second, _ = draft_servers({"aaa": {"command": "uvx", "args": ["mcp-server-x==1.0.0"]}})

    merged = merge_servers(populated, second)

    head, tail = merged.split("  aaa:\n", 1)
    assert head == populated[: populated.index("   # none yet")]  # nothing before the new entry moved
    assert tail.startswith('    transport: "stdio"\n')
    assert '      guarantee: "dev_unpinned"\n   # none yet\n\nprofiles:\n' in tail  # the trailing comment stays behind the block
    assert list(_load(merged, tmp_path).servers) == ["notes", "aaa"]  # existing order kept, new ones appended
    with pytest.raises(ConfigError, match="already defined"):
        merge_servers(merged, first)


def test_merge_follows_the_files_indentation() -> None:
    drafts, _ = draft_servers({"notes": ENTRY})

    merged = merge_servers(INDENTED, drafts)

    assert merged.startswith(INDENTED[: INDENTED.index("\n\n# profiles")])
    assert '\n    notes:\n        transport: "stdio"\n' in merged  # names at 4, their children at 8
    assert '        secrets:\n            API_KEY: "env:NOTES_API_KEY"\n' in merged
    assert '            guarantee: "dev_unpinned"\n\n# profiles\nprofiles:\n' in merged
    assert sorted(yaml.safe_load(merged)["servers"]) == ["notes", "other"]


def test_merge_and_validation_refuse_what_they_cannot_handle() -> None:
    drafts, _ = draft_servers({"notes": ENTRY})
    with pytest.raises(ConfigError, match="flow style"):
        merge_servers(CONFIG.replace("servers: {}", 'servers: {a: {command: "x"}}'), drafts)
    with pytest.raises(ConfigError, match="no 'servers' key"):
        merge_servers(CONFIG.replace("servers: {}", "nothere: {}"), drafts)
    with pytest.raises(ConfigError, match="cannot be parsed"):
        merge_servers("servers: [unclosed", drafts)

    unpinned = {"transport": "stdio", "command": "x", "args": [], "integrity": {"guarantee": "dev_unpinned"}}
    with pytest.raises(ConfigError, match="guarantee"):
        validate_servers({"a": {**unpinned, "integrity": {"guarantee": "nope"}}}, cwd=None, env={})
    with pytest.raises(ConfigError, match="Unsupported placeholder"):
        validate_servers({"a": {**unpinned, "args": ["${workspaceFolder}"]}}, cwd=None, env={})


# -- writing ---------------------------------------------------------------------------------------


def test_write_merged_config_replaces_atomically_and_only_what_loads(tmp_path: Path) -> None:
    drafts, _ = draft_servers({"notes": ENTRY})
    path = tmp_path / "drongo.yaml"
    path.write_text(CONFIG, encoding="utf-8")
    path.chmod(0o600)
    env = {"DRONGO_STATE_DIR": str(tmp_path), "HOME": str(tmp_path)}

    write_merged_config(path, merge_servers(CONFIG, drafts), cwd=None, env=env)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600  # the file keeps its mode
    assert sorted(load_config(path, env=env).servers) == ["notes"]
    assert not [item.name for item in tmp_path.iterdir() if item.name.endswith(".tmp")]

    before = path.read_bytes()
    with pytest.raises(ConfigError):
        write_merged_config(path, 'schema_version: "0.9"\n', cwd=None, env=env)
    assert path.read_bytes() == before  # a candidate that does not load never replaces the file
    assert not [item.name for item in tmp_path.iterdir() if item.name.endswith(".tmp")]
