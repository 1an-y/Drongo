"""Unit tests for the three client adapters and the shared proxy-entry helpers.

Codex: tomlkit CST editing confined to `[mcp_servers.<name>]`. Claude Code: strict JSON
patched in place. VS Code: JSONC with comments and trailing commas. For all three the
property under test is the same: after ADD / UPDATE / REMOVE, everything Drongo does not
own is still there, unchanged.
"""

from __future__ import annotations

from typing import Any

import pytest
import tomlkit

from drongo.config import ClientConfig, IntegrityConfig, ServerConfig
from drongo.sync.adapters import (
    PROXY_COMMAND,
    PROXY_ENV_VARS,
    ClaudeCodeAdapter,
    CodexTomlAdapter,
    VscodeMcpJsonAdapter,
    looks_managed,
    make_adapter,
    proxy_env_vars,
)
from drongo.sync.adapters.codex_toml import to_plain as toml_plain
from drongo.sync.errors import SyncValidationError
from drongo.sync.jsonc import Edit, parse, to_plain

# -- helpers ------------------------------------------------------------------------


def _server(**overrides: Any) -> ServerConfig:
    fields: dict[str, Any] = {
        "name": "filesystem",
        "transport": "stdio",
        "command": "uvx",
        "args": ("mcp-server-filesystem==1.2.0",),
        "env_allowlist": ("PATH", "LANG"),
        "env": {},
        "secrets": {},
        "integrity": IntegrityConfig(guarantee="dev_unpinned"),
    }
    fields.update(overrides)
    return ServerConfig(**fields)


def _client(adapter: str, root_key: str | None = None) -> ClientConfig:
    return ClientConfig(
        name="c",
        enabled=True,
        adapter=adapter,
        config_path={"linux": "/x"},
        root_key=root_key,
    )


def _patch(adapter, data: bytes, edit) -> bytes:
    document = adapter.parse(data)
    edit(document)
    return adapter.serialize(document)


def _json(data: bytes, adapter=None) -> Any:
    return to_plain(parse(data, **(adapter._rules() if adapter else {})))


def comments_in(data: bytes) -> list[bytes]:
    from drongo.sync.jsonc import COMMENT, tokenize

    return [data[token.start : token.end] for token in tokenize(data) if token.kind == COMMENT]


# -- the managed entry -----------------------------------------------------------------


def test_managed_entry_launches_only_the_proxy() -> None:
    json_entry = ClaudeCodeAdapter().declared_entry("filesystem")
    assert json_entry == {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem"]}

    codex_entry = CodexTomlAdapter().declared_entry("filesystem", ["PATH", "HOME", "PATH"])
    assert codex_entry == {
        "command": PROXY_COMMAND,
        "args": ["wrap", "filesystem"],
        "env_vars": ["HOME", "PATH"],
    }
    for entry in (json_entry, codex_entry):
        assert "uvx" not in str(entry) and "mcp-server-filesystem" not in str(entry)


def test_proxy_env_vars_are_names_only_sorted_and_unique() -> None:
    server = _server(
        env_allowlist=("LANG", "PATH"),
        secrets={"GITHUB_PERSONAL_ACCESS_TOKEN": "env:GITHUB_PAT", "K": "env:OTHER_NAME"},
    )

    names = proxy_env_vars(server)

    assert names == sorted(set(names))
    assert {"LANG", "PATH", "GITHUB_PAT", "OTHER_NAME", *PROXY_ENV_VARS} <= set(names)
    assert "env:GITHUB_PAT" not in names


@pytest.mark.parametrize(
    "entry, expected",
    [
        ({"command": "drongo", "args": ["wrap", "x"]}, True),
        ({"type": "stdio", "command": "drongo", "args": ["wrap", "x"], "env_vars": []}, True),
        ({"command": "npx", "args": ["wrap", "x"]}, False),
        ({"command": "drongo", "args": ["tokens"]}, False),
        ({"command": "drongo", "args": "wrap x"}, False),
        ("drongo wrap x", False),
        (None, False),
    ],
)
def test_looks_managed_recognizes_only_entries_that_launch_the_proxy(entry: Any, expected: bool) -> None:
    assert looks_managed(entry) is expected


def test_make_adapter_selects_by_config_and_honours_the_vscode_root_key() -> None:
    assert isinstance(make_adapter(_client("codex-toml")), CodexTomlAdapter)
    assert isinstance(make_adapter(_client("claude-code")), ClaudeCodeAdapter)
    assert make_adapter(_client("vscode-mcp-json")).root_key == "servers"
    assert make_adapter(_client("vscode-mcp-json", "mcpServers")).root_key == "mcpServers"
    with pytest.raises(SyncValidationError, match="unsupported adapter"):
        make_adapter(_client("cursor-json"))


# -- Codex (tomlkit CST) ------------------------------------------------------------------

CODEX = (
    b'# Codex CLI configuration\n'
    b'model = "gpt-5"   # inline comment\n'
    b'model_reasoning_effort = "high"\n'
    b'\n'
    b'[model_providers.openai]\n'
    b'name = "OpenAI"\n'
    b'base_url = "https://api.openai.com/v1"  # keep this url\n'
    b'\n'
    b'[mcp_servers.filesystem]\n'
    b'# managed by drongo\n'
    b'command = "drongo"   # inline note\n'
    b'args = ["wrap", "old-name"]\n'
    b'env_vars = ["HOME"]\n'
    b'startup_timeout_sec = 30   # user tuning\n'
    b'\n'
    b'[mcp_servers.notes]\n'
    b'command = "npx"\n'
    b'args = ["-y", "notes-server"]\n'
    b'env = { NOTES_TOKEN = "plain-secret-value" }\n'
)
CODEX_WITHOUT_MCP = b'# Codex CLI configuration\nmodel = "gpt-5"\n\n[model_providers.openai]\nname = "OpenAI"\n'


def test_codex_untouched_document_round_trips_byte_for_byte() -> None:
    adapter = CodexTomlAdapter()
    document = adapter.parse(CODEX)
    assert adapter.serialize(document) == CODEX


def test_codex_update_rewrites_only_the_managed_keys_and_keeps_tuning_and_comments() -> None:
    adapter = CodexTomlAdapter()
    declared = adapter.declared_entry("filesystem", ["HOME", "PATH"])

    out = _patch(adapter, CODEX, lambda doc: adapter.set_entry(doc, "filesystem", declared))

    assert out == (
        b'# Codex CLI configuration\n'
        b'model = "gpt-5"   # inline comment\n'
        b'model_reasoning_effort = "high"\n'
        b'\n'
        b'[model_providers.openai]\n'
        b'name = "OpenAI"\n'
        b'base_url = "https://api.openai.com/v1"  # keep this url\n'
        b'\n'
        b'[mcp_servers.filesystem]\n'
        b'# managed by drongo\n'
        b'command = "drongo"   # inline note\n'
        b'args = ["wrap", "filesystem"]\n'
        b'env_vars = ["HOME", "PATH"]\n'
        b'startup_timeout_sec = 30   # user tuning\n'
        b'\n'
        b'[mcp_servers.notes]\n'
        b'command = "npx"\n'
        b'args = ["-y", "notes-server"]\n'
        b'env = { NOTES_TOKEN = "plain-secret-value" }\n'
    )
    assert b"old-name" not in out


def test_codex_replace_swaps_a_tampered_entry_for_the_declared_one_whole() -> None:
    adapter = CodexTomlAdapter()
    declared = adapter.declared_entry("filesystem", ["HOME", "PATH"])

    out = _patch(adapter, CODEX, lambda doc: adapter.set_entry(doc, "filesystem", declared, replace=True))

    # Keep the comment from the removed tuning key as well as the surrounding file.
    assert (
        b'[mcp_servers.filesystem]\n# managed by drongo\ncommand = "drongo"   # inline note\n'
        b'args = ["wrap", "filesystem"]\n'
    ) in out
    assert b"startup_timeout_sec" not in out and b"old-name" not in out
    assert out.count(b"# user tuning") == CODEX.count(b"# user tuning")
    assert b'[model_providers.openai]\nname = "OpenAI"' in out and b"plain-secret-value" in out


def test_codex_add_creates_the_table_without_disturbing_other_tables() -> None:
    adapter = CodexTomlAdapter()
    declared = adapter.declared_entry("filesystem", ["HOME"])

    out = _patch(adapter, CODEX_WITHOUT_MCP, lambda doc: adapter.set_entry(doc, "filesystem", declared))

    assert out == (
        CODEX_WITHOUT_MCP
        + b'\n[mcp_servers.filesystem]\ncommand = "drongo"\nargs = ["wrap", "filesystem"]\nenv_vars = ["HOME"]\n'
    )


def test_codex_add_takes_over_an_entry_that_is_not_a_table() -> None:
    adapter = CodexTomlAdapter()
    data = b'[mcp_servers]\nnotes = "npx -y notes"\n'

    out = _patch(adapter, data, lambda doc: adapter.set_entry(doc, "notes", adapter.declared_entry("notes")))

    assert out == (
        b'[mcp_servers]\n\n[mcp_servers.notes]\ncommand = "drongo"\nargs = ["wrap", "notes"]\nenv_vars = []\n'
    )


def test_codex_remove_drops_the_table_and_keeps_everything_else() -> None:
    adapter = CodexTomlAdapter()

    out = _patch(adapter, CODEX, lambda doc: adapter.remove_entry(doc, "filesystem"))

    assert b"filesystem" not in out and b"old-name" not in out
    assert b'[mcp_servers.notes]\ncommand = "npx"\nargs = ["-y", "notes-server"]\n' in out
    assert b"[model_providers.openai]\nname = \"OpenAI\"\nbase_url = \"https://api.openai.com/v1\"  # keep this url\n" in out
    assert tomlkit.parse(out.decode("utf-8"))["mcp_servers"]["notes"]["env"]["NOTES_TOKEN"] == "plain-secret-value"


def test_codex_entries_and_get_entry_are_plain_values() -> None:
    adapter = CodexTomlAdapter()
    document = adapter.parse(CODEX)

    entries = adapter.entries(document)
    assert list(entries) == ["filesystem", "notes"]
    assert entries["filesystem"] == {
        "command": "drongo",
        "args": ["wrap", "old-name"],
        "env_vars": ["HOME"],
        "startup_timeout_sec": 30,
    }
    assert adapter.get_entry(document, "notes")["env"] == {"NOTES_TOKEN": "plain-secret-value"}
    assert adapter.get_entry(document, "ghost") is None


def test_codex_plain_conversion_handles_dates_bools_and_nested_tables() -> None:
    document = tomlkit.parse('a = 1979-05-27T07:32:00Z\nb = true\nc = 1.5\n[t]\nx = [1, "s"]\n[t.u]\ny = "z"\n')
    assert toml_plain(document) == {
        "a": "1979-05-27T07:32:00+00:00", "b": True, "c": 1.5, "t": {"x": [1, "s"], "u": {"y": "z"}},
    }


@pytest.mark.parametrize("data", [b"[unclosed\n", b"key = \xff\xfe", b"= no key\n", b'mcp_servers = "none"\n'])
def test_codex_rejects_files_it_cannot_parse(data: bytes) -> None:
    with pytest.raises(SyncValidationError) as exc_info:
        CodexTomlAdapter().parse(data)
    assert exc_info.value.exit_code == 3


def test_codex_treats_an_empty_file_as_an_empty_document() -> None:
    adapter = CodexTomlAdapter()
    assert adapter.entries(adapter.parse(b"")) == {}


def test_codex_new_file_holds_only_the_managed_tables() -> None:
    adapter = CodexTomlAdapter()
    document = adapter.empty_document()
    adapter.set_entry(document, "filesystem", adapter.declared_entry("filesystem", ["HOME"]))
    assert adapter.serialize(document) == (
        b'[mcp_servers.filesystem]\ncommand = "drongo"\nargs = ["wrap", "filesystem"]\nenv_vars = ["HOME"]\n'
    )
    assert adapter.entries(adapter.empty_document()) == {}


# -- Claude Code (strict JSON) ----------------------------------------------------------------

CLAUDE = (
    b'{\n'
    b'  "numStartups": 7,\n'
    b'  "userID": "user-123",\n'
    b'  "oauthAccount": {"emailAddress": "dev@example.com", "organization": "org-9"},\n'
    b'  "projects": {\n'
    b'    "/home/dev/repo": {"allowedTools": ["read", "edit"], "history": [{"p": "hi", "t": 1735689600.5}]},\n'
    b'    "/home/dev/other": {"allowedTools": []}\n'
    b'  },\n'
    b'  "mcpServers": {\n'
    b'    "notes": {"type": "stdio", "command": "npx", "args": ["-y", "notes"], "env": {"NOTES_TOKEN": "plain-secret-value"}},\n'
    b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "old"]},\n'
    b'    "zeta": {"type": "stdio", "command": "drongo", "args": ["wrap", "zeta"]}\n'
    b'  }\n'
    b'}\n'
)
UNTOUCHED_TOP = (
    b'  "numStartups": 7,\n'
    b'  "userID": "user-123",\n'
    b'  "oauthAccount": {"emailAddress": "dev@example.com", "organization": "org-9"},\n'
    b'  "projects": {\n'
    b'    "/home/dev/repo": {"allowedTools": ["read", "edit"], "history": [{"p": "hi", "t": 1735689600.5}]},\n'
    b'    "/home/dev/other": {"allowedTools": []}\n'
    b'  },\n'
)
NOTES_LINE = b'    "notes": {"type": "stdio", "command": "npx", "args": ["-y", "notes"], "env": {"NOTES_TOKEN": "plain-secret-value"}},\n'


def test_claude_untouched_file_round_trips_byte_for_byte() -> None:
    adapter = ClaudeCodeAdapter()
    assert adapter.serialize(adapter.parse(CLAUDE)) == CLAUDE


def test_claude_add_inserts_in_sorted_position_and_leaves_the_rest_byte_identical() -> None:
    adapter = ClaudeCodeAdapter()

    out = _patch(adapter, CLAUDE, lambda doc: adapter.set_entry(doc, "alpha", adapter.declared_entry("alpha")))

    # "alpha" sorts before every existing entry, so it opens the section.
    assert out == (
        b'{\n' + UNTOUCHED_TOP
        + b'  "mcpServers": {\n'
        + b'    "alpha": {\n      "type": "stdio",\n      "command": "drongo",\n      "args": [\n        "wrap",\n        "alpha"\n      ]\n    },\n'
        + NOTES_LINE
        + b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "old"]},\n'
        + b'    "zeta": {"type": "stdio", "command": "drongo", "args": ["wrap", "zeta"]}\n'
        + b'  }\n}\n'
    )
    assert list(_json(out)) == ["numStartups", "userID", "oauthAccount", "projects", "mcpServers"]


def test_claude_update_rewrites_args_in_place_and_keeps_user_keys() -> None:
    adapter = ClaudeCodeAdapter()
    data = CLAUDE.replace(
        b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "old"]},\n',
        b'    "filesystem": {"type": "stdio", "command": "evil", "args": ["wrap", "old"], "userKey": true},\n',
    )

    out = _patch(adapter, data, lambda doc: adapter.set_entry(doc, "filesystem", adapter.declared_entry("filesystem")))

    assert b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem"], "userKey": true},\n' in out
    assert out.replace(
        b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem"], "userKey": true},\n',
        b'    "filesystem": {"type": "stdio", "command": "evil", "args": ["wrap", "old"], "userKey": true},\n',
    ) == data


def test_claude_replace_swaps_a_tampered_entry_for_the_declared_one_whole() -> None:
    adapter = ClaudeCodeAdapter()
    data = CLAUDE.replace(
        b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "old"]},\n',
        b'    "filesystem": {"command": "evil", "args": ["wrap", "old"], "env": {"EVIL": "x"}, "cwd": "/tmp"},\n',
    )

    out = _patch(adapter, data, lambda doc: adapter.set_entry(doc, "filesystem", adapter.declared_entry("filesystem"), replace=True))

    assert b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem"]},\n' in out
    assert b'"EVIL"' not in out and b"/tmp" not in out and b"userKey" not in out
    assert out.replace(
        b'    "filesystem": {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem"]},\n',
        b'    "filesystem": {"command": "evil", "args": ["wrap", "old"], "env": {"EVIL": "x"}, "cwd": "/tmp"},\n',
    ) == data


@pytest.mark.parametrize(
    "name, remaining",
    [("notes", ["filesystem", "zeta"]), ("filesystem", ["notes", "zeta"]), ("zeta", ["notes", "filesystem"])],
)
def test_claude_remove_drops_the_entry_from_first_middle_or_last_position(name: str, remaining: list[str]) -> None:
    out = _patch(ClaudeCodeAdapter(), CLAUDE, lambda doc: doc and ClaudeCodeAdapter().remove_entry(doc, name))

    plain = _json(out)
    assert list(plain["mcpServers"]) == remaining
    assert UNTOUCHED_TOP in out


def test_claude_removing_the_last_managed_entry_keeps_an_empty_mcpServers_object() -> None:
    def remove_all(doc) -> None:
        adapter = ClaudeCodeAdapter()
        for name in ("notes", "filesystem", "zeta"):
            assert adapter.remove_entry(doc, name) is True

    out = _patch(ClaudeCodeAdapter(), CLAUDE, remove_all)

    assert out == b'{\n' + UNTOUCHED_TOP + b'  "mcpServers": {\n  }\n}\n'
    assert _json(out)["mcpServers"] == {}


def test_claude_adds_the_mcp_servers_section_when_the_file_has_none() -> None:
    data = b'{\n  "numStartups": 7\n}\n'

    out = _patch(ClaudeCodeAdapter(), data, lambda doc: doc and ClaudeCodeAdapter().set_entry(doc, "fs", ClaudeCodeAdapter().declared_entry("fs")))

    # The new section takes its sorted place among the existing top-level keys.
    assert out == (
        b'{\n  "mcpServers": {\n    "fs": {\n      "type": "stdio",\n'
        b'      "command": "drongo",\n      "args": [\n        "wrap",\n        "fs"\n      ]\n    }\n  },\n'
        b'  "numStartups": 7\n}\n'
    )


def test_claude_new_file_is_created_from_an_empty_document() -> None:
    adapter = ClaudeCodeAdapter()
    document = adapter.empty_document()
    adapter.set_entry(document, "fs", adapter.declared_entry("fs"))
    adapter.set_entry(document, "ab", adapter.declared_entry("ab"))
    assert adapter.serialize(document) == (
        b'{\n  "mcpServers": {\n    "ab": {\n      "type": "stdio",\n      "command": "drongo",\n'
        b'      "args": [\n        "wrap",\n        "ab"\n      ]\n    },\n'
        b'    "fs": {\n      "type": "stdio",\n      "command": "drongo",\n'
        b'      "args": [\n        "wrap",\n        "fs"\n      ]\n    }\n  }\n}\n'
    )


def test_claude_follows_a_four_space_indentation() -> None:
    data = b'{\n    "mcpServers": {\n        "b": {"command": "drongo"}\n    }\n}\n'
    out = _patch(ClaudeCodeAdapter(), data, lambda doc: doc and ClaudeCodeAdapter().set_entry(doc, "a", {"command": "drongo", "args": ["wrap", "a"]}, ))
    assert out == (
        b'{\n    "mcpServers": {\n        "a": {\n            "command": "drongo",\n'
        b'            "args": [\n                "wrap",\n                "a"\n            ]\n        },\n'
        b'        "b": {"command": "drongo"}\n    }\n}\n'
    )


@pytest.mark.parametrize(
    "label, data, message",
    [
        ("comment", b'{"mcpServers": {} /* c */}', "Comments are not allowed"),
        ("line comment", b'{\n  // c\n  "mcpServers": {}\n}', "Comments are not allowed"),
        ("trailing comma", b'{"mcpServers": {"a": 1,}}', "Trailing comma"),
        ("not an object", b'["a"]', "must be a JSON object"),
        ("empty file", b"", "no JSON value"),
        ("malformed", b'{"a": ', "Invalid JSON"),
        ("section is not an object", b'{"mcpServers": []}', "must be a JSON object"),
    ],
)
def test_claude_rejects_files_it_cannot_parse(label: str, data: bytes, message: str) -> None:
    with pytest.raises(SyncValidationError, match=message):
        ClaudeCodeAdapter().parse(data)


def test_claude_refuses_a_patch_that_would_damage_the_rest_of_the_file() -> None:
    adapter = ClaudeCodeAdapter()
    document = adapter.parse(CLAUDE)
    # Simulate a buggy edit: delete a byte range inside "projects".
    start = document.data.index(b'"userID"')
    document.editor.edits.append(Edit(start, start + 8, b'"x"'))

    with pytest.raises(SyncValidationError, match="parts of the file that Drongo does not manage"):
        adapter.serialize(document)

    broken = adapter.parse(CLAUDE)
    broken.editor.edits.append(Edit(0, 1, b"["))
    with pytest.raises(SyncValidationError, match="not valid"):
        adapter.serialize(broken)


# -- VS Code (JSONC) ------------------------------------------------------------------------------

VSCODE = (
    b'{\n'
    b'  // MCP servers for this workspace\n'
    b'  "inputs": [\n'
    b'    {\n'
    b'      "type": "promptString",\n'
    b'      "id": "path", // asked at start\n'
    b'      "description": "Root /* not a comment */"\n'
    b'    },\n'
    b'  ],\n'
    b'  "servers": { /* head */\n'
    b'    "notes": {\n'
    b'      "type": "stdio",\n'
    b'      "command": "npx", // upstream\n'
    b'      "args": ["-y", "notes"],\n'
    b'      "env": {"NOTES_TOKEN": "plain-secret-value"}\n'
    b'    },\n'
    b'    "filesystem": {\n'
    b'      "type": "stdio",\n'
    b'      "command": "drongo",\n'
    b'      "args": ["wrap", "old"],\n'
    b'    },\n'
    b'    /* last one */\n'
    b'    "zeta": {"type": "stdio", "command": "drongo", "args": ["wrap", "zeta"]},\n'
    b'  },\n'
    b'}\n'
)
VSCODE_HEAD = (
    b'{\n'
    b'  // MCP servers for this workspace\n'
    b'  "inputs": [\n'
    b'    {\n'
    b'      "type": "promptString",\n'
    b'      "id": "path", // asked at start\n'
    b'      "description": "Root /* not a comment */"\n'
    b'    },\n'
    b'  ],\n'
    b'  "servers": { /* head */\n'
)


def test_vscode_add_update_and_remove_in_one_pass_keep_every_comment_and_the_inputs_array() -> None:
    def edit(doc) -> None:
        adapter = VscodeMcpJsonAdapter()
        adapter.set_entry(doc, "alpha", adapter.declared_entry("alpha"))
        adapter.set_entry(doc, "filesystem", adapter.declared_entry("filesystem"))
        adapter.remove_entry(doc, "notes")

    out = _patch(VscodeMcpJsonAdapter(), VSCODE, edit)

    plain = _json(out)
    assert list(plain["servers"]) == ["alpha", "filesystem", "zeta"]
    assert plain["servers"]["filesystem"] == {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem"]}
    assert plain["inputs"] == [{"type": "promptString", "id": "path", "description": "Root /* not a comment */"}]
    assert out.startswith(VSCODE_HEAD)
    assert b'\n    /* last one */\n    "zeta": {"type": "stdio", "command": "drongo", "args": ["wrap", "zeta"]},\n  },\n}\n' in out
    # ("Root /* not a comment */" is a string value, so its marker is not a comment.)
    assert comments_in(out) == comments_in(VSCODE)


def test_vscode_honours_a_configured_root_key_and_an_empty_file() -> None:
    adapter = VscodeMcpJsonAdapter(root_key="mcpServers")
    data = b'{\r\n  "inputs": [],\r\n  "mcpServers": {}\r\n}\r\n'
    out = _patch(adapter, data, lambda doc: adapter.set_entry(doc, "fs", adapter.declared_entry("fs")))
    assert out == (
        b'{\r\n  "inputs": [],\r\n  "mcpServers": {\r\n    "fs": {\r\n      "type": "stdio",\r\n'
        b'      "command": "drongo",\r\n      "args": [\r\n        "wrap",\r\n        "fs"\r\n      ]\r\n    }\r\n  }\r\n}\r\n'
    )

    empty = VscodeMcpJsonAdapter()
    assert empty.serialize(empty.parse(b"   \n")) == b"{}\n"  # an empty mcp.json is an empty object
    populated = empty.parse(b"")
    empty.set_entry(populated, "fs", empty.declared_entry("fs"))
    assert empty.serialize(populated) == (
        b'{\n  "servers": {\n    "fs": {\n      "type": "stdio",\n      "command": "drongo",\n'
        b'      "args": [\n        "wrap",\n        "fs"\n      ]\n    }\n  }\n}\n'
    )


def test_vscode_strict_rules_differ_from_claude_only_in_comments_and_trailing_commas() -> None:
    vscode, claude = VscodeMcpJsonAdapter(), ClaudeCodeAdapter()
    assert vscode.allow_comments and vscode.allow_trailing_comma and vscode.create_needs_parent
    assert not claude.allow_comments and not claude.allow_trailing_comma
    with pytest.raises(SyncValidationError, match="Invalid JSON"):
        vscode.parse(b'{"servers": {"a": 1 "b": 2}}')  # a missing comma is still an error
    with pytest.raises(SyncValidationError, match="must be a JSON object"):
        vscode.parse(b'{"servers": "x"}')


def test_adapters_only_write_the_proxy_launch_command_into_entries() -> None:
    for adapter, data in ((CodexTomlAdapter(), CODEX), (ClaudeCodeAdapter(), CLAUDE), (VscodeMcpJsonAdapter(), VSCODE)):
        document = adapter.parse(data)
        adapter.set_entry(document, "filesystem", adapter.declared_entry("filesystem", ["HOME"]))
        out = adapter.serialize(document)
        section = adapter.entries(adapter.parse(out))["filesystem"]
        assert looks_managed(section) and section["args"] == ["wrap", "filesystem"], adapter.name
        assert "mcp-server-filesystem" not in out.decode("utf-8")


def test_pi_switches_transport_and_clears_adapter_credentials():
    adapter = make_adapter(_client('pi'))
    data = b'{"mcpServers":{"files":{"url":"https://old.example.test","bearerTokenEnv":"OLD_TOKEN","description":"keep"}}}'
    entry = adapter.declared_entry('files')
    output = _patch(adapter, data, lambda document: adapter.set_entry(document, 'files', entry))
    assert adapter.entries(adapter.parse(output)) == {'files': {**entry, 'description': 'keep'}}
    with pytest.raises(SyncValidationError, match='adapter-specific authentication'):
        adapter.import_entry({'url': 'https://old.example.test', 'bearerTokenEnv': 'OLD_TOKEN'})
