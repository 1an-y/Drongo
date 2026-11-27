"""GT-11: Codex `config.toml` keeps every comment, `[model_providers.*]` and custom key through ADD, UPDATE, REMOVE.

Drongo patches the TOML concrete syntax tree and only inside `[mcp_servers.<name>]`. A
comment at the end of a line Drongo rewrites stays on that line; a table the user wrote
next to it is not touched at all.
"""

from __future__ import annotations

import re
from pathlib import Path

from conftest import DrongoSandbox

import tomlkit

CONFIG_TOML = '''# Codex CLI configuration
# written by hand; keep these lines
model = "gpt-5"            # inline comment on a top-level key
model_provider = "openai"
approval_policy = "on-request"

[mcp_servers.mock]
# how the server is started today
command = "npx"            # an inline note on the command
args = ["-y", "@modelcontextprotocol/server-everything@0.5.0"]
startup_timeout_sec = 30   # user tuning key that must survive
[mcp_servers.mock.env]
MCP_ROOT = "/home/alice/share"

# the user's own server, untouched
[mcp_servers.notes]
command = "uvx"
args = ["mcp-server-notes==1.2.3"]
env = { NOTES_TOKEN = "ghp_codexUnmanagedNotesToken" }

[model_providers.openai]
name = "OpenAI"            # provider name
base_url = "https://api.openai.com/v1"
wire_api = "responses"

[tui]
notifications = true
'''

_COMMENT = re.compile(r"#[^\n]*")


def _comments(path: Path) -> list[str]:
    """Every comment in the file, in order (the fixture has no '#' inside a string)."""
    return _COMMENT.findall(path.read_text(encoding="utf-8"))


def _block(path: Path, header: str) -> str:
    """The text of one `[header]` table, up to the next table header."""
    text = path.read_text(encoding="utf-8")
    start = text.index(header)
    following = text.find("\n[", start + 1)
    return text[start : following + 1 if following != -1 else len(text)]


def _managed(path: Path, server: str) -> dict:
    document = tomlkit.parse(path.read_text(encoding="utf-8"))
    entry = document["mcp_servers"][server]
    return {key: entry[key].unwrap() if hasattr(entry[key], "unwrap") else entry[key] for key in entry.keys()}


def test_gt11_codex_toml_keeps_comments_providers_and_custom_keys(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml() + sandbox.mock_server_yaml(name="other"), clients=("codex",)
    )
    path = sandbox.client_paths["codex"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(CONFIG_TOML, encoding="utf-8")
    original_comments = _comments(path)
    providers = _block(path, "[model_providers.openai]")
    tui = _block(path, "[tui]")
    notes = _block(path, "[mcp_servers.notes]")
    assert len(original_comments) == 8

    def kept() -> None:
        assert _comments(path) == original_comments
        assert _block(path, "[model_providers.openai]") == providers
        assert _block(path, "[tui]") == tui
        assert _block(path, "[mcp_servers.notes]") == notes
        tomlkit.parse(path.read_text(encoding="utf-8"))  # still valid TOML

    # ADD: `other` is new, `mock` exists but launches npx and is taken over with --adopt.
    added = sandbox.run("sync", "--client", "codex", "--adopt")
    assert added.code == 0, added.err
    assert "ADOPT_UPDATE" in added.out and "ADD" in added.out
    assert _managed(path, "mock") == {
        "command": "drongo",
        "args": ["wrap", "mock"],
        "env_vars": ["DRONGO_HOME", "DRONGO_PROFILE", "DRONGO_STATE_DIR", "HOME", "PATH", "XDG_CONFIG_HOME", "XDG_STATE_HOME"],
        "startup_timeout_sec": 30,  # the user's tuning key survives the take-over
    }
    assert _managed(path, "other")["args"] == ["wrap", "other"]
    assert 'command = "drongo"            # an inline note on the command\n' in path.read_text(encoding="utf-8")
    kept()

    # UPDATE: drongo.yaml now lets one more host variable through, so `env_vars` changes.
    sandbox.write_config(
        sandbox.mock_server_yaml(env_allowlist=("LANG", "PATH")) + sandbox.mock_server_yaml(name="other"),
        clients=("codex",),
    )
    updated = sandbox.run("sync", "--client", "codex")
    assert updated.code == 0, updated.err
    assert "UPDATE" in updated.out
    assert _managed(path, "mock")["env_vars"] == ["DRONGO_HOME", "DRONGO_PROFILE", "DRONGO_STATE_DIR", "HOME", "LANG", "PATH", "XDG_CONFIG_HOME", "XDG_STATE_HOME"]
    assert _managed(path, "mock")["startup_timeout_sec"] == 30
    kept()

    # REMOVE: `other` leaves drongo.yaml; its table goes, nothing else moves.
    sandbox.write_config(sandbox.mock_server_yaml(env_allowlist=("LANG", "PATH")), clients=("codex",))
    removed = sandbox.run("sync", "--client", "codex")
    assert removed.code == 0, removed.err
    assert "REMOVE" in removed.out and "other" not in tomlkit.parse(path.read_text(encoding="utf-8"))["mcp_servers"]
    assert _managed(path, "mock")["command"] == "drongo"
    kept()
    assert set(sandbox.sync_state()) == {("codex", "mock")}
