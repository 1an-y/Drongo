"""GT-09: Claude Code's non-MCP content is left exactly as it was by ADD, UPDATE and REMOVE.

`.claude.json` carries account metadata, a multi-project `projects` subtree and servers
nobody asked Drongo to manage. Drongo adds, rewrites and removes its own entries; every
other byte of the file stays what it was, and a managed entry launches `drongo wrap` only.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path

from conftest import DrongoSandbox, managed_entry

from drongo.sync.jsonc import parse

SECRET = "ghp_claudeUnmanagedEntryToken"

ACCOUNT = {
    "oauthAccount": {
        "accountUuid": "0f1e2d3c-0000-1111-2222-333344445555",
        "emailAddress": "alice@example.com",
        "organizationName": "Acme",
    },
    "userID": "user_0123456789abcdef",
    "numStartups": 7,
}
PROJECTS = {
    "/home/alice/work/one": {
        "allowedTools": ["Bash(git:*)", "Read"],
        "history": [{"display": "summarise", "pastedContents": {}}],
        "mcpServers": {
            "local": {
                "command": "python3",
                "args": ["/home/alice/one/srv.py"],
                "env": {"TOKEN": SECRET},
            }
        },
    },
    "/home/alice/work/two": {"hasTrustDialogAccepted": True, "projectOnboardingSeenCount": 2},
}
UNMANAGED = {
    "user-notes": {
        "type": "stdio",
        "command": "npx",
        "args": ["-y", "notes-server"],
        "env": {"NOTES_DIR": "/home/alice/notes", "NOTES_TOKEN": SECRET},
    }
}


def _raw_member(data: bytes, *path: str) -> bytes:
    """The bytes of one object member, from its key to the end of its value."""
    node = parse(data)
    for key in path[:-1]:
        node = node.get(key).value
    member = node.get(path[-1])
    return data[member.key_token.start : member.value.end]


def _raw_outside_mcp(path: Path) -> list[bytes]:
    data = path.read_bytes()
    root = parse(data)
    return [data[m.key_token.start : m.value.end] for m in root.members if m.key != "mcpServers"]


def _document(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_gt09_claude_code_non_mcp_content_survives_add_update_remove(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml() + sandbox.mock_server_yaml(name="other"), clients=("claude_code",)
    )
    path = sandbox.client_paths["claude_code"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({**ACCOUNT, "projects": PROJECTS, "mcpServers": UNMANAGED}, indent=4) + "\n")
    path.chmod(0o600)
    original = path.read_bytes()
    unmanaged_raw = _raw_member(original, "mcpServers", "user-notes")
    projects_raw = _raw_member(original, "projects")
    outside = _raw_outside_mcp(path)

    def untouched() -> None:
        assert _raw_outside_mcp(path) == outside
        assert _raw_member(path.read_bytes(), "projects") == projects_raw
        assert _raw_member(path.read_bytes(), "mcpServers", "user-notes") == unmanaged_raw
        document = _document(path)
        assert {key: document[key] for key in ACCOUNT} == ACCOUNT
        assert document["projects"] == PROJECTS

    untouched()

    # ADD: two managed entries join the user's own server.
    added = sandbox.run("sync", "--all")
    assert added.code == 0, added.err
    assert added.out.count("ADD") == 2
    assert _document(path)["mcpServers"] == {**UNMANAGED, "mock": managed_entry("mock"), "other": managed_entry("other")}
    untouched()

    # UPDATE: the managed entry was edited by hand; --force writes Drongo's form over it.
    edited = _document(path)
    edited["mcpServers"]["mock"]["args"] = ["wrap", "mock", "--extra"]
    edited["mcpServers"]["mock"]["cwd"] = "/tmp"
    path.write_text(json.dumps(edited, indent=4) + "\n")
    updated = sandbox.run("sync", "--all", "--force")
    assert updated.code == 0, updated.err
    assert "UPDATE" in updated.out and "CONFLICT_DRIFT" not in updated.out
    assert _document(path)["mcpServers"]["mock"] == managed_entry("mock")
    untouched()

    # REMOVE: `other` leaves drongo.yaml.
    sandbox.write_config(sandbox.mock_server_yaml(), clients=("claude_code",))
    removed = sandbox.run("sync", "--all")
    assert removed.code == 0, removed.err
    assert "REMOVE" in removed.out
    assert _document(path)["mcpServers"] == {**UNMANAGED, "mock": managed_entry("mock")}
    untouched()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600  # the file keeps its mode
    assert set(sandbox.sync_state()) == {("claude_code", "mock")}
    assert SECRET not in added.out + added.err + updated.out + updated.err + removed.out + removed.err
