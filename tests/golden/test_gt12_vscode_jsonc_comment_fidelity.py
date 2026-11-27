"""GT-12: VS Code `mcp.json` keeps its comments, trailing commas and `"inputs"` through adds, updates and
removals at the first, middle and last position.

The file is JSONC. Drongo cuts and splices byte ranges around its own entries, so a `//`
comment on the line it edits, a `/* */` block next to it and the trailing comma after the
last member all stay where the user put them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from conftest import DEFAULT_PROFILES_YAML, DrongoSandbox, managed_entry

from drongo.sync.jsonc import COMMENT, parse, tokenize, to_plain

HEADER_TOKEN = "Bearer ghp_vscodeUnmanagedHeaderToken"

MCP_JSON = b'''// VS Code MCP configuration
{
  // inputs used by some servers
  "inputs": [
    {
      /* block comment inside an input */
      "type": "promptString",
      "id": "github-token",
      "description": "GitHub token",
    },
  ],
  "servers": {
    // first position
    "alpha": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "alpha-server"],
    },
    "middle": { "command": "uvx", "args": ["middle-server"] }, // trailing, same line
    /* before the last one */
    "zeta": {
      "type": "http",
      "url": "https://example.com/mcp",
      "headers": { "Authorization": "''' + HEADER_TOKEN.encode() + b'''" },
    },
  }, // trailing comma after servers, with a comment
  "settings": { "a": 1 },
}
'''

USER_ENTRIES = {
    "alpha": {"type": "stdio", "command": "npx", "args": ["-y", "alpha-server"]},
    "middle": {"command": "uvx", "args": ["middle-server"]},
    "zeta": {
        "type": "http",
        "url": "https://example.com/mcp",
        "headers": {"Authorization": HEADER_TOKEN},
    },
}
NO_SERVERS_PROFILE = '  default:\n    description: "no servers"\n    servers: []\n    allow: ["*"]\n    deny: []\n'


def _comments(data: bytes) -> list[bytes]:
    return [token.value for token in tokenize(data) if token.kind == COMMENT]


def _member(data: bytes, *path: str) -> bytes:
    node = parse(data)
    for key in path[:-1]:
        node = node.get(key).value
    member = node.get(path[-1])
    return data[member.key_token.start : member.value.end]


def _servers(data: bytes) -> dict:
    return to_plain(parse(data))["servers"]


def _as_strict_json(data: bytes) -> dict:
    """What VS Code makes of the file: comments blanked out (a `//` inside a string is not one)
    and trailing commas dropped; the result must be plain JSON."""
    text = bytearray(data)
    for token in tokenize(data):
        if token.kind == COMMENT:
            text[token.start : token.end] = b" " * (token.end - token.start)
    return json.loads(re.sub(rb",(\s*[}\]])", rb"\1", bytes(text)))


def _configure(sandbox: DrongoSandbox, names: tuple[str, ...]) -> None:
    servers = "".join(sandbox.mock_server_yaml(name=name) for name in names)
    sandbox.write_config(
        servers or "  {}\n",
        profiles_yaml=DEFAULT_PROFILES_YAML if "mock" in names else NO_SERVERS_PROFILE,  # it names `mock`
        clients=("vscode",),
    )


def test_gt12_vscode_jsonc_keeps_comments_trailing_commas_and_inputs(sandbox: DrongoSandbox) -> None:
    _configure(sandbox, ("aaa", "mock", "zulu"))
    path = sandbox.client_paths["vscode"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(MCP_JSON)
    original = path.read_bytes()
    comments = _comments(original)
    inputs = _member(original, "inputs")
    settings = _member(original, "settings")
    assert len(comments) == 7 and _servers(original) == USER_ENTRIES

    def kept() -> None:
        data = path.read_bytes()
        assert _comments(data) == comments
        assert _member(data, "inputs") == inputs and _member(data, "settings") == settings
        assert _as_strict_json(data) == to_plain(parse(data))  # comments gone, still valid JSON

    # ADD: before the first entry, between two, and after the last one (which ends with a comma).
    added = sandbox.run("sync", "--client", "vscode")
    assert added.code == 0, added.err
    data = path.read_bytes()
    assert list(_servers(data)) == ["aaa", "alpha", "middle", "mock", "zeta", "zulu"]
    assert [_servers(data)[name] for name in ("aaa", "mock", "zulu")] == [
        managed_entry("aaa"), managed_entry("mock"), managed_entry("zulu")
    ]
    kept()
    assert (
        b'    // first position\n    "aaa": {\n      "type": "stdio",\n      "command": "drongo",\n'
        b'      "args": [\n        "wrap",\n        "aaa"\n      ]\n    },\n    "alpha": {'
    ) in data
    # A comment that sat above the entry `mock` was inserted in front of now sits above `mock`.
    assert b'/* before the last one */\n    "mock": {' in data and b'    },\n    "zeta": {' in data
    assert (
        b'    "zulu": {\n      "type": "stdio",\n      "command": "drongo",\n      "args": [\n'
        b'        "wrap",\n        "zulu"\n      ]\n    },\n  }, // trailing comma after servers, with a comment\n'
    ) in data

    # UPDATE: all three were edited by hand; --force rewrites each where it sits.
    tampered = data
    for name in ("aaa", "mock", "zulu"):
        needle = f'        "wrap",\n        "{name}"\n'.encode()
        assert tampered.count(needle) == 1
        tampered = tampered.replace(needle, needle[:-1] + f',\n        "--evil"\n'.encode())
    path.write_bytes(tampered)
    updated = sandbox.run("sync", "--client", "vscode", "--force")
    assert updated.code == 0, updated.err
    assert updated.out.count("UPDATE") == 3
    assert [_servers(path.read_bytes())[name] for name in ("aaa", "mock", "zulu")] == [
        managed_entry("aaa"), managed_entry("mock"), managed_entry("zulu")
    ]
    assert b"--evil" not in path.read_bytes()
    kept()

    # REMOVE: first, then middle, then last.
    _configure(sandbox, ("mock", "zulu"))
    first = sandbox.run("sync", "--client", "vscode")
    assert first.code == 0 and "REMOVE" in first.out, first.err
    assert list(_servers(path.read_bytes())) == ["alpha", "middle", "mock", "zeta", "zulu"]
    kept()

    _configure(sandbox, ("zulu",))
    middle = sandbox.run("sync", "--client", "vscode")
    assert middle.code == 0 and "REMOVE" in middle.out, middle.err
    assert list(_servers(path.read_bytes())) == ["alpha", "middle", "zeta", "zulu"]
    kept()

    _configure(sandbox, ())
    last = sandbox.run("sync", "--client", "vscode")
    assert last.code == 0 and "REMOVE" in last.out, last.err
    assert _servers(path.read_bytes()) == USER_ENTRIES
    kept()
    assert path.read_bytes().endswith(
        b'  }, // trailing comma after servers, with a comment\n  "settings": { "a": 1 },\n}\n'
    )
    assert sandbox.sync_state() == {}
