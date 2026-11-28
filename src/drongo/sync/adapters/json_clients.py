"""Claude Code (`~/.claude.json`) and VS Code (`User/mcp.json`).

Both files are JSON with one top-level object holding the MCP entries, so they share one
implementation and differ only in rules:

===============  ====================  ===================  ==============================
                 entry key             comments            trailing commas
===============  ====================  ===================  ==============================
Claude Code      "mcpServers"          not allowed         not allowed
VS Code          "servers" /           allowed (JSONC)     allowed (JSONC)
                 "mcpServers"
===============  ====================  ===================  ==============================

A patch rewrites only the byte ranges of the entries Drongo owns. The key order of the
file, its indentation, its comments and every other key ("projects", account details,
"inputs", ...) are carried over byte for byte.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

from drongo.sync.adapters.base import (
    PROXY_COMMAND,
    UPSTREAM_FIELDS,
    ClientAdapter,
    proxy_args,
)
from drongo.sync.errors import SyncValidationError
from drongo.sync.jsonc import OBJECT, JsoncError, Node, parse, to_plain
from drongo.sync.jsonpatch import ObjectEditor

_ENTRY_TYPE = "stdio"


@dataclass(slots=True)
class JsonDocument:
    """A parsed client file plus the editor that collects the patch for it."""

    data: bytes
    root: Node
    editor: ObjectEditor
    #: Entries queued for a file that has no MCP section yet.
    new_entries: dict[str, dict[str, Any]] = field(default_factory=dict)


class JsonClientAdapter(ClientAdapter):
    """Shared implementation; subclasses fix the entry key and the syntax rules."""

    name: ClassVar[str]
    default_root_key: ClassVar[str]
    allow_comments: ClassVar[bool]
    allow_trailing_comma: ClassVar[bool]
    #: VS Code treats an empty `mcp.json` as `{}`; strict JSON would call it invalid.
    empty_file_is_empty_object: ClassVar[bool] = False

    def __init__(self, root_key: str | None = None) -> None:
        self.root_key = root_key or self.default_root_key

    def _rules(self) -> dict[str, bool]:
        return {
            "allow_comments": self.allow_comments,
            "allow_trailing_comma": self.allow_trailing_comma,
        }

    # -- document level ---------------------------------------------------------

    def parse(self, data: bytes) -> JsonDocument:
        if self.empty_file_is_empty_object and not data.strip():
            return self.empty_document()
        try:
            root = parse(data, **self._rules())
        except JsoncError as exc:
            raise SyncValidationError(f"Invalid JSON: {exc}") from exc
        if root is None and self.empty_file_is_empty_object:
            return self.parse(data + b"\n{}\n")
        if root is None:
            raise SyncValidationError("The file holds no JSON value.")
        if root.kind != OBJECT:
            raise SyncValidationError("The top-level value must be a JSON object.")
        self._section(root)  # an existing MCP section must be an object
        return JsonDocument(data=data, root=root, editor=ObjectEditor(data, **self._rules()))

    def empty_document(self) -> JsonDocument:
        data = b"{}\n"
        root = parse(data)
        assert root is not None
        return JsonDocument(data=data, root=root, editor=ObjectEditor(data, **self._rules()))

    def serialize(self, document: JsonDocument) -> bytes:
        if document.new_entries:
            # A brand-new section: its entries go in sorted order, like single insertions.
            document.editor.set(
                document.root, self.root_key, dict(sorted(document.new_entries.items()))
            )
        try:
            out = document.editor.result()
        except JsoncError as exc:
            raise SyncValidationError(f"The patch could not be applied: {exc}") from exc
        self._verify(document, out)
        return out

    def _verify(self, document: JsonDocument, out: bytes) -> None:
        """Second pass: the result must parse under the same rules and change nothing else."""
        try:
            new_root = parse(out, **self._rules())
        except JsoncError as exc:
            raise SyncValidationError(f"The patched file is not valid: {exc}") from exc
        if new_root is None or new_root.kind != OBJECT:
            raise SyncValidationError("The patched file must still hold a JSON object.")
        before = to_plain(document.root)
        after = to_plain(new_root)
        before.pop(self.root_key, None)
        after.pop(self.root_key, None)
        if before != after:
            raise SyncValidationError(
                "The patch would have changed parts of the file that Drongo does not manage."
            )

    # -- entry level --------------------------------------------------------------

    def _section(self, root: Node) -> Node | None:
        """The object that holds the entries, or None when the file has none yet."""
        member = root.get(self.root_key)
        if member is None:
            return None
        if member.value.kind != OBJECT:
            raise SyncValidationError(f"'{self.root_key}' must be a JSON object.")
        return member.value

    def get_entry(self, document: JsonDocument, server: str) -> Any | None:
        section = self._section(document.root)
        if section is None:
            return None
        member = section.get(server)
        return None if member is None else to_plain(member.value)

    def entries(self, document: JsonDocument) -> dict[str, Any]:
        section = self._section(document.root)
        if section is None:
            return {}
        return {member.key: to_plain(member.value) for member in section.members or []}

    def set_entry(
        self, document: JsonDocument, server: str, declared: dict[str, Any], *, replace: bool = False
    ) -> None:
        section = self._section(document.root)
        if section is None:
            document.new_entries[server] = declared
            return
        member = section.get(server)
        if not replace and member is not None and member.value.kind == OBJECT:
            managed_keys = UPSTREAM_FIELDS
            if "url" in declared:
                managed_keys = managed_keys | {"command", "args", "env_vars"}
            for key in sorted((managed_keys & set(to_plain(member.value))) - declared.keys()):
                document.editor.remove(member.value, key)
        # In place: the keys Drongo owns are rewritten, the user's keys and comments stay
        # -- unless the whole entry is being replaced.
        document.editor.set(section, server, declared, preserve_other_keys=not replace)

    def remove_entry(self, document: JsonDocument, server: str) -> bool:
        section = self._section(document.root)
        if section is None:
            return False
        # Removing the last entry leaves `"mcpServers": {}`: the key itself stays.
        return document.editor.remove(section, server)

    def declared_entry(
        self, server: str, env_vars: Sequence[str] = (), *, url: str | None = None
    ) -> dict[str, Any]:
        if url is not None:
            return {"type": "http", "url": url}
        return {
            "type": _ENTRY_TYPE,
            "command": PROXY_COMMAND,
            "args": proxy_args(server),
        }


class ClaudeCodeAdapter(JsonClientAdapter):
    """`~/.claude.json`: strict JSON, entries under top-level "mcpServers"."""

    name = "claude-code"
    default_root_key = "mcpServers"
    allow_comments = False
    allow_trailing_comma = False
    create_needs_parent = False


class VscodeMcpJsonAdapter(JsonClientAdapter):
    """`User/mcp.json`: JSONC, entries under the configured `root_key` ("servers" by default)."""

    name = "vscode-mcp-json"
    default_root_key = "servers"
    allow_comments = True
    allow_trailing_comma = True
    empty_file_is_empty_object = True
    #: A new `mcp.json` is only ever created inside an existing `User/` directory.
    create_needs_parent = True
