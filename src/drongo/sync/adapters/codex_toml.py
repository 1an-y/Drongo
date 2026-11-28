"""OpenAI Codex (`~/.codex/config.toml`): tomlkit CST editing, confined to `[mcp_servers.<name>]`.

tomlkit keeps the whole file as a concrete syntax tree, so writing one table leaves every
comment, every other table (`[model_providers.*]`, ...) and every key a user added inside
a managed table (such as `startup_timeout_sec`) exactly where it was.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from datetime import date, datetime, time
from typing import Any

import tomlkit
from tomlkit import items

from drongo.sync.adapters.base import (
    PROXY_COMMAND,
    UPSTREAM_FIELDS,
    ClientAdapter,
    proxy_args,
)
from drongo.sync.errors import SyncValidationError

#: The top-level table Codex keeps its MCP servers in.
TABLE = "mcp_servers"
_ENTRY_TYPES = (items.Table, items.InlineTable)


def string_array(values: Sequence[str]) -> items.Array:
    """A TOML array of basic strings, the way Codex formats them (`["a", "b"]`)."""
    array = tomlkit.array()
    for value in values:
        array.append(tomlkit.string(value))
    return array


def to_plain(value: Any) -> Any:
    """tomlkit items as plain Python values: tables become dicts, arrays lists, dates ISO strings."""
    if isinstance(value, items.Item):
        value = value.unwrap()
    if isinstance(value, dict):
        return {str(key): to_plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [to_plain(item) for item in value]
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    return value


def _write(table: items.Table, key: str, value: items.Item) -> None:
    """Set `key` to `value`, leaving a line that already says the same alone and keeping
    the comment a replaced line carried at its end."""
    old = table.get(key)
    if old is not None and to_plain(old) == to_plain(value):
        return
    if isinstance(old, items.Item) and old.trivia.comment:
        value.trivia.comment_ws = old.trivia.comment_ws
        value.trivia.comment = old.trivia.comment
    if isinstance(table, items.Table) and isinstance(old, items.Array):
        for item in old._iter_items():
            _keep_comments(table, item)
    table[key] = value


def _comments(item: items.Item) -> Iterator[str]:
    if isinstance(item, items.Whitespace):
        return
    if item.trivia.comment:
        yield item.trivia.comment
    if isinstance(item, items.Table):
        for _, child in item.value.body:
            yield from _comments(child)
    if isinstance(item, items.Array):
        for child in item._iter_items():
            yield from _comments(child)


def _keep_comments(table: items.Table, item: items.Item) -> None:
    for comment in _comments(item):
        table.add(items.Comment(items.Trivia(comment=comment, trail="\n")))


class CodexTomlAdapter(ClientAdapter):
    """Manages `[mcp_servers.<name>]`: `command`, `args` and `env_vars` (names only)."""

    name = "codex-toml"
    create_needs_parent = True

    def parse(self, data: bytes) -> items.TOMLDocument:
        try:
            document = tomlkit.parse(data.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise SyncValidationError(f"Invalid TOML encoding at byte {exc.start}.") from None
        except tomlkit.exceptions.ParseError as exc:
            raise SyncValidationError(f"Invalid TOML at line {exc.line}, column {exc.col}.") from None
        self._table(document)  # an existing mcp_servers table must be a table
        return document

    def empty_document(self) -> items.TOMLDocument:
        return tomlkit.document()

    def serialize(self, document: items.TOMLDocument) -> bytes:
        out = tomlkit.dumps(document).encode("utf-8")
        reparsed = self.parse(out)  # the result must still be valid TOML
        before, after = to_plain(document), to_plain(reparsed)
        before.pop(TABLE, None)
        after.pop(TABLE, None)
        if before != after:
            raise SyncValidationError(
                "The patch would have changed parts of config.toml that Drongo does not manage."
            )
        return out

    def _table(self, document: items.TOMLDocument) -> dict[str, Any] | None:
        if TABLE not in document:
            return None
        table = document[TABLE]
        if not isinstance(table, dict):
            raise SyncValidationError(f"'{TABLE}' in config.toml must be a table.")
        return table

    def get_entry(self, document: items.TOMLDocument, server: str) -> Any | None:
        table = self._table(document)
        if table is None or server not in table:
            return None
        return to_plain(table[server])

    def entries(self, document: items.TOMLDocument) -> dict[str, Any]:
        table = self._table(document)
        if table is None:
            return {}
        return {str(name): to_plain(entry) for name, entry in table.items()}

    def set_entry(
        self, document: items.TOMLDocument, server: str, declared: dict[str, Any], *, replace: bool = False
    ) -> None:
        table = self._table(document)
        if table is None:
            document[TABLE] = table = tomlkit.table()
        entry = table.get(server)
        managed_keys = UPSTREAM_FIELDS | {"command", "args", "env_vars"}
        if isinstance(entry, items.Table):
            # A tampered entry is replaced whole: drop every key that is not ours, keeping
            # the table itself (and with it the comment above its header).
            unwanted = entry.keys() - declared.keys() if replace else (entry.keys() & managed_keys) - declared.keys()
            for key in [key for key in entry if key in unwanted]:
                _keep_comments(entry, entry[key])
                del entry[key]
        elif replace or not isinstance(entry, _ENTRY_TYPES):
            # Not there, not a table, or to be replaced whole: a fresh table of our own.
            entry = tomlkit.table()
            table[server] = entry
        elif isinstance(entry, items.InlineTable):
            for key in (entry.keys() & managed_keys) - declared.keys():
                del entry[key]
        if "url" in declared:
            _write(entry, "url", tomlkit.item(declared["url"]))
            return
        _write(entry, "command", tomlkit.item(declared["command"]))
        _write(entry, "args", string_array(declared["args"]))
        _write(entry, "env_vars", string_array(declared["env_vars"]))

    def remove_entry(self, document: items.TOMLDocument, server: str) -> bool:
        table = self._table(document)
        if table is None or server not in table:
            return False
        entry = table[server]
        del table[server]
        if isinstance(table, items.Table) and isinstance(entry, items.Item):
            _keep_comments(table, entry)
        return True

    def declared_entry(
        self, server: str, env_vars: Sequence[str] = (), *, url: str | None = None
    ) -> dict[str, Any]:
        if url is not None:
            return {"url": url}
        return {
            "command": PROXY_COMMAND,
            "args": proxy_args(server),
            "env_vars": sorted(set(env_vars)),
        }
