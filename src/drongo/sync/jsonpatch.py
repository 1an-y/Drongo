"""Member-level edits on a parsed JSON(C) document: insert, remove and update in place.

Every operation only produces byte-range edits for the member it owns, so comments,
trailing commas, whitespace and unrelated members survive untouched. An update of an
existing object member rewrites just the keys Drongo manages, which keeps the user's
own keys and any comment inside that member.

Edits are applied in two phases. Removals are computed against the original bytes and
spliced first; the result is parsed again and only then are insertions and updates
computed against fresh offsets. A single pass cannot do both: inserting "in front of"
a member that is being deleted in the same pass would aim at a byte range that is
about to disappear.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from drongo.sync.jsonc import (
    ARRAY,
    COMMENT,
    OBJECT,
    SCALAR,
    Edit,
    JsoncError,
    Member,
    Node,
    Style,
    dump_string,
    detect_style,
    line_indent,
    parse,
    render_inline,
    render_multiline,
    splice,
    to_plain,
    tokenize,
)

Path = tuple[str | int, ...]
_REST_OF_LINE_RE = re.compile(rb"[ \t]*\r?\n")


def spans_lines(data: bytes, node: Node) -> bool:
    """True when the node's byte range contains a line break."""
    return b"\n" in data[node.start : node.end]


def _is_empty_container(node: Node) -> bool:
    if node.kind == OBJECT:
        return not node.members
    if node.kind == ARRAY:
        return not node.items
    return False


def resolve(root: Node, path: Sequence[str | int]) -> Node:
    """Follow a root-relative path of keys / indexes to the node it names."""
    node = root
    for step in path:
        if node.kind == OBJECT and isinstance(step, str):
            member = node.get(step)
            if member is None:
                raise JsoncError(f"Cannot find the object to edit ('{step}')", node.start)
            node = member.value
        elif node.kind == ARRAY and isinstance(step, int) and step < len(node.items or []):
            node = node.items[step]
        else:
            raise JsoncError("Cannot find the object to edit", node.start)
    return node


@dataclass(frozen=True, slots=True)
class _SetIntent:
    path: Path
    key: str
    value: Any
    preserve_other_keys: bool


class ObjectEditor:
    """Collects edits for one parsed document and splices them in reverse offset order."""

    def __init__(
        self,
        data: bytes,
        *,
        allow_comments: bool = True,
        allow_trailing_comma: bool = True,
        style: Style | None = None,
        _direct: bool = False,
    ) -> None:
        self.data = data
        self._allow_comments = allow_comments
        self._allow_trailing_comma = allow_trailing_comma
        self.style = style if style is not None else detect_style(data)
        self._direct = _direct
        self.edits: list[Edit] = []
        self._intents: list[_SetIntent] = []
        self._removed: set[tuple[Path, str]] = set()
        #: Insertions wait until `result()`, so that several members going into one
        #: object are placed together and in key order whatever order they were asked in.
        self._insertions: dict[Path, tuple[Node, dict[str, bytes]]] = {}

    def result(self) -> bytes:
        """The patched document: removals first, then insertions and updates."""
        if not self._direct:
            data = splice(self.data, self.edits) if self.edits else self.data
            if not self._intents:
                return data
            root = parse(
                data,
                allow_comments=self._allow_comments,
                allow_trailing_comma=self._allow_trailing_comma,
            )
            if root is None:
                raise JsoncError("Cannot edit a document that holds no value", 0)
            fresh = ObjectEditor(
                data,
                allow_comments=self._allow_comments,
                allow_trailing_comma=self._allow_trailing_comma,
                style=self.style,
                _direct=True,
            )
            for intent in self._intents:
                fresh.set(
                    resolve(root, intent.path),
                    intent.key,
                    intent.value,
                    preserve_other_keys=intent.preserve_other_keys,
                )
            return fresh.result()

        self._flush_insertions()
        return splice(self.data, self.edits) if self.edits else self.data

    def _flush_insertions(self) -> None:
        for obj, pending in self._insertions.values():
            items = sorted(pending.items())
            if not obj.members:
                # Empty object: its new members go on their own lines between the braces.
                at = obj.start + 1
                base = line_indent(self.data, obj.start)
                lead = self.style.newline + base + self.style.unit
                self.edits.append(
                    Edit(
                        at,
                        at,
                        b",".join(
                            lead + dump_string(key) + b": " + rendered for key, rendered in items
                        )
                        + self.style.newline + base,
                    )
                )
                continue
            appending = []
            for key, rendered in items:
                anchor = next((member for member in obj.members if member.key > key), None)
                if anchor is None:
                    appending.append(dump_string(key) + b": " + rendered)
                else:
                    self.edits.append(self._insert_before(anchor, key, rendered))
            if appending:
                self._append(obj, appending)

    # -- public operations ----------------------------------------------------

    def set(self, obj: Node, key: str, value: Any, *, preserve_other_keys: bool = False) -> None:
        """Insert or update `key` in `obj`.

        With `preserve_other_keys`, an existing object member only has the keys of
        `value` written in place; its other keys and comments are left alone.
        """
        if not self._direct:
            if (obj.path, key) in self._removed:
                raise JsoncError(f"'{key}' is removed and set in the same pass", obj.start)
            self._intents.append(_SetIntent(obj.path, key, value, preserve_other_keys))
            return
        member = obj.get(key)
        if member is None:
            self._insertions.setdefault(obj.path, (obj, {}))[1][key] = self._render_new(obj, value)
            return
        existing = member.value
        if preserve_other_keys and existing.kind == OBJECT and isinstance(value, dict):
            for sub_key, sub_value in value.items():
                self.set(existing, sub_key, sub_value)
            return
        if to_plain(existing) == value:
            return  # already exactly what was asked for
        replacement = self._retained_comments(existing.start, existing.end)
        replacement += self._render_like(existing, obj, value)
        self.edits.append(Edit(existing.start, existing.end, replacement))

    def remove(self, obj: Node, key: str) -> bool:
        """Delete `key` from `obj`; returns False when it is not there (or already gone)."""
        member = obj.get(key)
        if member is None or (obj.path, key) in self._removed:
            return False
        if any(intent.path == obj.path and intent.key == key for intent in self._intents):
            raise JsoncError(f"'{key}' is removed and set in the same pass", obj.start)
        self._removed.add((obj.path, key))

        start = self._deletion_start(member)
        if member.comma is not None:
            separator = Edit(member.comma.start, member.comma.end, b"")
            if separator in self.edits:
                self.edits.remove(separator)
            end = self._through_line_end(member.comma.end, start)
            self.edits.append(Edit(start, end, self._retained_comments(start, end)))
            return True

        # Last member without a trailing comma: the comma that separates it goes too,
        # unless that comma is already inside the previous member's own deletion.
        if member.index > 0:
            previous = obj.members[member.index - 1]
            if (obj.path, previous.key) not in self._removed:
                if previous.comma is None:
                    raise JsoncError(
                        "Malformed object: a member is missing its separator", previous.key_token.start
                    )
                self.edits.append(Edit(previous.comma.start, previous.comma.end, b""))
        end = self._through_line_end(member.value.end, start)
        self.edits.append(Edit(start, end, self._retained_comments(start, end)))
        return True

    def _retained_comments(self, start: int, end: int) -> bytes:
        if not self._allow_comments:
            return b""
        data = self.data[start:end]
        comments = [
            data[token.start:token.end] for token in tokenize(data) if token.kind == COMMENT
        ]
        return b"".join(
            comment + (self.style.newline if comment.startswith(b"//") else b" ")
            for comment in comments
        )

    # -- rendering ------------------------------------------------------------

    def _laid_out_inline(self, obj: Node) -> bool:
        """True when `obj` sits entirely on one line, so a new member belongs on that line too."""
        return bool(obj.members) and not spans_lines(self.data, obj)

    def _render_new(self, obj: Node, value: Any) -> bytes:
        """Render a member that is new to `obj`, matching the layout `obj` already has."""
        if self._laid_out_inline(obj):
            return render_inline(value)
        return render_multiline(value, self.style, obj.depth + 1)

    def _render_like(self, existing: Node, parent: Node, value: Any) -> bytes:
        """Render a replacement for `existing`, in the layout `existing` already had."""
        if spans_lines(self.data, existing):
            return render_multiline(value, self.style, parent.depth + 1)
        if existing.kind == SCALAR or _is_empty_container(existing):
            # A bare scalar or an empty `{}` says nothing about layout: follow the neighbours.
            return self._render_new(parent, value)
        return render_inline(value)

    # -- insertion ------------------------------------------------------------

    def _insert_before(self, anchor: Member, key: str, rendered: bytes) -> Edit:
        data = self.data
        text = dump_string(key) + b": " + rendered
        lead = data[anchor.key_token.prev_end : anchor.key_token.start]
        newline = lead.rfind(b"\n")
        indent = lead[newline + 1 :]
        if indent.strip(b" \t") or (newline == -1 and anchor.key_token.lead_comment):
            return Edit(anchor.key_token.start, anchor.key_token.start, text + b", ")
        if newline == -1:
            position = anchor.key_token.prev_end
            return Edit(position, position, lead + text + b",")
        position = anchor.key_token.prev_end + newline + 1
        return Edit(position, position, indent + text + b"," + self.style.newline)

    def _append(self, obj: Node, pending: list[bytes]) -> None:
        last = obj.members[-1]
        lead_in = self._lead_in(last)
        end = last.comma.end if last.comma is not None else last.value.end
        position = end
        gap = self.data[end : obj.end - 1]
        if self._allow_comments:
            for token in tokenize(gap):
                if token.kind != COMMENT:
                    continue
                if b"\n" in gap[position - end : token.start]:
                    break
                position = end + token.end
                if gap[token.start : token.start + 2] == b"//":
                    if self.data[position - 1 : position] == b"\r":
                        position -= 1
                    lead_in = self.style.newline + line_indent(self.data, last.key_token.start)
                    break
        if last.comma is None:
            self.edits.append(Edit(end, end, b","))
        content = lead_in + (b"," + lead_in).join(pending)
        if last.comma is not None:
            content += b","
        self.edits.append(Edit(position, position, content))

    def _lead_in(self, member: Member) -> bytes:
        """What separates `member` from the previous token: its line break and indent, or a space."""
        lead = self.data[member.key_token.prev_end : member.key_token.start]
        newline = lead.rfind(b"\n")
        if newline == -1:
            return b" "
        return self.style.newline + line_indent(self.data, member.key_token.start)

    # -- deletion -------------------------------------------------------------

    def _deletion_start(self, member: Member) -> int:
        """Where deleting `member` may begin.

        Normally right after the previous token, so the member's own line disappears
        with it. A comment in that gap is not the member's to take away: then deletion
        starts at the member's line instead.
        """
        key_token = member.key_token
        lead = self.data[key_token.prev_end : key_token.start]
        if not key_token.lead_comment:
            return key_token.prev_end
        newline = lead.rfind(b"\n")
        if newline == -1:
            return key_token.start
        if lead[newline + 1 :].strip(b" \t"):
            return key_token.start
        return key_token.prev_end + newline + 1

    def _through_line_end(self, end: int, start: int) -> int:
        """When a deletion starts at a member's line start, also take that line's line break.

        Such a deletion kept a comment that sat above the member, and the member's own
        last line would otherwise be left behind as an empty line.
        """
        starts_on_line_start = start > 0 and self.data[start - 1] in b"\r\n"
        if not starts_on_line_start:
            return end
        match = _REST_OF_LINE_RE.match(self.data, end)
        return end if match is None else match.end()
