"""Byte-offset JSONC lexer, parser and reverse-offset splice (pure standard library).

The Claude Code and VS Code adapters patch a client file by replacing only the byte
ranges of the entries Drongo owns. Every other byte of the file (line and block
comments, trailing commas, whitespace, sibling arrays such as "inputs") is carried
over untouched, which is what makes the patch lossless.

All offsets are byte offsets into the original file, so edits can be computed from one
parse and then applied from the highest offset down without invalidating each other.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

LBRACE, RBRACE, LBRACKET, RBRACKET, COLON, COMMA = "{", "}", "[", "]", ":", ","
STRING, NUMBER, LITERAL = "string", "number", "literal"
COMMENT, WS = "comment", "ws"
OBJECT, ARRAY, SCALAR = "object", "array", "scalar"

_BOM = b"\xef\xbb\xbf"
_WS = b" \t\n\r"
_PUNCT = {0x7B: LBRACE, 0x7D: RBRACE, 0x5B: LBRACKET, 0x5D: RBRACKET, 0x3A: COLON, 0x2C: COMMA}
_NUMBER_RE = re.compile(rb"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_LITERALS = {b"true": True, b"false": False, b"null": None}
_IDENT_TAIL = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
_DEFAULT_UNIT = b"  "


class JsoncError(ValueError):
    """The input is not valid JSON(C), or edits cannot be combined; `offset` locates the problem."""

    def __init__(self, message: str, offset: int) -> None:
        super().__init__(f"{message} (byte offset {offset})")
        self.offset = offset


class RawNumber(str):
    """A JSON number kept as its original lexeme, so unrelated values never get rewritten."""


@dataclass(frozen=True, slots=True)
class Token:
    """One lexical token. `prev_end` / `lead_comment` describe the trivia before it."""

    kind: str
    start: int
    end: int
    value: Any = None
    prev_end: int = 0
    lead_comment: bool = False


@dataclass(slots=True)
class Member:
    """One `key: value` pair of an object, plus the comma that follows it (if any)."""

    key: str
    key_token: Token
    value: Node
    comma: Token | None
    index: int


@dataclass(slots=True)
class Node:
    """A parsed value with its byte range and nesting depth (0 for the top-level value)."""

    kind: str
    start: int
    end: int
    depth: int
    token: Token | None = None
    members: list[Member] | None = None
    items: list[Node] | None = None
    open: Token | None = None
    close: Token | None = None
    trailing_comma: bool = False
    path: tuple[str | int, ...] = ()

    @property
    def value(self) -> Any:
        """Decoded value of a scalar node."""
        if self.token is None:
            raise JsoncError("Not a scalar node", self.start)
        return self.token.value

    def get(self, key: str) -> Member | None:
        """Last member with this key, or None (only a user can write duplicate keys)."""
        for member in reversed(self.members or []):
            if member.key == key:
                return member
        return None


def _string_token(data: bytes, start: int) -> Token:
    end = start + 1
    length = len(data)
    while True:
        if end >= length:
            raise JsoncError("Unterminated string", start)
        byte = data[end]
        if byte == 0x5C:  # backslash: whatever follows is part of the escape
            end += 2
            continue
        if byte == 0x22:
            break
        if byte < 0x20:
            raise JsoncError("Control character inside string", end)
        end += 1
    raw = data[start : end + 1]
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise JsoncError(f"Invalid string literal: {exc}", start) from exc
    return Token(STRING, start, end + 1, value)


def tokenize(data: bytes) -> list[Token]:
    """Lex JSONC bytes into a gap-free list of significant tokens and trivia."""
    tokens: list[Token] = []
    index = 0
    length = len(data)
    prev_end = 0
    lead_comment = False

    if data.startswith(_BOM):
        tokens.append(Token(WS, 0, len(_BOM)))
        index = len(_BOM)

    def significant(kind: str, start: int, end: int, value: Any = None) -> None:
        nonlocal prev_end, lead_comment
        tokens.append(Token(kind, start, end, value, prev_end, lead_comment))
        prev_end = end
        lead_comment = False

    while index < length:
        byte = data[index]

        if byte in _WS:
            end = index
            while end < length and data[end] in _WS:
                end += 1
            tokens.append(Token(WS, index, end))
            index = end
            continue

        if byte == 0x2F:  # '/'
            if data[index : index + 2] == b"//":
                end = data.find(b"\n", index)
                end = length if end == -1 else end
                tokens.append(Token(COMMENT, index, end))
                index = end
            elif data[index : index + 2] == b"/*":
                end = data.find(b"*/", index + 2)
                if end == -1:
                    raise JsoncError("Unterminated block comment", index)
                tokens.append(Token(COMMENT, index, end + 2))
                index = end + 2
            else:
                raise JsoncError("Unexpected character '/'", index)
            lead_comment = True
            continue

        if byte == 0x22:
            token = _string_token(data, index)
            significant(STRING, token.start, token.end, token.value)
            index = token.end
            continue

        kind = _PUNCT.get(byte)
        if kind is not None:
            significant(kind, index, index + 1)
            index += 1
            continue

        match = _NUMBER_RE.match(data, index)
        if match is not None:
            end = match.end()
            if end < length and data[end] in _IDENT_TAIL:
                raise JsoncError("Invalid number", index)
            significant(NUMBER, index, end, RawNumber(data[index:end].decode("ascii")))
            index = end
            continue

        for literal, value in _LITERALS.items():
            if data[index : index + len(literal)] == literal:
                end = index + len(literal)
                if end < length and data[end] in _IDENT_TAIL:
                    raise JsoncError("Invalid literal", index)
                significant(LITERAL, index, end, value)
                index = end
                break
        else:
            raise JsoncError(f"Unexpected byte 0x{byte:02x}", index)

    return tokens


class _Parser:
    def __init__(
        self, tokens: Sequence[Token], *, allow_trailing_comma: bool, end_of_input: int
    ) -> None:
        self._tokens = tokens
        self._index = 0
        self._allow_trailing_comma = allow_trailing_comma
        self._end_of_input = end_of_input

    def _peek(self) -> Token | None:
        if self._index < len(self._tokens):
            return self._tokens[self._index]
        return None

    def _next(self) -> Token:
        token = self._tokens[self._index]
        self._index += 1
        return token

    def trailing_token(self) -> Token | None:
        """The next unconsumed token, if any (valid JSON has exactly one top-level value)."""
        return self._peek()

    def _closing_after_comma(self, comma: Token, closing: str) -> bool:
        """Consume nothing; report a disallowed trailing comma and whether the container closes."""
        after = self._peek()
        closes = after is not None and after.kind == closing
        if closes and not self._allow_trailing_comma:
            raise JsoncError("Trailing comma is not allowed in this file", comma.start)
        return closes

    def value(self, depth: int, path: tuple[str | int, ...]) -> Node:
        token = self._peek()
        if token is None:
            raise JsoncError("Unexpected end of input", self._end_of_input)
        if token.kind == LBRACE:
            return self.object(depth, path)
        if token.kind == LBRACKET:
            return self.array(depth, path)
        if token.kind in {STRING, NUMBER, LITERAL}:
            self._next()
            return Node(SCALAR, token.start, token.end, depth, token=token, path=path)
        raise JsoncError(f"Unexpected '{token.kind}'", token.start)

    def object(self, depth: int, path: tuple[str | int, ...]) -> Node:
        open_token = self._next()
        members: list[Member] = []
        while True:
            token = self._peek()
            if token is None:
                raise JsoncError("Unterminated object: missing '}'", open_token.start)
            if token.kind == RBRACE:
                self._next()
                return Node(
                    OBJECT, open_token.start, token.end, depth,
                    members=members, open=open_token, close=token, path=path,
                )
            if token.kind != STRING:
                raise JsoncError("Expected a string key", token.start)
            key_token = self._next()
            colon = self._peek()
            if colon is None or colon.kind != COLON:
                raise JsoncError("Expected ':' after object key", key_token.end)
            self._next()
            member = Member(
                key_token.value,
                key_token,
                self.value(depth + 1, (*path, key_token.value)),
                None,
                len(members),
            )
            members.append(member)

            separator = self._peek()
            if separator is not None and separator.kind == COMMA:
                self._next()
                member.comma = separator
                self._closing_after_comma(separator, RBRACE)
                continue
            if separator is None:
                raise JsoncError("Unterminated object: missing '}'", open_token.start)
            if separator.kind != RBRACE:
                raise JsoncError("Expected ',' or '}'", separator.start)

    def array(self, depth: int, path: tuple[str | int, ...]) -> Node:
        open_token = self._next()
        items: list[Node] = []
        trailing_comma = False
        while True:
            token = self._peek()
            if token is None:
                raise JsoncError("Unterminated array: missing ']'", open_token.start)
            if token.kind == RBRACKET:
                self._next()
                return Node(
                    ARRAY, open_token.start, token.end, depth,
                    items=items, open=open_token, close=token,
                    trailing_comma=trailing_comma, path=path,
                )
            items.append(self.value(depth + 1, (*path, len(items))))
            separator = self._peek()
            if separator is not None and separator.kind == COMMA:
                self._next()
                if self._closing_after_comma(separator, RBRACKET):
                    trailing_comma = True
                continue
            if separator is None:
                raise JsoncError("Unterminated array: missing ']'", open_token.start)
            if separator.kind != RBRACKET:
                raise JsoncError("Expected ',' or ']'", separator.start)


def parse(
    data: bytes,
    *,
    allow_comments: bool = True,
    allow_trailing_comma: bool = True,
) -> Node | None:
    """Parse JSON(C) bytes into a Node tree, or None when the document holds no value."""
    tokens = tokenize(data)
    if not allow_comments:
        for token in tokens:
            if token.kind == COMMENT:
                raise JsoncError("Comments are not allowed in this file", token.start)
    significant_tokens = [token for token in tokens if token.kind not in {COMMENT, WS}]
    if not significant_tokens:
        return None
    parser = _Parser(
        significant_tokens, allow_trailing_comma=allow_trailing_comma, end_of_input=len(data)
    )
    root = parser.value(0, ())
    trailing = parser.trailing_token()
    if trailing is not None:
        raise JsoncError("Unexpected content after the top-level value", trailing.start)
    return root


def to_plain(node: Node | None) -> Any:
    """Convert a Node tree to plain Python values (dicts keep file order, numbers become int/float)."""
    if node is None:
        return None
    if node.kind == OBJECT:
        plain: dict[str, Any] = {}
        for member in node.members or []:
            plain[member.key] = to_plain(member.value)
        return plain
    if node.kind == ARRAY:
        return [to_plain(item) for item in node.items or []]
    value = node.value
    if isinstance(value, RawNumber):
        return json.loads(str(value))
    return value


# -- editing -------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Edit:
    """Replace data[start:end] with `replacement`; a zero-width edit is an insertion."""

    start: int
    end: int
    replacement: bytes


def _conflicts(lower: Edit, upper: Edit) -> bool:
    """Whether `upper` (the edit at the higher offset) cannot be applied after `lower`.

    Both are computed against the same original bytes, so `lower` must not reach into
    `upper`. A zero-width insertion may touch the boundary of another edit (it then lands
    right before or after it) but must not fall strictly inside it.
    """
    if upper.start == upper.end:
        return lower.start < upper.start < lower.end
    return lower.end > upper.start


def splice(data: bytes, edits: Sequence[Edit]) -> bytes:
    """Apply non-overlapping edits from the highest offset down (Reverse-Offset Splice)."""
    # Later edits go first, so two insertions at the same offset keep their list order.
    ordered = sorted(
        enumerate(edits), key=lambda item: (item[1].start, item[1].end, item[0]), reverse=True
    )
    for (_, upper), (_, lower) in zip(ordered, ordered[1:]):
        if _conflicts(lower, upper):
            raise JsoncError(
                f"Overlapping edits at byte offsets {lower.start} and {upper.start}", lower.end
            )
    result = data
    for _, edit in ordered:
        result = result[: edit.start] + edit.replacement + result[edit.end :]
    return result


@dataclass(frozen=True, slots=True)
class Style:
    """Line ending and one indentation unit, detected from the file being patched."""

    newline: bytes
    unit: bytes


def detect_style(data: bytes) -> Style:
    """Detect the line ending and the smallest indentation the file actually uses."""
    newline = b"\r\n" if b"\r\n" in data else b"\n"
    shortest: bytes | None = None
    for line in data.split(b"\n"):
        stripped = line.lstrip(b" \t")
        if stripped in {b"", b"\r"}:
            continue  # a blank line says nothing about indentation
        indent = line[: len(line) - len(stripped)]
        if indent and (shortest is None or len(indent) < len(shortest)):
            shortest = indent
    return Style(newline=newline, unit=shortest if shortest is not None else _DEFAULT_UNIT)


def line_indent(data: bytes, offset: int) -> bytes:
    """Whitespace between the start of the line that contains `offset` and that line's first content."""
    line_start = data.rfind(b"\n", 0, offset) + 1
    first = line_start
    while first < len(data) and data[first] in b" \t":
        first += 1
    return data[line_start:first]


def dump_string(value: str) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def _dump_scalar(value: Any) -> bytes:
    if isinstance(value, RawNumber):
        return str(value).encode("utf-8")
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def render_inline(value: Any) -> bytes:
    """Compact single-line JSON (used where the surrounding members are single-line too)."""
    if isinstance(value, dict):
        return (
            "{"
            + ", ".join(
                f"{dump_string(key).decode('utf-8')}: {render_inline(item).decode('utf-8')}"
                for key, item in value.items()
            )
            + "}"
        ).encode("utf-8")
    if isinstance(value, list):
        return ("[" + ", ".join(render_inline(item).decode("utf-8") for item in value) + "]").encode("utf-8")
    return _dump_scalar(value)


def render_multiline(value: Any, style: Style, depth: int) -> bytes:
    """Pretty JSON without trailing commas; `depth` is the level of this value's own children."""
    if isinstance(value, dict) and value:
        inner = style.unit * (depth + 1)
        body = b",".join(
            style.newline + inner + dump_string(key) + b": " + render_multiline(item, style, depth + 1)
            for key, item in value.items()
        )
        return b"{" + body + style.newline + style.unit * depth + b"}"
    if isinstance(value, list) and value:
        inner = style.unit * (depth + 1)
        body = b",".join(
            style.newline + inner + render_multiline(item, style, depth + 1) for item in value
        )
        return b"[" + body + style.newline + style.unit * depth + b"]"
    return render_inline(value)
