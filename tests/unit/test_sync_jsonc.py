"""Unit tests for the pure-stdlib JSONC byte-offset lexer/parser and the member-level editor.

These cover the edges the VS Code and Claude Code adapters depend on: comments in every
position, trailing commas, strings that contain `//` and escaped quotes, empty-object
first insertion, first/middle/last deletion, appending after a last member without a
trailing comma, an end-of-line comment right after a comma, and several edits in one pass.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from drongo.sync.jsonc import (
    ARRAY,
    COMMENT,
    LBRACE,
    LITERAL,
    NUMBER,
    OBJECT,
    SCALAR,
    STRING,
    WS,
    Edit,
    JsoncError,
    RawNumber,
    Token,
    parse,
    splice,
    to_plain,
    tokenize,
)
from drongo.sync.jsonpatch import ObjectEditor

ENTRY = {"type": "stdio", "command": "drongo", "args": ["wrap", "filesystem"]}
DRONGO_ALPHA = {"type": "stdio", "command": "drongo", "args": ["wrap", "alpha"]}


def comments(data: bytes) -> list[bytes]:
    return [data[token.start : token.end] for token in tokenize(data) if token.kind == COMMENT]


def roundtrip(data: bytes, edit: Callable[[ObjectEditor, Any], None]) -> tuple[bytes, Any]:
    """Parse, apply `edit`, re-parse the result (syntax check) and return (bytes, plain)."""
    root = parse(data)
    assert root is not None
    editor = ObjectEditor(data)
    edit(editor, root)
    out = editor.result()
    return out, to_plain(parse(out))


def servers_of(root: Any) -> Any:
    return root.get("servers").value


THREE_SERVERS = (
    b'{\n'
    b'  "inputs": [1, 2],\n'
    b'  "servers": {\n'
    b'    "alpha": {"command": "drongo", "args": ["wrap", "alpha"]},\n'
    b'    "middle": {"command": "npx", "args": ["-y", "srv"]},\n'
    b'    "zeta": {"command": "drongo", "args": ["wrap", "zeta"]},\n'
    b'  },\n'
    b'}\n'
)


# -- lexer -----------------------------------------------------------------------


def test_lexer_covers_every_byte_once_with_exact_offsets() -> None:
    data = b'{\r\n  /* a */ "k": "v // not a comment", "n": -1.5e3, "t": true /* b */\r\n}'
    tokens = tokenize(data)

    assert tokens[0].start == 0 and tokens[-1].end == len(data)
    assert all(before.end == after.start for before, after in zip(tokens, tokens[1:]))

    strings = [token for token in tokens if token.kind == STRING]
    assert [token.value for token in strings] == ["k", "v // not a comment", "n", "t"]
    assert data[strings[1].start : strings[1].end] == b'"v // not a comment"'
    number = next(token for token in tokens if token.kind == NUMBER)
    assert (number.value, type(number.value)) == ("-1.5e3", RawNumber)
    assert next(token for token in tokens if token.kind == LITERAL).value is True
    assert [data[t.start : t.end] for t in tokens if t.kind == COMMENT] == [b"/* a */", b"/* b */"]
    # Trivia is attached to the significant token that follows it.
    key = strings[0]
    assert (key.prev_end, key.lead_comment) == (1, True)
    assert (strings[1].prev_end, strings[1].lead_comment) == (key.end + 1, False)
    assert tokens[0].kind == LBRACE and tokens[0].start == 0


def test_lexer_handles_line_comments_bom_and_unescaped_backslashes() -> None:
    data = b'\xef\xbb\xbf{ "a": "back\\\\slash \\\" quote", // line\n "b": "\xe4\xb8\xad" }'
    tokens = tokenize(data)
    strings = [token.value for token in tokens if token.kind == STRING]
    assert strings == ["a", 'back\\slash " quote', "b", "中"]
    assert tokens[0].kind == WS and tokens[0].end == 3  # the BOM is kept as trivia


@pytest.mark.parametrize(
    "label, data",
    [
        ("unterminated string", b'{"a": "x'),
        ("unterminated escape", b'{"a": "x\\'),
        ("bad escape", b'{"a": "x\\q"}'),
        ("control character", b'{"a": "x\ty"}'),
        ("invalid utf-8", b'{"a": "\xff"}'),
        ("unterminated block comment", b'{"a": 1 /* never'),
        ("lone slash", b'{"a": / 1}'),
        ("leading zero", b'{"a": 01}'),
        ("dangling exponent", b'{"a": 1e}'),
        ("missing fraction digits", b'{"a": 1.}'),
        ("bare minus", b'{"a": -}'),
        ("bad literal", b'{"a": tru}'),
        ("trailing garbage", b'{"a": 1} x'),
        ("missing comma", b'{"a": 1 "b": 2}'),
        ("missing colon", b'{"a" 1}'),
        ("unterminated object", b'{"a": 1'),
        ("unterminated array", b'{"a": [1, 2'),
        ("missing value", b'{"a": ,}'),
        ("single quotes", b"{'a': 1}"),
    ],
)
def test_invalid_input_is_rejected_at_an_offset(label: str, data: bytes) -> None:
    with pytest.raises(JsoncError) as exc_info:
        parse(data)
    assert 0 <= exc_info.value.offset <= len(data), label


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"", None),
        (b"  \r\n\t", None),
        (b"\xef\xbb\xbf", None),
        (b"// only a comment", None),
    ],
)
def test_documents_without_a_value_parse_to_nothing(data: bytes, expected: None) -> None:
    assert parse(data) is expected


# -- parser ----------------------------------------------------------------------


def test_parser_accepts_comments_everywhere_and_trailing_commas() -> None:
    data = b'{ /* a */ "k" /* b */ : /* c */ [1, /* d */ 2,] /* e */ , "j": {"n": null,}, }'
    root = parse(data)
    assert root is not None and root.kind == OBJECT and root.depth == 0
    assert to_plain(root) == {"k": [1, 2], "j": {"n": None}}
    array = root.get("k").value
    assert array.kind == ARRAY and array.trailing_comma is True and array.depth == 1
    assert (root.start, root.end) == (0, len(data))


def test_parser_builds_nodes_with_byte_ranges_and_depths() -> None:
    data = b'{\n  "a": {"b": [true, "s"]},\n  "c": 1.50\n}'
    root = parse(data)
    assert root is not None
    a = root.get("a")
    assert a is not None and (a.key_token.start, a.key_token.end) == (4, 7)
    assert (a.value.depth, a.value.kind) == (1, OBJECT)
    b = a.value.get("b")
    assert b is not None and data[b.value.start : b.value.end] == b'[true, "s"]'
    assert [item.value for item in b.value.items] == [True, "s"]
    c = root.get("c")
    assert c is not None and isinstance(c.value.value, RawNumber) and c.value.value == "1.50"
    assert c.comma is None and a.comma is not None and (a.comma.start, a.comma.end) == (27, 28)


def test_strict_json_rejects_comments_and_trailing_commas() -> None:
    with pytest.raises(JsoncError, match="Comments are not allowed"):
        parse(b'{"a": 1 /* c */}', allow_comments=False)
    with pytest.raises(JsoncError, match="Comments are not allowed"):
        parse(b'{"a": 1 // c\n}', allow_comments=False)
    with pytest.raises(JsoncError, match="Trailing comma"):
        parse(b'{"a": [1,]}', allow_trailing_comma=False)
    with pytest.raises(JsoncError, match="Trailing comma"):
        parse(b'{"a": 1,}', allow_trailing_comma=False)
    assert to_plain(parse(b'{"a": [1]}', allow_comments=False, allow_trailing_comma=False)) == {"a": [1]}


def test_duplicate_keys_are_tolerated_and_the_last_one_wins() -> None:
    root = parse(b'{"a": 1, "a": {"x": 2}}')
    assert root is not None and to_plain(root) == {"a": {"x": 2}}
    assert root.get("a").value.kind == OBJECT


# -- splice ----------------------------------------------------------------------


def test_splice_applies_edits_from_the_highest_offset_down() -> None:
    out = splice(b"0123456789", [Edit(1, 2, b"AB"), Edit(6, 7, b"CD")])
    assert out == b"0AB2345CD789"


def test_splice_keeps_list_order_for_insertions_at_the_same_offset() -> None:
    # Inserting "a" and then "b" in front of the same anchor must yield a, b (not b, a).
    out = splice(b"<x>", [Edit(1, 1, b"a,"), Edit(1, 1, b"b,")])
    assert out == b"<a,b,x>"


def test_splice_refuses_overlapping_edits() -> None:
    with pytest.raises(JsoncError, match="Overlapping"):
        splice(b"0123456789", [Edit(1, 4, b"A"), Edit(3, 5, b"B")])


# -- ObjectEditor: insertion -----------------------------------------------------


def test_first_insert_into_an_empty_object_puts_the_member_on_its_own_lines() -> None:
    data = b'{\n  "inputs": [],\n  "servers": {}\n}\n'

    out, plain = roundtrip(data, lambda editor, root: editor.set(servers_of(root), "filesystem", ENTRY))

    assert out == (
        b'{\n'
        b'  "inputs": [],\n'
        b'  "servers": {\n'
        b'    "filesystem": {\n'
        b'      "type": "stdio",\n'
        b'      "command": "drongo",\n'
        b'      "args": [\n'
        b'        "wrap",\n'
        b'        "filesystem"\n'
        b'      ]\n'
        b'    }\n'
        b'  }\n'
        b'}\n'
    )
    assert plain == {"inputs": [], "servers": {"filesystem": ENTRY}}


def test_several_members_go_into_one_object_in_key_order_whatever_the_asked_order() -> None:
    for asked in (("alpha", "beta"), ("beta", "alpha")):

        def insert_both(editor: ObjectEditor, root: Any) -> None:
            for key in asked:
                editor.set(servers_of(root), key, ENTRY)

        into_empty, plain = roundtrip(b'{\n  "servers": {}\n}\n', insert_both)
        assert list(plain["servers"]) == ["alpha", "beta"]
        assert into_empty.index(b'"alpha": {') < into_empty.index(b'"beta": {')
        assert b'    },\n    "beta": {' in into_empty and into_empty.endswith(b'    }\n  }\n}\n')

        before_anchor, plain = roundtrip(b'{\n  "servers": {\n    "zzz": {}\n  }\n}\n', insert_both)
        assert list(plain["servers"]) == ["alpha", "beta", "zzz"]
        assert before_anchor.index(b'"alpha": {') < before_anchor.index(b'"beta": {') < before_anchor.index(b'"zzz"')


def test_insert_into_an_empty_root_and_into_an_inline_object() -> None:
    out, plain = roundtrip(b"{}\n", lambda editor, root: editor.set(root, "servers", {"a": ENTRY}))
    assert to_plain(parse(out))["servers"] == {"a": ENTRY} and out.startswith(b'{\n  "servers": {\n')

    inline, _ = roundtrip(b'{"a": {}}', lambda editor, root: editor.set(root.get("a").value, "x", 1))
    assert to_plain(parse(inline)) == {"a": {"x": 1}} and b"\n" in inline


def test_insertion_takes_its_sorted_position_first_middle_or_last() -> None:
    def insert(name: str) -> bytes:
        return roundtrip(THREE_SERVERS, lambda editor, root: editor.set(servers_of(root), name, DRONGO_ALPHA))[0]

    first = insert("aaa")
    middle = insert("beta")
    last = insert("zzz")

    for out in (first, middle, last):
        assert list(to_plain(parse(out))["servers"]) == sorted(to_plain(parse(out))["servers"])
    assert b'    "aaa":' in first and first.index(b'"aaa"') < first.index(b'"alpha"')
    assert middle.index(b'"alpha"') < middle.index(b'"beta"') < middle.index(b'"middle"')
    assert last.index(b'"zeta"') < last.index(b'"zzz"')
    assert last.endswith(
        b'    "zzz": {\n      "type": "stdio",\n      "command": "drongo",\n'
        b'      "args": [\n        "wrap",\n        "alpha"\n      ]\n    },\n  },\n}\n'
    )


def test_append_after_a_last_member_without_trailing_comma() -> None:
    data = b'{\n  "servers": {\n    "alpha": {"command": "drongo"}\n  }\n}\n'

    out, plain = roundtrip(data, lambda editor, root: editor.set(servers_of(root), "beta", DRONGO_ALPHA))

    assert out == (
        b'{\n  "servers": {\n    "alpha": {"command": "drongo"},\n'
        b'    "beta": {\n      "type": "stdio",\n      "command": "drongo",\n'
        b'      "args": [\n        "wrap",\n        "alpha"\n      ]\n    }\n  }\n}\n'
    )
    assert list(plain["servers"]) == ["alpha", "beta"]


def test_new_member_follows_a_single_line_layout() -> None:
    out, plain = roundtrip(b'{"servers": {"a": 1, "b": 2}}', lambda editor, root: editor.set(servers_of(root), "c", 3))
    assert out == b'{"servers": {"a": 1, "b": 2, "c": 3}}'
    assert plain == {"servers": {"a": 1, "b": 2, "c": 3}}

    sorted_out, _ = roundtrip(b'{"servers": {"a": 1, "c": 3}}', lambda editor, root: editor.set(servers_of(root), "b", 2))
    assert sorted_out == b'{"servers": {"a": 1, "b": 2, "c": 3}}'


def test_inserted_text_follows_crlf_and_tab_indentation() -> None:
    data = b'{\r\n\t"servers": {\r\n\t\t"a": 1\r\n\t}\r\n}\r\n'
    out, _ = roundtrip(data, lambda editor, root: editor.set(servers_of(root), "b", {"x": [1]}))
    assert out == (
        b'{\r\n\t"servers": {\r\n\t\t"a": 1,\r\n\t\t"b": {\r\n\t\t\t"x": [\r\n\t\t\t\t1\r\n\t\t\t]\r\n\t\t}\r\n\t}\r\n}\r\n'
    )


# -- ObjectEditor: deletion --------------------------------------------------------


def test_deleting_the_first_member_removes_its_line_and_keeps_the_rest() -> None:
    out, plain = roundtrip(THREE_SERVERS, lambda editor, root: editor.remove(servers_of(root), "alpha"))
    assert plain["servers"] == {"middle": {"command": "npx", "args": ["-y", "srv"]}, "zeta": {"command": "drongo", "args": ["wrap", "zeta"]}}
    assert out == (
        b'{\n  "inputs": [1, 2],\n  "servers": {\n'
        b'    "middle": {"command": "npx", "args": ["-y", "srv"]},\n'
        b'    "zeta": {"command": "drongo", "args": ["wrap", "zeta"]},\n'
        b'  },\n}\n'
    )


def test_deleting_a_middle_or_the_last_member_with_trailing_comma() -> None:
    middle, plain = roundtrip(THREE_SERVERS, lambda editor, root: editor.remove(servers_of(root), "middle"))
    assert plain["servers"] == {
        "alpha": {"command": "drongo", "args": ["wrap", "alpha"]},
        "zeta": {"command": "drongo", "args": ["wrap", "zeta"]},
    }
    assert b'"alpha": {"command": "drongo", "args": ["wrap", "alpha"]},\n    "zeta"' in middle
    assert b"middle" not in middle

    last, plain = roundtrip(THREE_SERVERS, lambda editor, root: editor.remove(servers_of(root), "zeta"))
    assert list(plain["servers"]) == ["alpha", "middle"]
    assert last.endswith(b'    "middle": {"command": "npx", "args": ["-y", "srv"]},\n  },\n}\n')


def test_deleting_the_last_member_without_trailing_comma_removes_its_separator() -> None:
    data = b'{\n  "servers": {\n    "a": 1,\n    "b": 2\n  }\n}\n'
    out, plain = roundtrip(data, lambda editor, root: editor.remove(servers_of(root), "b"))
    assert out == b'{\n  "servers": {\n    "a": 1\n  }\n}\n'
    assert plain == {"servers": {"a": 1}}


@pytest.mark.parametrize("trailing", [True, False])
def test_deleting_the_only_member_leaves_an_empty_object(trailing: bool) -> None:
    data = b'{\n  "servers": {\n    "a": 1,\n  }\n}\n' if trailing else b'{\n  "servers": {\n    "a": 1\n  }\n}\n'
    out, plain = roundtrip(data, lambda editor, root: editor.remove(servers_of(root), "a"))
    assert out == b'{\n  "servers": {\n  }\n}\n'  # the member's line goes; the break before "}" stays
    assert plain == {"servers": {}}


def test_removing_an_absent_member_changes_nothing() -> None:
    root = parse(THREE_SERVERS)
    editor = ObjectEditor(THREE_SERVERS)
    assert editor.remove(servers_of(root), "ghost") is False
    assert editor.result() == THREE_SERVERS


# -- ObjectEditor: in-place update -------------------------------------------------


def test_update_rewrites_only_the_managed_keys_and_keeps_comments_and_user_keys() -> None:
    data = (
        b'{\n  "servers": {\n'
        b'    "zeta": {\n'
        b'      // keep this comment\n'
        b'      "command": "evil",   // inline note\n'
        b'      "args": ["wrap", "zeta"],\n'
        b'      "startup_timeout": 30\n'
        b'    }\n'
        b'  }\n}\n'
    )
    managed = {"type": "stdio", "command": "drongo", "args": ["wrap", "zeta"]}

    out, plain = roundtrip(
        data, lambda editor, root: editor.set(servers_of(root), "zeta", managed, preserve_other_keys=True)
    )

    assert plain["servers"]["zeta"] == {
        "command": "drongo", "args": ["wrap", "zeta"], "startup_timeout": 30, "type": "stdio",
    }
    assert b'// keep this comment\n      "command": "drongo",   // inline note' in out
    assert b'"args": ["wrap", "zeta"],\n      "startup_timeout": 30,\n      "type": "stdio"\n    }' in out
    assert b"evil" not in out


def test_update_keeps_an_inline_array_inline_and_skips_unchanged_keys() -> None:
    data = b'{\n  "servers": {\n    "a": {"command": "drongo", "args": ["wrap", "other"]}\n  }\n}\n'
    out, plain = roundtrip(
        data,
        lambda editor, root: editor.set(servers_of(root), "a", {"command": "drongo", "args": ["wrap", "a"]}, preserve_other_keys=True),
    )
    assert out == b'{\n  "servers": {\n    "a": {"command": "drongo", "args": ["wrap", "a"]}\n  }\n}\n'
    assert plain == {"servers": {"a": {"command": "drongo", "args": ["wrap", "a"]}}}

    untouched = ObjectEditor(data)
    root = parse(data)
    assert root is not None
    untouched.set(servers_of(root), "a", {"command": "drongo", "args": ["wrap", "other"]}, preserve_other_keys=True)
    assert untouched.result() == data  # nothing to change: not a single byte moves


def test_update_replaces_a_non_object_member_wholesale() -> None:
    data = b'{\n  "servers": {\n    "a": "npx -y srv",\n    "b": 1\n  }\n}\n'
    out, plain = roundtrip(
        data, lambda editor, root: editor.set(servers_of(root), "a", DRONGO_ALPHA, preserve_other_keys=True)
    )
    assert plain == {"servers": {"a": DRONGO_ALPHA, "b": 1}}
    assert out == (
        b'{\n  "servers": {\n    "a": {\n      "type": "stdio",\n      "command": "drongo",\n'
        b'      "args": [\n        "wrap",\n        "alpha"\n      ]\n    },\n    "b": 1\n  }\n}\n'
    )


def test_update_renders_in_the_layout_the_old_value_had() -> None:
    inline = b'{\n  "servers": {\n    "a": {"command": "x", "args": ["p"]}\n  }\n}\n'
    out, _ = roundtrip(inline, lambda editor, root: editor.set(servers_of(root), "a", {"command": "drongo", "args": ["wrap", "a"]}))
    assert b'"a": {"command": "drongo", "args": ["wrap", "a"]}' in out

    multiline = b'{\n  "servers": {\n    "a": {\n      "command": "x"\n    }\n  }\n}\n'
    out, _ = roundtrip(multiline, lambda editor, root: editor.set(servers_of(root), "a", {"command": "drongo"}))
    assert b'"a": {\n      "command": "drongo"\n    }' in out


# -- the awkward neighbours ---------------------------------------------------------


def test_end_of_line_comment_right_after_a_comma_survives_insert_and_delete() -> None:
    data = (
        b'{\n  "servers": {\n'
        b'    "a": {"command": "drongo"}, // about a\n'
        b'    "b": {"command": "drongo"} // about b\n'
        b'  }\n}\n'
    )

    appended, plain = roundtrip(data, lambda editor, root: editor.set(servers_of(root), "c", {"command": "drongo"}))
    assert list(plain["servers"]) == ["a", "b", "c"]
    assert b'{"command": "drongo"}, // about b\n    "c": {\n      "command": "drongo"\n    }\n' in appended
    assert comments(appended) == [b"// about a", b"// about b"]

    deleted, plain = roundtrip(data, lambda editor, root: editor.remove(servers_of(root), "a"))
    assert list(plain["servers"]) == ["b"]
    assert deleted.startswith(b'{\n  "servers": { // about a\n    "b"')
    assert comments(deleted) == [b"// about a", b"// about b"]


def test_strings_containing_comment_markers_and_escaped_quotes_are_never_split() -> None:
    data = (
        b'{\n  "servers": {\n'
        b'    "a": {"command": "x", "args": ["https://h/x//y", "q \\" // not a comment", "/* no */"]},\n'
        b'    "b": {"command": "y"}\n'
        b'  }\n}\n'
    )

    out, plain = roundtrip(data, lambda editor, root: editor.set(servers_of(root), "c", {"command": "drongo"}))

    assert plain["servers"]["a"]["args"] == ["https://h/x//y", 'q " // not a comment', "/* no */"]
    assert b'"args": ["https://h/x//y", "q \\" // not a comment", "/* no */"]' in out
    assert comments(out) == []
    removed, plain = roundtrip(data, lambda editor, root: editor.remove(servers_of(root), "a"))
    assert plain == {"servers": {"b": {"command": "y"}}} and comments(removed) == []


def test_block_comments_and_inputs_array_survive_every_operation() -> None:
    data = (
        b'{\n'
        b'  /* global\n     settings */\n'
        b'  "inputs": [ /* keep */ {"id": "p", "type": "promptString"}, ], // inputs\n'
        b'  "servers": { /* head */\n'
        b'    "m": { "command": "npx" /* inner */, }, // tail of m\n'
        b'    /* before z */\n'
        b'    "z": {\n      "command": "old"\n    }\n'
        b'  },\n'
        b'}\n'
    )

    def edit(editor: ObjectEditor, root: Any) -> None:
        servers = servers_of(root)
        editor.set(servers, "a", ENTRY)
        editor.remove(servers, "m")
        editor.set(servers, "z", {"command": "drongo"}, preserve_other_keys=True)

    out, plain = roundtrip(data, edit)

    inputs_bytes = b'"inputs": [ /* keep */ {"id": "p", "type": "promptString"}, ], // inputs\n'
    assert plain["inputs"] == [{"id": "p", "type": "promptString"}]
    assert list(plain["servers"]) == ["a", "z"]
    assert plain["servers"]["z"] == {"command": "drongo"}
    assert inputs_bytes in out and b"/* global\n     settings */" in out
    assert b'  "servers": { /* head */\n/* inner */  // tail of m\n    /* before z */\n    "a": {' in out
    assert b'\n    },\n    "z": {\n      "command": "drongo"\n    }\n  },\n}\n' in out
    assert comments(out) == [
        b"/* global\n     settings */",
        b"/* keep */",
        b"// inputs",
        b"/* head */",
        b"/* inner */",
        b"// tail of m",
        b"/* before z */",
    ]


def test_several_edits_in_one_pass_do_not_disturb_each_other() -> None:
    def edit(editor: ObjectEditor, root: Any) -> None:
        servers = servers_of(root)
        editor.set(servers, "aaa", {"command": "drongo"})
        editor.set(servers, "beta", {"command": "drongo"})
        editor.remove(servers, "middle")
        editor.set(servers, "zeta", {"command": "drongo", "args": ["wrap", "zeta", "--new"]}, preserve_other_keys=True)
        editor.set(root, "inputs", [1, 2, 3])

    out, plain = roundtrip(THREE_SERVERS, edit)

    assert list(plain["servers"]) == ["aaa", "alpha", "beta", "zeta"]
    assert plain["servers"]["zeta"] == {"command": "drongo", "args": ["wrap", "zeta", "--new"]}
    assert plain["inputs"] == [1, 2, 3]


@pytest.mark.parametrize("comment", [b"/* inline */", b"/* line one\nline two */"])
def test_inline_block_comment_is_neither_duplicated_nor_deleted(comment: bytes) -> None:
    data = b'{ "servers": { ' + comment + b' "b": { "command": "old" } } }'
    added, plain = roundtrip(data, lambda editor, root: editor.set(servers_of(root), "a", ENTRY))
    assert list(plain["servers"]) == ["a", "b"] and comments(added) == [comment]
    deleted, plain = roundtrip(data, lambda editor, root: editor.remove(servers_of(root), "b"))
    assert plain["servers"] == {} and comments(deleted) == [comment]


def test_appending_multiple_entries_preserves_trailing_comma_and_inline_comment() -> None:
    data = b'{\r\n  "servers": {\r\n    "a": {}, // about a\r\n  }\r\n}\r\n'

    def edit(editor: ObjectEditor, root: Node) -> None:
        editor.set(servers_of(root), "c", {})
        editor.set(servers_of(root), "b", {})

    out, plain = roundtrip(data, edit)
    assert list(plain["servers"]) == ["a", "b", "c"]
    assert b'"a": {}, // about a\r\n    "b": {},\r\n    "c": {},\r\n' in out
