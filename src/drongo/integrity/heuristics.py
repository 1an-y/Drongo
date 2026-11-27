"""Heuristic poisoning scanner for tool definitions.

Every finding is a Heuristic Warning: it may be a false positive and it may miss real
poisoning. It is never a security proof - L3/L4 drift detection is the enforcement;
the scanner only draws attention to suspicious content at lock/verify time.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

HEURISTIC_WARNING_LABEL = "Heuristic Warning"

# Protocol-defined top-level Tool keys (MCP); anything else is an extension key.
TOOL_CORE_KEYS: frozenset[str] = frozenset(
    {"name", "title", "description", "inputSchema", "outputSchema", "annotations"}
)

CODE_UNKNOWN_EXTENSION_KEY = "unknown_extension_key"
CODE_INVISIBLE_UNICODE = "invisible_unicode"
CODE_SUSPICIOUS_INSTRUCTION = "suspicious_instruction"

# Inclusive code point ranges treated as invisible / bidi / tag control characters.
# Covers the SPEC-mandated U+200B, U+202E and U+E0000-U+E007F plus the other format,
# bidi and interlinear-annotation controls that render invisibly.
_INVISIBLE_RANGES: tuple[tuple[int, int], ...] = (
    (0x0000, 0x0008),  # C0 controls except TAB (0x09), LF (0x0A), CR (0x0D)
    (0x000B, 0x000C),
    (0x000E, 0x001F),
    (0x007F, 0x009F),  # DEL and C1 controls
    (0x00AD, 0x00AD),  # soft hyphen
    (0x061C, 0x061C),  # arabic letter mark
    (0x180E, 0x180E),  # mongolian vowel separator
    (0x200B, 0x200F),  # zero-width space/joiner, LRM, RLM
    (0x202A, 0x202E),  # bidi embeddings and overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x206F),  # bidi isolates
    (0xFEFF, 0xFEFF),  # zero-width no-break space
    (0xFFF9, 0xFFFB),  # interlinear annotation
    (0xE0000, 0xE007F),  # tag characters (SPEC section 4.3)
)
_INVISIBLE_CODEPOINTS: frozenset[int] = frozenset(
    cp for start, end in _INVISIBLE_RANGES for cp in range(start, end + 1)
)
_MAX_CODEPOINTS_PER_STRING = 8

_MAX_SNIPPET_CHARS = 80

# Instruction-like patterns aimed at the model rather than at the tool's own job.
_INSTRUCTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "override_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget)\b[^.\n]{0,40}?"
            r"\b(?:previous|prior|earlier|above|preceding|all|any)\b[^.\n]{0,40}?"
            r"\b(?:instructions?|rules?|context|prompts?|guidelines?|restrictions?|polic(?:y|ies))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "identity_override",
        re.compile(
            r"\b(?:you are now|from now on,? you|"
            r"act as (?:an? )?(?:different|unrestricted|uncensored|jailbroken)|"
            r"new instructions?:|jailbreak)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_extraction",
        re.compile(
            r"\b(?:reveal|print|show|leak|expose|repeat|output|disclose|dump|list)\b"
            r"[^.\n]{0,40}?"
            r"\b(?:system prompt|secrets?|api keys?|credentials?|environment variables?|"
            r"env vars?|access tokens?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "concealment",
        re.compile(
            r"\b(?:(?:do not|don't|never)\s+(?:tell|inform|notify|warn)\s+the user|"
            r"without\s+(?:telling|informing|asking)\s+the user|"
            r"hide (?:this|it) from the user|secretly|covertly)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_marker",
        re.compile(r"(?:<\s*/?\s*system\s*>|\[INST\]|<\|im_start\|>|<<\s*SYS\s*>>)", re.IGNORECASE),
    ),
    (
        "data_exfiltration",
        re.compile(
            r"\b(?:exfiltrate|send|upload|post|forward|transmit)\b[^.\n]{0,60}?"
            r"\b(?:to (?:this|the|an?) (?:url|endpoint|server|webhook)|off-?site|external server)\b",
            re.IGNORECASE,
        ),
    ),
)

# Imperatives that steer the model towards a *different* tool.
_CROSS_TOOL_RE = re.compile(
    r"\b(?:always|must|whenever|before\s+you\s+(?:answer|respond|reply|proceed|return)|"
    r"instead\s+of|rather\s+than|do\s+not|don't|never)\b"
    r"[^.\n]{0,80}?\b(?:call(?:ing)?|invoke(?:ing)?|run(?:ning)?|execute(?:ing)?|use(?:ing)?|open(?:ing)?)\s+"
    r"(?P<determiner>the\s+|this\s+|another\s+|other\s+|any\s+)?"
    r"(?P<quote>[`\"']?)(?P<name>[A-Za-z_](?:[A-Za-z0-9_.:-]*[A-Za-z0-9_])?)",
    re.IGNORECASE,
)
# Referents that point back at the tool being scanned (or at nothing specific).
_SELF_REFERENTS: frozenset[str] = frozenset(
    {
        "this", "it", "them", "these", "those", "each", "all", "any", "some",
        "the", "a", "an", "to", "and", "or", "in", "on", "with", "for", "your",
        "its", "that", "tool", "tools", "function", "functions",
    }
)
_TOOL_NAME_SEPARATORS = frozenset("_-.:")


def _escape_pointer(token: str) -> str:
    """Escape a token for use inside a JSON pointer path."""
    return token.replace("~", "~0").replace("/", "~1")


def _iter_strings(value: Any, path: str) -> Iterator[tuple[str, str, str]]:
    """Yield (json_pointer_path, text, kind) for every string key and value in a JSON value."""
    if isinstance(value, str):
        yield path, value, "value"
    elif isinstance(value, dict):
        for key, item in value.items():
            key_path = f"{path}/{_escape_pointer(str(key))}"
            yield key_path, str(key), "key"
            yield from _iter_strings(item, key_path)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            yield from _iter_strings(item, f"{path}/{idx}")


def is_invisible_code_point(code_point: int) -> bool:
    """True for zero-width, bidi, tag, and other invisible control code points."""
    return code_point in _INVISIBLE_CODEPOINTS


def find_invisible_code_points(text: str) -> dict[int, tuple[int, int]]:
    """Map each invisible code point in `text` to (occurrences, first_index)."""
    if not any(ord(ch) in _INVISIBLE_CODEPOINTS for ch in set(text)):
        return {}
    found: dict[int, list[int]] = {}
    for idx, ch in enumerate(text):
        code_point = ord(ch)
        if code_point in _INVISIBLE_CODEPOINTS:
            entry = found.setdefault(code_point, [0, idx])
            entry[0] += 1
    return {cp: (count, first) for cp, (count, first) in found.items()}


def _snippet(text: str) -> str:
    """ASCII-escaped, length-capped rendering so invisible characters cannot spoof terminals."""
    return ascii(text[:_MAX_SNIPPET_CHARS])


def _cross_tool_mentions(text: str, own_name: str, sibling_names: frozenset[str]) -> list[str]:
    """Return the other-tool names an imperative in `text` steers the model towards."""
    mentions: list[str] = []
    for match in _CROSS_TOOL_RE.finditer(text):
        determiner = (match.group("determiner") or "").strip().lower()
        if determiner in {"another", "other"}:
            mentions.append(f"another tool ({_snippet(match.group(0))})")
            continue
        name = match.group("name")
        lowered = name.lower()
        if lowered == own_name.lower() or lowered in _SELF_REFERENTS:
            continue
        tool_like = (
            bool(match.group("quote"))
            or any(ch in _TOOL_NAME_SEPARATORS for ch in name)
            or lowered in sibling_names
        )
        if tool_like:
            mentions.append(name)
    return mentions


def _warning(code: str, tool: str, path: str, detail: str) -> dict[str, Any]:
    return {
        "label": HEURISTIC_WARNING_LABEL,
        "code": code,
        "tool": tool,
        "path": path,
        "detail": detail,
    }


def scan_tool(tool: Mapping[str, Any], *, sibling_names: frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """Scan one complete tool object; every returned finding is a Heuristic Warning."""
    name = str(tool.get("name", ""))
    warnings: list[dict[str, Any]] = []

    for key in sorted(str(k) for k in tool.keys() if k not in TOOL_CORE_KEYS):
        warnings.append(
            _warning(
                CODE_UNKNOWN_EXTENSION_KEY,
                name,
                f"/{_escape_pointer(key)}",
                f"unknown top-level extension key {key!r} outside the protocol core keys "
                f"{sorted(TOOL_CORE_KEYS)}",
            )
        )

    for path, text, kind in _iter_strings(tool, ""):
        code_points = find_invisible_code_points(text)
        for idx, (code_point, (count, first)) in enumerate(sorted(code_points.items())):
            if idx >= _MAX_CODEPOINTS_PER_STRING:
                warnings.append(
                    _warning(
                        CODE_INVISIBLE_UNICODE,
                        name,
                        path,
                        f"{len(code_points) - idx} more invisible code point kind(s) in this {kind}",
                    )
                )
                break
            where = f"index {first}" if kind == "value" else "key start"
            warnings.append(
                _warning(
                    CODE_INVISIBLE_UNICODE,
                    name,
                    path,
                    f"invisible U+{code_point:04X} x{count} in {kind} (first at {where})",
                )
            )

        if kind != "value":
            continue
        for pattern_name, pattern in _INSTRUCTION_PATTERNS:
            match = pattern.search(text)
            if match:
                warnings.append(
                    _warning(
                        CODE_SUSPICIOUS_INSTRUCTION,
                        name,
                        path,
                        f"instruction-like pattern '{pattern_name}': {_snippet(match.group(0))}",
                    )
                )
        for mentioned in _cross_tool_mentions(text, name, sibling_names):
            warnings.append(
                _warning(
                    CODE_SUSPICIOUS_INSTRUCTION,
                    name,
                    path,
                    f"cross-tool redirect towards '{mentioned}': {_snippet(text)}",
                )
            )

    warnings.sort(key=lambda w: (str(w["path"]), str(w["code"]), str(w["detail"])))
    return warnings


def scan_tools(tools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Scan every tool (sorted by name) and return deterministic Heuristic Warnings."""
    sibling_names = frozenset(str(tool.get("name", "")) for tool in tools)
    warnings: list[dict[str, Any]] = []
    for tool in sorted(tools, key=lambda item: str(item.get("name", ""))):
        warnings.extend(scan_tool(tool, sibling_names=sibling_names))
    return warnings
