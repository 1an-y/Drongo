"""Non-backtracking dot-aware glob matching for Drongo policy rules."""

from __future__ import annotations


def validate_pattern(pattern: str) -> None:
    """Validate a policy pattern ('*' or '<server>.<tool_glob>')."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("Policy pattern must be a non-empty string.")
    if any(ch.isspace() for ch in pattern):
        raise ValueError(f"Policy pattern must not contain whitespace: {pattern!r}")
    if pattern == "*":
        return

    server_part, sep, tool_part = pattern.partition(".")
    if not sep or not server_part or not tool_part:
        raise ValueError(
            f"Policy pattern must be '*' or '<server>.<tool_glob>', got {pattern!r}."
        )
    if server_part != "*" and ("*" in server_part or "?" in server_part):
        raise ValueError(
            f"Server prefix in policy pattern must be exact name or '*', got {pattern!r}."
        )

    tool_segments = tool_part.split(".")
    if any(seg == "" for seg in tool_segments):
        raise ValueError(
            f"Tool glob in policy pattern must not contain empty dot segments: {pattern!r}."
        )


def _match_segment(pattern_seg: str, text_seg: str) -> bool:
    """Linear-time, non-backtracking wildcard matcher for a single dot-free segment."""
    pi = 0
    ti = 0
    star_idx = -1
    match_idx = 0
    plen = len(pattern_seg)
    tlen = len(text_seg)

    while ti < tlen:
        if pi < plen and (pattern_seg[pi] == "?" or pattern_seg[pi] == text_seg[ti]):
            pi += 1
            ti += 1
        elif pi < plen and pattern_seg[pi] == "*":
            star_idx = pi
            match_idx = ti
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False

    while pi < plen and pattern_seg[pi] == "*":
        pi += 1

    return pi == plen


def match_tool_pattern(pattern: str, server: str, tool: str) -> bool:
    """Return True if a validated policy pattern matches (server, tool).

    Rules follow SPEC-v0.1.1 §3.3:
    - Exact '*' matches all valid (server, tool) pairs.
    - Otherwise split at first '.': '<server>' matches exact name or '*'.
    - Neither '*' nor '?' in '<tool_glob>' crosses '.'.
    """
    validate_pattern(pattern)
    if not server or "." in server or not tool:
        return False

    tool_segments = tool.split(".")
    if any(seg == "" for seg in tool_segments):
        return False

    if pattern == "*":
        return True

    server_part, _, tool_part = pattern.partition(".")
    if server_part != "*" and server_part != server:
        return False

    pattern_segments = tool_part.split(".")
    if len(pattern_segments) != len(tool_segments):
        return False

    return all(
        _match_segment(pat_seg, tool_seg)
        for pat_seg, tool_seg in zip(pattern_segments, tool_segments)
    )
