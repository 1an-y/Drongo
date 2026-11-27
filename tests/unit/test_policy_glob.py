"""Unit tests for drongo.policy.glob (dot boundaries, validation, non-backtracking)."""

from __future__ import annotations

import time

import pytest

from drongo.policy import match_tool_pattern, validate_pattern


def test_exact_star_matches_any_valid_server_and_tool() -> None:
    assert match_tool_pattern("*", "filesystem", "read_file") is True
    assert match_tool_pattern("*", "github", "repo.get_file") is True
    assert match_tool_pattern("*", "filesystem", "") is False
    assert match_tool_pattern("*", "", "read_file") is False
    assert match_tool_pattern("*", "bad.server", "read_file") is False
    assert match_tool_pattern("*", "github", "repo..get_file") is False


def test_dot_boundary_for_star_and_question_mark() -> None:
    # '*' in <tool_glob> must NOT cross '.'
    assert match_tool_pattern("github.*", "github", "get_issue") is True
    assert match_tool_pattern("github.*", "github", "repo.get_file") is False
    assert match_tool_pattern("github.repo.*", "github", "repo.get_file") is True
    assert match_tool_pattern("github.repo.*", "github", "repo.sub.get_file") is False

    # '?' in <tool_glob> must NOT cross '.'
    assert match_tool_pattern("github.a?c", "github", "abc") is True
    assert match_tool_pattern("github.a?c", "github", "a1c") is True
    assert match_tool_pattern("github.a?c", "github", "a.c") is False
    assert match_tool_pattern("github.a?c.d*", "github", "abc.def") is True


def test_wildcard_server_prefix_with_tool_glob() -> None:
    assert match_tool_pattern("*.read_*", "filesystem", "read_file") is True
    assert match_tool_pattern("*.read_*", "github", "read_issue") is True
    assert match_tool_pattern("*.read_*", "github", "write_issue") is False
    assert match_tool_pattern("filesystem.read_*", "github", "read_file") is False


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "",
        "   ",
        "read_file",
        "filesystem.",
        ".read_file",
        "file*.read_file",
        "file?.read_file",
        "github..get_file",
        "github.get_file.",
        "github.read file",
    ],
)
def test_invalid_patterns_rejected(bad_pattern: str) -> None:
    with pytest.raises(ValueError):
        validate_pattern(bad_pattern)


def test_non_backtracking_linear_matching_performance() -> None:
    # Classic exponential backtracking trap for naive recursive globs.
    pattern = "srv." + "a*" * 12 + "b"
    tool = "a" * 200
    start = time.monotonic()
    matched = match_tool_pattern(pattern, "srv", tool)
    elapsed = time.monotonic() - start
    assert matched is False
    assert elapsed < 0.05
