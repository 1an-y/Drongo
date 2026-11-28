"""Definitions and policy for the two local progressive discovery tools."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from drongo.policy.engine import DecisionAction, EffectivePolicy, evaluate_effective

SEARCH = "drongo_search_tools"
DESCRIBE = "drongo_describe_tool"
DEFINITIONS = {
    SEARCH: {
        "name": SEARCH,
        "description": "Search verified tools by name or description.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 10,
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    DESCRIBE: {
        "name": DESCRIBE,
        "description": "Return the verified definition of a tool.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string", "minLength": 1}},
            "required": ["name"],
            "additionalProperties": False,
        },
    },
}


def visible_discovery_tools(
    policy: EffectivePolicy, server: str
) -> list[dict[str, Any]]:
    if server not in policy.effective_servers:
        return []
    return [
        deepcopy(definition)
        for name, definition in DEFINITIONS.items()
        if evaluate_effective(policy, "drongo", name, virtual=True).action
        is not DecisionAction.DENY
    ]
