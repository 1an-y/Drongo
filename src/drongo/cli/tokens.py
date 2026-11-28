"""`drongo tokens`: offline Estimated Tool Definition Tokens for full and profile-pruned tool sets."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from drongo.config import EXIT_OK, load_config, resolve_effective_policy
from drongo.integrity import (
    LOCK_FILENAME,
    canonicalize,
    estimate_tool_def_tokens,
    load_lock,
)
from drongo.policy import PolicyEngine
from drongo.policy.discovery import DEFINITIONS, visible_discovery_tools

METRIC_NAME = "Estimated Tool Definition Tokens"
DISCLAIMER = (
    "Estimate only: sums math.ceil(len(jcs_bytes) / 4) per tool for the tools/list "
    "schema bytes themselves; excludes client system prompts and protocol framing overhead."
)


def _saved_pct(full: int, pruned: int) -> float:
    return (full - pruned) / full * 100.0 if full else 0.0


def run_tokens(
    *,
    drongo_home: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    profile: str | None,
) -> int:
    """Estimate tool definition tokens per server from drongo.lock (no subprocess, no network)."""
    lock_path = drongo_home / LOCK_FILENAME
    lock = load_lock(lock_path)
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    resolved = resolve_effective_policy(config, cwd=cwd, cli_profile=profile, env=env)

    print(METRIC_NAME)
    print(f"  Lock file: present ({len(lock.servers)} locked server(s)) - {lock_path}")
    print(
        f"  Effective profile: '{resolved.user_profile_name}' "
        f"(source: {resolved.user_profile_source})"
    )

    total_full = 0
    total_pruned = 0
    total_progressive = 0
    for name in sorted(lock.servers):
        entry = lock.servers[name]
        tool_names = sorted(entry.l3_tools)
        # A locked server missing from drongo.yaml exposes nothing under the profile.
        allowed = (
            # The token estimate prunes exactly like tools/list (SPEC-v0.2 §3.4).
            PolicyEngine.visible_tools(resolved.effective_policy, name, tool_names)
            if name in config.servers
            else []
        )
        full = entry.estimated_tool_def_tokens
        pruned = estimate_tool_def_tokens(
            entry.tool_def_jcs_bytes[tool] for tool in allowed
        )
        total_full += full
        total_pruned += pruned
        meta = (
            visible_discovery_tools(resolved.effective_policy, name)
            if name in config.servers
            else []
        )
        collision = DEFINITIONS.keys() & entry.l3_tools.keys()
        progressive = (
            0
            if collision
            else estimate_tool_def_tokens(len(canonicalize(tool)) for tool in meta)
        )
        total_progressive += progressive
        print(
            f"  {name}: full {full} ({len(tool_names)} tools) | after profile pruning "
            f"{pruned} ({len(allowed)} tools) | saved {_saved_pct(full, pruned):.1f}% | "
            f"eager {pruned} | progressive {progressive}"
            + (
                " (reserved tool name collision)"
                if collision
                else f" ({len(meta)} proxy tools)"
            )
        )

    for name in sorted(set(config.servers) - set(lock.servers)):
        print(f"  {name}: not locked (run 'drongo lock')")

    print(
        f"  Total: full {total_full} | after profile pruning {total_pruned} | "
        f"saved {_saved_pct(total_full, total_pruned):.1f}% | "
        f"eager {total_pruned} | progressive {total_progressive}"
    )
    print(
        "Progressive exposes only authorized proxy tool definitions. Full upstream verification still runs."
    )
    print(f"Disclaimer: {DISCLAIMER}")
    return EXIT_OK
