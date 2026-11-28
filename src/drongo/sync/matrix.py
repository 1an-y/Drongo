"""The complete ownership matrix of SPEC section 6.2.

Pure decision logic: given what Drongo's configuration says, what its state says and what
the client file actually holds for one (client, server) entry, decide what to do. Every
one of the ten rows has exactly one outcome, and an entry Drongo does not own is never
written to.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from drongo.sync.adapters.base import looks_managed


class ActionKind(str, Enum):
    """What to do with one entry. Names are the SPEC's own, in its table."""

    ADD = "ADD"
    SKIP_UNMANAGED = "SKIP_UNMANAGED"
    ADOPT_UPDATE = "ADOPT_UPDATE"
    RECREATE_ADD = "RECREATE_ADD"
    NOOP = "NOOP"
    UPDATE = "UPDATE"
    CONFLICT_DRIFT = "CONFLICT_DRIFT"
    PRUNE_STATE = "PRUNE_STATE"
    REMOVE = "REMOVE"
    DETACH = "DETACH"
    IGNORE = "IGNORE"


#: Outcomes that need a decision from the user before anything may be written.
CONFLICTS: frozenset[ActionKind] = frozenset({ActionKind.SKIP_UNMANAGED, ActionKind.CONFLICT_DRIFT})
#: Outcomes that rewrite the client file.
FILE_CHANGING: frozenset[ActionKind] = frozenset(
    {ActionKind.ADD, ActionKind.ADOPT_UPDATE, ActionKind.RECREATE_ADD, ActionKind.UPDATE, ActionKind.REMOVE}
)
#: Outcomes after which Drongo owns the entry (and records its digest).
ACQUIRING: frozenset[ActionKind] = frozenset(
    {ActionKind.ADD, ActionKind.ADOPT_UPDATE, ActionKind.RECREATE_ADD, ActionKind.UPDATE}
)
#: Outcomes after which Drongo no longer owns the entry.
RELEASING: frozenset[ActionKind] = frozenset(
    {ActionKind.REMOVE, ActionKind.DETACH, ActionKind.PRUNE_STATE}
)
#: Outcomes that change what sync-state.json says Drongo owns.
STATE_CHANGING: frozenset[ActionKind] = ACQUIRING | RELEASING

ADOPT_FLAG = "--adopt"
FORCE_FLAG = "--force"
DETACH_FLAG = "--detach"


@dataclass(frozen=True, slots=True)
class SyncFlags:
    """The user's decisions, given on the command line."""

    create_missing: bool = False
    adopt: bool = False
    force: bool = False
    detach: bool = False


@dataclass(frozen=True, slots=True)
class Facts:
    """Everything the matrix looks at for one entry."""

    in_config: bool
    in_state: bool
    entry: Any | None
    state_hash: str | None
    current_hash: str | None
    is_proxy: bool | None = None


@dataclass(frozen=True, slots=True)
class Decision:
    """The matrix's verdict, before any flag is taken into account."""

    kind: ActionKind
    reason: str
    #: Flags that would settle this conflict (empty when there is none).
    settles_with: tuple[str, ...] = ()
    #: True when the entry is replaced wholesale rather than updated in place: after a
    #: conflict was settled with --force, nothing of the tampered entry may remain.
    overwrites: bool = False


def decide(facts: Facts) -> Decision:
    """Row by row, the ownership matrix."""
    missing = facts.entry is None and facts.current_hash is None
    if facts.in_config and not facts.in_state:
        if missing:
            return Decision(ActionKind.ADD, "not in the file and not yet managed")
        is_proxy = looks_managed(facts.entry) if facts.is_proxy is None else facts.is_proxy
        if is_proxy:
            return Decision(
                ActionKind.ADOPT_UPDATE,
                "already launches `drongo wrap` but is not in sync-state.json "
                "(state directory was probably cleared)",
            )
        return Decision(
            ActionKind.SKIP_UNMANAGED,
            "exists but was not written by Drongo",
            (ADOPT_FLAG,),
        )

    if facts.in_config and facts.in_state:
        if missing:
            return Decision(ActionKind.RECREATE_ADD, "managed, but removed from the file")
        if facts.current_hash == facts.state_hash:
            return Decision(ActionKind.UPDATE, "managed and unchanged since it was written")
        return Decision(
            ActionKind.CONFLICT_DRIFT,
            "managed, but changed by something other than Drongo since it was written",
            (FORCE_FLAG,),
        )

    if not facts.in_config and facts.in_state:
        if missing:
            return Decision(ActionKind.PRUNE_STATE, "no longer in drongo.yaml and already gone from the file")
        if facts.current_hash == facts.state_hash:
            return Decision(ActionKind.REMOVE, "no longer in drongo.yaml; managed entry is removed")
        return Decision(
            ActionKind.CONFLICT_DRIFT,
            "no longer in drongo.yaml, but the managed entry was changed by something other than Drongo",
            (FORCE_FLAG, DETACH_FLAG),
        )

    return Decision(ActionKind.IGNORE, "not in drongo.yaml and not managed")


def resolve(decision: Decision, flags: SyncFlags) -> Decision:
    """Apply the user's flags to a conflict; a conflict no flag settles stays a conflict."""
    if decision.kind is ActionKind.SKIP_UNMANAGED and flags.adopt:
        return Decision(
            ActionKind.ADOPT_UPDATE,
            "exists but was not written by Drongo; taken over because of --adopt",
        )
    if decision.kind is ActionKind.CONFLICT_DRIFT:
        # Only the "no longer in drongo.yaml" row offers --detach, so it is the removable one.
        removable = DETACH_FLAG in decision.settles_with
        if flags.detach and removable:
            return Decision(
                ActionKind.DETACH,
                "changed outside Drongo; left in the file and no longer managed because of --detach",
            )
        if flags.force:
            kind = ActionKind.REMOVE if removable else ActionKind.UPDATE
            return Decision(kind, f"{decision.reason}; overwritten because of --force", overwrites=True)
    return decision


def settle(facts: Facts, flags: SyncFlags) -> Decision:
    """The matrix plus the flags: the final decision for one entry."""
    return resolve(decide(facts), flags)
