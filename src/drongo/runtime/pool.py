"""Four-level instance pool state machine (SPEC-v0.3 §4).

Pure bookkeeping: the pool keys come from `integrity.pool_key.derive_pool_key`
(server_name + l1_launch_hash + secret_fingerprint_sha256 + isolation + dimension),
and the upstream handles themselves are opaque objects created and closed by
callers (the daemon composes process/transport there — `runtime` never imports
them). Governance (approvals, UNKNOWN ledger, audit, FSM) stays per session by
construction: each attached session keeps its own RuntimeSession; the pool only
tracks attachments, in-flight calls, idle age, and the pool-level drift state.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from drongo.config import SUPPORTED_ISOLATION_MODES
from drongo.integrity import ISOLATION_PER_SESSION, derive_pool_key


class PoolKeyError(ValueError):
    """A pool dimension value is missing or an isolation mode unknown (programming error)."""


@dataclass(frozen=True, slots=True)
class PoolIdentity:
    """The inputs a pool key is derived from (recomputed by the daemon on attach)."""

    server_name: str
    l1_launch_hash: str
    secret_fingerprint_sha256: str
    isolation: str = ISOLATION_PER_SESSION
    session_id: str | None = None
    workspace_path: str | None = None
    profile_name: str | None = None
    sandbox_workspace: tuple[str, int, int] | None = None
    sandboxed: bool = False
    sandbox_resources: tuple[tuple[str, int], ...] = ()
    effective_launch_hash: str | None = None

    def pool_key(self) -> str:
        if self.isolation not in SUPPORTED_ISOLATION_MODES:
            raise PoolKeyError(f"Unknown isolation mode {self.isolation!r}")
        launch_hash = self.l1_launch_hash
        if self.effective_launch_hash is not None:
            launch_hash = self.effective_launch_hash
        elif self.sandbox_resources:
            digest = hashlib.sha256(repr((launch_hash, self.sandbox_resources)).encode()).hexdigest()
            launch_hash = f"sha256:{digest}"
        return derive_pool_key(
            server_name=self.server_name,
            l1_launch_hash=launch_hash,
            secret_fingerprint_sha256=self.secret_fingerprint_sha256,
            isolation=self.isolation,
            session_id=self.session_id,
            workspace_path=self.workspace_path,
            profile_name=self.profile_name,
        )


@dataclass
class PoolEntry:
    """One live upstream instance and everything the pool needs to police it."""

    pool_key: str
    identity: PoolIdentity
    handle: Any  # opaque: the creator's upstream handle (stdio process / remote conn)
    closer: Callable[[], Awaitable[None]]
    attachments: int = 0
    in_flight: int = 0
    drift_locked: bool = False
    idle_since_ms: float | None = None
    detached_since_ms: float | None = None

    @property
    def idle_reclaimable(self) -> bool:
        return self.attachments == 0 and self.in_flight == 0


@dataclass
class PoolLease:
    """One session's attachment to a pooled instance."""

    entry: PoolEntry
    _release: Callable[[], None]
    _now: Callable[[], float]
    released: bool = field(default=False, init=False)

    def begin_call(self) -> None:
        self.entry.in_flight += 1

    def end_call(self) -> None:
        self.entry.in_flight = max(0, self.entry.in_flight - 1)
        if self.entry.idle_since_ms is None and self.entry.idle_reclaimable:
            self.entry.idle_since_ms = self._now()

    def release(self) -> None:
        if self.released:
            return
        self.released = True
        self._release()


def _now_ms() -> float:
    return time.monotonic() * 1000.0


class InstancePool:
    """Attachment-counted instance pool with idle reclaim and pool-level drift."""

    def __init__(self, *, now_ms: Callable[[], float] | None = None) -> None:
        self._entries: dict[str, PoolEntry] = {}
        self._now_ms = now_ms or _now_ms
        self._creating: dict[str, asyncio.Task[PoolEntry]] = {}
        self._waiting: dict[asyncio.Task[PoolEntry], int] = {}
        self._closing: set[asyncio.Task[None]] = set()
        self._close_failed = False

    def find(self, identity: PoolIdentity) -> PoolEntry | None:
        return self._entries.get(identity.pool_key())

    # -- attach / release --------------------------------------------------------

    async def attach(
        self,
        identity: PoolIdentity,
        factory: Callable[[str], Awaitable[tuple[Any, Callable[[], Awaitable[None]]]]],
    ) -> tuple[PoolLease, bool]:
        pool_key = identity.pool_key()
        entry = self._entries.get(pool_key)
        created = False
        if entry is None:
            task = self._creating.get(pool_key)
            if task is None or task.cancelling():
                task = asyncio.create_task(self._create(pool_key, identity, factory))
                self._creating[pool_key] = task
                task.add_done_callback(lambda finished: self._creation_done(pool_key, finished))
                created = True
            self._waiting[task] = self._waiting.get(task, 0) + 1
            try:
                entry = await asyncio.shield(task)
            except asyncio.CancelledError:
                if self._waiting[task] == 1:
                    if not task.done():
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
                    if not task.cancelled() and task.exception() is None:
                        abandoned = task.result()
                        if abandoned.idle_reclaimable:
                            self.discard(abandoned)
                raise
            finally:
                self._waiting[task] -= 1
                if not self._waiting[task]:
                    del self._waiting[task]
        if entry.identity.sandbox_workspace != identity.sandbox_workspace:
            raise PoolBindingError(entry)
        if entry.drift_locked:
            raise PoolDriftLockedError(pool_key)
        entry.idle_since_ms = None
        entry.detached_since_ms = None
        entry.attachments += 1
        lease = PoolLease(entry, self._make_release(entry), self._now_ms)
        return lease, created

    async def _create(self, key, identity, factory) -> PoolEntry:
        handle, closer = await factory(key)
        if self._creating.get(key) is not asyncio.current_task():
            await closer()
            raise asyncio.CancelledError
        entry = PoolEntry(key, identity, handle, closer, idle_since_ms=self._now_ms())
        self._entries[key] = entry
        return entry

    def _creation_done(self, key: str, task: asyncio.Task[PoolEntry]) -> None:
        if self._creating.get(key) is task:
            self._creating.pop(key)
        if not task.cancelled():
            task.exception()

    def _make_release(self, entry: PoolEntry) -> Callable[[], None]:
        def release() -> None:
            entry.attachments -= 1
            if entry.attachments == 0:
                entry.detached_since_ms = self._now_ms()
                if (
                    entry.drift_locked
                    or entry.identity.isolation == ISOLATION_PER_SESSION
                ):
                    self.discard(entry)
                elif entry.idle_reclaimable:
                    entry.idle_since_ms = self._now_ms()

        return release

    def mark_drift(self, entry: PoolEntry) -> None:
        entry.drift_locked = True
        if entry.attachments == 0:
            self.discard(entry)

    # -- reclaim -------------------------------------------------------------------

    def reap_idle(self, idle_ttl_ms: float) -> list[str]:
        """Close instances with no attachments, no in-flight calls, and idle for
        longer than the TTL. Also bound abandoned in-flight sandbox work."""
        now = self._now_ms()
        reaped: list[str] = []
        for key, entry in list(self._entries.items()):
            idle_expired = (
                entry.idle_reclaimable
                and entry.idle_since_ms is not None
                and now - entry.idle_since_ms >= idle_ttl_ms
            )
            abandoned_expired = (
                entry.identity.sandboxed
                and entry.attachments == 0
                and entry.in_flight > 0
                and entry.detached_since_ms is not None
                and now - entry.detached_since_ms >= idle_ttl_ms
            )
            if idle_expired or abandoned_expired:
                self.discard(entry)
                reaped.append(key)
        return reaped

    def start_idle(self, entry: PoolEntry) -> None:
        if entry.idle_since_ms is None and entry.idle_reclaimable:
            entry.idle_since_ms = self._now_ms()

    def entries(self) -> tuple[PoolEntry, ...]:
        return tuple(self._entries.values())

    def discard(self, entry: PoolEntry) -> None:
        if self._entries.get(entry.pool_key) is not entry:
            return
        del self._entries[entry.pool_key]
        task = asyncio.create_task(self._close(entry))
        self._closing.add(task)
        task.add_done_callback(self._close_done)

    def _close_done(self, task: asyncio.Task[None]) -> None:
        self._closing.discard(task)
        if not task.cancelled() and task.exception() is not None:
            self._close_failed = True

    @staticmethod
    async def _close(entry: PoolEntry) -> None:
        await entry.closer()

    async def close(self) -> None:
        creating = tuple(self._creating.values())
        for task in creating:
            task.cancel()
        await asyncio.gather(*creating, return_exceptions=True)
        for entry in self.entries():
            self.discard(entry)
        await asyncio.gather(*self._closing, return_exceptions=True)
        if self._close_failed:
            raise OSError("A pooled upstream could not be reclaimed")

    # -- introspection -----------------------------------------------------------

    def snapshot(self) -> list[dict[str, Any]]:
        rows = []
        for key, entry in sorted(self._entries.items()):
            rows.append(
                {
                    "pool_key": key,
                    "server": entry.identity.server_name,
                    "isolation": entry.identity.isolation,
                    "attachments": entry.attachments,
                    "in_flight": entry.in_flight,
                    "drift_locked": entry.drift_locked,
                    "idle_for_ms": (
                        None
                        if entry.idle_since_ms is None
                        else max(0.0, self._now_ms() - entry.idle_since_ms)
                    ),
                }
            )
        return rows

    def __len__(self) -> int:
        return len(self._entries)


class PoolDriftLockedError(Exception):
    """Attach refused: the pooled instance is drift-locked (SPEC-v0.3 §4.4)."""

    def __init__(self, pool_key: str) -> None:
        super().__init__(f"pooled instance is drift-locked: {pool_key}")
        self.pool_key = pool_key


class PoolBindingError(Exception):
    """An existing pool key resolves to a different sandbox workspace."""

    def __init__(self, entry: PoolEntry) -> None:
        super().__init__("Pooled sandbox workspace binding changed")
        self.entry = entry
