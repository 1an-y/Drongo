"""Stub serving loop for the no-upstream launch modes.

Used when the offline gate decides the upstream must never be started (disabled stub,
lock-missing stub, drift-locked stub). Every frame is answered locally by the
RuntimeSession; the reader/writer are injected by the CLI (transport is never imported).
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable
from typing import Any, Protocol

from drongo.protocol import (
    InvalidJsonRpcError,
    FrameTooLargeError,
    JsonRpcMessage,
    make_error_response,
)
from drongo.runtime.session import RuntimeSession


class FrameReader(Protocol):
    """Minimal reader capability the stub loop needs (satisfied by the stdio reader)."""

    async def read_message(self) -> JsonRpcMessage | None: ...


class FrameWriter(Protocol):
    """Minimal writer capability the stub loop needs (satisfied by the stdio writer)."""

    async def write_message(self, payload: dict[str, Any]) -> None: ...

    async def close(self) -> None: ...


async def _run_deferred(awaitable: Awaitable[None]) -> None:
    try:
        await awaitable
    except asyncio.CancelledError:
        raise
    except Exception:  # a deferred local answer must never tear the stub session down
        pass


async def run_stub_session(reader: FrameReader, writer: FrameWriter, session: RuntimeSession) -> None:
    """Serve the client from `session` alone until the client closes its side."""
    deferred: set[asyncio.Task[None]] = set()
    try:
        while True:
            try:
                message = await reader.read_message()
            except InvalidJsonRpcError as exc:
                await writer.write_message(make_error_response(None, exc.code, str(exc)))
                continue
            except FrameTooLargeError:
                break
            if message is None:
                break

            outcome = session.respond(message)
            if outcome is None:
                continue
            if inspect.isawaitable(outcome):
                task = asyncio.create_task(_run_deferred(outcome), name="drongo-stub-deferred")
                deferred.add(task)
                task.add_done_callback(deferred.discard)
            else:
                await writer.write_message(dict(outcome))
    finally:
        for task in deferred:
            task.cancel()
        if deferred:
            await asyncio.gather(*deferred, return_exceptions=True)
        await writer.close()
