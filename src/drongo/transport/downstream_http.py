"""Stateful loopback Streamable HTTP over the existing MCP frame interface."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Awaitable, Callable, Mapping
from http import HTTPStatus
from secrets import compare_digest, token_hex
from typing import Any, Protocol
from urllib.parse import unquote

from drongo.protocol import (
    MAX_FRAME_BYTES,
    FrameTooLargeError,
    InvalidJsonRpcError,
    JsonRpcMessage,
    MessageKind,
    is_supported_protocol_version,
    make_error_response,
    parse_jsonrpc_bytes,
    serialize_jsonrpc,
)

Runner = Callable[[str, "HttpSession"], Awaitable[int]]
_SESSION_HEADER = "Mcp-Session-Id"
_SSE = "text/event-stream"
_JSON = "application/json"
_MAX_SESSIONS = 128
_MAX_PENDING = 32


class ReplayStore(Protocol):
    def add_replay_event(self, session_id: str, stream_id: str, event_type: str,
                         payload: Mapping[str, Any]) -> tuple[int, bytes]: ...

    def read_replay(self, session_id: str, event_id: int) -> tuple[str, list[tuple[int, bytes]]]: ...

    def delete_replay(self, session_id: str) -> None: ...

    def is_completed_cursor(self, session_id: str, event_id: int) -> bool: ...


def _stream_id(server: str, version: str, kind: str) -> str:
    return json.dumps([server, version, kind, token_hex(16) if kind == "reply" else ""])


class HttpSession:
    """A downstream session with a frame queue and per-request reply routing."""

    def __init__(self, server: str, run: Runner, replay: ReplayStore | None = None) -> None:
        self.server = server
        self.replay = replay
        self.streams: dict[str, asyncio.Future] = {}
        self.id = token_hex(32)
        self.version: str | None = None
        self.initialized = False
        self.last_activity = asyncio.get_running_loop().time()
        self.input: asyncio.Queue[JsonRpcMessage] = asyncio.Queue(_MAX_PENDING)
        self.pending: dict[
            tuple[type, Any], tuple[str, asyncio.Future, str | None]
        ] = {}
        self.redact: Callable[[Mapping[str, Any]], Mapping[str, Any]] = dict
        self.events: asyncio.Queue[bytes | None] | None = None
        self.task = asyncio.create_task(run(server, self), name="drongo-http-session")
        self.task.add_done_callback(self._closed)

    def _closed(self, task: asyncio.Task[int]) -> None:
        if not task.cancelled():
            task.exception()
        for _, future, _ in self.pending.values():
            if not future.done():
                future.cancel()

    def touch(self) -> None:
        self.last_activity = asyncio.get_running_loop().time()

    async def read_message(self) -> JsonRpcMessage:
        return await self.input.get()

    async def write_message(self, payload: Mapping[str, Any]) -> None:
        if "id" in payload and "method" not in payload:
            ident = payload["id"]
            pending = self.pending.get((type(ident), ident))
            if pending is not None:
                method, future, stream = pending
                if not future.done():
                    # The bridge has already completed ledger tracking and redaction for tools/call.
                    response = (
                        dict(payload)
                        if method == "tools/call"
                        else dict(self.redact(payload))
                    )
                    try:
                        _serialize(response)
                    except FrameTooLargeError:
                        response = make_error_response(
                            ident, -32603, "Downstream response exceeds frame limit"
                        )
                    if stream is not None:
                        try:
                            ident, data = self.replay.add_replay_event(self.id, stream, "message", response)
                        except Exception:
                            future.cancel()
                            return
                        future.set_result(_event(data, ident))
                    else:
                        future.set_result(response)
        elif self.version is not None and (self.events is not None or self.replay is not None):
            try:
                message = self.redact(payload)
                if self.replay is not None:
                    stream = _stream_id(self.server, self.version, "notifications")
                    ident, data = self.replay.add_replay_event(self.id, stream, "message", message)
                    wire = _event(data, ident)
                else:
                    wire = _event(_serialize(message))
            except Exception:
                wire = None
            if self.events is not None:
                if self.events.full():
                    self.events.get_nowait()
                    wire = None
                self.events.put_nowait(wire)

    def submit(self, message: JsonRpcMessage, *, stream: str | None = None) -> asyncio.Future | None:
        if message.kind is not MessageKind.REQUEST:
            self.input.put_nowait(message)
            return None
        key = (type(message.id), message.id)
        if key in self.pending:
            raise ValueError("duplicate pending request")
        if len(self.pending) >= _MAX_PENDING:
            raise asyncio.QueueFull
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        self.input.put_nowait(message)
        self.pending[key] = (message.method, future, stream)
        if stream is not None:
            self.streams[stream] = future

        def finished(_):
            self.pending.pop(key, None)
            if stream is not None:
                self.streams.pop(stream, None)

        future.add_done_callback(finished)
        return future

    async def close(self) -> None:
        """The HTTP response sockets belong to their individual requests."""

    async def terminate(self) -> None:
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)


class DownstreamHttp:
    def __init__(
        self, token: str, run: Runner, has_server: Callable[[str], bool],
        *, replay: ReplayStore | None = None, cursor_error: type[Exception] = LookupError,
        filter_replay: Callable[[str, bytes], bytes] | None = None,
    ) -> None:
        self.token = token
        self.run = run
        self.has_server = has_server
        self.sessions: dict[str, HttpSession] = {}
        self.replay = replay
        self.cursor_error = cursor_error
        self.filter_replay = filter_replay

    async def close(self) -> None:
        sessions = list(self.sessions.values())
        self.sessions.clear()
        await asyncio.gather(*(session.terminate() for session in sessions))

    async def reap(self, idle_ttl_ms: float) -> None:
        now = asyncio.get_running_loop().time()
        for ident, session in list(self.sessions.items()):
            if session.task.done():
                self.sessions.pop(ident, None)
            elif (
                session.events is None
                and not session.pending
                and (now - session.last_activity) * 1000 >= idle_ttl_ms
            ):
                self.sessions.pop(ident, None)
                await session.terminate()

    def boundary_status(self, headers: dict[str, str]) -> int | None:
        if not compare_digest(
            headers.get("authorization", "").encode("latin-1"),
            f"Bearer {self.token}".encode("ascii"),
        ):
            return 401
        match = re.fullmatch(
            r"(localhost|127\.0\.0\.1)(?::([0-9]{1,5}))?",
            headers.get("host", "").lower(),
        )
        if match is None:
            return 403
        host, raw_port = match.groups()
        port = int(raw_port) if raw_port is not None else 80
        if not 1 <= port <= 65535:
            return 403
        authority = host if port == 80 else f"{host}:{port}"
        origin = headers.get("origin")
        if (
            origin is not None
            and origin != "null"
            and origin.lower() != f"http://{authority}"
        ):
            return 403
        return None

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            async with asyncio.timeout(10):
                method, path, headers = _parse_head(await reader.readuntil(b"\r\n\r\n"))
                status = self.boundary_status(headers)
                if status is not None:
                    await _reply(writer, status)
                    return
                length = headers.get("content-length", "0")
                if (
                    not re.fullmatch(r"[0-9]{1,8}", length)
                    or int(length) > MAX_FRAME_BYTES
                    or "transfer-encoding" in headers
                ):
                    raise ValueError("invalid HTTP body framing")
                body = await reader.readexactly(int(length))
        except (ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            await _reply(writer, 400)
            return
        await self._route(method, path, headers, body, reader, writer)

    async def _route(self, method, path, headers, body, reader, writer) -> None:
        if not path.startswith("/mcp/") or "?" in path or "#" in path:
            await _reply(writer, 404)
            return
        try:
            server = unquote(path.removeprefix("/mcp/"), errors="strict")
        except UnicodeError:
            await _reply(writer, 404)
            return
        ident = headers.get("mcp-session-id")
        if method == "GET" and "last-event-id" in headers:
            await self._resume(server, ident, headers, reader, writer)
            return
        session = self.sessions.get(ident)
        if ident is not None and (
            session is None or session.server != server or session.task.done()
        ):
            await _reply(writer, 404)
            return
        if session is None and (method != "POST" or not self.has_server(server)):
            await _reply(writer, 404)
            return
        version = headers.get("mcp-protocol-version")
        if version is not None and (
            not is_supported_protocol_version(version)
            or (session is not None and session.version != version)
        ):
            await _reply(writer, 400)
            return

        if method == "DELETE":
            if self.replay is not None:
                self.replay.delete_replay(ident)
            del self.sessions[ident]
            await session.terminate()
            await _reply(writer, 204)
            return
        accept = {
            item.split(";", 1)[0].strip().lower()
            for item in headers.get("accept", "").split(",")
        }
        if method == "GET":
            if _SSE not in accept:
                await _reply(writer, 406)
            elif session.events is not None:
                await _reply(writer, 409)
            else:
                await self._events(session, reader, writer)
            return
        if method != "POST":
            await _reply(writer, 405, {"Allow": "POST, GET, DELETE"})
            return
        content_type = (
            headers.get("content-type", _JSON).split(";", 1)[0].strip().lower()
        )
        if content_type != _JSON:
            await _reply(writer, 415)
            return
        try:
            message = parse_jsonrpc_bytes(body)
        except InvalidJsonRpcError:
            await _reply(writer, 400)
            return
        sse = _SSE in accept and _JSON not in accept
        if session is None:
            if (
                message.method != "initialize"
                or message.kind is not MessageKind.REQUEST
            ):
                await _reply(writer, 404)
                return
            requested = (
                message.params.get("protocolVersion")
                if isinstance(message.params, dict)
                else None
            )
            if not is_supported_protocol_version(requested):
                await _reply(writer, 400)
                return
            await self._initialize(server, message, writer, sse)
            return

        session.touch()
        if message.method == "initialize":
            await _reply(writer, 400)
            return
        initializing = (
            message.method == "notifications/initialized"
            and message.kind is MessageKind.NOTIFICATION
        )
        if initializing and session.initialized:
            await _reply(writer, 400)
            return
        if not session.initialized and not initializing and message.method != "ping":
            await _reply(writer, 400)
            return
        try:
            stream = _stream_id(server, session.version, "reply") if (
                sse and self.replay is not None and message.kind is MessageKind.REQUEST
            ) else None
            anchor = None
            if stream is not None and (type(message.id), message.id) not in session.pending and (
                len(session.pending) < _MAX_PENDING and not session.input.full()
            ):
                anchor, _ = self.replay.add_replay_event(session.id, stream, "anchor", {})
            future = session.submit(message, stream=stream)
        except ValueError:
            await _reply(writer, 409)
            return
        except asyncio.QueueFull:
            await _reply(writer, 429)
            return
        if initializing:
            session.initialized = True
        if future is None:
            await _reply(writer, 202)
        else:
            await self._respond(writer, future, sse=sse, anchor=anchor)

    async def _initialize(self, server, message, writer, sse: bool) -> None:
        if len(self.sessions) >= _MAX_SESSIONS:
            await _reply(writer, 503)
            return
        session = HttpSession(server, self.run, self.replay)
        self.sessions[session.id] = session
        try:
            reply = await asyncio.wait_for(
                asyncio.shield(session.submit(message)), timeout=15
            )
            if "error" in reply:
                await _send_message(writer, reply, sse=sse)
                return
            result = reply.get("result")
            version = (
                result.get("protocolVersion") if isinstance(result, dict) else None
            )
            if not is_supported_protocol_version(version):
                await _reply(writer, 502)
                return
            session.version = version
            if sse and self.replay is not None:
                stream = _stream_id(server, version, "reply")
                ident, data = self.replay.add_replay_event(session.id, stream, "message", reply)
                await _reply(writer, 200, {**_sse_headers(), _SESSION_HEADER: session.id}, _event(data, ident))
            else:
                await _send_message(writer, reply, sse=sse, headers={_SESSION_HEADER: session.id})
        except TimeoutError:
            await _reply(writer, 504)
        except asyncio.CancelledError:
            if not session.task.done() or asyncio.current_task().cancelling():
                raise
            await _reply(writer, 502)
        finally:
            if session.version is None or session.task.done():
                self.sessions.pop(session.id, None)
                await session.terminate()

    @staticmethod
    async def _respond(writer, future: asyncio.Future, *, sse: bool, anchor: int | None = None) -> None:
        if sse:
            opening = _cursor_frame(anchor) if anchor is not None else b": ready\n\n"
            await _reply(writer, 200, _sse_headers(), opening, stream=True)
        try:
            while sse:
                try:
                    result = await asyncio.wait_for(asyncio.shield(future), 15)
                    break
                except TimeoutError:
                    writer.write(b": keep-alive\n\n")
                    await writer.drain()
            else:
                result = await asyncio.shield(future)
        except asyncio.CancelledError:
            if not future.cancelled() or asyncio.current_task().cancelling():
                raise
            if not sse:
                await _reply(writer, 502)
            return
        if sse:
            writer.write(result if isinstance(result, bytes) else _event(serialize_jsonrpc(result)))
            await writer.drain()
        else:
            await _send_message(writer, result, sse=False)

    async def _resume(self, server, ident, headers, reader, writer) -> None:
        accept = {item.split(";", 1)[0].strip().lower() for item in headers.get("accept", "").split(",")}
        if _SSE not in accept:
            await _reply(writer, 406)
            return
        raw = headers["last-event-id"]
        if (self.replay is None or not self.has_server(server) or ident is None
            or not re.fullmatch(r"[1-9][0-9]{0,18}", raw) or int(raw) > (1 << 63) - 1):
            await self._replay_unavailable(writer)
            return
        try:
            stream, rows = self.replay.read_replay(ident, int(raw))
            owner, version, kind, _nonce = json.loads(stream)
        except (self.cursor_error, ValueError):
            await self._replay_unavailable(writer)
            return
        if owner != server or headers.get("mcp-protocol-version", version) != version:
            await self._replay_unavailable(writer)
            return
        if self.filter_replay is not None:
            try:
                rows = [(event_id, self.filter_replay(server, data)) for event_id, data in rows]
            except (ValueError, TypeError, RecursionError, FrameTooLargeError):
                await self._replay_unavailable(writer)
                return
        session = self.sessions.get(ident)
        if session is not None and session.task.done():
            session = None
        if kind == "notifications" and session is not None:
            if session.events is not None:
                await _reply(writer, 409)
            else:
                await self._events(session, reader, writer, rows=rows)
            return
        future = session.streams.get(stream) if session is not None else None
        if rows or kind == "notifications" or (
            kind == "reply" and future is None and self.replay.is_completed_cursor(ident, int(raw))
        ):
            await _reply(writer, 200, _sse_headers(), b"".join(_event(data, event_id) for event_id, data in rows))
        elif future is not None:
            await self._respond(writer, future, sse=True)
        else:
            await self._replay_unavailable(writer)

    @staticmethod
    async def _replay_unavailable(writer) -> None:
        await _reply(writer, 410, {"Content-Type": _JSON}, b'{"error":"SSE replay cursor is unavailable"}')

    async def _events(self, session: HttpSession, reader, writer, *, rows=None) -> None:
        queue: asyncio.Queue[bytes | None] = asyncio.Queue(_MAX_PENDING)
        session.events = queue
        disconnect = asyncio.create_task(reader.read(1))
        try:
            opening = b": ready\n\n"
            if rows is not None:
                opening += b"".join(_event(data, ident) for ident, data in rows)
            elif self.replay is not None:
                stream = _stream_id(session.server, session.version, "notifications")
                ident, _ = self.replay.add_replay_event(session.id, stream, "anchor", {})
                opening += _cursor_frame(ident)
            await _reply(writer, 200, _sse_headers(), opening, stream=True)
            while not session.task.done():
                event = asyncio.create_task(queue.get())
                try:
                    done, _ = await asyncio.wait(
                        {event, session.task, disconnect}, timeout=15,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if session.task in done or disconnect in done:
                        break
                    wire = event.result() if event in done else b": keep-alive\n\n"
                    if wire is None:
                        break
                    writer.write(wire)
                    await writer.drain()
                finally:
                    event.cancel()
                    await asyncio.gather(event, return_exceptions=True)
        finally:
            disconnect.cancel()
            await asyncio.gather(disconnect, return_exceptions=True)
            session.events = None
            session.touch()


def _parse_head(head: bytes) -> tuple[str, str, dict[str, str]]:
    first, *lines = head[:-4].decode("latin-1").split("\r\n")
    method, target, version = first.split(" ")
    if version != "HTTP/1.1":
        raise ValueError("invalid HTTP version")
    headers: dict[str, str] = {}
    for line in lines:
        name, sep, value = line.partition(":")
        name = name.lower()
        if (
            not sep
            or not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", name)
            or name in headers
        ):
            raise ValueError("invalid or duplicate HTTP header")
        headers[name] = value.strip(" \t")
    return method, target, headers


def _serialize(payload: Mapping[str, Any]) -> bytes:
    data = serialize_jsonrpc(payload)
    if len(data) - 1 > MAX_FRAME_BYTES:
        raise FrameTooLargeError(
            "Downstream response exceeds frame limit.",
            limit_bytes=MAX_FRAME_BYTES,
            actual_bytes=len(data) - 1,
        )
    return data


def _sse_headers() -> dict[str, str]:
    return {"Content-Type": _SSE, "Cache-Control": "no-cache"}


def _cursor_frame(event_id: int) -> bytes:
    return f"id: {event_id}\n\n".encode("ascii")


def _event(data: bytes, event_id: int | None = None) -> bytes:
    ident = f"id: {event_id}\n".encode("ascii") if event_id is not None else b""
    return ident + b"event: message\ndata: " + data.rstrip(b"\n") + b"\n\n"


async def _send_message(writer, result, *, sse: bool, headers=None) -> None:
    data = serialize_jsonrpc(result)
    fields = _sse_headers() if sse else {"Content-Type": _JSON}
    await _reply(
        writer, 200, {**fields, **(headers or {})}, _event(data) if sse else data
    )


async def _reply(
    writer, status: int, headers=None, body: bytes = b"", *, stream=False
) -> None:
    lines = [f"HTTP/1.1 {status} {HTTPStatus(status).phrase}", "Connection: close"]
    if not stream and status != 204:
        lines.append(f"Content-Length: {len(body)}")
    lines.extend(f"{name}: {value}" for name, value in (headers or {}).items())
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
    await writer.drain()
