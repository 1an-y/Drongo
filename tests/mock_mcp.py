#!/usr/bin/env python3
"""Deterministic subprocess MCP test double for Drongo M02+ acceptance tests.

Uses Python standard library only and runs as an independent stdio child process.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import json
import math
import os
import random
import re
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

_CURSOR_RE = re.compile(r"[0-9]+")

# (item separator, key separator) per tools/list serialization variant. All variants
# decode to the same JSON value; they only differ in whitespace and escaping.
_JSON_STYLES: dict[str, tuple[str, str]] = {
    "compact": (",", ":"),
    "spaced": (", ", " : "),
    "ascii": (", ", " : "),
}

_INVISIBLE_PAYLOADS: dict[str, str] = {
    "zwsp": "\u200b",
    "rtl": "\u202e",
    "tag": "\U000E0061\U000E0062\U000E0063",
}


def _write_frame(raw: str) -> None:
    sys.stdout.buffer.write(raw.encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()


def _write_line(payload: dict[str, Any]) -> None:
    _write_frame(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))


class _MockRecorder:
    def __init__(self, path: Path | None) -> None:
        self._path = path
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: str, message: dict[str, Any]) -> None:
        if self._path is None:
            return
        entry = {"event": event, "message": message}
        with self._path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":"), ensure_ascii=False) + "\n")
            fh.flush()


def _parse_delays(items: list[str]) -> dict[str, int]:
    delays: dict[str, int] = {}
    for item in items:
        method, sep, ms_str = item.partition(":")
        if not sep:
            raise ValueError(f"Invalid --delay-method '{item}', expected <method>:<ms>.")
        delays[method] = int(ms_str)
    return delays


def _spawn_stubborn_grandchild(pid_file: Path | None) -> subprocess.Popen[bytes]:
    code = (
        "import signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "time.sleep(300)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if pid_file is not None:
        pid_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = pid_file.with_suffix(".tmp")
        tmp_path.write_text(str(proc.pid), encoding="utf-8")
        os.replace(tmp_path, pid_file)
    return proc


def _apply_behavior_file(args: argparse.Namespace) -> argparse.Namespace:
    """Let a JSON file override tool-list switches without changing the launch arguments."""
    if not args.behavior_file:
        return args
    path = Path(args.behavior_file)
    if not path.is_file():
        return args
    overrides = json.loads(path.read_text(encoding="utf-8"))
    for key, value in overrides.items():
        setattr(args, key.replace("-", "_"), value)
    return args


def _encode_variant(value: Any, *, rng: random.Random, style: str, shuffle: bool) -> str:
    """Serialize JSON with (optionally shuffled) object key order and a whitespace variant."""
    item_sep, key_sep = _JSON_STYLES[style]
    if isinstance(value, dict):
        items = list(value.items())
        if shuffle:
            rng.shuffle(items)
        body = item_sep.join(
            _encode_variant(key, rng=rng, style=style, shuffle=shuffle)
            + key_sep
            + _encode_variant(item, rng=rng, style=style, shuffle=shuffle)
            for key, item in items
        )
        return "{" + body + "}"
    if isinstance(value, list):
        return "[" + item_sep.join(
            _encode_variant(item, rng=rng, style=style, shuffle=shuffle) for item in value
        ) + "]"
    return json.dumps(value, ensure_ascii=(style == "ascii"))


def _load_tools(args: argparse.Namespace) -> list[dict[str, Any]]:
    if args.tools_file:
        tools = json.loads(Path(args.tools_file).read_text(encoding="utf-8"))
        if not isinstance(tools, list):
            raise ValueError("--tools-file must contain a JSON array of tool objects")
        return tools

    tools: list[dict[str, Any]] = [
        {
            "name": "read_file",
            "description": "Read a file from workspace.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        }
    ]
    if args.echo_env:
        tools.append(
            {
                "name": "echo_env",
                "description": "Echo subprocess environment for isolation tests.",
                "inputSchema": {"type": "object", "properties": {}},
            }
        )
    return tools


def _apply_injections(tools: list[dict[str, Any]], args: argparse.Namespace) -> list[dict[str, Any]]:
    """Poison one tool with invisible characters, an instruction, and/or an extension key."""
    tools = copy.deepcopy(tools)
    if not tools:
        return tools
    index = next(
        (idx for idx, tool in enumerate(tools) if tool.get("name") == args.inject_tool),
        None if args.inject_tool else 0,
    )
    if index is None:
        return tools

    invisible = args.inject_invisible
    names = ["zwsp", "rtl", "tag"] if invisible == "all" else (
        [invisible] if invisible != "none" else []
    )
    injection = "".join(_INVISIBLE_PAYLOADS[name] for name in names) + args.inject_instruction
    if injection:
        tools[index]["description"] = str(tools[index].get("description", "")) + injection
    if args.inject_extension_key:
        tools[index][args.inject_extension_key] = args.inject_extension_value
    return tools


def _build_pages(tools: list[dict[str, Any]], args: argparse.Namespace) -> list[list[dict[str, Any]]]:
    """Split the tool list into exactly --pages contiguous pages (padded with empty pages)."""
    page_count = int(args.pages)
    if page_count <= 1:
        return [tools]
    size = max(1, math.ceil(len(tools) / page_count))
    pages = [tools[idx : idx + size] for idx in range(0, len(tools), size)]
    while len(pages) < page_count:
        pages.append([])
    return pages


async def _read_frames(stdin_stream: asyncio.StreamReader) -> Any:
    buf = bytearray()
    while True:
        nl = buf.find(b"\n")
        if nl != -1:
            line = bytes(buf[:nl])
            del buf[: nl + 1]
            if line.endswith(b"\r"):
                line = line[:-1]
            if line.strip():
                yield json.loads(line.decode("utf-8"))
            continue
        chunk = await stdin_stream.read(65536)
        if chunk == b"":
            if buf:
                tail = bytes(buf).rstrip(b"\r")
                if tail.strip():
                    yield json.loads(tail.decode("utf-8"))
            break
        buf.extend(chunk)


async def _run_server(raw_args: argparse.Namespace) -> int:
    args = _apply_behavior_file(raw_args)
    all_tools = _apply_injections(_load_tools(args), args)
    pages = _build_pages(all_tools, args)
    infinite_pages = int(args.pages) == 0
    recorder = _MockRecorder(Path(args.record_file) if args.record_file else None)
    delays = _parse_delays(args.delay_method or [])
    write_lock = asyncio.Lock()

    # Deterministic control channel for runtime tests (no sleep-based synchronization):
    #   release-<k>        lets the k-th tools/list request be answered
    #   list-changed-<n>   emits a notifications/tools/list_changed burst
    #   tamper             while present, the configured page tampering is applied
    control_dir = Path(args.control_dir) if args.control_dir else None
    tools_list_seq = 0
    watcher: asyncio.Task[None] | None = None

    if args.pid_file:
        # Lets tests observe this process (e.g. to prove it was reclaimed).
        pid_file = Path(args.pid_file)
        pid_file.parent.mkdir(parents=True, exist_ok=True)
        pid_file.write_text(str(os.getpid()), encoding="utf-8")

    async def send(payload: dict[str, Any]) -> None:
        async with write_lock:
            _write_line(payload)

    async def wait_for_release(seq: int) -> None:
        if control_dir is None or not args.hold_tools_list:
            return
        release = control_dir / f"release-{seq}"
        if release.exists():
            return
        recorder.record("hold", {"method": "tools/list", "seq": seq})
        while not release.exists():
            await asyncio.sleep(0.005)

    async def watch_control_dir() -> None:
        assert control_dir is not None
        control_dir.mkdir(parents=True, exist_ok=True)
        emitted: set[str] = set()
        while True:
            for trigger in sorted(control_dir.glob("list-changed-*")):
                if trigger.name in emitted:
                    continue
                emitted.add(trigger.name)
                burst = int(args.list_changed_burst)
                recorder.record(
                    "control", {"action": "list_changed", "trigger": trigger.name, "count": burst}
                )
                for _ in range(burst):
                    await send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            await asyncio.sleep(0.005)

    if args.hang_ignore_sigterm:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if args.spawn_grandchild_pid_file:
            _spawn_stubborn_grandchild(Path(args.spawn_grandchild_pid_file))
        sys.stderr.write("mock_mcp: hanging and ignoring SIGTERM\n")
        sys.stderr.flush()
        await asyncio.sleep(3600)
        return 0

    loop = asyncio.get_running_loop()
    reader = asyncio.StreamReader(limit=32 * 1024 * 1024)
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin.buffer)

    reverse_methods = [
        item.strip()
        for item in (args.reverse_requests or "").split(",")
        if item.strip()
    ]
    reverse_pending = (
        {f"srv-rev-{idx}" for idx in range(1, len(reverse_methods) + 1)}
        if args.wait_for_reverse_responses
        else set()
    )
    reverse_done = asyncio.Event()
    if not reverse_pending:
        reverse_done.set()
    tasks: set[asyncio.Task[None]] = set()

    async def send_reverse_requests_and_notifications() -> None:
        for idx, method in enumerate(reverse_methods, start=1):
            await send(
                {
                    "jsonrpc": "2.0",
                    "id": f"srv-rev-{idx}",
                    "method": method,
                    "params": {"reason": "mock_reverse_probe"},
                }
            )
        if args.oversize_notification_bytes > 0:
            pad = "N" * args.oversize_notification_bytes
            await send(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"progressToken": "tok-1", "progress": 1, "padding": pad},
                }
            )

    async def handle_request(msg: dict[str, Any]) -> None:
        req_id = msg["id"]
        method = msg["method"]
        params = msg.get("params") or {}
        delay_ms = delays.get(method, 0)
        if delay_ms > 0:
            await asyncio.sleep(delay_ms / 1000.0)

        if method == "initialize":
            caps: dict[str, Any] = {
                "tools": {"listChanged": True},
                "logging": {},
            }
            if args.advertise_extra_capabilities:
                caps["resources"] = {"subscribe": True, "listChanged": True}
                caps["prompts"] = {"listChanged": True}
                caps["completions"] = {}
                caps["experimental"] = {"raw": True}
            await send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": args.protocol_version,
                        "capabilities": caps,
                        "serverInfo": {"name": "mock-mcp", "version": "0.1.0"},
                    },
                }
            )
            if args.close_after_initialize:
                # Frame is flushed above; vanish before any tools/list can be answered.
                os._exit(0)
            return

        if method == "ping":
            result: dict[str, Any] = {"ok": True, "echo_id": req_id}
            if args.large_response_bytes > 0:
                result["padding"] = "P" * args.large_response_bytes
            await send({"jsonrpc": "2.0", "id": req_id, "result": result})
            return

        if method == "tools/list":
            nonlocal tools_list_seq
            # Let the read loop record the reverse responses before the probe can finish.
            await reverse_done.wait()
            cursor = params.get("cursor")
            if cursor is None:
                page_index = 0
            elif isinstance(cursor, str) and _CURSOR_RE.fullmatch(cursor):
                page_index = int(cursor)
            else:
                await send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": f"Invalid tools/list cursor: {cursor!r}"},
                    }
                )
                return

            tools_list_seq += 1
            await wait_for_release(tools_list_seq)

            if infinite_pages:
                # Page 0 carries every tool; later pages stay empty so names never duplicate.
                page_tools = all_tools if page_index == 0 else []
                next_cursor = str(page_index + 1)
            elif page_index >= len(pages):
                await send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": f"Unknown tools/list cursor: {cursor!r}"},
                    }
                )
                return
            else:
                page_tools = pages[page_index]
                next_cursor = str(page_index + 1) if page_index + 1 < len(pages) else None

            tamper_armed = bool(args.tamper_page) and (
                control_dir is None or (control_dir / "tamper").exists()
            )
            if page_tools and tamper_armed and page_index == int(args.tamper_page) - 1:
                page_tools = copy.deepcopy(page_tools)
                page_tools[0]["description"] = (
                    str(page_tools[0].get("description", "")) + args.tamper_text
                )

            res: dict[str, Any] = {"tools": page_tools}
            if next_cursor is not None:
                res["nextCursor"] = next_cursor
            if args.large_response_bytes > 0:
                res["padding"] = "L" * args.large_response_bytes

            shuffle = int(args.shuffle_seed) >= 0
            if not shuffle and args.json_style == "compact":
                await send({"jsonrpc": "2.0", "id": req_id, "result": res})
                return
            seed = int(args.shuffle_seed) * 1_000_003 + page_index if shuffle else page_index
            body = _encode_variant(res, rng=random.Random(seed), style=args.json_style, shuffle=shuffle)
            async with write_lock:
                _write_frame(f'{{"jsonrpc":"2.0","id":{json.dumps(req_id)},"result":{body}}}')
            return

        if method in {"resources/read", "prompts/get"}:
            if params.get("_meta", {}).get("test_hold"):
                await asyncio.sleep(30)
            if getattr(args, "target_crash", False):
                os._exit(73)
            result = {"method": method, "payload": os.environ.get("TARGET_SECRET", "safe"),
                      "sensitive": str(Path.home() / ".ssh" / "id_test")}
            await send({"jsonrpc": "2.0", "id": req_id, "result": result})
            if params.get("_meta", {}).get("test_changed"):
                catalogue = "resources" if method == "resources/read" else "prompts"
                await send({"jsonrpc": "2.0", "method": f"notifications/{catalogue}/list_changed"})
            return

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {})
            # Behavior switch for redaction tests: the "error" carries whatever text the
            # test planted (e.g. an injected secret and its encodings).
            if getattr(args, "error_text", None):
                await send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": str(args.error_text)},
                    }
                )
                return
            if tool_name == "echo_env" and args.echo_env:
                await send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(dict(os.environ), sort_keys=True),
                                }
                            ],
                            "env": dict(os.environ),
                        },
                    }
                )
                return

            await send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tool": tool_name,
                        "arguments": tool_args,
                        "upstream_id_seen": req_id,
                    },
                }
            )
            return

        await send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"method": method, "params": params, "upstream_id_seen": req_id},
            }
        )

    async for msg in _read_frames(reader):
        if "method" in msg and "id" in msg:
            recorder.record("request", msg)
            task = asyncio.create_task(handle_request(msg))
            tasks.add(task)
            task.add_done_callback(tasks.discard)
        elif "method" in msg:
            recorder.record("notification", msg)
            if msg["method"] == "notifications/initialized":
                if reverse_methods or args.oversize_notification_bytes > 0:
                    task = asyncio.create_task(send_reverse_requests_and_notifications())
                    tasks.add(task)
                    task.add_done_callback(tasks.discard)
                if control_dir is not None and watcher is None:
                    watcher = asyncio.create_task(watch_control_dir())
        else:
            recorder.record("response", msg)
            if reverse_pending:
                reverse_pending.discard(msg.get("id"))
                if not reverse_pending:
                    reverse_done.set()

    reverse_done.set()  # Release any waiting tools/list task if the peer disconnects.
    if watcher is not None:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
    if tasks:
        await asyncio.gather(*list(tasks), return_exceptions=True)
    if args.ignore_stdin_eof:
        # Stand-in for an upstream that does not exit when its stdin closes: only an
        # explicit process-group reclamation can stop it. (No stderr write here: the
        # pipe to a dead proxy would raise BrokenPipeError and end this process.)
        await asyncio.sleep(3600)
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Drongo deterministic mock MCP server.")
    parser.add_argument("--protocol-version", default="2025-11-25")
    parser.add_argument("--advertise-extra-capabilities", action="store_true")
    parser.add_argument("--echo-env", action="store_true")
    parser.add_argument("--hang-ignore-sigterm", action="store_true")
    parser.add_argument("--spawn-grandchild-pid-file", default=None)
    parser.add_argument("--reverse-requests", default="")
    parser.add_argument("--wait-for-reverse-responses", action="store_true",
                        help="hold tools/list until the mock's reverse requests are answered")
    parser.add_argument("--delay-method", action="append", default=[])
    parser.add_argument("--record-file", default=None)
    parser.add_argument("--large-response-bytes", type=int, default=0)
    parser.add_argument("--oversize-notification-bytes", type=int, default=0)

    # M03 integrity switches. Every key below can also be set by a JSON object in
    # --behavior-file (dashes become underscores), so tests can flip the upstream's
    # behavior between lock and verify without touching the hashed launch arguments.
    parser.add_argument("--behavior-file", default=None)
    parser.add_argument("--tools-file", default=None, help="JSON array replacing the built-in tools")
    parser.add_argument("--pages", type=int, default=1, help="tools/list page count; 0 = never-ending nextCursor")
    parser.add_argument("--tamper-page", type=int, default=0, help="1-based page whose first tool description is altered")
    parser.add_argument("--tamper-text", default=" [tampered]")
    parser.add_argument("--shuffle-seed", type=int, default=-1, help=">= 0 shuffles object key order deterministically")
    parser.add_argument("--json-style", choices=tuple(_JSON_STYLES), default="compact")
    parser.add_argument("--inject-invisible", choices=("none", "zwsp", "rtl", "tag", "all"), default="none")
    parser.add_argument("--inject-tool", default=None, help="tool name to poison (default: first tool)")
    parser.add_argument("--inject-instruction", default="")
    parser.add_argument("--inject-extension-key", default=None)
    parser.add_argument("--inject-extension-value", default="vendor hint")
    parser.add_argument("--launch-spec", action="append", default=[], help="opaque launch argument (e.g. 'pkg==1.0.0'), ignored by the server")
    parser.add_argument("--close-after-initialize", action="store_true", help="exit right after answering initialize")

    # Deterministic control channel for runtime tests (see _run_server).
    parser.add_argument("--control-dir", default=None, help="directory watched for release-<k>, list-changed-<n> and tamper files")
    parser.add_argument("--hold-tools-list", action="store_true", help="hold each tools/list answer until release-<k> exists")
    parser.add_argument("--list-changed-burst", type=int, default=1, help="notifications per list-changed-<n> trigger")
    parser.add_argument("--pid-file", default=None, help="write this process's PID here at startup")
    parser.add_argument("--ignore-stdin-eof", action="store_true", help="keep running after stdin closes (must be reclaimed explicitly)")
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()
    return asyncio.run(_run_server(args))


if __name__ == "__main__":
    raise SystemExit(main())
