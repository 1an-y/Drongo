"""GT-01: JCS cross-order consistency.

Shuffling inputSchema key order and whitespace in the upstream's tool JSON must leave
every L3 hash, and therefore drongo.lock, byte-identical; `verify` returns 0.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence

from conftest import MOCK_MCP, DrongoSandbox, make_tool
from drongo.integrity import jcs_sha256, snapshot_tools
from drongo.process import spawn_stdio_process
from drongo.transport import StdioFrameReader, StdioFrameWriter

_TOOLS = [
    make_tool("read_file", "Read a file: caf\u00e9."),
    dict(
        make_tool("write_file"),
        outputSchema={"type": "object", "properties": {"ok": {"type": "boolean"}}},
    ),
]


async def _tools_list_frame(extra_args: Sequence[str]) -> bytes:
    """Drive the mock directly and return the raw bytes of its tools/list response frame."""
    managed = await spawn_stdio_process(
        sys.executable,
        [str(MOCK_MCP), *extra_args],
        env_allowlist=("PATH",),
    )
    try:
        assert managed.stdin is not None and managed.stdout is not None
        writer = StdioFrameWriter(managed.stdin)
        reader = StdioFrameReader(managed.stdout)
        await writer.write_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}},
            }
        )
        await writer.write_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
        await writer.write_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        while True:
            raw = await reader.read_frame_bytes()
            assert raw is not None, "mock closed stdout before answering tools/list"
            if json.loads(raw).get("id") == 2:
                return raw
    finally:
        await managed.terminate_process_group()


def _tools_of(raw: bytes) -> list[dict]:
    return json.loads(raw)["result"]["tools"]


def _key_orders(tools: list[dict]) -> tuple[tuple[str, ...], ...]:
    return tuple(tuple(tool["inputSchema"]) for tool in tools)


async def test_gt01_variants_are_byte_different_but_decode_to_the_same_tools(tmp_path) -> None:
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(json.dumps(_TOOLS), encoding="utf-8")

    variants = (("compact", -1), ("spaced", 11), ("ascii", 23), ("spaced", 99))
    frames: dict[tuple[str, int], bytes] = {}
    for style, seed in variants:
        frames[(style, seed)] = await _tools_list_frame(
            ["--tools-file", str(tools_file), "--shuffle-seed", str(seed), "--json-style", style]
        )

    assert len(set(frames.values())) == len(variants)  # every variant is a different byte stream
    assert b'" : "' in frames[("spaced", 11)]  # whitespace variant
    assert b"caf\\u00e9" in frames[("ascii", 23)]  # escaped-ASCII variant
    assert b"caf\xc3\xa9" in frames[("compact", -1)]

    reference = _tools_of(frames[("compact", -1)])
    for key, raw in frames.items():
        assert _tools_of(raw) == reference, key
        assert snapshot_tools(_tools_of(raw)).l3_tools == snapshot_tools(reference).l3_tools, key
    assert snapshot_tools(reference).l3_tools == {tool["name"]: jcs_sha256(tool) for tool in reference}

    shuffled_orders = {_key_orders(_tools_of(raw)) for (_, seed), raw in frames.items() if seed >= 0}
    assert len(shuffled_orders) >= 2  # the key order really was shuffled
    assert _key_orders(reference) not in shuffled_orders


def test_gt01_shuffled_keys_and_whitespace_never_drift_the_lock(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    locked = sandbox.run("lock", "--trust-new")
    assert locked.code == 0
    locked_bytes = sandbox.lock_path.read_bytes()
    assert sandbox.lock_json()["servers"]["mock"]["l3_tools"] == snapshot_tools(
        sandbox.set_tools()
    ).l3_tools

    for style, seed in (("spaced", 1), ("ascii", 7), ("spaced", 42), ("ascii", 2**31 - 1)):
        sandbox.set_behavior(shuffle_seed=seed, json_style=style)
        verified = sandbox.run("verify")
        assert verified.code == 0, (style, seed, verified.err)
        assert "L3 tools: OK" in verified.out
        assert "L4 capabilities: OK" in verified.out
        assert sandbox.lock_path.read_bytes() == locked_bytes
