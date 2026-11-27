"""Full-duplex stdio JSON-RPC 2.0 framing (16 MB hard cap) and stderr isolation."""

from drongo.transport.bridge import StdioProtocolBridge
from drongo.transport.stdio import (
    StdioFrameReader,
    StdioFrameWriter,
    drain_stderr,
    open_stdio_streams,
    write_diagnostic,
)

__all__ = [
    "StdioFrameReader",
    "StdioFrameWriter",
    "StdioProtocolBridge",
    "drain_stderr",
    "open_stdio_streams",
    "write_diagnostic",
]
