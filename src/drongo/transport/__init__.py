"""Full-duplex JSON-RPC 2.0 framing (16 MB hard cap): stdio subprocesses and v0.3
remote HTTP/SSE upstreams (httpx authorized only inside `remote_http`, INV-24)."""

from drongo.transport.bridge import StdioProtocolBridge
from drongo.transport.remote_http import (
    RemoteEndpoint,
    RemoteFrameReader,
    RemoteFrameWriter,
    RemoteTransportError,
    RemoteUpstream,
    build_ssl_context,
    extract_spki_der,
    preflight_tls_pin,
    verify_spki_pin,
)
from drongo.transport.stdio import (
    StdioFrameReader,
    StdioFrameWriter,
    drain_stderr,
    open_stdio_streams,
    write_diagnostic,
)

__all__ = [
    "RemoteEndpoint",
    "RemoteFrameReader",
    "RemoteFrameWriter",
    "RemoteTransportError",
    "RemoteUpstream",
    "StdioFrameReader",
    "StdioFrameWriter",
    "StdioProtocolBridge",
    "build_ssl_context",
    "drain_stderr",
    "extract_spki_der",
    "open_stdio_streams",
    "preflight_tls_pin",
    "verify_spki_pin",
    "write_diagnostic",
]
