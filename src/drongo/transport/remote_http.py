"""Remote MCP upstream transports (SPEC-v0.3 §2): Streamable HTTP and legacy SSE.

`httpx` is authorized only inside the transport domain (INV-24 / ADR-008). The hard red lines
live here and cannot be turned off by configuration:

- redirects: `follow_redirects=False`; any 3xx is fail-closed (SSRF / pin-bypass);
- TLS: an explicit `ssl.SSLContext` (custom `ca_bundle` when configured); an optional
  `tls_spki_sha256` pin is verified on a dedicated pinned TLS handshake before any
  HTTP byte is sent — a mismatch refuses the session outright;
- secrets: resolved by the caller (cli) and held in memory only, injected as request
  headers; they are never logged, never serialized into errors, never persisted.

Outgoing frames are POSTed by a single sequential poster task; incoming frames arrive
on a queue that backs a reader exposing the same `read_message()` surface as
`StdioFrameReader`, so the stdio bridge and probe run unmodified over remote upstreams.
A transport failure marks the connection dead and pushes EOF: in-flight `tools/call`
ledger records stay `DISPATCHED` (never `FAILED`) and the crash sweep turns them into
`UNKNOWN` — the conservative semantics of SPEC-v0.3 §2.5.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import ssl
from collections.abc import Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, TextIO
from urllib.parse import urljoin, urlsplit

import httpx

from drongo.protocol import (
    MAX_FRAME_BYTES,
    MessageKind,
    JsonRpcMessage,
    InvalidJsonRpcError,
    check_message_frame_size,
    parse_jsonrpc_bytes,
    is_supported_protocol_version,
    serialize_jsonrpc,
    DrongoErrorCode,
    make_error_response,
)
from drongo.transport.stdio import write_diagnostic
from drongo.protocol.errors import NetworkPolicyDenied
from drongo.transport.network import PinnedDestinationTransport, resolve_destination

_SSE_EVENT_ENDPOINT = "endpoint"
_SSE_EVENT_MESSAGE = "message"
#: Bound for one SSE event's data; anything larger is a fail-closed transport fault.
_MAX_SSE_EVENT_BYTES = MAX_FRAME_BYTES


class RemoteTransportError(Exception):
    """A fail-closed transport-level failure (redirect, bad TLS pin, 4xx/5xx, break)."""


@dataclass(frozen=True, slots=True)
class RemoteEndpoint:
    """Everything the remote transports need, prepared by the cli layer.

    `transport` module must not import `config`/`integrity` (dependency DAG), so the
    caller passes plain values: the normalized URL, expanded static headers, resolved
    secret values (memory only) and TLS pin material.
    """

    url: str
    transport: str  # "streamable_http" | "sse"
    headers: dict[str, str] = field(default_factory=dict)
    secrets: dict[str, str] = field(default_factory=dict)
    ca_bundle: str | None = None
    tls_spki_sha256: str | None = None
    connect_timeout_s: float = 10.0
    oauth_access: Callable[[str | None], Awaitable[str]] | None = field(default=None, repr=False)
    egress_permits: Callable[[str, tuple[str, ...]], bool] | None = field(default=None, repr=False)
    egress_denied: Callable[[], None] | None = field(default=None, repr=False)
    oauth_redact: Callable[[Any], Any] | None = field(default=None, repr=False)


def egress_transport(endpoint: RemoteEndpoint, context: ssl.SSLContext):
    if endpoint.egress_permits is None:
        return None

    def check_peer(url, ssl_object):
        def origin(value):
            parts = urlsplit(value)
            return parts.scheme, parts.hostname, parts.port or 443

        if origin(url) != origin(endpoint.url):
            return  # OAuth on a separate issuer keeps ordinary CA verification.
        cert = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not cert:
            raise RemoteTransportError("TLS handshake returned no peer certificate")
        verify_spki_pin(cert, endpoint.tls_spki_sha256)

    return PinnedDestinationTransport(endpoint.egress_permits, endpoint.connect_timeout_s,
                                      check_peer if endpoint.tls_spki_sha256 else None,
                                      verify=context, trust_env=False,
                                      limits=httpx.Limits(max_keepalive_connections=0))


# --------------------------------------------------------------------- TLS pinning


def extract_spki_der(cert_der: bytes) -> bytes:
    """Extract the DER-encoded SubjectPublicKeyInfo from a certificate's DER bytes.

    A minimal DER TLV walk (no ASN.1 library): Certificate ::= SEQUENCE { tbs, sigAlg,
    sig } and inside tbsCertificate the SubjectPublicKeyInfo follows the optional
    [0] version, serialNumber, signature, issuer, validity and subject fields.
    """
    outer_tag, outer = _read_tlv(cert_der, 0)
    if outer_tag != 0x30:
        raise RemoteTransportError("certificate DER: outer element is not a SEQUENCE")
    tbs_tag, tbs = _read_tlv(cert_der, outer.start)
    if tbs_tag != 0x30:
        raise RemoteTransportError("certificate DER: tbsCertificate is not a SEQUENCE")

    cursor = tbs.start
    if cert_der[cursor] == 0xA0:  # [0] EXPLICIT version
        cursor = _read_tlv(cert_der, cursor)[1].end
    for expected in (0x02, 0x30, 0x30, 0x30, 0x30):  # serial, signature, issuer, validity, subject
        tag, span = _read_tlv(cert_der, cursor)
        if tag != expected:
            raise RemoteTransportError(
                f"certificate DER: unexpected element tag 0x{tag:02x} in tbsCertificate"
            )
        cursor = span.end
    spki_tag, spki = _read_tlv(cert_der, cursor)
    if spki_tag != 0x30:
        raise RemoteTransportError("certificate DER: SubjectPublicKeyInfo is not a SEQUENCE")
    # The pinned SPKI (RFC 7469 semantics) is the full DER-encoded structure,
    # including its own SEQUENCE header — hence from `cursor`, not `spki.start`.
    return cert_der[cursor : spki.end]


def _read_tlv(data: bytes, at: int) -> tuple[int, "_Tlv"]:
    """Parse one DER tag-length-value at `at`; returns (tag, span)."""
    if at >= len(data):
        raise RemoteTransportError("certificate DER: truncated")
    tag = data[at]
    cursor = at + 1
    length = data[cursor]
    cursor += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or cursor + count > len(data):
            raise RemoteTransportError("certificate DER: invalid long-form length")
        length = int.from_bytes(data[cursor : cursor + count], "big")
        cursor += count
    end = cursor + length
    if end > len(data):
        raise RemoteTransportError("certificate DER: value exceeds buffer")
    return tag, _Tlv(start=cursor, end=end)


class _Tlv:
    __slots__ = ("start", "end")

    def __init__(self, *, start: int, end: int) -> None:
        self.start = start
        self.end = end


def verify_spki_pin(cert_der: bytes, pinned: str) -> None:
    """Fail closed when the leaf certificate's SPKI digest does not match the pin."""
    spki = extract_spki_der(cert_der)
    observed = f"sha256:{hashlib.sha256(spki).hexdigest()}"
    if observed != pinned:
        raise RemoteTransportError(
            f"TLS SPKI pin mismatch: pinned {pinned}, server presented {observed}"
        )


def build_ssl_context(*, ca_bundle: str | None) -> ssl.SSLContext:
    """Explicit TLS context: system CA trust by default, a pinned CA bundle when given."""
    if ca_bundle is not None:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


async def preflight_tls_pin(endpoint: RemoteEndpoint) -> None:
    """One dedicated TLS handshake whose peer certificate must match the SPKI pin.

    Runs before any HTTP byte is sent; a mismatch closes the connection immediately
    and the session is refused (SPEC-v0.3 §2.4). The data session itself then runs
    over the same CA-verified context.
    """
    assert endpoint.tls_spki_sha256 is not None
    split = urlsplit(endpoint.url)
    host = split.hostname
    port = split.port or (443 if split.scheme == "https" else 80)
    if not host:
        raise RemoteTransportError(f"endpoint URL has no host: '{_safe_url(endpoint.url)}'")
    context = build_ssl_context(ca_bundle=endpoint.ca_bundle)
    address = host
    if endpoint.egress_permits is not None:
        host, port, address = await resolve_destination(endpoint.url, endpoint.egress_permits, endpoint.connect_timeout_s)
    try:
        reader, writer = await asyncio.open_connection(
            address, port, ssl=context, server_hostname=host
        )
    except (OSError, ssl.SSLError) as exc:
        raise RemoteTransportError(f"TLS preflight handshake failed: {exc}") from exc
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        cert_der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        if not cert_der:
            raise RemoteTransportError("TLS handshake returned no peer certificate")
        verify_spki_pin(cert_der, endpoint.tls_spki_sha256)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _safe_url(url: str) -> str:
    """URL form safe for logs: never carries credentials (userinfo is banned upstream)."""
    return url


# ----------------------------------------------------------------- frame endpoints


class RemoteFrameReader:
    """Queue-backed reader with the `StdioFrameReader.read_message()` surface."""

    def __init__(self, queue: "asyncio.Queue[bytes | NetworkPolicyDenied | None]") -> None:
        self._queue = queue

    async def read_message(self) -> JsonRpcMessage | None:
        raw = await self._queue.get()
        if raw is None:
            return None
        if isinstance(raw, NetworkPolicyDenied):
            raise raw
        message = parse_jsonrpc_bytes(raw)
        check_message_frame_size(len(raw), message)
        return message


class RemoteFrameWriter:
    """Queue-backed writer with the `StdioFrameWriter` surface (submit + close)."""

    def __init__(self, upstream: "RemoteUpstream") -> None:
        self._upstream = upstream

    async def write_message(self, payload: Mapping[str, Any]) -> None:
        data = serialize_jsonrpc(payload)
        frame_len = len(data) - 1  # excluding trailing LF
        if frame_len > MAX_FRAME_BYTES:
            from drongo.protocol import FrameTooLargeError

            raise FrameTooLargeError(
                f"Outgoing frame size {frame_len} exceeds hard cap of {MAX_FRAME_BYTES} bytes.",
                limit_bytes=MAX_FRAME_BYTES,
                actual_bytes=frame_len,
            )
        await self._upstream._submit(data)

    async def close(self) -> None:
        await self._upstream.aclose()


@dataclass(slots=True)
class _SSECursor:
    event_id: str | None = None
    seen: dict[str, None] = field(default_factory=dict)
    expected: tuple[type, Any] | None = None
    complete: bool = False

    def advance(self, event_id: str) -> None:
        self.event_id = event_id
        self.seen[event_id] = None
        if len(self.seen) > 1024:
            self.seen.pop(next(iter(self.seen)))


class RemoteUpstream:
    """One remote MCP upstream connection: sequential POST pump + incoming queue.

    - `streamable_http`: every frame is POSTed to the endpoint URL; responses arrive
      in the POST's own JSON body or its SSE stream; after the `initialize` response
      a background GET SSE channel is opened for server-initiated notifications
      (silently disabled when the server answers 405).
    - `sse` (legacy): a GET SSE stream on the base URL first delivers the `endpoint`
      event whose target is validated same-origin (fail-closed otherwise); every
      frame is POSTed to that endpoint and responses arrive on the GET stream.
    """

    def __init__(self, endpoint: RemoteEndpoint, *, stderr: TextIO | None = None) -> None:
        if endpoint.transport not in ("streamable_http", "sse"):
            raise RemoteTransportError(
                f"unsupported remote transport {endpoint.transport!r}"
            )
        self._endpoint = endpoint
        self._stderr = stderr
        self._client: httpx.AsyncClient | None = None
        # The SSE channels are long-lived streams; they get a dedicated client so a
        # POST connection closing (normal server behavior) can never invalidate the
        # pooled connection the channel rides on.
        self._sse_client: httpx.AsyncClient | None = None
        self._incoming: "asyncio.Queue[bytes | NetworkPolicyDenied | None]" = asyncio.Queue()
        self._outgoing: "asyncio.Queue[bytes]" = asyncio.Queue(maxsize=256)
        self._post_url: str | None = None
        self._session_id: str | None = None
        self._protocol_version: str | None = None
        self._initialize_id: tuple[type, Any] | None = None
        self._failure: Exception | None = None
        self._tasks: list[asyncio.Task[None]] = []
        self._closed = False
        self._get_channel_started = False
        # Legacy SSE: frames may only be POSTed after the endpoint event names the
        # target; senders wait (bounded) for discovery instead of racing it.
        self._endpoint_ready: asyncio.Event = asyncio.Event()

    # -- lifecycle -------------------------------------------------------------

    async def connect(self) -> None:
        if self._client is not None:
            return
        if self._endpoint.tls_spki_sha256 is not None and self._endpoint.egress_permits is None:
            if urlsplit(self._endpoint.url).scheme != "https":
                raise RemoteTransportError(
                    "tls_spki_sha256 pinning requires an https endpoint"
                )
            await preflight_tls_pin(self._endpoint)
        context = build_ssl_context(ca_bundle=self._endpoint.ca_bundle)
        def client() -> httpx.AsyncClient:
            return httpx.AsyncClient(
                follow_redirects=False,
                trust_env=self._endpoint.oauth_access is None and self._endpoint.egress_permits is None,
                verify=context,
                transport=egress_transport(self._endpoint, context),
                timeout=httpx.Timeout(connect=self._endpoint.connect_timeout_s, read=None, write=30.0, pool=10.0),
                headers=self._endpoint.headers,
            )

        self._client = client()
        self._sse_client = client()
        if self._endpoint.transport == "sse":
            self._start_sse_channel(self._endpoint.url, discover_endpoint=True)
        else:
            self._post_url = self._endpoint.url
        self._tasks.append(asyncio.create_task(self._poster(), name="drongo-remote-poster"))

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []
        client = self._client
        self._client = None
        if client is not None:
            await client.aclose()
        sse_client = self._sse_client
        self._sse_client = None
        if sse_client is not None:
            await sse_client.aclose()
        self._push_eof()

    # -- frame surface -----------------------------------------------------------

    @property
    def frame_reader(self) -> RemoteFrameReader:
        return RemoteFrameReader(self._incoming)

    @property
    def frame_writer(self) -> RemoteFrameWriter:
        return RemoteFrameWriter(self)

    def current_failure(self) -> Exception | None:
        """The transport-level failure that killed this connection, if any.

        The probe surface uses it to report the true cause (redirect refusal, TLS
        fault, HTTP error) instead of a plain EOF.
        """
        return self._failure

    async def _submit(self, raw: bytes) -> None:
        if isinstance(self._failure, NetworkPolicyDenied):
            raise self._failure
        if self._failure is not None:
            raise RemoteTransportError(f"remote connection already failed: {self._failure}")
        if self._closed:
            raise RemoteTransportError("remote connection is closed")
        if self._endpoint.transport == "sse" and not self._endpoint_ready.is_set():
            # Bounded wait for the legacy endpoint discovery; a dead channel fails us
            # first (the failure path sets the event via _fail's EOF ordering below).
            waiter = asyncio.create_task(self._wait_endpoint_or_failure())
            try:
                await asyncio.wait_for(
                    asyncio.shield(waiter), timeout=self._endpoint.connect_timeout_s
                )
            except asyncio.TimeoutError:
                raise RemoteTransportError(
                    "legacy SSE endpoint event not received in time; refusing to send"
                ) from None
            finally:
                if not waiter.done():
                    waiter.cancel()
            if isinstance(self._failure, NetworkPolicyDenied):
                raise self._failure
            if self._failure is not None:
                raise RemoteTransportError(
                    f"remote connection already failed: {self._failure}"
                )
        try:
            self._outgoing.put_nowait(raw)
        except asyncio.QueueFull:
            raise RemoteTransportError("remote upstream send queue is saturated")

    async def _wait_endpoint_or_failure(self) -> None:
        await self._endpoint_ready.wait()

    def _push_eof(self) -> None:
        self._incoming.put_nowait(None)

    def _fail(self, exc: Exception) -> None:
        if self._failure is None:
            redactor = self._endpoint.oauth_redact
            self._failure = (RemoteTransportError(redactor(str(exc)))
                             if redactor is not None and not isinstance(exc, NetworkPolicyDenied) else exc)
        # Release legacy-SSE senders waiting for endpoint discovery: they re-check
        # the failure and refuse.
        if isinstance(exc, NetworkPolicyDenied):
            self._incoming.put_nowait(exc)
        self._endpoint_ready.set()
        self._push_eof()

    # -- poster ------------------------------------------------------------------

    async def _poster(self) -> None:
        try:
            while True:
                raw = await self._outgoing.get()
                try:
                    await self._post_once(raw)
                except NetworkPolicyDenied as exc:
                    self._audit_egress_denied()
                    if exc.dispatch_unknown:
                        raise
                    identity = _request_identity(raw)
                    if identity is not None:
                        self._push_frame_bytes(serialize_jsonrpc(make_error_response(
                            identity[1], DrongoErrorCode.POLICY_DENIED, str(exc),
                        )))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._fail(exc)

    def _audit_egress_denied(self) -> None:
        if self._endpoint.egress_denied is not None:
            self._endpoint.egress_denied()

    def _request_headers(self, *, for_sse: bool) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": "text/event-stream" if for_sse else "application/json, text/event-stream",
        }
        if self._session_id is not None:
            headers["mcp-session-id"] = self._session_id
        if self._protocol_version is not None:
            headers["MCP-Protocol-Version"] = self._protocol_version
        # Resolved secrets become request headers here and nowhere else (memory only).
        headers.update(self._endpoint.secrets)
        return headers

    async def _oauth_bearer(self, rejected: str | None) -> str:
        try:
            assert self._endpoint.oauth_access is not None
            return await self._endpoint.oauth_access(rejected)
        except NetworkPolicyDenied:
            raise
        except Exception:
            raise RemoteTransportError("OAuth authentication failed. Check drongo auth status.") from None

    @asynccontextmanager
    async def _stream(self, client, method, url, *, headers, content=None, retry_safe=False):
        if self._endpoint.oauth_access is None:
            async with client.stream(method, url, headers=headers, content=content) as response:
                yield response
            return
        access = await self._oauth_bearer(None)
        async with client.stream(method, url, headers={**headers, "Authorization": f"Bearer {access}"},
                                 content=content) as response:
            if response.status_code != 401:
                yield response
                return
        try:
            refreshed = await self._oauth_bearer(access)
            if not retry_safe:
                raise RemoteTransportError("OAuth refreshed after HTTP 401; the original request was not replayed.")
            async with client.stream(method, url, headers={**headers, "Authorization": f"Bearer {refreshed}"},
                                     content=content) as response:
                yield response
        except NetworkPolicyDenied:
            raise NetworkPolicyDenied(dispatch_unknown=method == "POST") from None

    async def _post_once(self, raw: bytes) -> None:
        assert self._client is not None
        is_initialize = _is_initialize_request(raw)
        cursor = _SSECursor(expected=_request_identity(raw))
        if is_initialize:
            self._initialize_id = cursor.expected
        streaming = False
        try:
            try:
                async with self._stream(
                    self._client, "POST", self._post_url, content=raw,
                    headers=self._request_headers(for_sse=False), retry_safe=_is_safe_auth_retry(raw),
                ) as response:
                    await self._check_redirect(response)
                    self._reject_response_status(response, context="POST")
                    self._capture_session_id(response.headers)
                    content_type = response.headers.get("content-type", "")
                    if "text/event-stream" in content_type:
                        streaming = self._endpoint.transport == "streamable_http"
                        await self._consume_sse(response.aiter_lines(), discover=False, cursor=cursor if streaming else None)
                    elif "application/json" in content_type:
                        self._push_json_body(await response.aread())
                    else:
                        await response.aread()
            except httpx.TransportError:
                if not streaming:
                    raise RemoteTransportError("Remote POST connection interrupted.") from None
            if streaming and cursor.expected is not None and not cursor.complete:
                try:
                    await self._resume_stream(cursor)
                except NetworkPolicyDenied:
                    raise NetworkPolicyDenied(dispatch_unknown=True) from None
        finally:
            if (is_initialize and self._protocol_version is not None and not self._get_channel_started
                and not self._closed and not asyncio.current_task().cancelling()):
                self._start_get_channel_tolerant()

    def _capture_session_id(self, headers: httpx.Headers) -> None:
        session_id = headers.get("mcp-session-id")
        if session_id:
            self._session_id = session_id

    async def _check_redirect(self, response: httpx.Response) -> None:
        if self._endpoint.egress_permits is not None and 300 <= response.status_code < 400:
            try:
                if not response.headers.get("location"):
                    raise ValueError
                await resolve_destination(urljoin(str(response.request.url), response.headers["location"]),
                                          self._endpoint.egress_permits, self._endpoint.connect_timeout_s)
            except (NetworkPolicyDenied, ValueError):
                raise NetworkPolicyDenied(dispatch_unknown=True) from None

    def _reject_response_status(self, response: httpx.Response, *, context: str) -> None:
        status = response.status_code
        if 300 <= status < 400:
            # Redirects are forbidden outright (SSRF / TLS-pin bypass); no configuration.
            raise RemoteTransportError(
                f"{context} returned HTTP {status}; redirects are forbidden (fail-closed)"
            )
        if status >= 400:
            raise RemoteTransportError(f"{context} returned HTTP {status}")

    def _push_json_body(self, body: bytes) -> None:
        stripped = body.strip()
        if not stripped:
            return
        self._push_frame_bytes(stripped)

    def _push_frame_bytes(self, raw: bytes) -> None:
        if len(raw) > MAX_FRAME_BYTES:
            raise RemoteTransportError(
                f"upstream frame of {len(raw)} bytes exceeds the {MAX_FRAME_BYTES}-byte cap"
            )
        if self._endpoint.oauth_redact is not None:
            try:
                decoded = json.loads(raw)
                raw = json.dumps(self._endpoint.oauth_redact(decoded), ensure_ascii=True).encode()
            except (ValueError, RecursionError):
                raise RemoteTransportError("Invalid authenticated upstream frame.") from None
            if len(raw) > MAX_FRAME_BYTES:
                raise RemoteTransportError("Redacted upstream frame exceeds the size limit.")
        if self._initialize_id is not None:
            try:
                message = parse_jsonrpc_bytes(raw)
            except InvalidJsonRpcError:
                message = None
            if message is not None and message.kind is MessageKind.RESPONSE and (
                type(message.id), message.id
            ) == self._initialize_id:
                self._initialize_id = None
                version = message.result.get("protocolVersion") if isinstance(message.result, dict) else None
                if is_supported_protocol_version(version):
                    self._protocol_version = version
        self._incoming.put_nowait(raw)

    # -- SSE ---------------------------------------------------------------------

    def _start_sse_channel(self, url: str, *, discover_endpoint: bool) -> None:
        self._get_channel_started = True
        self._tasks.append(
            asyncio.create_task(
                self._run_sse_channel(url, discover_endpoint=discover_endpoint),
                name="drongo-remote-sse",
            )
        )

    def _start_get_channel_tolerant(self) -> None:
        """Streamable HTTP: a GET SSE channel for server-initiated notifications."""
        if self._get_channel_started or self._closed or self._client is None:
            return
        self._get_channel_started = True
        self._tasks.append(
            asyncio.create_task(self._run_get_channel(), name="drongo-remote-get")
        )

    async def _run_get_channel(self) -> None:
        assert self._sse_client is not None
        cursor = _SSECursor()
        try:
            try:
                async with self._stream(
                    self._sse_client, "GET", self._endpoint.url,
                    headers=self._request_headers(for_sse=True), retry_safe=True,
                ) as response:
                    if response.status_code == 405:
                        return
                    await self._check_redirect(response)
                    self._check_sse_response(response, context="GET channel")
                    await self._consume_sse(response.aiter_lines(), discover=False, cursor=cursor)
            except httpx.TransportError:
                pass
            await self._resume_stream(cursor)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if isinstance(exc, NetworkPolicyDenied):
                self._audit_egress_denied()
            self._fail(exc)

    def _check_sse_response(self, response, *, context: str) -> None:
        self._reject_response_status(response, context=context)
        if "text/event-stream" not in response.headers.get("content-type", ""):
            raise RemoteTransportError(f"{context} did not return an SSE stream.")

    async def _resume_stream(self, cursor: _SSECursor) -> None:
        assert self._sse_client is not None
        if cursor.event_id is None:
            raise RemoteTransportError("SSE stream lost without a resumable event cursor.")
        for attempt in range(3):
            if attempt:
                await asyncio.sleep(0.2 * attempt)
            headers = {**self._request_headers(for_sse=True), "Last-Event-ID": cursor.event_id}
            try:
                async with self._stream(self._sse_client, "GET", self._endpoint.url,
                                        headers=headers, retry_safe=True) as response:
                    await self._check_redirect(response)
                    self._check_sse_response(response, context="SSE replay")
                    session = response.headers.get("mcp-session-id")
                    if session is not None and session != self._session_id:
                        raise RemoteTransportError("SSE replay changed the MCP session.")
                    await self._consume_sse(response.aiter_lines(), discover=False, cursor=cursor, replay=True)
            except httpx.TransportError:
                pass
            if cursor.complete:
                return
        raise RemoteTransportError("SSE replay did not recover the stream within the retry budget.")

    async def _run_sse_channel(self, url: str, *, discover_endpoint: bool) -> None:
        assert self._sse_client is not None
        try:
            async with self._stream(
                self._sse_client, "GET", url, headers=self._request_headers(for_sse=True), retry_safe=True,
            ) as response:
                await self._check_redirect(response)
                self._reject_response_status(response, context="SSE channel")
                content_type = response.headers.get("content-type", "")
                if "text/event-stream" not in content_type:
                    raise RemoteTransportError(
                        "SSE channel returned unexpected content-type"
                    )
                await self._consume_sse(response.aiter_lines(), discover=discover_endpoint)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if isinstance(exc, NetworkPolicyDenied):
                self._audit_egress_denied()
            self._fail(exc)

    async def _consume_sse(self, lines: Any, *, discover: bool, cursor: _SSECursor | None = None,
                           replay: bool = False) -> None:
        """Commit the cursor only after the complete event has been accepted."""
        event_name: str | None = None
        event_id: str | None = None
        data_parts: list[str] = []
        size = 0
        async for line in lines:
            if line in ("", "\r"):
                data = "\n".join(data_parts)
                event = event_name or _SSE_EVENT_MESSAGE
                if cursor is None:
                    await self._dispatch_sse_event(event, data, discover=discover)
                elif event_id not in cursor.seen:
                    if replay and data and not event_id:
                        raise RemoteTransportError("SSE replay delivered an event without a resumable ID.")
                    await self._dispatch_sse_event(event, data, discover=discover)
                    if event_id == "":
                        cursor.event_id = None
                        if replay:
                            raise RemoteTransportError("SSE replay reset the stream cursor.")
                    elif event_id is not None:
                        cursor.advance(event_id)
                    elif data:
                        cursor.event_id = None
                    if data and event == _SSE_EVENT_MESSAGE and cursor.expected is not None:
                        try:
                            message = parse_jsonrpc_bytes(data.encode())
                        except InvalidJsonRpcError:
                            message = None
                        if message is not None and message.kind is MessageKind.RESPONSE and (
                            type(message.id), message.id
                        ) == cursor.expected:
                            cursor.complete = True
                            return
                event_name, event_id, data_parts, size = None, None, [], 0
                continue
            field, separator, value = line.partition(":")
            if not separator and not field:
                continue
            value = value.removeprefix(" ")
            if field == "event":
                event_name = value
            elif field == "id" and cursor is not None:
                if len(value) > 1024 or any(not 32 <= ord(char) <= 126 for char in value):
                    raise RemoteTransportError("SSE stream supplied an invalid event cursor.")
                event_id = value
            elif field == "data":
                size += len(value.encode()) + 1
                if size > _MAX_SSE_EVENT_BYTES + 1:
                    raise RemoteTransportError("SSE event exceeds the frame limit.")
                data_parts.append(value)

    async def _dispatch_sse_event(self, event: str, data: str, *, discover: bool) -> None:
        if not data:
            return
        if event == _SSE_EVENT_ENDPOINT:
            if not discover:
                raise RemoteTransportError(
                    "unexpected 'endpoint' event outside legacy SSE discovery"
                )
            if self._endpoint.egress_permits is not None:
                try:
                    await resolve_destination(urljoin(self._endpoint.url, data.strip()),
                                              self._endpoint.egress_permits, self._endpoint.connect_timeout_s)
                except ValueError:
                    raise NetworkPolicyDenied() from None
            self._set_post_url_from_endpoint(data)
            return
        if event not in (_SSE_EVENT_MESSAGE, None):
            write_diagnostic(
                "dropped unrecognized SSE event",
                stderr=self._stderr,
            )
            return
        raw = data.encode("utf-8")
        self._push_frame_bytes(raw)

    def _set_post_url_from_endpoint(self, data: str) -> None:
        target = urljoin(self._endpoint.url, data.strip())
        base = urlsplit(self._endpoint.url)
        resolved = urlsplit(target)
        if resolved.username is not None or resolved.fragment or (resolved.scheme, resolved.hostname, resolved.port) != (
            base.scheme,
            base.hostname,
            base.port,
        ):
            self._endpoint_ready.set()  # release waiting senders: they must fail
            raise RemoteTransportError(
                "legacy SSE 'endpoint' event targets a different origin "
                "or contains unsupported URL components; refusing (fail-closed)"
            )
        self._post_url = target
        self._endpoint_ready.set()


def _is_initialize_request(raw: bytes) -> bool:
    try:
        parsed = json.loads(raw)
    except ValueError:
        return False
    return isinstance(parsed, dict) and parsed.get("method") == "initialize"


def _is_safe_auth_retry(raw: bytes) -> bool:
    try:
        message = parse_jsonrpc_bytes(raw)
    except Exception:
        return False
    return message.method in {"initialize", "tools/list", "ping"}


def _request_identity(raw: bytes) -> tuple[type, Any] | None:
    try:
        message = parse_jsonrpc_bytes(raw)
    except InvalidJsonRpcError:
        return None
    if message.kind is MessageKind.REQUEST:
        return type(message.id), message.id
    return None
