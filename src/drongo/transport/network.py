"""Resolve and pin the actual destination of allowlisted HTTP connections."""

import asyncio
import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlsplit

import httpx

from drongo.protocol.errors import NetworkPolicyDenied


async def resolve_destination(url: str, permits: Callable, timeout: float) -> tuple[str, int, str]:
    try:
        target = urlsplit(url)
        if target.scheme not in {'https', 'http'} or target.username is not None or target.fragment:
            raise ValueError
        host = target.hostname
        port = target.port if target.port is not None else (443 if target.scheme == 'https' else 80)
        if not host or not port or '%' in host or not permits(host, ()):
            raise ValueError
        async with asyncio.timeout(timeout):
            rows = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        if any(row[0] not in {socket.AF_INET, socket.AF_INET6} or
               (row[0] == socket.AF_INET6 and row[4][3]) for row in rows):
            raise ValueError
        addresses = tuple(dict.fromkeys(str(ipaddress.ip_address(row[4][0])) for row in rows))
        if not addresses or not permits(host, addresses):
            raise ValueError
        return host, port, addresses[0]
    except (ValueError, OSError, UnicodeError, TimeoutError, IndexError):
        raise NetworkPolicyDenied() from None


class PinnedDestinationTransport(httpx.AsyncHTTPTransport):
    def __init__(self, permits: Callable, timeout: float, check_peer: Callable | None, **kwargs):
        super().__init__(**kwargs)
        self._permits = permits
        self._timeout = timeout
        self._check_peer = check_peer

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host, _, address = await resolve_destination(str(request.url), self._permits, self._timeout)
        headers = request.headers.copy()
        headers['Host'] = request.url.netloc.decode('ascii')
        # Scope connections to one request so a socket cannot carry a different SNI.
        headers['Connection'] = 'close'
        extensions = {**request.extensions, 'sni_hostname': host}
        if self._check_peer is not None:
            verified = False

            async def trace(event, info):
                nonlocal verified
                if event == 'connection.start_tls.complete':
                    stream = info['return_value']
                    try:
                        self._check_peer(str(request.url), stream.get_extra_info('ssl_object'))
                    except BaseException:
                        await stream.aclose()
                        raise
                    verified = True
                if event == 'http11.send_request_headers.started' and not verified:
                    raise NetworkPolicyDenied()

            if request.url.scheme != 'https':
                raise NetworkPolicyDenied()
            extensions['trace'] = trace
        pinned = httpx.Request(request.method, request.url.copy_with(host=address),
                               headers=headers, stream=request.stream, extensions=extensions)
        return await super().handle_async_request(pinned)
