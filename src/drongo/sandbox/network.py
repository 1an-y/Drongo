"""Host-side TCP gateway whose listener belongs to the isolated network namespace."""

import asyncio
import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlsplit


# Executed by the trusted sandbox interpreter with its base socket filter active.
LISTENER_BOOTSTRAP = '''
import socket
control = socket.socket(fileno=ready_fd)
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.bind(("127.0.0.1", 17863))
listener.listen(32)
socket.send_fds(control, [b"1"], [listener.fileno()])
listener.close()
control.close()
'''

PROXY_URL = 'http://127.0.0.1:17863'


async def receive_listener(channel: socket.socket) -> socket.socket:
    loop = asyncio.get_running_loop()
    ready = loop.create_future()

    def receive():
        if ready.done():
            return
        try:
            message, fds, flags, _ = socket.recv_fds(channel, 1, 1, socket.MSG_CMSG_CLOEXEC)
        except BlockingIOError:
            return
        except OSError as exc:
            ready.set_exception(exc)
        else:
            if message == b'1' and len(fds) == 1 and not flags & socket.MSG_CTRUNC:
                ready.set_result(socket.socket(fileno=fds[0]))
            else:
                for fd in fds:
                    socket.close(fd)
                ready.set_exception(OSError('Missing sandbox gateway listener'))
        loop.remove_reader(channel.fileno())

    loop.add_reader(channel.fileno(), receive)
    try:
        return await ready
    finally:
        loop.remove_reader(channel.fileno())
        if ready.done() and not ready.cancelled() and ready.exception() is None and asyncio.current_task().cancelling():
            ready.result().close()


class EgressGateway:
    def __init__(self, permits: Callable, denied: Callable[[], None] | None):
        self.permits = permits
        self.denied = denied
        self.server: asyncio.Server | None = None
        self.tasks: set[asyncio.Task] = set()

    async def start(self, listener: socket.socket) -> None:
        try:
            self.server = await asyncio.start_server(self._accept, sock=listener, limit=8192)
        except BaseException:
            listener.close()
            raise

    def _accept(self, source, response):
        if len(self.tasks) >= 32:
            response.close()
            self._audit_denied()
            return
        task = asyncio.create_task(self._serve(source, response))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def _audit_denied(self):
        if self.denied is not None:
            self.denied()

    async def _serve(self, source, response):
        upstream = None
        try:
            try:
                async with asyncio.timeout(10):
                    raw = await source.readuntil(b'\r\n\r\n')
                    method, authority, version = raw.split(b'\r\n', 1)[0].decode('ascii').split(' ')
                    target = urlsplit('//' + authority)
                    host, port = target.hostname, target.port
                    if (method != 'CONNECT' or version not in {'HTTP/1.0', 'HTTP/1.1'} or not host or not port
                        or target.username is not None or target.path or '?' in authority or '#' in authority
                        or '%' in host or not self.permits(host, ())):
                        raise ValueError
                    loop = asyncio.get_running_loop()
                    rows = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                    if any(row[0] not in {socket.AF_INET, socket.AF_INET6} or
                           (row[0] == socket.AF_INET6 and row[4][3]) for row in rows):
                        raise ValueError
                    addresses = tuple(dict.fromkeys(str(ipaddress.ip_address(row[4][0])) for row in rows))
                    if not addresses or not self.permits(host, addresses):
                        raise ValueError
                    remote, upstream = await asyncio.open_connection(addresses[0], port,
                                                                      flags=socket.AI_NUMERICHOST)
            except (ValueError, UnicodeError, OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
                self._audit_denied()
                response.write(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                await response.drain()
                return
            response.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await response.drain()
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(self._relay(source, upstream))
                tasks.create_task(self._relay(remote, response))
        except (OSError, ExceptionGroup):
            pass
        finally:
            response.close()
            if upstream is not None:
                upstream.close()

    @staticmethod
    async def _relay(source, destination):
        while data := await asyncio.wait_for(source.read(65536), 60):
            destination.write(data)
            await asyncio.wait_for(destination.drain(), 60)
        destination.write_eof()

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        if self.server is not None:
            await self.server.wait_closed()
