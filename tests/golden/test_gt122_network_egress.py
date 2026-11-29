"""Independent egress acceptance over local fixtures and a native network namespace."""

import asyncio
import json
import sys
from contextlib import asynccontextmanager

import pytest
import yaml

from conftest import error_code, lock_for_wrap, wrapped
from daemon_gt_helpers import running_daemon
from drongo.config import ConfigError, load_config, resolve_effective_policy
from drongo.config.resolver import workspace_launch_server
from drongo.integrity import compute_l1_launch_hash
from drongo.policy.network import EgressAllowlist
from remote_gt_helpers import arm_remote_config, trust_and_lock
from remote_mcp_server import RemoteMcpTestServer
from test_gt84_gt86_sandbox_runtime import configure


@pytest.mark.parametrize('invalid', ['*', '*.test', 'bad..test', 'site.test:443', '10.1.0.1/8', '::1%eth0/128', '1.2.3.4'])
def test_gt122_invalid_rules(sandbox, invalid):
    sandbox.write_config('  mock: {transport: streamable_http, url: "https://example.test", integrity: {guarantee: dev_unpinned}}\n')
    raw = yaml.safe_load(sandbox.config_path.read_text())
    raw['servers']['mock']['egress_allowlist'] = [invalid]
    sandbox.config_path.write_text(json.dumps(raw))
    output = sandbox.run('doctor')
    assert output.code == 3 and 'egress_allowlist' in output.err


def test_gt122_ip_and_domain_gates_and_workspace(sandbox):
    policy = EgressAllowlist.parse(('*.example.test', '192.0.2.0/24', '2001:db8::/32'))
    assert policy.permits('FOO.example.test.', ('192.0.2.45', '2001:db8::a'))
    assert not policy.permits('example.test', ('192.0.2.45',))
    assert not policy.permits('foo.example.test', ('192.0.2.45', '10.0.0.1'))
    assert not policy.permits('foo.example.test', ('::ffff:10.0.0.1',))
    sandbox.write_config('  mock: {transport: streamable_http, url: "https://example.test", integrity: {guarantee: dev_unpinned}}\n')
    raw = yaml.safe_load(sandbox.config_path.read_text())
    def load():
        sandbox.config_path.write_text(json.dumps(raw))
        return load_config(sandbox.config_path, cwd=sandbox.root, env=sandbox.env)
    original = compute_l1_launch_hash(load().servers['mock'])
    raw['servers']['mock']['egress_allowlist'] = list(policy.entries)
    config = load()
    server = config.servers['mock']
    assert original != compute_l1_launch_hash(server)
    overlay = sandbox.root / '.drongo.yaml'
    for entries, accepted in [(['foo.example.test', '192.0.2.0/25'], True), ([], True),
                              (['foo.example.test'], False), (['outside.test', '192.0.2.0/25'], False)]:
        overlay.write_text(json.dumps({'schema_version': '0.1', 'extra_egress_allowlist': {'mock': entries}}))
        if accepted:
            work = resolve_effective_policy(config, cwd=sandbox.root, env=sandbox.env).workspace_config
            assert workspace_launch_server(server, work).egress.entries == tuple(sorted(entries))
        else:
            with pytest.raises(ConfigError, match='Workspace egress'):
                resolve_effective_policy(config, cwd=sandbox.root, env=sandbox.env)


@pytest.mark.parametrize('transport', ['streamable_http', 'sse'])
async def test_gt122_remote_tls_pin_and_domain_ip_gate(sandbox, transport):
    server = RemoteMcpTestServer(transport=transport, tls=True, tools=['read'])
    await server.start()
    try:
        arm_remote_config(sandbox, server=server, secrets=False, tls=True, include_ca=True, allow=['web.read'])
        raw = yaml.safe_load(sandbox.config_path.read_text())
        settings = raw['servers']['web']
        pin = settings['tls_spki_sha256']
        for cidr, actual_pin, expected in [('192.0.2.0/24', pin, 4), ('127.0.0.0/8', 'sha256:'+'0'*64, 4),
                                            ('127.0.0.0/8', pin, 0)]:
            settings.update(egress_allowlist=[cidr], tls_spki_sha256=actual_pin)
            sandbox.config_path.write_text(json.dumps(raw))
            assert sandbox.run('trust', 'server', 'web').code == 0
            result = await sandbox.run_async('lock')
            assert result.code == expected, result.err
            if expected:
                assert server.behavior.received_calls == []
        assert sandbox.audit_records('NETWORK_EGRESS_DENIED')[0]['code'] == -32003
        async with wrapped(sandbox, server='web') as client:
            assert await client.reach_ready() == ['read']
            assert (await client.call_tool('read')).error is None
            server.behavior.redirect_status = 302
            server.behavior.redirect_target = 'https://192.0.2.22/synthetic-sensitive-key'
            denied = await client.call_tool('read')
            assert error_code(denied) == -32003
        assert 'synthetic-sensitive-key' not in sandbox.audit_path.read_text()
    finally:
        await server.stop()


@asynccontextmanager
async def echo_listener():
    received = []

    async def echo(reader, writer):
        try:
            payload = await reader.readexactly(4)
            received.append(payload)
            writer.write(payload)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async with await asyncio.start_server(echo, '127.0.0.1', 0) as listener:
        yield listener.sockets[0].getsockname()[1], received


def add_network_fixture(sandbox, port):
    path = sandbox.root / 'mock_mcp.py'
    original = path.read_text()
    call = '        if method == "tools/call":\n'
    assert original.count(call) == 1
    path.write_text(original.replace(call, call + f'''            import os, socket
            target = params.get("arguments", {{}}).get("path")
            if target in {{"inside", "outside", "outside-domain"}}:
                with socket.socket() as direct:
                    direct.settimeout(1)
                    assert direct.connect_ex(("127.0.0.1", {port})) != 0
                host = {{"inside": "127.0.0.1", "outside": "127.0.0.2", "outside-domain": "outside.invalid"}}[target]
                with socket.create_connection(("127.0.0.1", 17863), timeout=4) as connection:
                    connection.sendall(f"CONNECT {{host}}:{port} HTTP/1.1\\r\\n\\r\\n".encode())
                    response = connection.recv(1024)
                    assert response.startswith(b"HTTP/1.1 200")
                    connection.sendall(b"ping")
                    assert connection.recv(4) == b"ping"
'''))


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux bwrap egress')
@pytest.mark.parametrize('daemon_mode', ['standalone', 'require'])
@pytest.mark.parametrize('outside', ['outside', 'outside-domain'])
async def test_gt122_native_gateway_denial_and_audit(sandbox, sandbox_backend, monkeypatch, daemon_mode, outside):
    monkeypatch.chdir(sandbox.root)
    config = configure(sandbox)
    config['servers']['mock']['sandbox'].update(network='outbound', egress_allowlist=['127.0.0.1/32', 'localhost'])
    sandbox.config_path.write_text(json.dumps(config))
    async with echo_listener() as (port, received):
        add_network_fixture(sandbox, port)
        await lock_for_wrap(sandbox)
        from contextlib import nullcontext
        daemon = running_daemon(sandbox) if daemon_mode == 'require' else nullcontext()
        async with daemon:
            async with wrapped(sandbox, daemon_mode=daemon_mode) as client:
                assert await client.reach_ready() == ['read_file']
                assert (await client.call_tool('read_file', {'path': 'inside'})).error is None
                assert error_code(await client.call_tool('read_file', {'path': outside})) == -32003
        assert received == [b'ping']
    events = sandbox.audit_records('NETWORK_EGRESS_DENIED')
    assert len(events) == 1 and events[0]['outcome'] == 'DENIED'
    assert 'outside.invalid' not in sandbox.audit_path.read_text()


async def test_gt122_dns_policy_checks_all_answers_and_skips_denied_names(monkeypatch):
    import socket

    from drongo.protocol.errors import NetworkPolicyDenied
    from drongo.transport.network import resolve_destination

    looked_up = []
    answers = ['192.0.2.20', '203.0.113.30']

    async def getaddrinfo(host, port, **kwargs):
        looked_up.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (address, port)) for address in answers]

    monkeypatch.setattr(asyncio.get_running_loop(), 'getaddrinfo', getaddrinfo)
    policy = EgressAllowlist.parse(('*.example.test', '192.0.2.0/24'))
    with pytest.raises(NetworkPolicyDenied):
        await resolve_destination('https://denied.test', policy.permits, 1)
    assert looked_up == []
    with pytest.raises(NetworkPolicyDenied):
        await resolve_destination('https://sub.example.test', policy.permits, 1)
    answers.pop()
    assert await resolve_destination('https://sub.example.test', policy.permits, 1) == ('sub.example.test', 443, '192.0.2.20')
