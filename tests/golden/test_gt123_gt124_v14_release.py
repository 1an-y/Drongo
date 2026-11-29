"""Native multi-feature acceptance and continuity from Drongo v1.3.0."""

import json
import os
import shutil
import sqlite3
import sys
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conftest import MOCK_MCP, error_code, lock_for_wrap, wrapped
from daemon_gt_helpers import free_port, running_daemon, token_of
from drongo.config import ConfigError, DaemonHttpConfig
from drongo.process.linux_limits import PidCgroup
from test_gt84_gt86_sandbox_runtime import configure
from test_gt95_gt96_sse_replay import get_replay
from test_gt122_network_egress import add_network_fixture, echo_listener


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux quota, seccomp and egress integration')
async def test_gt123_native_sandbox_policy_and_redaction(sandbox, sandbox_backend, monkeypatch):
    try:
        group = PidCgroup(16)
    except ConfigError as exc:
        if os.environ.get('DRONGO_TEST_DELEGATION') == '1':
            raise
        pytest.skip(str(exc))
    delegated = group.path.parent
    await group.close()
    monkeypatch.chdir(sandbox.root)
    sandbox.env['V14_SECRET'] = 'synthetic-injected-v14'
    config = configure(sandbox, secrets={'PRIVATE': 'env:V14_SECRET'})
    config['servers']['mock']['sandbox'].update(
        network='outbound', egress_allowlist=['127.0.0.1/32'],
        resources={'max_open_files': 128, 'max_pids': 16}, seccomp={'profile': 'strict'},
    )
    config['redaction'] = {'rules': [{'name': 'reference', 'fields': ['employee_id'],
                                    'replacement': '[REDACTED:PII]'}]}
    sandbox.config_path.write_text(json.dumps(config))
    script = sandbox.root / 'mock_mcp.py'
    anchor = 'from __future__ import annotations\n'
    script.write_text(script.read_text().replace(anchor, anchor + '''
import ctypes, errno, platform, resource
libc = ctypes.CDLL(None, use_errno=True)
assert libc.syscall({"x86_64": 101, "aarch64": 117}[platform.machine()], 0, 0, 0, 0) == -1
assert ctypes.get_errno() == errno.EPERM
assert resource.getrlimit(resource.RLIMIT_NOFILE) == (128, 128)
'''))
    sample = {'employee_id': 'synthetic-employee', 'text': sandbox.env['V14_SECRET']}
    before = set(delegated.glob('drongo-*'))
    preview = await sandbox.run_async('policy', 'test', '--server', 'mock', '--method', 'tools/call',
                                      '--target', 'read_file', '--response-json', json.dumps(sample), '--json')
    assert preview.code == 0, preview.err
    simulated = json.loads(preview.out)
    assert simulated['decision'] == 'ALLOW'
    expected_mask = simulated['response']['built_in_and_custom']
    assert expected_mask == {'employee_id': '[REDACTED:PII]', 'text': '[REDACTED:SECRET:PRIVATE]'}
    assert not (sandbox.state_dir / 'state.db').exists()
    assert set(delegated.glob('drongo-*')) == before
    async with echo_listener() as (port, received):
        add_network_fixture(sandbox, port)
        await lock_for_wrap(sandbox)
        async with running_daemon(sandbox):
            async with wrapped(sandbox, daemon_mode='require') as client:
                assert await client.reach_ready() == ['read_file']
                [active] = set(delegated.glob('drongo-*')) - before
                assert (active / 'pids.max').read_text().strip() == '16'
                reply = await client.call_tool('read_file', {'path': 'inside', **sample})
                assert reply.error is None
                assert reply.result['arguments'] == {'path': 'inside', **expected_mask}
                assert error_code(await client.call_tool('read_file', {'path': 'outside'})) == -32003
                assert received == [b'ping']
    assert set(delegated.glob('drongo-*')) == before
    assert sandbox.audit_records('NETWORK_EGRESS_DENIED')
    assert sandbox.env['V14_SECRET'] not in sandbox.audit_path.read_text()


async def test_gt124_v13_lock_ledger_and_cursor_carry_forward(sandbox):
    fixture = Path(__file__).resolve().parents[1] / 'fixtures/v13'
    for target in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(fixture / target.name, target)
    home = Path(sandbox.env['HOME'])
    home.mkdir()
    (home / 'python').symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home / 'mock_mcp.py')
    sandbox.state_dir.mkdir(mode=0o700)
    path = sandbox.state_dir / 'state.db'
    path.touch(mode=0o600)
    tables = ('schema_migrations', 'sessions', 'approvals', 'approval_leases',
              'tool_executions', 'sse_replay', 'emergency_control')
    with closing(sqlite3.connect(path)) as db:
        db.executescript((fixture / 'state.sql').read_text())
        expiry = (datetime.now(UTC) + timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
        db.execute('UPDATE approval_leases SET expires_at = ?', (expiry,))
        db.execute('UPDATE sse_replay SET created_at = ?', (time.time(),))
        db.commit()
        original = {table: db.execute(f'SELECT * FROM {table}').fetchall() for table in tables}
    assert {row[6] for row in original['tool_executions']} == {'COMPLETED', 'UNKNOWN'}
    assert original['approval_leases'] and original['approvals']
    assert (await sandbox.run_async('trust', 'server', 'mock')).code == 0
    verified = await sandbox.run_async('verify', '--offline')
    assert verified.code == 0 and 'L1 launch config: OK' in verified.out
    assert sandbox.config_path.read_bytes() == (fixture / 'drongo.yaml').read_bytes()
    assert sandbox.lock_path.read_bytes() == (fixture / 'drongo.lock').read_bytes()

    port = await free_port()
    anchor, reply = original['sse_replay']
    async with running_daemon(sandbox, http=DaemonHttpConfig(enabled=True, bind_port=port)):
        response = await get_replay(port, '/mcp/mock', token_of(sandbox), anchor[1], str(anchor[0]))
        assert response.startswith(b'HTTP/1.1 200')
        frame = response.split(b'\r\n\r\n', 1)[1]
        prefix = f'id: {reply[0]}\nevent: message\ndata: '.encode()
        assert frame.startswith(prefix) and frame.endswith(b'\n\n')
        assert json.loads(frame[len(prefix):]) == json.loads(reply[4])
    with closing(sqlite3.connect(path)) as db:
        assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []
        assert all(db.execute(f'SELECT * FROM {table}').fetchall() == rows for table, rows in original.items())
