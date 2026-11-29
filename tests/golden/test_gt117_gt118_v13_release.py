"""Native cross-feature acceptance and continuity from a v1.2.0 fixture."""

import asyncio
from contextlib import closing
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import time

import pytest
from conftest import MOCK_MCP, error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import free_port, running_daemon, token_of
from test_gt84_gt86_sandbox_runtime import configure, descendants, pid_exists
from test_gt95_gt96_sse_replay import get_replay
from test_gt103_gt104_emergency import emergency
from test_gt109_gt110_target_runtime import RESOURCE, install_rules
from test_gt115_gt116_custom_redaction import EMPLOYEE, IP, add_rules

from drongo.config import ConfigError, DaemonHttpConfig
from drongo.process.linux_limits import PidCgroup
from drongo.storage import SQLiteWALStateStore


@pytest.mark.skipif(sys.platform != 'linux', reason='Linux quota integration')
async def test_gt117_native_quota_redaction_panic_and_manual_recovery(sandbox, sandbox_backend, spawn_log):
    try:
        probe = PidCgroup(16)
    except ConfigError as exc:
        if os.environ.get('DRONGO_TEST_DELEGATION') == '1':
            raise
        pytest.skip(str(exc))
    delegated = probe.path.parent
    await probe.close()
    sandbox.env['GT117_SOURCE'] = 'synthetic-v13-fixture-value'
    config = configure(sandbox, secrets={'TARGET_SECRET': 'env:GT117_SOURCE'})
    config['servers']['mock']['sandbox']['resources'] = {'max_pids': 16, 'max_open_files': 128}
    sandbox.config_path.write_text(json.dumps(config))
    install_rules(sandbox, 'ALLOW')
    add_rules(sandbox)
    await lock_for_wrap(sandbox)
    with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
        before = set(delegated.glob('drongo-*'))
        async with running_daemon(sandbox) as daemon:
            async with wrapped(sandbox, daemon_mode='require') as client:
                await client.reach_ready()
                [group] = set(delegated.glob('drongo-*')) - before
                assert (group/'pids.max').read_text().strip() == '16'
                reply = await client.call_tool('read_file', {'Employee_ID': EMPLOYEE, 'ip': IP})
                assert reply.result['arguments'] == {'Employee_ID': '[REDACTED:PII]', 'ip': '[REDACTED:NETWORK]'}
                result = await client.request(*RESOURCE)
                assert 'synthetic-v13-fixture-value' not in json.dumps(result.result)
                await emergency(sandbox, 'freeze')
                assert error_code(await client.request(*RESOURCE)) == -32003
                await emergency(sandbox, 'unfreeze', '--reason', 'fixture verified')
                sandbox.clear_record()
                pending = asyncio.create_task(client.request(RESOURCE[0], {**RESOURCE[1], '_meta': {'test_hold': True}}))
                try:
                    await wait_until(lambda: sandbox.recorded_requests(RESOURCE[0]))
                    [launch] = [item for item in spawn_log if str(sandbox.root/'mock_mcp.py') in item.argv and pid_exists(item.pid)]
                    pids = {launch.pid, *descendants(launch.pid)}
                    assert len(pids) > 1
                    panic = await emergency(sandbox, 'panic')
                    assert panic['frozen'] and panic['unknown_executions'] == 1
                    assert not daemon.pool.entries()
                    await wait_until(lambda: not group.exists() and not any(map(pid_exists, pids)))
                finally:
                    pending.cancel()
                    await asyncio.gather(pending, return_exceptions=True)
            await emergency(sandbox, 'unfreeze', '--reason', 'fixture verified')
            async with wrapped(sandbox, daemon_mode='require') as retry:
                await retry.reach_ready()
                blocked = await retry.request(*RESOURCE)
                assert error_code(blocked) == -32010
                [row] = store.list_executions(states=('UNKNOWN',))
                assert row['exec_id'] == blocked.error['data']['exec_id']
                assert (await sandbox.run_async('state', 'resolve', row['exec_id'], '--note', 'fixture verified')).code == 0
                assert (await retry.request(*RESOURCE)).error is None
    assert 'synthetic-v13-fixture-value' not in sandbox.audit_path.read_text()


async def test_gt118_preserves_v12_lock_ledger_and_replay(sandbox):
    fixture = Path(__file__).resolve().parents[1] / 'fixtures/v12'
    for target in (sandbox.config_path, sandbox.lock_path):
        shutil.copyfile(fixture/target.name, target)
    home = Path(sandbox.env['HOME'])
    home.mkdir()
    (home/'python').symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home/'mock_mcp.py')
    sandbox.state_dir.mkdir(mode=0o700)
    path = sandbox.state_dir/'state.db'
    path.touch(mode=0o600)
    tables = ('schema_migrations', 'sessions', 'approvals', 'approval_leases',
              'tool_executions', 'sse_replay', 'emergency_control')
    with closing(sqlite3.connect(path)) as db:
        db.executescript((fixture/'state.sql').read_text())
        expiry = (datetime.now(UTC) + timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
        db.execute('UPDATE approval_leases SET expires_at = ?', (expiry,))
        db.execute('UPDATE sse_replay SET created_at = ?', (time.time(),))
        db.commit()
        original = {table: db.execute(f'SELECT * FROM {table}').fetchall() for table in tables}
    assert original['tool_executions'] and original['approval_leases'] and original['emergency_control'] == [(1, 0)]
    assert (await sandbox.run_async('trust', 'server', 'mock')).code == 0
    assert (await sandbox.run_async('verify', '--offline')).code == 0
    port = await free_port()
    http = DaemonHttpConfig(enabled=True, bind_port=port)
    anchor, reply = original['sse_replay']
    async with running_daemon(sandbox, http=http):
        response = await get_replay(port, '/mcp/mock', token_of(sandbox), anchor[1], str(anchor[0]))
        assert response.startswith(b'HTTP/1.1 200')
        assert response.split(b'\r\n\r\n', 1)[1] == f'id: {reply[0]}\nevent: message\ndata: '.encode() + reply[4] + b'\n\n'
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
            assert db.execute('PRAGMA foreign_key_check').fetchall() == []
            assert all(db.execute(f'SELECT * FROM {table}').fetchall() == rows for table, rows in original.items())
    assert sandbox.config_path.read_bytes() == (fixture/'drongo.yaml').read_bytes()
    add_rules(sandbox)
    assert (await sandbox.run_async('verify', '--offline')).code == 0
    async with running_daemon(sandbox, http=http):
        response = await get_replay(port, '/mcp/mock', token_of(sandbox), anchor[1], str(anchor[0]))
        assert response.startswith(b'HTTP/1.1 200') and f'id: {reply[0]}'.encode() in response
        assert b'[REDACTED:PII]' in response and b'legacy-fixture-employee' not in response
    assert sandbox.lock_path.read_bytes() == (fixture/'drongo.lock').read_bytes()
