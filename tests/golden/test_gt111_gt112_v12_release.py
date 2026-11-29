"""Cross-primitive governance and upgrade from a v1.1.0 ledger."""

import asyncio
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path
import json
import shutil
import sqlite3
import sys
import time

import yaml
from conftest import MOCK_MCP, error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import free_port, running_daemon, token_of
from test_gt84_gt86_sandbox_runtime import configure, descendants, pid_exists
from test_gt95_gt96_sse_replay import get_replay
from test_gt103_gt104_emergency import emergency
from test_gt109_gt110_target_runtime import PROMPT, RESOURCE, grant, install_rules

from drongo.config import DaemonHttpConfig
from drongo.storage import SQLiteWALStateStore


async def test_gt111_native_sandbox_cross_primitive_governance(sandbox, sandbox_backend, spawn_log):
    secret = 'synthetic-target-fixture-value'
    sandbox.env['GT111_SECRET'] = secret
    config = configure(sandbox, secrets={'TARGET_SECRET': 'env:GT111_SECRET'})
    config['profiles']['default'].update(allow=['mock.read_file'])
    sandbox.config_path.write_text(yaml.safe_dump(config))
    install_rules(sandbox, 'REQUIRE_APPROVAL')
    await lock_for_wrap(sandbox)
    with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
        async with running_daemon(sandbox) as daemon:
            async with wrapped(sandbox, daemon_mode='require') as client:
                await client.reach_ready()
                assert (await client.call_tool('read_file')).error is None
                for request in (RESOURCE, PROMPT):
                    reply = await grant(sandbox, store, client, request)
                    assert reply.error is None
                    assert reply.result['payload'] == '[REDACTED:SECRET:TARGET_SECRET]'
                    assert secret not in json.dumps(reply.result)
                assert len(store.list_leases()) == 2
                assert (await emergency(sandbox, 'freeze'))['revoked_leases'] == 2
                assert error_code(await client.call_tool('read_file')) == -32003
                for request in (RESOURCE, PROMPT):
                    assert error_code(await client.request(*request)) == -32003
                await emergency(sandbox, 'unfreeze', '--reason', 'fixture checked')
                assert (await grant(sandbox, store, client, RESOURCE)).error is None
                sandbox.clear_record()
                pending = asyncio.create_task(client.request(RESOURCE[0], {
                    **RESOURCE[1], '_meta': {'test_hold': True},
                }))
                try:
                    await wait_until(lambda: sandbox.recorded_requests(RESOURCE[0]))
                    [launch] = [item for item in spawn_log if str(sandbox.root/'mock_mcp.py') in item.argv and pid_exists(item.pid)]
                    pids = {launch.pid, *descendants(launch.pid)}
                    assert len(pids) > 1
                    result = await emergency(sandbox, 'panic')
                    assert result == {'frozen': True, 'revoked_leases': 1, 'unknown_executions': 1}
                    assert not daemon.pool.entries()
                    await wait_until(lambda: not any(map(pid_exists, pids)), what='sandbox process tree reclamation')
                finally:
                    pending.cancel()
                    await asyncio.gather(pending, return_exceptions=True)
            await emergency(sandbox, 'unfreeze', '--reason', 'fixture checked')
            async with wrapped(sandbox, daemon_mode='require') as retry:
                await retry.reach_ready()
                assert error_code(await retry.request(*RESOURCE)) == -32010
                assert (await retry.call_tool('read_file')).error is None
                assert (await grant(sandbox, store, retry, PROMPT)).error is None
    assert secret not in sandbox.audit_path.read_text()


async def test_gt112_v11_ledger_lock_and_cursor_are_preserved(sandbox):
    fixture = Path(__file__).resolve().parents[1] / 'fixtures/v11'
    for name, path in (('drongo.yaml', sandbox.config_path), ('drongo.lock', sandbox.lock_path)):
        shutil.copyfile(fixture/name, path)
    home = Path(sandbox.env['HOME'])
    home.mkdir()
    (home/'python').symlink_to(sys.executable)
    shutil.copyfile(MOCK_MCP, home/'mock_mcp.py')
    sandbox.state_dir.mkdir(mode=0o700)
    path = sandbox.state_dir/'state.db'
    path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db:
        db.executescript((fixture/'state.sql').read_text())
        expiry = (datetime.now(UTC) + timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S.%fZ')
        db.execute('UPDATE approval_leases SET expires_at = ?', (expiry,))
        db.execute('UPDATE tool_executions SET finished_at = ?', (expiry,))
        db.execute('UPDATE sse_replay SET created_at = ?', (time.time(),))
        db.commit()
        tables = ('schema_migrations', 'sessions', 'approvals', 'approval_leases', 'tool_executions', 'sse_replay', 'emergency_control')
        original = {table: db.execute(f'SELECT * FROM {table}').fetchall() for table in tables}
    assert original['tool_executions'] and original['approval_leases'] and original['emergency_control'] == [(1, 0)]
    assert (await sandbox.run_async('trust', 'server', 'mock')).code == 0
    assert (await sandbox.run_async('verify', '--offline')).code == 0
    port = await free_port()
    async with running_daemon(sandbox, http=DaemonHttpConfig(enabled=True, bind_port=port)):
        anchor, reply = original['sse_replay']
        response = await get_replay(port, '/mcp/mock', token_of(sandbox), anchor[1], str(anchor[0]))
        headers, body = response.split(b'\r\n\r\n', 1)
        assert headers.startswith(b'HTTP/1.1 200')
        assert body == f'id: {reply[0]}\nevent: message\ndata: '.encode() + reply[4] + b'\n\n'
        with closing(sqlite3.connect(path)) as db:
            assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
            assert db.execute('PRAGMA foreign_key_check').fetchall() == []
            for table, rows in original.items():
                assert db.execute(f'SELECT * FROM {table}').fetchall() == rows
    assert sandbox.config_path.read_bytes() == (fixture/'drongo.yaml').read_bytes()
    install_rules(sandbox, 'ALLOW')
    assert (await sandbox.run_async('verify', '--offline')).code == 0
    async with wrapped(sandbox, daemon_mode='standalone') as client:
        await client.reach_ready()
        assert (await client.request(*RESOURCE)).error is None
        assert (await client.request(*PROMPT)).error is None
    assert sandbox.lock_path.read_bytes() == (fixture/'drongo.lock').read_bytes()
