"""Additive response masks, configuration guards and persistent SSE egress."""

from contextlib import closing
import json

import pytest
import yaml
from conftest import MOCK_MCP, lock_for_wrap, wrapped
from daemon_gt_helpers import free_port, http_post, running_daemon, token_of, write_daemon_block
from test_gt95_gt96_sse_replay import get_replay
from test_gt109_gt110_target_runtime import PROMPT, RESOURCE, install_rules
from test_m15_downstream_http import initialize, request

from drongo.config import DaemonHttpConfig
from drongo.config.redaction import compile_mask_pattern
from drongo.storage import SQLiteWALStateStore

IP = '10.11.12.13'
EMPLOYEE = 'fixture-employee-value'
SECRET = 'synthetic-fixture-credential-115'


def configuration(sandbox, *, install=True):
    source = MOCK_MCP.read_text()
    source = source.replace('            await send({"jsonrpc": "2.0", "id": req_id, "result": result})\n            if params.get',
                            f'            result.update(Employee_Id={EMPLOYEE!r}, address={IP!r})\n'
                            '            await send({"jsonrpc": "2.0", "id": req_id, "result": result})\n            if params.get')
    source = source.replace('                        "tool": tool_name,\n',
                            f'                        "tool": tool_name, "address": {IP!r},\n'
                            f'                        "Employee_Id": {{"value": {EMPLOYEE!r}}},\n'
                            '                        "fixture": os.environ["TARGET_SECRET"],\n')
    script = sandbox.root / 'redaction_mock.py'
    script.write_text(source)
    sandbox.env['FIXTURE_SECRET'] = SECRET
    sandbox.write_config(sandbox.mock_server_yaml(raw_args=[str(script)], secrets={
        'TARGET_SECRET': 'env:FIXTURE_SECRET',
    }))
    install_rules(sandbox, 'ALLOW')
    if install:
        add_rules(sandbox)


def add_rules(sandbox):
    cfg = yaml.safe_load(sandbox.config_path.read_text())
    cfg['redaction'] = {'placeholder': '[REDACTED:NETWORK]', 'rules': [
        {'name': 'internal-ip', 'pattern': r'\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'},
    ]}
    cfg['servers']['mock']['redaction'] = {'rules': [
        {'name': 'employee', 'fields': ['employee_id'], 'replacement': '[REDACTED:PII]'},
    ]}
    sandbox.config_path.write_text(json.dumps(cfg))


async def test_gt115_custom_masks_every_governed_response(sandbox):
    configuration(sandbox)
    await lock_for_wrap(sandbox)
    async with running_daemon(sandbox) as daemon, wrapped(sandbox, daemon_mode='require') as client:
        await client.reach_ready()
        tool = await client.call_tool('read_file', {})
        responses = [tool, await client.request(*RESOURCE), await client.request(*PROMPT)]
        for reply in responses:
            assert reply.error is None
            assert reply.result['address'] == '[REDACTED:NETWORK]'
            assert reply.result['Employee_Id'] == '[REDACTED:PII]'
            assert SECRET not in json.dumps(reply.result)
        assert '[REDACTED:SECRET:TARGET_SECRET]' == tool.result['fixture']
        daemon._audit.record('FIXTURE_REDACTION', server='mock', details={'Employee_ID': EMPLOYEE, 'ip': IP, 'value': SECRET})
    audit = sandbox.audit_path.read_text()
    assert all(value not in audit for value in (SECRET, EMPLOYEE, IP))
    assert '[REDACTED:NETWORK]' in audit and '[REDACTED:PII]' in audit


@pytest.mark.parametrize('pattern', [r'(a+)+', '[', r'\b', 'a{0,5}', 'a{1,5}a', 'a' * 257])
def test_gt116_rejects_unsafe_regex(pattern):
    with pytest.raises(ValueError):
        compile_mask_pattern(pattern)


async def test_gt116_invalid_config_fails_offline_and_cannot_disable_baseline(sandbox):
    configuration(sandbox)
    await lock_for_wrap(sandbox)
    cfg = yaml.safe_load(sandbox.config_path.read_text())
    cfg['redaction']['enabled'] = False
    sandbox.config_path.write_text(json.dumps(cfg))
    assert (await sandbox.run_async('verify', '--offline')).code == 3
    del cfg['redaction']['enabled']
    cfg['redaction']['rules'][0]['pattern'] = '(a+)+'
    sandbox.config_path.write_text(json.dumps(cfg))
    invalid = await sandbox.run_async('verify', '--offline')
    assert invalid.code == 3 and 'pattern' in invalid.err


async def test_gt116_sse_persistence_and_replay_use_additive_masks(sandbox):
    configuration(sandbox, install=False)
    await lock_for_wrap(sandbox)
    port = await free_port()
    http = DaemonHttpConfig(enabled=True, bind_port=port)
    write_daemon_block(sandbox, http_enabled=True, http_port=port)
    path = '/mcp/mock'
    async with running_daemon(sandbox, http=http):
        token = token_of(sandbox)
        session = await initialize(port, path, token)
        assert (await http_post(port, path, request("tools/list"), token=token, session_id=session))[0] == 200
        status, _, old = await http_post(port, path, request('tools/call', 11, name='read_file', arguments={}),
                                        token=token, session_id=session, accept='text/event-stream')
        assert status == 200 and IP.encode() in old
        cursor = old.split(b'\n', 1)[0].decode().removeprefix('id: ')
    add_rules(sandbox)
    async with running_daemon(sandbox, http=http):
        token = token_of(sandbox)
        recovered = await get_replay(port, path, token, session, cursor)
        assert recovered.startswith(b'HTTP/1.1 200')
        fresh = await initialize(port, path, token)
        assert (await http_post(port, path, request("tools/list"), token=token, session_id=fresh))[0] == 200
        status, _, response = await http_post(port, path, request('tools/call', 12, name='read_file', arguments={}),
                                             token=token, session_id=fresh, accept='text/event-stream')
        assert status == 200
        new_cursor = int(response.split(b'\n', 1)[0].removeprefix(b'id: '))
        with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
            _, rows = store.read_replay(fresh, new_cursor)
            [(_, persisted)] = rows
        for wire in (response, recovered, persisted):
            assert all(value.encode() not in wire for value in (SECRET, EMPLOYEE, IP))
            assert b'[REDACTED:NETWORK]' in wire and b'[REDACTED:PII]' in wire
