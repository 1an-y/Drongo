import asyncio
from contextlib import closing
import json

import pytest
import yaml
from conftest import error_code, lock_for_wrap, wait_until, wrapped
from daemon_gt_helpers import running_daemon
from test_gt103_gt104_emergency import emergency

from drongo.storage import SQLiteWALStateStore

RESOURCE = ('resources/read', {'uri': 'docs://host.test/summary'})
PROMPT = ('prompts/get', {'name': 'summary', 'arguments': {'topic': 'test'}})


def install_rules(sandbox, decision):
    config = yaml.safe_load(sandbox.config_path.read_text())
    profile = config['profiles']['default']
    profile['resource_rules'] = [{'name': 'docs', 'server': 'mock', 'target': 'docs://host.test/*', 'decision': decision}]
    profile['prompt_rules'] = [{'name': 'summary', 'server': 'mock', 'target': 'summary', 'decision': decision}]
    sandbox.config_path.write_text(yaml.safe_dump(config))


async def grant(sandbox, store, client, request):
    task = asyncio.create_task(client.request(*request))
    try:
        await wait_until(lambda: store.list_approvals(statuses=('PENDING',)))
        [approval] = store.list_approvals(statuses=('PENDING',))
        assert approval['args_preview_redacted'] == '[REDACTED]'
        result = await sandbox.run_async('approve', 'allow', approval['approval_id'], '--lease', '1m')
        assert result.code == 0, result.err
        return await task
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


async def test_gt109_target_leases_revocation_and_egress(sandbox):
    secret = 'fixture-target-value-431'
    sandbox.env['GT109_SECRET'] = secret
    sandbox.write_config(sandbox.mock_server_yaml(secrets={'TARGET_SECRET':'env:GT109_SECRET'}))
    install_rules(sandbox, 'REQUIRE_APPROVAL')
    await lock_for_wrap(sandbox)
    with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
        async with running_daemon(sandbox), wrapped(sandbox, daemon_mode='require') as client:
            await client.reach_ready()
            for request in (RESOURCE, PROMPT):
                msg = await grant(sandbox, store, client, request)
                assert msg.error is None
                assert secret not in json.dumps(msg.result)
                assert str(sandbox.env['HOME']) + '/.ssh' not in json.dumps(msg.result)
                assert (await client.request(*request)).error is None
            assert len(store.list_leases()) == 2
            assert (await client.request(RESOURCE[0], {**RESOURCE[1], '_meta': {'test_changed': True}})).error is None
            await wait_until(lambda: len(store.list_leases()) == 1)
            assert store.list_leases()[0]['tool_name'].startswith('prompt:')
            assert (await emergency(sandbox, 'freeze'))['revoked_leases'] == 1
            assert error_code(await client.request(*PROMPT)) == -32003
            assert not store.list_leases()
            await emergency(sandbox, 'unfreeze', '--reason', 'fixture completed')
    assert secret not in sandbox.audit_path.read_text()
    assert RESOURCE[1]['uri'] not in sandbox.audit_path.read_text()


@pytest.mark.parametrize('request_spec,interruption', [(RESOURCE, 'crash'), (PROMPT, 'panic')])
async def test_gt110_target_unknown_until_operator_resolves(sandbox, request_spec, interruption):
    sandbox.write_config(sandbox.mock_server_yaml())
    install_rules(sandbox, 'ALLOW')
    await lock_for_wrap(sandbox)
    sandbox.clear_record()
    sandbox.update_behavior(target_crash=interruption == 'crash',
                            delay_method=[request_spec[0] + ':30000'] if interruption == 'panic' else [])
    with closing(SQLiteWALStateStore(sandbox.state_dir)) as store:
        async with running_daemon(sandbox):
            async with wrapped(sandbox, daemon_mode='require') as first:
                await first.reach_ready()
                pending = asyncio.create_task(first.request(*request_spec))
                try:
                    await wait_until(lambda: sandbox.recorded_requests(request_spec[0]))
                    if interruption == 'panic':
                        assert (await emergency(sandbox, 'panic'))['unknown_executions'] == 1
                        await emergency(sandbox, 'unfreeze', '--reason', 'fixture completed')
                    await wait_until(lambda: store.list_executions(states=('UNKNOWN',)))
                finally:
                    pending.cancel()
                    await asyncio.gather(pending, return_exceptions=True)
            sandbox.update_behavior(target_crash=False, delay_method=[])
            async with wrapped(sandbox, daemon_mode='require') as retry:
                await retry.reach_ready()
                response = await retry.request(*request_spec)
                assert error_code(response) == -32010
                [row] = store.list_executions(states=('UNKNOWN',))
                assert response.error['data']['exec_id'] == row['exec_id']
                stats = await sandbox.run_async('audit', 'stats', '--window', 'all', '--json')
                report = json.loads(stats.out)
                assert report['unknown_unresolved'] == report['groups']['mock']['unknown_blocked'] == 1
                assert (await sandbox.run_async('state','resolve',row['exec_id'],'--note','fixture checked')).code == 0
                assert (await retry.request(*request_spec)).error is None
