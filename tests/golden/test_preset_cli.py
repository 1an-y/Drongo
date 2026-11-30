"""Read-only preset preview and use through policy, host checks and integrity gates."""

import json

import pytest
import yaml

from conftest import error_code, lock_for_wrap, wrapped
from test_presets import preset_config


def test_preview_is_deterministic_read_only_and_keeps_recommendations_inactive(sandbox, spawn_log):
    raw = preset_config(sandbox, 'context7@v1')
    service = raw['servers']['mock']
    service['args'].append('fixture-private-argument')
    service['env'] = {'OTHER': 'fixture-private-environment'}
    service['secrets'] = {'PRIVATE': 'env:OFFLINE_FIXTURE_MISSING'}
    sandbox.config_path.write_text(yaml.safe_dump(raw))
    original = sandbox.config_path.read_bytes()

    first = sandbox.run('config', 'expand')
    assert first.code == 0, first.err
    second = sandbox.run('config', 'expand', '--dry-run')
    assert (second.code, second.out) == (0, first.out)
    result = yaml.safe_load(first.out)
    assert result['servers']['mock']['sandbox'] == {'enabled': True, 'network': 'none'}
    assert result['profiles']['default']['allow'] == ['mock.query-docs', 'mock.resolve-library-id']
    assert result['servers']['mock']['args'] == '[REDACTED]'
    assert 'fixture-private-' not in first.out and 'OFFLINE_FIXTURE_MISSING' not in first.out
    assert 'preset' not in result['servers']['mock']

    preview = sandbox.run('config', 'expand', '--recommendations')
    assert preview.code == 0, preview.err
    proposed = yaml.safe_load(preview.out)['servers']['mock']['sandbox']
    assert proposed['network'] == 'outbound' and proposed['seccomp']['profile'] == 'default'
    assert 'replace-with-approved.example.invalid' in proposed['egress_allowlist']
    assert sandbox.config_path.read_bytes() == original
    assert not sandbox.lock_path.exists() and not (sandbox.state_dir / 'state.db').exists()
    assert not spawn_log


@pytest.mark.parametrize('settings', [{'preset': 'context7@v0'}, {'sandbox': {'network': 'broken'}}])
def test_invalid_preview_exits_three_without_partial_yaml(sandbox, settings):
    raw = preset_config(sandbox, 'context7@v1')
    raw['servers']['mock'].update(settings)
    sandbox.config_path.write_text(yaml.safe_dump(raw))
    for options in ((), ('--recommendations',)):
        result = sandbox.run('config', 'expand', *options)
        assert result.code == 3 and result.err and not result.out


def test_preset_policy_test_uses_expanded_rules_and_masks(sandbox, spawn_log):
    preset_config(sandbox)
    run = sandbox.run('policy', 'test', '--server', 'mock', '--method', 'tools/call',
                      '--target', 'ui_to_artifact', '--workspace', str(sandbox.root),
                      '--args-json', json.dumps({'image_source': str(sandbox.root / 'image.png')}),
                      '--response-json', '{"private_ref":"fixture-reference","token":"fixture-token"}', '--json')
    assert run.code == 0, run.err
    result = json.loads(run.out)
    assert result['decision'] == 'REQUIRE_APPROVAL'
    assert result['matched_rules'] == ['mock.ui_to_artifact']
    assert result['response']['built_in']['private_ref'] == 'fixture-reference'
    assert result['response']['built_in_and_custom']['private_ref'] == '[REDACTED:REFERENCE]'
    assert 'fixture-token' not in run.out
    assert not spawn_log and not (sandbox.state_dir / 'state.db').exists()


async def test_preset_doctor_verify_and_trust_keep_existing_lock_gate(sandbox, spawn_log, monkeypatch):
    raw = preset_config(sandbox, 'context7@v1')
    service = raw['servers']['mock']
    service.pop('preset')
    service['sandbox'] = {'enabled': False, 'network': 'none'}
    raw['profiles']['default']['allow'] = ['mock.read_file']
    sandbox.config_path.write_text(yaml.safe_dump(raw))
    await lock_for_wrap(sandbox)
    locked = sandbox.lock_path.read_bytes()
    spawn_log.clear()

    service['preset'] = 'context7@v1'
    sandbox.config_path.write_text(yaml.safe_dump(raw))
    same = await sandbox.run_async('verify', '--offline')
    assert same.code == 0 and 'L1 launch config: OK' in same.out

    calls = []

    async def probe(network):
        calls.append(network)
        return 'fixture sandbox'

    monkeypatch.setattr('drongo.cli.doctor.probe_sandbox', probe)
    del service['sandbox']
    sandbox.config_path.write_text(yaml.safe_dump(raw))
    doctor = await sandbox.run_async('doctor')
    assert doctor.code == 0 and '[mock] READY (network=none' in doctor.out
    drift = await sandbox.run_async('verify', '--offline')
    assert drift.code == 2 and 'L1 launch config: DRIFT' in drift.out
    assert calls == ['none', 'none']
    assert (await sandbox.run_async('lock', '--server', 'mock')).code == 6
    async with wrapped(sandbox) as client:
        assert error_code(await client.call_tool('read_file')) == -32002
    assert not spawn_log and sandbox.lock_path.read_bytes() == locked
