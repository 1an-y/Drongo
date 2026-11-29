import json

import yaml

from drongo.cli.main import run_cli


def test_gt119_offline_tool_decisions_and_redaction(sandbox, capsys, monkeypatch):
    sandbox.write_config(sandbox.mock_server_yaml())
    config = yaml.safe_load(sandbox.config_path.read_text())
    config['servers']['mock']['secrets'] = {'KEY': 'env:FIXTURE_SECRET'}
    config['profiles']['default']['param_rules'] = [{
        'name': 'docs', 'tool': 'mock.read_file', 'argument': 'path',
        'operator': 'path_under', 'value': '${WORKSPACE}/docs', 'on_failure': 'require_approval',
    }]
    config['redaction'] = {'rules': [{'name': 'reference', 'fields': ['ref']}]}
    sandbox.config_path.write_text(yaml.safe_dump(config))
    secret = 'fixture-original-value'
    env = {**sandbox.env, 'FIXTURE_SECRET': secret}
    sandbox.state_dir.mkdir(exist_ok=True)
    ledger = sandbox.state_dir / 'state.db'
    ledger.write_bytes(b'offline policy must never open this invalid ledger')
    before = ledger.stat()
    overlay = sandbox.root / '.drongo.yaml'

    def forbidden(*args, **kwargs):
        raise AssertionError('offline simulator attempted I/O')

    monkeypatch.setattr('socket.getaddrinfo', forbidden)
    monkeypatch.setattr('asyncio.create_subprocess_exec', forbidden)
    monkeypatch.setattr('sqlite3.connect', forbidden)

    for path, expected in [('docs/a', 'ALLOW'), ('elsewhere', 'REQUIRE_APPROVAL'), (None, 'DENY')]:
        assert run_cli([
            'policy', 'test', '--server', 'mock', '--method', 'tools/call', '--target', 'read_file',
            '--workspace', str(sandbox.root), '--args-json', json.dumps({'path': path}),
            '--response-json', json.dumps({'text': secret, 'password': 'sample-password', 'ref': 'customer-id'}),
            '--json',
        ], cwd=sandbox.root.parent, env=env) == 0
        out = capsys.readouterr().out
        result = json.loads(out)
        assert secret not in out and 'sample-password' not in out
        assert result['decision'] == expected
        assert result['assertion_failures'] == ([] if expected == 'ALLOW' else ['docs'])
        assert result['response']['built_in']['ref'] == 'customer-id'
        assert result['response']['built_in_and_custom']['ref'] == '[REDACTED]'
    overlay.write_text('schema_version: "0.1"\nextra_deny: [mock.read_file]\n')
    assert run_cli(['policy', 'test', '--server', 'mock', '--method', 'tools/call', '--target', 'read_file',
                    '--workspace', str(sandbox.root), '--json'], env=env) == 0
    assert json.loads(capsys.readouterr().out)['reason'] == 'extra_deny'
    after = ledger.stat()
    assert (before.st_atime_ns, before.st_mtime_ns, before.st_ctime_ns) == (after.st_atime_ns, after.st_mtime_ns, after.st_ctime_ns)


def test_gt119_targets_and_argument_diagnostics(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    config = yaml.safe_load(sandbox.config_path.read_text())
    config['profiles']['default'].update(
        resource_rules=[{'name': 'guide', 'server': 'mock', 'target': 'https://example.test/*', 'decision': 'ALLOW'}],
        prompt_rules=[{'name': 'summary', 'server': 'mock', 'target': 'summary', 'decision': 'ALLOW',
                       'assertions': [{'argument': 'arguments.topic', 'operator': 'max_length', 'value': 5}]}],
    )
    sandbox.config_path.write_text(yaml.safe_dump(config))
    base = ['policy', 'test', '--server', 'mock', '--json']
    resource = sandbox.run(*base, '--method', 'resources/read', '--target', 'https://example.test/guide')
    assert resource.code == 0, resource.err
    assert json.loads(resource.out)['matched_rules'] == ['guide']
    prompt = sandbox.run(*base, '--method', 'prompts/get', '--target', 'summary', '--args-json', '{"topic":"too long"}')
    assert prompt.code == 0, prompt.err
    result = json.loads(prompt.out)
    assert result['decision'] == 'DENY' and result['assertion_failures']
    invalid = sandbox.run(*base, '--method', 'tools/call', '--target', 'read_file', '--args-json', '{"x":1,"x":2}')
    assert invalid.code == 3 and '--args-json' in invalid.err


def test_gt119_redaction_budget_masks_custom_preview(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    config = yaml.safe_load(sandbox.config_path.read_text())
    config['redaction'] = {'rules': [{'name': 'reference', 'fields': ['ref']}]}
    sandbox.config_path.write_text(yaml.safe_dump(config))
    result = sandbox.run('policy', 'test', '--server', 'mock', '--method', 'tools/call',
                         '--target', 'read_file', '--response-json', json.dumps([0] * 8193), '--json')
    assert result.code == 0, result.err
    assert json.loads(result.out)['response']['built_in_and_custom'] == '[REDACTED]'
