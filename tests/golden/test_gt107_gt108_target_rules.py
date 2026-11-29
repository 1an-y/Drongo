import pytest
import yaml

from drongo.config import ConfigError, load_config, resolve_effective_policy
from drongo.policy.engine import DecisionAction, evaluate_target


def get_policy(sandbox):
    config = load_config(sandbox.config_path, cwd=sandbox.root, env=sandbox.env)
    return resolve_effective_policy(config, cwd=sandbox.root, env=sandbox.env).effective_policy


def save(sandbox, field, rule):
    data = yaml.safe_load(sandbox.config_path.read_text())
    data['profiles']['default'][field] = [rule]
    sandbox.config_path.write_text(yaml.safe_dump(data))


def test_gt107_resource_scope_assertions_and_workspace_cap(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    save(sandbox, 'resource_rules', {
        'name': 'docs', 'server': 'mock', 'target': 'https://example.test/*', 'decision': 'ALLOW',
        'assertions': [
            {'argument': 'uri', 'operator': 'glob', 'value': 'https://example.test/*'},
            {'argument': 'scheme', 'operator': 'equals', 'value': 'https'},
            {'argument': 'host', 'operator': 'host_in', 'value': ['example.test']},
            {'argument': 'path', 'operator': 'path_under', 'value': '${WORKSPACE}'},
        ],
    })
    root = str(sandbox.root)
    uri = 'HTTPS://EXAMPLE.TEST' + root + '/a'
    def decide(value):
        return evaluate_target(get_policy(sandbox), 'resources/read', 'mock', {'uri': value}, root)[0]
    assert decide(uri) is DecisionAction.ALLOW
    assert decide('https://example.test/elsewhere') is DecisionAction.DENY
    assert decide(uri + '/%2e%2e') is DecisionAction.DENY
    overlay = sandbox.root / '.drongo.yaml'
    for verdict in ('REQUIRE_APPROVAL', 'DENY', 'ALLOW'):
        overlay.write_text(yaml.safe_dump({'schema_version': '0.1', 'extra_resource_rules': [
            {'name': 'review', 'server': '*', 'target': '*', 'decision': verdict},
        ]}))
        if verdict == 'ALLOW':
            with pytest.raises(ConfigError):
                decide(uri)
        else:
            assert decide(uri).value == verdict


def test_gt108_prompt_rules_and_legacy_default(sandbox):
    sandbox.write_config(sandbox.mock_server_yaml())
    def decide(params):
        return evaluate_target(get_policy(sandbox), 'prompts/get', 'mock', params, str(sandbox.root))[0]
    assert decide({'name': 'summary', 'arguments': {'topic': 'docs'}}) is DecisionAction.DENY
    for verdict in ('ALLOW', 'REQUIRE_APPROVAL', 'DENY'):
        save(sandbox, 'prompt_rules', {'name': 'summary', 'server': 'mock', 'target': 'summary',
            'decision': verdict, 'assertions': [{'argument': 'arguments.topic', 'operator': 'max_length', 'value': 8}]})
        assert decide({'name': 'summary', 'arguments': {'topic': 'docs'}}).value == verdict
        assert decide({'name': 'summary'}) is DecisionAction.DENY
        assert decide({'name': 'summary', 'arguments': {'topic': 1}}) is DecisionAction.DENY
