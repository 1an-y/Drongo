"""Preset opt-in and workspace ceilings through the real config loader."""

import pytest
import yaml

from drongo.config import ConfigError, load_config, resolve_effective_policy
from drongo.integrity import compute_l1_launch_hash
from drongo.policy.engine import evaluate_call


def preset_config(sandbox, preset='zai-mcp-server@v1'):
    sandbox.write_config(sandbox.mock_server_yaml())
    raw = yaml.safe_load(sandbox.config_path.read_text())
    raw['servers']['mock']['preset'] = preset
    raw['profiles']['default'] = {'servers': ['mock'], 'deny': []}
    sandbox.config_path.write_text(yaml.safe_dump(raw))
    return raw


def test_preset_path_assertions_and_workspace_cannot_relax(sandbox):
    preset_config(sandbox)
    config = load_config(sandbox.config_path, env=sandbox.env)
    workspace = sandbox.root / 'project'
    workspace.mkdir()
    overlay = workspace / '.drongo.yaml'

    def decide(path):
        resolved = resolve_effective_policy(config, cwd=workspace, env=sandbox.env)
        return evaluate_call(resolved.effective_policy, 'mock', 'ui_to_artifact', {'image_source': path}, str(workspace))

    assert decide(str(workspace / 'image.png'))[0].action.value == 'REQUIRE_APPROVAL'
    decision, _, failures = decide('/outside/image.png')
    assert decision.action.value == 'DENY' and failures == ('mock-image-in-workspace',)
    overlay.write_text('schema_version: "0.1"\nextra_deny: [mock.ui_to_artifact]\n')
    assert decide(str(workspace / 'image.png'))[0].action.value == 'DENY'
    for entry in ('preset: zai-mcp-server@v1', 'allow: [mock.ui_to_artifact]',
                  'extra_sandbox_seccomp: {mock: {profile: strict}}'):
        overlay.write_text('schema_version: "0.1"\n' + entry)
        with pytest.raises(ConfigError) as error:
            decide(str(workspace / 'image.png'))
        assert error.value.exit_code == 3


def test_preset_name_is_not_l1_material_and_launch_changes_are(sandbox):
    raw = preset_config(sandbox, 'context7@v1')
    service = raw['servers']['mock']
    service['sandbox'] = {'enabled': True, 'network': 'none'}
    raw['profiles']['default']['allow'] = ['mock.query-docs']

    def digest():
        sandbox.config_path.write_text(yaml.safe_dump(raw))
        return compute_l1_launch_hash(load_config(sandbox.config_path, env=sandbox.env).servers['mock'])

    expanded = digest()
    del service['preset']
    assert digest() == expanded
    service['preset'] = 'context7@v1'
    service['sandbox']['network'] = 'outbound'
    assert digest() != expanded


@pytest.mark.parametrize('settings', [
    {'preset': 'context7@v9'}, {'sandbox': {'network': 'bad'}},
    {'redaction': {'rules': [{'name': 'collision', 'fields': ['foo']}, {'name': 'collision', 'fields': ['bar']}]}},
    {'transport': 'sse'}, {'secrets': {'KEY': 'plaintext-fixture'}},
])
def test_invalid_preset_or_expanded_config_exits_three(sandbox, settings):
    raw = preset_config(sandbox)
    raw['servers']['mock'].update(settings)
    sandbox.config_path.write_text(yaml.safe_dump(raw))
    result = sandbox.run('doctor')
    assert result.code == 3 and 'error:' in result.err
    assert 'plaintext-fixture' not in result.err
