from copy import deepcopy
import json

import pytest

from drongo.policy.presets import expand_presets, preset_recommendations


@pytest.mark.parametrize(('ref', 'allow', 'approval'), [
    ('context7@v1', 'query-docs', []),
    ('deepwiki@v1', 'read_wiki_structure', []),
    ('huggingface@v1', 'hub_repo_search', ['alias.hf_fs']),
    ('zai-mcp-server@v1', 'analyze_image', ['alias.ui_to_artifact']),
])
def test_preset_expands_deterministically_and_scopes_to_profile_members(ref, allow, approval):
    raw = {'servers': {'alias': {'preset': ref}}, 'profiles': {
        'active': {'servers': ['alias', 'alias'], 'deny': []}, 'other': {'servers': [], 'allow': [], 'deny': []},
    }}
    original = deepcopy(raw)
    expanded = expand_presets(raw)
    assert raw == original
    assert json.dumps(expanded) == json.dumps(expand_presets(raw))
    assert expand_presets(expanded) == expanded
    server = expanded['servers']['alias']
    assert server['sandbox'] == {'enabled': True, 'network': 'none'}
    assert server['redaction']['rules'][0]['fields'] == ['private_ref']
    assert 'preset' not in server
    assert 'alias.' + allow in expanded['profiles']['active']['allow']
    assert expanded['profiles']['active'].get('require_approval', []) == approval
    assert expanded['profiles']['other'] == raw['profiles']['other']
    suggestion = preset_recommendations(raw)['alias']['sandbox']
    assert suggestion['resources'] and suggestion['seccomp']['profile'] in {'default', 'strict'}
    assert all('example.invalid' in rule or '/' in rule for rule in suggestion['egress_allowlist'])


def test_explicit_overrides_win_and_named_rules_are_additive():
    raw = {'servers': {'image': {'preset': 'zai-mcp-server@v1', 'sandbox': {'network': 'outbound'},
                                'redaction': {'rules': [{'name': 'custom', 'fields': ['extra']}]}}},
           'profiles': {'default': {'servers': ['image'], 'allow': [], 'deny': [], 'require_approval': [],
                                    'param_rules': [{'name': 'image-image-absolute', 'value': '/approved/*'}]}}}
    expanded = expand_presets(raw)
    server = expanded['servers']['image']
    assert server['sandbox'] == {'enabled': True, 'network': 'outbound'}
    assert [rule['name'] for rule in server['redaction']['rules']] == ['preset-private-ref', 'custom']
    profile = expanded['profiles']['default']
    assert profile['allow'] == profile['require_approval'] == []
    assert profile['param_rules'][-1]['value'] == '/approved/*'
    assert len(profile['param_rules']) == 2
    raw['servers']['image']['redaction']['rules'] = []
    assert expand_presets(raw)['servers']['image']['redaction']['rules'] == []


@pytest.mark.parametrize('reference', ['context7', 'context7@v2', 'unknown@v1', None, {'version': 1}])
def test_unknown_or_unversioned_presets_fail(reference):
    with pytest.raises(ValueError, match='supported versioned preset'):
        expand_presets({'servers': {'alias': {'preset': reference}}})
