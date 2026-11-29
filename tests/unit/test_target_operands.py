import pytest
from drongo.policy.targets import target_operands


@pytest.mark.parametrize('uri', ['relative', 'https://x.test:99999/a', 'http://user@x.test/a',
                                 'file://host/a', 'file:///a/../b', 'http://x.test/a\\b'])
def test_ambiguous_uri_is_rejected(uri):
    assert target_operands('resources/read', 'mock', {'uri': uri}) is None


def test_file_aliases_share_target_identity():
    parsed = target_operands('resources/read', 'mock', {'uri': 'FILE:/a//./b'})
    assert parsed[0] == 'file:///a/b'
    assert target_operands('resources/read', 'mock', {'uri': 'file:///a/b?alias'}) is None


def test_target_details_report_all_failed_assertions():
    from drongo.policy.engine import DecisionAction, EffectivePolicy, ProfilePolicy, evaluate_target_details
    from drongo.policy.parameters import ParamRule
    from drongo.policy.targets import TargetRule

    exact = ParamRule('expected-value', '', ('arguments', 'topic'), 'equals', 'docs', 'deny')
    short = ParamRule('length-cap', '', ('arguments', 'topic'), 'max_length', 4, 'deny')
    rule = TargetRule('prompt', 'mock', 'summary', 'ALLOW', (exact, short))
    profile = ProfilePolicy('default', frozenset({'mock'}), (), (), prompt_rules=(rule,))
    result = evaluate_target_details(EffectivePolicy(profile), 'prompts/get', 'mock',
                                     {'name': 'summary', 'arguments': {'topic': 'elsewhere'}}, '/')
    assert result == (DecisionAction.DENY, 'summary', (rule,), ('expected-value', 'length-cap'))
