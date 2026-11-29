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
