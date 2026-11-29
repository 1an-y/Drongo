import pytest
from drongo.policy.targets import target_operands


@pytest.mark.parametrize('uri', ['relative', 'https://x.test:99999/a', 'http://user@x.test/a',
                                 'file://host/a', 'file:///a/../b', 'http://x.test/a\\b'])
def test_ambiguous_uri_is_rejected(uri):
    assert target_operands('resources/read', 'mock', {'uri': uri}) is None
