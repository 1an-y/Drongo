import errno

import pytest

from drongo.cli import lock


@pytest.mark.parametrize(
    ("operation", "message"),
    [
        ("load_config", "load configuration"),
        ("load_lock_if_present", "read existing lock"),
        ("probe_server", "probe server 'mock'"),
        ("write_lock", "write lock"),
    ],
)
def test_lock_reports_os_error_with_operation(sandbox, monkeypatch, operation, message):
    sandbox.write_config(sandbox.mock_server_yaml())

    def denied(*args, **kwargs):
        raise PermissionError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(lock, operation, denied)
    result = sandbox.run("lock", "--trust-new")

    assert result.code == 3
    assert message in result.err
    assert "[Errno 1] Operation not permitted" in result.err
    assert not sandbox.lock_path.exists()
