"""Independent Linux seccomp acceptance on the native bubblewrap path."""

import asyncio
import json
import sys

import pytest

from conftest import lock_for_wrap, wrapped
from drongo.config import ConfigError, load_config, resolve_effective_policy
from drongo.config.resolver import workspace_launch_server
from drongo.integrity import compute_l1_launch_hash
from drongo.process import spawn_server_stdio
from drongo.sandbox import linux
from test_gt84_gt86_sandbox_runtime import configure

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Linux seccomp')


async def test_gt121_config_l1_workspace_and_doctor(sandbox, sandbox_backend, monkeypatch):
    raw = configure(sandbox)
    settings = raw['servers']['mock']['sandbox']
    def load():
        sandbox.config_path.write_text(json.dumps(raw))
        return load_config(sandbox.config_path, cwd=sandbox.root, env=sandbox.env)
    original = compute_l1_launch_hash(load().servers['mock'])
    for invalid in (None, {'profile': 'allow_all'}, {'deny_syscalls': ['not_a_syscall']}):
        settings['seccomp'] = invalid
        with pytest.raises(ConfigError):
            load()
    settings['seccomp'] = {'profile': 'default', 'deny_syscalls': ['chroot', 'chroot']}
    config = load()
    server = config.servers['mock']
    assert compute_l1_launch_hash(server) != original
    overlay = sandbox.root / '.drongo.yaml'
    overlay.write_text(json.dumps({'schema_version': '0.1', 'extra_sandbox_seccomp': {
        'mock': {'profile': 'strict', 'deny_syscalls': ['acct']},
    }}))
    workspace = resolve_effective_policy(config, cwd=sandbox.root, env=sandbox.env).workspace_config
    effective = workspace_launch_server(server, workspace).sandbox.seccomp
    assert effective.profile == 'strict' and effective.deny_syscalls == ('acct', 'chroot')
    settings['seccomp'] = {'profile': 'strict'}
    config = load()
    overlay.write_text(overlay.read_text().replace('strict', 'default'))
    with pytest.raises(ConfigError, match='may only tighten'):
        resolve_effective_policy(config, cwd=sandbox.root, env=sandbox.env)
    check = await sandbox.run_async('doctor')
    assert check.code == 0 and 'READY - Seccomp strict' in check.out

    async def missing_filter(network, *, seccomp=None):
        if seccomp is not None:
            raise ConfigError('kernel rejected filter')
        return sandbox_backend

    monkeypatch.setattr('drongo.cli.doctor.probe_sandbox', missing_filter)
    check = await sandbox.run_async('doctor')
    assert check.code == 3 and 'UNAVAILABLE - Seccomp: kernel rejected filter' in check.out


async def test_gt121_native_syscall_denial_and_mcp(sandbox, sandbox_backend, monkeypatch):
    monkeypatch.chdir(sandbox.root)
    raw = configure(sandbox)
    raw['servers']['mock']['sandbox']['seccomp'] = {'profile': 'strict'}
    sandbox.config_path.write_text(json.dumps(raw))
    script = sandbox.root / 'mock_mcp.py'
    anchor = 'from __future__ import annotations\n'
    script.write_text(script.read_text().replace(anchor, anchor + '''
import ctypes, errno, platform
libc = ctypes.CDLL(None, use_errno=True)
number = {"x86_64": 101, "aarch64": 117}[platform.machine()]
assert libc.syscall(number, 0, 0, 0, 0) == -1
assert ctypes.get_errno() == errno.EPERM
'''))
    await lock_for_wrap(sandbox)
    async with wrapped(sandbox) as client:
        assert await client.reach_ready() == ['read_file']
        assert (await client.call_tool('read_file', {'path': 'ok'})).error is None


async def test_gt121_failed_filter_install_never_starts_upstream(sandbox, sandbox_backend, monkeypatch):
    from contextlib import contextmanager
    import os

    raw = configure(sandbox)
    raw['servers']['mock']['sandbox']['seccomp'] = {'profile': 'default'}
    sandbox.config_path.write_text(json.dumps(raw))
    server = load_config(sandbox.config_path, cwd=sandbox.root, env=sandbox.env).servers['mock']
    real = linux._socket_filter
    calls = 0

    @contextmanager
    def fail_only_at_launch(network, seccomp):
        nonlocal calls
        calls += 1
        if calls == 1:
            with real(network, seccomp) as fd:
                yield fd
            return
        with os.fdopen(os.memfd_create('fixture-invalid-filter'), 'w+b') as source:
            source.write(b'invalid')
            source.seek(0)
            yield source.fileno()

    monkeypatch.setattr(linux, '_socket_filter', fail_only_at_launch)
    with pytest.raises(ConfigError, match='before Seccomp readiness') as error:
        await asyncio.wait_for(spawn_server_stdio(server, host_env=sandbox.env, cwd=sandbox.root, secrets={}), 10)
    assert error.value.exit_code == 3
    assert sandbox.recorded_requests('initialize') == []
