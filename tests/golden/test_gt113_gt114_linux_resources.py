"""Configuration and bounded native cgroup/rlimit acceptance."""

import asyncio
import json
import os
import resource
import sys
from pathlib import Path

import pytest

from drongo.config import ConfigError, load_config, resolve_effective_policy
from drongo.config.resolver import workspace_launch_server
from drongo.integrity import compute_l1_launch_hash
from drongo.process import spawn_server_stdio
from drongo.process.linux_limits import PidCgroup
from test_gt84_gt86_sandbox_runtime import configure

pytestmark = pytest.mark.skipif(sys.platform != 'linux', reason='Linux sandbox resource limits')


async def test_gt113_resource_model_lock_and_doctor(sandbox, monkeypatch):
    raw = configure(sandbox)
    config_path = sandbox.config_path
    original = load_config(config_path, cwd=sandbox.root, env=sandbox.env).servers['mock']
    limits = raw['servers']['mock']['sandbox']['resources'] = {'max_open_files': True}
    config_path.write_text(json.dumps(raw))
    with pytest.raises(ConfigError, match='positive integer'):
        load_config(config_path, cwd=sandbox.root, env=sandbox.env)
    limits['max_open_files'] = 128
    config_path.write_text(json.dumps(raw))
    parsed = load_config(config_path, cwd=sandbox.root, env=sandbox.env)
    server = parsed.servers['mock']
    assert compute_l1_launch_hash(server) != compute_l1_launch_hash(original)
    workspace = sandbox.root / 'project'
    workspace.mkdir()
    overlay = workspace / '.drongo.yaml'
    for count in (64, 129):
        overlay.write_text(json.dumps({'schema_version': '0.1', 'extra_sandbox_resources': {
            'mock': {'max_open_files': count},
        }}))
        if count == 64:
            resolved = resolve_effective_policy(parsed, cwd=workspace, env=sandbox.env)
            assert workspace_launch_server(server, resolved.workspace_config).sandbox.resources == {'max_open_files': count}
        else:
            with pytest.raises(ConfigError, match='may only tighten'):
                resolve_effective_policy(parsed, cwd=workspace, env=sandbox.env)
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if 0 < hard < 2**31 - 1:
        limits['max_open_files'] = hard + 1
        config_path.write_text(json.dumps(raw))
        result = await sandbox.run_async('doctor')
        assert result.code == 3 and 'exceeds the host hard rlimit' in result.out


async def test_gt114_bounded_native_processes_and_cleanup(sandbox, sandbox_backend):
    # An ordinary workstation invocation has no delegation. Use the user systemd
    # service described in the specification to exercise this native case.
    try:
        check = PidCgroup(8)
    except ConfigError as exc:
        if os.environ.get('DRONGO_TEST_DELEGATION') == '1':
            raise
        pytest.skip(str(exc))
    await check.close()
    raw = configure(sandbox)
    fixture = sandbox.root / 'quota_check.py'
    fixture.write_text('''
import errno, json, os, resource, time
children = []
for _ in range(8):
    try:
        child = os.fork()
    except OSError as exc:
        assert exc.errno == errno.EAGAIN
        break
    if child == 0:
        time.sleep(10)
        os._exit(0)
    children.append(child)
print(json.dumps([len(children), resource.getrlimit(resource.RLIMIT_NOFILE)]), flush=True)
time.sleep(10)
''')
    raw['servers']['mock'].update(args=[str(fixture)])
    raw['servers']['mock']['sandbox']['resources'] = {'max_pids': 8, 'max_open_files': 128}
    sandbox.config_path.write_text(json.dumps(raw))
    server = load_config(sandbox.config_path, cwd=sandbox.root, env=sandbox.env).servers['mock']
    child = await spawn_server_stdio(server, host_env=sandbox.env, cwd=sandbox.root, secrets={})
    group = child._cgroup.path
    try:
        children, nofile = json.loads(await asyncio.wait_for(child.stdout.readline(), timeout=5))
        assert 0 < children < 8
        assert nofile == [128, 128]
        assert int((group / 'pids.current').read_text()) <= 8
    finally:
        await child.terminate_process_group()
    assert not group.exists()


async def test_gt114_resource_signal_retains_unknown_gate(sandbox, sandbox_backend, monkeypatch):
    from conftest import error_code, lock_for_wrap, wait_until, wrapped
    from daemon_gt_helpers import running_daemon
    from drongo.storage import SQLiteWALStateStore

    raw = configure(sandbox)
    workspace = sandbox.root / 'project'
    workspace.mkdir()
    monkeypatch.chdir(workspace)
    script = sandbox.root / 'mock_mcp.py'
    original = script.read_text()
    call = '        if method == "tools/call":\n'
    assert original.count(call) == 1
    script.write_text(original.replace(call, call + '''            if params.get("arguments", {}).get("path") == "limited":
                import signal
                signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
                with open("limited", "wb", buffering=0) as handle:
                    handle.seek(2**20)
                    handle.write(b"x")
'''))
    raw['servers']['mock']['sandbox']['rw_paths'].append('${WORKSPACE}')
    raw['servers']['mock']['sandbox']['resources'] = {'max_file_size_mb': 1}
    sandbox.config_path.write_text(json.dumps(raw))
    await lock_for_wrap(sandbox)
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        async with running_daemon(sandbox) as daemon:
            async with wrapped(sandbox, daemon_mode='require', cwd=workspace) as first:
                [tool] = await first.reach_ready()
                task = asyncio.create_task(first.call_tool(tool, {'path': 'limited'}))
                try:
                    await wait_until(lambda: store.list_executions(states=('UNKNOWN',)))
                    await wait_until(lambda: not daemon.pool.entries())
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            assert (workspace / 'limited').stat().st_size == 0
            async with wrapped(sandbox, daemon_mode='require', cwd=workspace) as reconnect:
                assert await reconnect.reach_ready() == [tool]
                blocked = await reconnect.call_tool(tool, {'path': 'limited'})
                assert error_code(blocked) == -32010
                [unknown] = store.list_executions(states=('UNKNOWN',))
                assert blocked.error['data']['exec_id'] == unknown['exec_id']
    finally:
        store.close()
