"""Linux process limits and delegated cgroup v2 lifetime for bwrap instances."""

import asyncio
import os
import resource
import sys
import time
import uuid
from pathlib import Path

from drongo.config import ConfigError

_RLIMITS = (
    ('max_memory_mb', 'RLIMIT_AS', 2**20),
    ('max_cpu_seconds', 'RLIMIT_CPU', 1),
    ('max_file_size_mb', 'RLIMIT_FSIZE', 2**20),
    ('max_open_files', 'RLIMIT_NOFILE', 1),
)


def check_rlimits(resources: dict[str, int]) -> list[tuple[int, int]]:
    if sys.platform != 'linux':
        raise ConfigError('Sandbox resource limits require Linux bubblewrap.')
    limits = []
    for key, name, scale in _RLIMITS:
        if key not in resources:
            continue
        kind = getattr(resource, name, None)
        if kind is None:
            raise ConfigError(f'Sandbox {key} is unsupported on this host.')
        _, hard = resource.getrlimit(kind)
        value = resources[key] * scale
        if hard != resource.RLIM_INFINITY and value > hard:
            raise ConfigError(f'Sandbox {key} exceeds the host hard rlimit.')
        limits.append((kind, value))
    return limits


class PidCgroup:
    def __init__(self, maximum: int) -> None:
        self.path: Path | None = None
        try:
            unified = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                           if line.startswith('0::'))
            current = Path('/sys/fs/cgroup') / unified.lstrip('/')
            if current.name != 'drongo-control':
                raise ValueError('missing delegated control subgroup')
            parent = current.parent
            controls = parent / 'cgroup.subtree_control'
            if 'pids' not in controls.read_text().split():
                controls.write_text('+pids')
            child = parent / f'drongo-{uuid.uuid4().hex}'
            child.mkdir()
            self.path = child
            (child / 'pids.max').write_text(str(maximum))
            if int((child / 'pids.max').read_text()) != maximum:
                raise ValueError('invalid pids.max readback')
            (child / 'cgroup.kill').write_text('1')
        except (OSError, ValueError, StopIteration) as exc:
            if self.path is not None:
                self.path.rmdir()
            raise ConfigError('Sandbox max_pids requires a delegated cgroup v2 pids controller and cgroup.kill.') from exc

    def kill(self) -> None:
        (self.path / 'cgroup.kill').write_text('1')

    async def close(self) -> None:
        deadline = time.monotonic() + 2
        while True:
            try:
                self.path.rmdir()
                return
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise ConfigError('Cannot remove the sandbox cgroup after terminating it.') from exc
                await asyncio.sleep(0.02)


def probe_resource_limits(resources: dict[str, int]) -> None:
    check_rlimits(resources)
    if 'max_pids' in resources:
        group = PidCgroup(resources['max_pids'])
        group.path.rmdir()


# The isolated interpreter inherits only the scrubbed sandbox environment.
# A success byte certifies the rlimits and cgroup before bwrap receives control.
BOOTSTRAP = '''
import json, os, resource, sys
ready = int(sys.argv[1])
try:
    if sys.argv[2]:
        with open(sys.argv[2], "w") as membership:
            membership.write("0")
    for kind, limit in json.loads(sys.argv[3]):
        resource.setrlimit(kind, (limit, limit))
    os.write(ready, b"1")
    os.close(ready)
    os.execv(sys.argv[4], sys.argv[4:])
except (OSError, ValueError):
    os._exit(126)
'''
