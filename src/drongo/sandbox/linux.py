"""Compile and probe the Linux bubblewrap launch boundary."""

from __future__ import annotations

import asyncio
import errno
import os
import platform
import re
import shutil
import stat
import struct
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from pathlib import Path

from drongo.config import ConfigError, SandboxConfig, SeccompPolicy, expand_placeholders
from drongo.sandbox.network import LISTENER_BOOTSTRAP
from drongo.sandbox.paths import runtime_paths

BWRAP = Path("/usr/bin/bwrap")
_SYSTEM_DIRS = (
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/share",
)
_NETWORK_FILES = (
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/ssl/certs",
    "/etc/pki/ca-trust/extracted",
    "/etc/pki/tls/certs",
)
_PSEUDO_ROOTS = (Path("/proc"), Path("/dev"), Path("/tmp"))
# Linux audit architecture, socket, socketpair, bind, and listen.
_NATIVE_SYSCALLS = {
    "x86_64": (0xC000003E, 41, 53, 49, 50),
    "aarch64": (0xC00000B7, 198, 199, 200, 201),
}
_MOUNTINFO_ESCAPE = re.compile(r"\\([0-7]{3})")


_SECCOMP_READY = """
import os, sys
ready_fd = int(sys.argv[1])
os.write(ready_fd, b"1")
os.close(ready_fd)
os.execv(sys.argv[2], sys.argv[2:])
"""


@contextmanager
def _socket_filter(network: str, seccomp: SeccompPolicy | None = None, *, gateway: bool = False) -> Iterator[int]:
    """Keep filesystem UNIX sockets from bridging the host network namespace."""
    abi = _NATIVE_SYSCALLS.get(platform.machine())
    if abi is None:
        raise ConfigError(
            "OS sandbox has no UNIX socket filter for this Linux architecture."
        )
    audit_arch, socket_syscall, socketpair_syscall, bind_syscall, listen_syscall = abi
    allow, deny = 0x7FFF0000, 0x00050000 | errno.EPERM
    load, equal, at_least, ret = 0x20, 0x15, 0x35, 0x06
    try:
        syscalls = seccomp.numbers(platform.machine()) if seccomp is not None else ()
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    syscall_denials = tuple(
        instruction for number in syscalls
        for instruction in ((equal, 0, 1, number), (ret, 0, 0, deny))
    )
    reject_listeners = (
        (
            (equal, 0, 1, bind_syscall),
            (ret, 0, 0, deny),
            (equal, 0, 1, listen_syscall),
            (ret, 0, 0, deny),
        )
        if network == "outbound"
        else ()
    )
    # The gateway's fresh network namespace needs only IPv4/IPv6 sockets.
    socket_rules = ((equal, 7, 0, 2), (equal, 6, 7, 10)) if gateway else ((equal, 7, 6, 1),)
    instructions = (
        (load, 0, 0, 4),  # seccomp_data.arch
        (equal, 1, 0, audit_arch),
        (ret, 0, 0, deny),  # Reject compat ABIs.
        (load, 0, 0, 0),  # seccomp_data.nr
        *syscall_denials,
        *reject_listeners,
        (at_least, 10 + len(socket_rules), 0, 1 << 30),  # Reject x32 syscall numbers.
        (equal, 9 + len(socket_rules), 0, 425),  # io_uring can submit socket operations.
        (equal, 0, 1 + len(socket_rules), socket_syscall),
        (load, 0, 0, 16),  # Low word of args[0] (socket domain).
        *socket_rules,
        (equal, 0, 5, socketpair_syscall),
        (load, 0, 0, 16),
        (equal, 0, 4, 1),  # AF_UNIX.
        (load, 0, 0, 24),  # Low word of args[1] (socket type and flags).
        (0x54, 0, 0, 0xF),  # BPF_AND. Ignore SOCK_CLOEXEC/NONBLOCK.
        (equal, 0, 1, 1),  # Only connected SOCK_STREAM pairs for internal IPC.
        (ret, 0, 0, allow),
        (ret, 0, 0, deny),
    )
    with os.fdopen(
        os.memfd_create("drongo-socket-filter", os.MFD_CLOEXEC), "w+b"
    ) as program:
        for instruction in instructions:
            program.write(struct.pack("=HBBI", *instruction))
        program.seek(0)
        yield program.fileno()


def _namespace_args(network: str) -> tuple[str, ...]:
    flags = (
        "--unshare-user",
        "--disable-userns",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    )
    return (*flags, "--unshare-net") if network == "none" else flags


async def probe_bwrap(network: str, seccomp: SeccompPolicy | None = None) -> str:
    """Verify the system backend can actually enter the required namespaces."""
    if sys.platform != "linux":
        raise ConfigError(
            "OS sandbox requested but no backend is available on this platform."
        )
    try:
        binary = BWRAP.resolve(strict=True)
        info = binary.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ConfigError(
                "OS sandbox requires a root-owned system bubblewrap executable."
            )
    except (OSError, RuntimeError) as exc:
        raise ConfigError(
            f"OS sandbox backend unavailable: cannot resolve {BWRAP}."
        ) from exc

    mounts: list[str] = []
    for directory in ("/usr", "/lib", "/lib64"):
        if Path(directory).is_dir():
            mounts.extend(("--ro-bind", directory, directory))
    try:
        with ExitStack() as stack:
            filter_fd = stack.enter_context(_socket_filter(network, seccomp))
            executable_fd, _ = _mount_fd(
                stack, Path("/usr/bin/true").resolve(strict=True)
            )
            child = await asyncio.create_subprocess_exec(
                str(binary),
                *_namespace_args(network),
                *mounts,
                "--seccomp",
                str(filter_fd),
                "--ro-bind-fd",
                str(executable_fd),
                "/drongo-check",
                "--",
                "/drongo-check",
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
                env={"PATH": os.defpath, "LC_ALL": "C"},
                pass_fds=(filter_fd, executable_fd),
            )
    except OSError as exc:
        raise ConfigError(
            f"OS sandbox backend unavailable: cannot execute {binary}."
        ) from exc
    try:
        async with asyncio.timeout(5):
            _, errors = await child.communicate()
    except BaseException as exc:
        if child.returncode is None:
            try:
                child.kill()
            except ProcessLookupError:
                pass
        await child.wait()
        if isinstance(exc, TimeoutError):
            raise ConfigError("OS sandbox backend capability probe timed out.") from exc
        raise
    if child.returncode:
        diagnostic = errors.decode(errors="replace").strip()[:1024]
        raise ConfigError(
            f"OS sandbox backend cannot establish isolation (bwrap exit {child.returncode}): "
            f"{diagnostic or 'no diagnostic'}"
        )
    return str(binary)


def _configured_path(raw: str, context: Mapping[str, str]) -> Path:
    path = Path(expand_placeholders(raw, context, field_name="sandbox path"))
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigError(
            "Expanded sandbox path must be absolute and free of traversal."
        )
    return path


def _grant_source(raw: str, requested: Path, context: Mapping[str, str]) -> Path:
    head, _, suffix = raw.partition("/")
    expected = requested
    if head.startswith("${"):
        expected = Path(context[head[2:-1]]).resolve(strict=True) / suffix
    resolved = requested.resolve(strict=True)
    if resolved != expected:
        raise ConfigError(
            f"Sandbox grant changes location through a symbolic link: {requested}."
        )
    return resolved


def _executable_aliases(executable: Path) -> dict[Path, Path]:
    """Find interpreter aliases outside the mounted prefixes, e.g. uv version links."""
    pending = list(executable.parts[1:])
    parent = Path("/")
    aliases: dict[Path, Path] = {}
    while pending:
        part = pending.pop(0)
        if part == "..":
            parent = parent.parent
            continue
        path = parent / part
        if not path.is_symlink():
            parent = path
            continue
        target = Path(os.readlink(path))
        if path in aliases:
            raise ConfigError("Sandbox executable path contains a symbolic link cycle.")
        aliases[path] = path.resolve(strict=True)
        if target.is_absolute():
            parent = Path("/")
            pending[:0] = target.parts[1:]
        else:
            pending[:0] = target.parts
    return aliases


def _mount_fd(stack: ExitStack, source: Path) -> tuple[int, int]:
    fd = os.open(source, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, fd)
    mode = os.fstat(fd).st_mode
    if os.readlink(f"/proc/self/fd/{fd}") != str(source) or not (
        stat.S_ISDIR(mode) or stat.S_ISREG(mode)
    ):
        raise ConfigError(f"Unsafe or changed sandbox bind source: {source}.")
    return fd, mode


def _check_mount_tree(sources: set[Path], system_roots: set[Path]) -> None:
    # Recursive binds would carry pre-existing mount aliases into the sandbox.
    with open(
        "/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape"
    ) as info:
        for line in info:
            field = line.split()[4]
            mount = Path(_MOUNTINFO_ESCAPE.sub(lambda m: chr(int(m[1], 8)), field))
            if any(source in mount.parents for source in sources) or (
                mount in sources and mount not in system_roots
            ):
                raise ConfigError(f"Sandbox bind would expose a host mount at {mount}.")


@contextmanager
def compile_bwrap(
    backend: str,
    policy: SandboxConfig,
    command: str,
    args: Sequence[str],
    *,
    context: Mapping[str, str],
    drongo_home: Path,
    launch_env: Mapping[str, str],
    workspace_bound: bool,
    ready_fd: int | None = None,
) -> Iterator[tuple[tuple[str, ...], tuple[int, ...]]]:
    """Hold bind source descriptors until the wrapper inherits the launch plan."""
    search_path = launch_env["PATH"]
    if any(not Path(part).is_absolute() for part in search_path.split(os.pathsep)):
        raise ConfigError("Sandbox PATH must contain only absolute directories.")
    if "/" in command and not Path(command).is_absolute():
        raise ConfigError(
            "Sandbox commands with directory components must be absolute."
        )
    located = shutil.which(command, path=search_path)
    if located is None:
        raise ConfigError(f"Cannot resolve sandbox command '{command}'.")

    try:
        executable = Path(os.path.normpath(located))
        real_executable = executable.resolve(strict=True)
        workspace = Path(context["WORKSPACE"])
        home = Path(context["HOME"])
        deny_inputs = {
            Path(context["DRONGO_STATE_DIR"]),
            drongo_home,
            *(home / name for name in (".ssh", ".gnupg", ".aws")),
            *(_configured_path(raw, context) for raw in policy.deny_paths),
        }
        if "max_pids" in policy.resources:
            deny_inputs.add(Path("/sys/fs/cgroup"))
        if any(not path.is_absolute() for path in deny_inputs):
            raise ConfigError("Sandbox protected paths must be absolute.")
        denied = deny_inputs | {path.resolve() for path in deny_inputs}
        if (
            any(
                root.is_relative_to(path) or path.is_relative_to(root)
                for path in denied
                for root in _PSEUDO_ROOTS[:2]
            )
            or Path("/tmp") in denied
        ):
            raise ConfigError(
                "Sandbox deny paths cannot overlap its required virtual filesystems."
            )
        if any(
            path.is_relative_to(rule)
            for path in (executable, real_executable)
            for rule in denied
        ):
            raise ConfigError("Sandbox executable falls under a protected path.")
        if workspace_bound and any(workspace.is_relative_to(rule) for rule in denied):
            raise ConfigError("Sandbox workspace falls under a protected path.")

        # Mount canonical runtime paths and re-create only the standard system aliases.
        mounts: dict[Path, tuple[Path, bool]] = {}
        aliases: dict[Path, Path] = {}
        for name in _SYSTEM_DIRS:
            destination = Path(name)
            if destination.is_dir():
                source = destination.resolve(strict=True)
                mounts[source] = (source, False)
                if source != destination:
                    aliases[destination] = source
        extras = ("/etc/ld.so.cache",) + (
            _NETWORK_FILES if policy.network == "outbound" else ()
        )
        for name in extras:
            target = Path(name)
            if target.exists():
                mounts[target] = (target.resolve(strict=True), False)
        system_roots = {source for source, _ in mounts.values()}

        bootstrap = Path(sys.executable).resolve(strict=True) if ready_fd is not None else None
        if bootstrap is not None:
            for source in runtime_paths(bootstrap, bootstrap):
                mounts[source] = (source, False)
        for source in runtime_paths(executable, real_executable):
            mounts[source] = (source, False)
        if workspace_bound:
            mounts[workspace] = (workspace, False)
        for writable, paths in ((False, policy.ro_paths), (True, policy.rw_paths)):
            for raw in paths:
                requested = _configured_path(raw, context)
                if any(requested.is_relative_to(rule) for rule in denied):
                    continue
                source = _grant_source(raw, requested, context)
                mounts[source] = (
                    source,
                    writable or mounts.get(source, (source, False))[1],
                )

        mounts = {
            target: (source, writable)
            for target, (source, writable) in mounts.items()
            if not any(
                target.is_relative_to(rule) or source.is_relative_to(rule)
                for rule in denied
            )
        }
        if any(
            path in {Path("/"), Path("/tmp")}
            or path.is_relative_to(Path("/proc"))
            or path.is_relative_to(Path("/dev"))
            for path in mounts
        ):
            raise ConfigError(
                "Sandbox binds cannot replace its root or virtual filesystems."
            )
        _check_mount_tree({source for source, _ in mounts.values()}, system_roots)

        with ExitStack() as stack:
            gateway = policy.egress_allowlist is not None
            network = "none" if gateway else policy.network
            argv = list(_namespace_args(network))
            filter_fd = stack.enter_context(
                _socket_filter(network, policy.seccomp, gateway=True) if gateway else _socket_filter(network, policy.seccomp)
            )
            argv.extend(("--seccomp", str(filter_fd)))
            fds = [filter_fd]
            for target in sorted(mounts, key=lambda path: (len(path.parts), path)):
                source, writable = mounts[target]
                # A same-policy descendant is already visible through its parent bind.
                if target == source and mounts.get(target.parent) == (
                    target.parent,
                    writable,
                ):
                    continue
                fd, _ = _mount_fd(stack, source)
                fds.append(fd)
                argv.extend(
                    ("--bind-fd" if writable else "--ro-bind-fd", str(fd), str(target))
                )
            # Never create a mountpoint through a host bind. If an exposed deny target
            # is missing, the compiler cannot prevent it from appearing mid-session.
            masks = {
                path.resolve()
                for path in denied
                if any(target in path.parents for target in mounts)
            }
            masked: set[Path] = set()
            for path in sorted(masks, key=lambda value: (len(value.parts), value)):
                if any(parent in masked for parent in path.parents):
                    continue
                if not any(target in path.parents for target in mounts):
                    continue
                masked.add(path)
                _, mode = _mount_fd(stack, path)
                if stat.S_ISDIR(mode):
                    argv.extend(
                        (
                            "--perms",
                            "000",
                            "--tmpfs",
                            str(path),
                            "--remount-ro",
                            str(path),
                        )
                    )
                else:
                    empty, writer = os.pipe()
                    os.close(writer)
                    stack.callback(os.close, empty)
                    fds.append(empty)
                    argv.extend(
                        ("--perms", "000", "--ro-bind-data", str(empty), str(path))
                    )

            # Preserve a virtualenv entrypoint when its prefix or containing workspace
            # exposes it, otherwise use the canonical executable we actually mounted.
            launch = real_executable
            if any(executable.is_relative_to(target) for target in mounts):
                launch = executable
                aliases.update(_executable_aliases(executable))
            for destination, source in sorted(aliases.items()):
                if (
                    not any(destination.is_relative_to(target) for target in mounts)
                    and any(source.is_relative_to(target) for target in mounts)
                    and not any(
                        destination.is_relative_to(rule) or source.is_relative_to(rule)
                        for rule in denied
                    )
                ):
                    argv.extend(("--symlink", str(source), str(destination)))
            if gateway and bootstrap is None:
                raise ConfigError("Sandbox egress requires a gateway readiness descriptor.")
            prefix = ()
            if bootstrap is not None:
                if not any(bootstrap.is_relative_to(target) for target in mounts) or any(
                    bootstrap.is_relative_to(rule) for rule in denied
                ):
                    raise ConfigError("Sandbox protected paths block the Seccomp readiness helper.")
                fds.append(ready_fd)
                script = (_SECCOMP_READY if not gateway else
                          'import os, sys\nready_fd = int(sys.argv[1])\n' + LISTENER_BOOTSTRAP +
                          '\nos.execv(sys.argv[2], sys.argv[2:])\n')
                prefix = (str(bootstrap), "-I", "-S", "-c", script, str(ready_fd))
            yield (
                (
                    backend,
                    *argv,
                    "--chdir",
                    str(workspace if workspace_bound else "/tmp"),
                    "--",
                    *prefix,
                    str(launch),
                    *args,
                ),
                tuple(fds),
            )
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigError(f"Cannot compile OS sandbox launch: {exc}") from exc
