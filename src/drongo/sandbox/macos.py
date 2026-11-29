"""Compile a default-deny Seatbelt policy and prepare a private profile file."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from os.path import realpath
from pathlib import Path
from sys import platform

from drongo.config import ConfigError, SandboxConfig, expand_placeholders
from drongo.sandbox.paths import runtime_paths

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
_BOOTSTRAP = Path("/bin/bash")
# The byte is consumed by the launcher, before MCP framing begins.
SEATBELT_READY = b"\0"
_BOOTSTRAP_COMMAND = r"""if ! [[ -r "$2" ]]; then printf 'Seatbelt bootstrap: resolved upstream is not readable\n' >&2; exit 126; fi
original=$1; shift
printf '\000' || exit 125; exec -a "$original" "$@" """
_SYSTEM_READ = (
    "/System/Library",
    "/Library/Apple/System/Library",
    "/usr/lib",
    "/usr/share",
    "/dev/null",
    "/dev/random",
    "/dev/urandom",
    "/private/etc/localtime",
)
# dyld can probe both the public alias and the cache's Preboot path.
_DYLD_ROOTS = (
    "/System/Cryptexes/App",
    "/System/Cryptexes/OS",
    "/System/Volumes/Preboot/Cryptexes/App/System",
    "/System/Volumes/Preboot/Cryptexes/OS",
    "/private/var/db/dyld",
    "/private/preboot/Cryptexes/OS",
)
_NETWORK_READ = (
    "/private/etc/hosts",
    "/private/etc/resolv.conf",
    "/private/etc/ssl/cert.pem",
)
_SYSTEM_ALIASES = (
    (Path("/tmp"), Path("/private/tmp")),
    (Path("/var"), Path("/private/var")),
    (Path("/etc"), Path("/private/etc")),
)


def _canonical(path: Path, *, strict: bool = False) -> Path:
    return Path(realpath(path, strict=strict))


def _protected_identity(path: Path) -> Path:
    """Use the opened vnode's path for existing protected entries on Darwin."""
    resolved = _canonical(path)
    if platform != "darwin":
        return resolved
    import fcntl

    suffix: list[str] = []
    while True:
        try:
            mode = getattr(os, "O_EVTONLY", os.O_RDONLY | os.O_NONBLOCK)
            fd = os.open(resolved, mode | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            if resolved == resolved.parent:
                raise
            suffix.append(resolved.name)
            resolved = resolved.parent
            continue
        try:
            # Darwin F_GETPATH writes MAXPATHLEN bytes, including a terminating NUL.
            raw = fcntl.fcntl(fd, getattr(fcntl, "F_GETPATH", 50), bytes(1024))
            canonical = Path(os.fsdecode(raw.split(b"\0", 1)[0]))
            if not canonical.is_absolute():
                raise ConfigError("Seatbelt could not confirm the protected path.")
            return canonical.joinpath(*reversed(suffix))
        finally:
            os.close(fd)


def _path(raw: str, context: Mapping[str, str]) -> Path:
    path = Path(expand_placeholders(raw, context, field_name="sandbox path"))
    if not path.is_absolute() or ".." in path.parts:
        raise ConfigError("Seatbelt paths must be absolute and free of traversal.")
    return path


def _grant(raw: str, context: Mapping[str, str]) -> Path:
    path = _path(raw, context)
    head, _, suffix = raw.partition("/")
    expected = path
    if head.startswith("${"):
        expected = _canonical(Path(context[head[2:-1]]), strict=True) / suffix
    else:
        for alias, target in _SYSTEM_ALIASES:
            if path.is_relative_to(alias) and _canonical(alias) == target:
                expected = target / path.relative_to(alias)
                break
    canonical = _canonical(path, strict=True)
    if canonical != expected:
        raise ConfigError(
            f"Seatbelt grant changes location through a symbolic link: {path}."
        )
    if canonical == Path("/") or not (canonical.is_file() or canonical.is_dir()):
        raise ConfigError(
            f"Seatbelt grant must be a file or a non-root directory: {path}."
        )
    return canonical


def _literal(path: Path) -> str:
    value = str(path)
    if any(
        ord(char) < 32 or ord(char) == 127 or 0xD800 <= ord(char) <= 0xDFFF
        for char in value
    ):
        raise ConfigError("Seatbelt path cannot be represented safely in SBPL.")
    return json.dumps(value, ensure_ascii=False)


def _path_rule(action: str, operations: str, path: Path, *, recursive: bool) -> str:
    value = _literal(path)
    filters = f"(literal {value})"
    if recursive:
        filters += f" (subpath {value})"
    return f"({action} {operations} {filters})"


def compile_seatbelt(
    policy: SandboxConfig,
    executable: Path,
    *,
    context: Mapping[str, str],
    drongo_home: Path,
    workspace_bound: bool,
    resolved_executable: Path | None = None,
) -> str:
    """Serialize only resource paths and policy. Process environment is not an input."""
    if policy.network not in {"none", "outbound"}:
        raise ConfigError("Unknown Seatbelt network mode.")
    try:
        binary = resolved_executable or _canonical(executable, strict=True)
        launcher = _canonical(_BOOTSTRAP, strict=True)
        home = _path("${HOME}", context)
        state = _path("${DRONGO_STATE_DIR}", context)
        protected = {
            state,
            drongo_home,
            *(home / name for name in (".ssh", ".gnupg", ".aws")),
            *(_path(raw, context) for raw in policy.deny_paths),
        }
        if any(not path.is_absolute() for path in protected):
            raise ConfigError("Seatbelt protected paths must be absolute.")
        protected |= {_protected_identity(path) for path in protected}
        if any(
            path.is_relative_to(root)
            for path in (executable, binary, launcher)
            for root in protected
        ):
            raise ConfigError("Seatbelt executable falls under a protected path.")

        binaries = {binary, launcher}
        binaries |= {_protected_identity(path) for path in binaries}
        if any(path.is_relative_to(root) for path in binaries for root in protected):
            raise ConfigError("Seatbelt executable falls under a protected path.")
        runtime = runtime_paths(executable, binary) | binaries
        readonly = runtime | {_protected_identity(path) for path in runtime}
        readonly.update(
            _canonical(Path(path)) for path in _SYSTEM_READ if Path(path).exists()
        )
        executable_mappings = readonly.copy()
        dyld_roots = {Path(path) for path in _DYLD_ROOTS}
        dyld_roots |= {_canonical(path) for path in dyld_roots}
        if workspace_bound:
            workspace = _canonical(_path("${WORKSPACE}", context), strict=True)
            if workspace == Path("/") or any(
                workspace.is_relative_to(path) for path in protected
            ):
                raise ConfigError(
                    "Seatbelt workspace falls under a protected path or is the filesystem root."
                )
            readonly.add(workspace)
        for raw in policy.ro_paths:
            readonly.add(_grant(raw, context))
        writable = {_grant(raw, context) for raw in policy.rw_paths}

        rules = [
            "(version 1)",
            "(deny default)",
            "(allow process-fork)",
            "(allow sysctl-read)",
            # libignition opens the root vnode before looking up the shared cache.
            '(allow file-read-data (literal "/"))',
        ]
        for path in sorted(binaries):
            rules.append(_path_rule("allow", "process-exec", path, recursive=False))
        for path in sorted(executable_mappings):
            rules.append(_path_rule("allow", "file-map-executable", path, recursive=path.is_dir()))
        for path in sorted(dyld_roots):
            rules.append(_path_rule(
                "allow", "file-read* file-test-existence file-map-executable", path, recursive=True,
            ))
        ancestors = {
            parent
            for path in dyld_roots | readonly | writable
            for parent in path.parents
        }
        for path in sorted(ancestors):
            rules.append(_path_rule("allow", "file-read-metadata file-test-existence", path, recursive=False))
        if policy.network == "outbound":
            readonly.update(
                _canonical(Path(path)) for path in _NETWORK_READ if Path(path).exists()
            )
            rules.extend(
                (
                    '(allow network-outbound (remote ip "*:*"))',
                    '(allow mach-lookup (global-name "com.apple.mDNSResponder"))',
                )
            )
        # Only these device writes and explicitly declared host resources are enabled.
        writable.add(_canonical(Path("/dev/null")))
        for path in sorted(readonly | writable):
            rules.append(
                _path_rule("allow", "file-read* file-test-existence", path, recursive=path.is_dir())
            )
        for path in sorted(
            readonly | writable, key=lambda value: (len(value.parts), value)
        ):
            if path in writable:
                rules.append(
                    _path_rule("allow", "file-write*", path, recursive=path.is_dir())
                )
            elif any(parent in writable for parent in path.parents):
                rules.append(
                    _path_rule("deny", "file-write*", path, recursive=path.is_dir())
                )
        # Prevent renaming a writable ancestor to move protected files outside their rules.
        anchors = {
            parent
            for path in protected
            for parent in path.parents
            if any(parent.is_relative_to(grant) for grant in writable)
        }
        for path in sorted(anchors):
            rules.append(_path_rule("deny", "file-write-unlink", path, recursive=False))
        # Denials follow all allowances, including runtime and read/write ancestors.
        for path in sorted(protected):
            rules.append(
                _path_rule("deny", "file-read* file-write* file-test-existence file-map-executable", path, recursive=True)
            )
            rules.append(_path_rule("deny", "process-exec", path, recursive=True))
        return "\n".join(rules) + "\n"
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigError(f"Cannot compile Seatbelt profile: {exc}") from exc


def seatbelt_executable() -> Path:
    try:
        backend = _canonical(SANDBOX_EXEC, strict=True)
        info = backend.stat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
            or not os.access(backend, os.X_OK)
        ):
            raise ConfigError(
                "Seatbelt requires a root-owned system sandbox-exec executable."
            )
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigError(
            f"OS sandbox backend unavailable: cannot resolve {SANDBOX_EXEC}."
        ) from exc
    return backend


async def probe_seatbelt() -> None:
    backend = seatbelt_executable()
    try:
        child = await asyncio.create_subprocess_exec(
            str(backend), "-p", "(version 1)(allow default)(deny network*)", "/usr/bin/true",
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env={"PATH": os.defpath, "LC_ALL": "C"},
        )
    except OSError as exc:
        raise ConfigError("OS sandbox backend unavailable: cannot execute sandbox-exec.") from exc
    try:
        async with asyncio.timeout(5):
            code = await child.wait()
    except (asyncio.CancelledError, TimeoutError) as exc:
        if child.returncode is None:
            try:
                child.kill()
            except ProcessLookupError:
                pass
        await child.wait()
        if isinstance(exc, TimeoutError):
            raise ConfigError("Seatbelt capability probe timed out.") from exc
        raise
    if code:
        raise ConfigError(f"OS sandbox backend cannot establish isolation (sandbox-exec exit {code}).")


@contextmanager
def seatbelt_launch(
    policy: SandboxConfig,
    command: str,
    args: Sequence[str],
    *,
    search_path: str,
    context: Mapping[str, str],
    drongo_home: Path,
    workspace_bound: bool,
) -> Iterator[tuple[str, ...]]:
    """Yield argv while the profile exists, until the launcher consumes readiness."""
    backend = seatbelt_executable()
    if any(not Path(part).is_absolute() for part in search_path.split(os.pathsep)):
        raise ConfigError("Sandbox PATH must contain only absolute directories.")
    if "/" in command and not Path(command).is_absolute():
        raise ConfigError(
            "Sandbox commands with directory components must be absolute."
        )
    located = shutil.which(command, path=search_path)
    if located is None:
        raise ConfigError(f"Cannot resolve sandbox command '{command}'.")
    executable = Path(os.path.normpath(located))
    try:
        binary = _canonical(executable, strict=True)
    except (OSError, RuntimeError) as exc:
        raise ConfigError("Cannot resolve the Seatbelt upstream executable.") from exc
    profile = compile_seatbelt(
        policy,
        executable,
        context=context,
        drongo_home=drongo_home,
        workspace_bound=workspace_bound,
        resolved_executable=binary,
    )
    try:
        with tempfile.TemporaryDirectory(prefix="drongo-seatbelt-") as directory:
            path = Path(directory) / "profile.sb"
            with open(
                path,
                "x",
                encoding="utf-8",
                opener=lambda filename, flags: os.open(filename, flags, 0o600),
            ) as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(profile)
            yield (
                str(backend),
                "-f",
                str(path),
                str(_BOOTSTRAP),
                "--noprofile",
                "--norc",
                "-c",
                _BOOTSTRAP_COMMAND,
                "drongo-seatbelt",
                str(executable),
                str(binary),
                *args,
            )
    except OSError as exc:
        raise ConfigError(f"Cannot launch Seatbelt sandbox: {exc}") from exc
