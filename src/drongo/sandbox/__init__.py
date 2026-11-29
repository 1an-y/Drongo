"""OS sandbox backends for local stdio launches."""

from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from sys import platform

from drongo.config import ConfigError, SandboxConfig, SeccompPolicy
from drongo.sandbox.linux import compile_bwrap, probe_bwrap
from drongo.sandbox.network import EgressGateway, PROXY_URL, receive_listener
from drongo.sandbox.macos import SEATBELT_READY, probe_seatbelt, seatbelt_launch

__all__ = ["compile_bwrap", "prepare_sandbox", "probe_bwrap"]


@dataclass(frozen=True, slots=True)
class SandboxLaunch:
    argv: tuple[str, ...]
    cwd: Path | None
    descriptors: tuple[int, ...] = ()
    ready: bytes = b""


@asynccontextmanager
async def prepare_sandbox(
    policy: SandboxConfig,
    command: str,
    args: Sequence[str],
    *,
    context: Mapping[str, str],
    drongo_home: Path,
    launch_env: Mapping[str, str],
    workspace_bound: bool,
    cwd: Path | None,
    ready_fd: int | None = None,
) -> AsyncIterator[SandboxLaunch]:
    if platform == "linux":
        backend = await probe_bwrap("none" if policy.egress_allowlist is not None else policy.network, policy.seccomp)
        with compile_bwrap(
            backend,
            policy,
            command,
            args,
            context=context,
            drongo_home=drongo_home,
            launch_env=launch_env,
            workspace_bound=workspace_bound,
            ready_fd=ready_fd,
        ) as (argv, descriptors):
            yield SandboxLaunch(argv, cwd, descriptors)
    elif platform == "darwin":
        with seatbelt_launch(
            policy,
            command,
            args,
            context=context,
            drongo_home=drongo_home,
            search_path=launch_env["PATH"],
            workspace_bound=workspace_bound,
        ) as argv:
            directory = Path(context["WORKSPACE"]) if workspace_bound else Path("/")
            yield SandboxLaunch(argv, directory, ready=SEATBELT_READY)
    else:
        raise ConfigError(
            "OS sandbox requested but no backend is available on this platform."
        )


async def probe_sandbox(network: str, *, seccomp: SeccompPolicy | None = None) -> str:
    if platform == "linux":
        await probe_bwrap(network, seccomp)
        return "bubblewrap"
    if platform == "darwin" and seccomp is None:
        await probe_seatbelt()
        return "Seatbelt"
    raise ConfigError("OS sandbox requested but no backend is available on this platform.")
