"""Effective policy resolver combining user cap, workspace config, extra_deny and extra_require_approval."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from drongo.config.errors import ConfigError
from drongo.config.loader import find_workspace_config, load_workspace_config
from drongo.config.models import DrongoConfig, ResolvedEffectiveConfig, ServerConfig, WorkspaceConfig
from drongo.config.paths import (
    resolve_drongo_state_dir,
    resolve_home_dir,
    resolve_workspace_dir,
)
from drongo.config.trust import lookup_trusted_workspace_profile
from drongo.policy import EffectivePolicy


def workspace_launch_server(server: ServerConfig, workspace: WorkspaceConfig | None) -> ServerConfig:
    if workspace is None:
        return server
    overlay = workspace.extra_egress_allowlist.get(server.name)
    if overlay is not None:
        if server.egress is None or server.isolation not in {"per-session", "per-workspace"}:
            raise ConfigError("Workspace egress rules require a workspace-bound service egress allowlist.")
        try:
            egress = server.egress.tighten(overlay)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        if server.sandbox is not None:
            server = replace(server, sandbox=replace(server.sandbox, egress_allowlist=egress))
        else:
            server = replace(server, egress_allowlist=egress)
    limits = workspace.extra_sandbox_resources.get(server.name)
    seccomp = workspace.extra_sandbox_seccomp.get(server.name)
    if limits is None and seccomp is None:
        return server
    sandbox = server.sandbox
    if sandbox is None or not sandbox.enabled or server.isolation not in {"per-session", "per-workspace"}:
        raise ConfigError("Workspace sandbox overrides require a workspace-bound sandbox.")
    base = sandbox.resources
    if limits is not None and any(key not in base or value > base[key] for key, value in limits.items()):
        raise ConfigError("Workspace resource limits may only tighten service limits.")
    effective = sandbox.seccomp
    if seccomp is not None:
        if effective is None:
            raise ConfigError("Workspace seccomp requires a service-level seccomp policy.")
        try:
            effective = effective.tighten(seccomp)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
    return replace(server, sandbox=replace(sandbox, resources={**base, **(limits or {})}, seccomp=effective))


def resolve_workspace_launch(server: ServerConfig, cwd: Path | None,
                             env: Mapping[str, str] | None) -> ServerConfig:
    path = find_workspace_config(resolve_workspace_dir(cwd), home=resolve_home_dir(env))
    return workspace_launch_server(server, load_workspace_config(path) if path else None)


def _require_defined_profile(
    config: DrongoConfig,
    profile_name: str,
    *,
    source: str,
) -> None:
    if profile_name not in config.profiles:
        raise ConfigError(
            f"Profile '{profile_name}' from {source} is not defined in drongo.yaml."
        )


def resolve_effective_policy(
    config: DrongoConfig,
    *,
    cwd: Path | None = None,
    cli_profile: str | None = None,
    env: Mapping[str, str] | None = None,
    read_only: bool = False,
) -> ResolvedEffectiveConfig:
    """Resolve the user cap, the optional workspace profile and the workspace's extra
    restrictions with strict precedence (SPEC-v0.2 §3.3)."""
    environ = os.environ if env is None else env
    workspace_dir = resolve_workspace_dir(cwd)
    home_dir = resolve_home_dir(environ)
    state_dir = resolve_drongo_state_dir(environ)

    if cli_profile is not None:
        if not cli_profile:
            raise ConfigError("CLI '--profile' must not be empty.")
        user_profile_name = cli_profile
        user_source = "cli:--profile"
        _require_defined_profile(config, user_profile_name, source=user_source)
    elif environ.get("DRONGO_PROFILE"):
        user_profile_name = environ["DRONGO_PROFILE"]
        user_source = "env:DRONGO_PROFILE"
        _require_defined_profile(config, user_profile_name, source=user_source)
    else:
        trusted_profile = lookup_trusted_workspace_profile(state_dir, workspace_dir, read_only=read_only)
        if trusted_profile is not None:
            user_profile_name = trusted_profile
            user_source = "trusted-workspaces.json"
            _require_defined_profile(config, user_profile_name, source=user_source)
        else:
            user_profile_name = config.defaults.profile
            user_source = "defaults.profile"
            _require_defined_profile(config, user_profile_name, source=user_source)

    user_policy = config.profiles[user_profile_name].to_policy()

    ws_path = find_workspace_config(workspace_dir, home=home_dir)
    ws_config: WorkspaceConfig | None = None
    ws_policy = None
    ws_profile_name: str | None = None

    if ws_path is not None:
        ws_config = load_workspace_config(ws_path)
        for name in (ws_config.extra_sandbox_resources.keys() | ws_config.extra_sandbox_seccomp.keys()
                     | ws_config.extra_egress_allowlist.keys()):
            if name not in config.servers:
                raise ConfigError("Unknown server in workspace sandbox overrides.")
            workspace_launch_server(config.servers[name], ws_config)
        if ws_config.profile is not None:
            _require_defined_profile(
                config,
                ws_config.profile,
                source=f"workspace:{ws_path}",
            )
            ws_profile_name = ws_config.profile
            ws_policy = config.profiles[ws_profile_name].to_policy()

    effective_policy = EffectivePolicy(
        user_profile=user_policy,
        workspace_profile=ws_policy,
        extra_deny=ws_config.extra_deny if ws_config else (),
        extra_require_approval=ws_config.extra_require_approval if ws_config else (),
        extra_param_rules=ws_config.extra_param_rules if ws_config else (),
        resource_rules=config.resource_rules,
        prompt_rules=config.prompt_rules,
        extra_resource_rules=ws_config.extra_resource_rules if ws_config else (),
        extra_prompt_rules=ws_config.extra_prompt_rules if ws_config else (),
    )

    return ResolvedEffectiveConfig(
        workspace_dir=workspace_dir,
        workspace_config=ws_config,
        user_profile_name=user_profile_name,
        user_profile_source=user_source,
        workspace_profile_name=ws_profile_name,
        effective_policy=effective_policy,
    )
