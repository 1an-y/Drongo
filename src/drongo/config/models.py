"""Immutable configuration and effective policy resolution models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from drongo.config.paths import expand_placeholders
from drongo.policy import EffectivePolicy, ProfilePolicy


@dataclass(frozen=True, slots=True)
class DefaultsConfig:
    profile: str
    on_unknown_tool: str
    on_drift: str
    on_list_changed: str
    probe_timeout_ms: int
    approval_timeout_ms: int
    audit_log_raw: str
    audit_log: Path


@dataclass(frozen=True, slots=True)
class IntegrityConfig:
    guarantee: str
    package_manager: str | None = None
    oci_digest: str | None = None
    binary_digests: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ServerConfig:
    name: str
    transport: str
    command: str
    args: tuple[str, ...]
    env_allowlist: tuple[str, ...]
    env: dict[str, str]
    secrets: dict[str, str]
    integrity: IntegrityConfig
    isolation: str | None = None

    def expand_command(self, context: Mapping[str, str]) -> str:
        return expand_placeholders(
            self.command,
            context,
            field_name=f"servers.{self.name}.command",
        )

    def expand_args(self, context: Mapping[str, str]) -> tuple[str, ...]:
        return tuple(
            expand_placeholders(
                arg,
                context,
                field_name=f"servers.{self.name}.args[{idx}]",
            )
            for idx, arg in enumerate(self.args)
        )

    def expand_env(self, context: Mapping[str, str]) -> dict[str, str]:
        return {
            key: expand_placeholders(
                val,
                context,
                field_name=f"servers.{self.name}.env.{key}",
            )
            for key, val in self.env.items()
        }


@dataclass(frozen=True, slots=True)
class ProfileConfig:
    name: str
    description: str
    servers: tuple[str, ...]
    allow: tuple[str, ...]
    deny: tuple[str, ...]
    require_approval: tuple[str, ...] = ()

    def to_policy(self) -> ProfilePolicy:
        return ProfilePolicy(
            name=self.name,
            servers=frozenset(self.servers),
            allow=self.allow,
            deny=self.deny,
            require_approval=self.require_approval,
        )


@dataclass(frozen=True, slots=True)
class ClientConfig:
    name: str
    enabled: bool
    adapter: str
    config_path: dict[str, str]
    root_key: str | None = None


@dataclass(frozen=True, slots=True)
class DrongoConfig:
    schema_version: str
    defaults: DefaultsConfig
    servers: dict[str, ServerConfig]
    profiles: dict[str, ProfileConfig]
    clients: dict[str, ClientConfig]


@dataclass(frozen=True, slots=True)
class WorkspaceConfig:
    path: Path
    schema_version: str
    profile: str | None
    extra_deny: tuple[str, ...]
    extra_require_approval: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ResolvedEffectiveConfig:
    workspace_dir: Path
    workspace_config: WorkspaceConfig | None
    user_profile_name: str
    user_profile_source: str
    workspace_profile_name: str | None
    effective_policy: EffectivePolicy

    @property
    def effective_servers(self) -> frozenset[str]:
        return self.effective_policy.effective_servers
