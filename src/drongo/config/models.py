"""Immutable configuration and effective policy resolution models."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from drongo.config.paths import expand_placeholders
from drongo.config.redaction import RedactionRule
from drongo.policy import EffectivePolicy, ProfilePolicy
from drongo.policy.parameters import ParamRule
from drongo.policy.targets import TargetRule
from drongo.policy.seccomp import SeccompPolicy
from drongo.policy.network import EgressAllowlist

#: Remote upstream transports (SPEC-v0.3 §2.1). stdio remains the default.
REMOTE_TRANSPORTS: frozenset[str] = frozenset({"streamable_http", "sse"})

#: Default pool-instance idle reclaim budget (SPEC-v0.3 §7.1).
DEFAULT_DAEMON_IDLE_TTL_MS = 300000
DEFAULT_MAX_LEASE_TTL_MS = 3600000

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
    max_lease_ttl_ms: int = DEFAULT_MAX_LEASE_TTL_MS
    require_sandbox: bool = False


@dataclass(frozen=True, slots=True)
class IntegrityConfig:
    guarantee: str
    package_manager: str | None = None
    oci_digest: str | None = None
    binary_digests: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SandboxConfig:
    enabled: bool = False
    network: str = "none"
    ro_paths: tuple[str, ...] = ()
    rw_paths: tuple[str, ...] = ()
    deny_paths: tuple[str, ...] = ()
    env_passthrough: tuple[str, ...] = ()
    resources: dict[str, int] = field(default_factory=dict)
    seccomp: SeccompPolicy | None = None
    egress_allowlist: EgressAllowlist | None = None


@dataclass(frozen=True, slots=True)
class OAuthConfig:
    enabled: bool
    issuer: str
    client_id: str
    client_secret: str | None
    scopes: tuple[str, ...]
    token_store: str
    refresh_margin_sec: int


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
    # v0.3 remote-upstream fields (SPEC-v0.3 §2, §7.2). Only valid for
    # transport in {"streamable_http", "sse"}; rejected for stdio at load time.
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    tls_spki_sha256: str | None = None
    ca_bundle: str | None = None
    allow_insecure_http: bool = False
    sandbox: SandboxConfig | None = None
    oauth: OAuthConfig | None = None
    egress_allowlist: EgressAllowlist | None = None
    redaction: tuple[RedactionRule, ...] = ()

    @property
    def is_remote(self) -> bool:
        return self.transport in REMOTE_TRANSPORTS

    @property
    def egress(self) -> EgressAllowlist | None:
        return self.sandbox.egress_allowlist if self.sandbox is not None else self.egress_allowlist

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
    discovery_mode: str = "eager"
    param_rules: tuple[ParamRule, ...] = ()
    resource_rules: tuple[TargetRule, ...] = ()
    prompt_rules: tuple[TargetRule, ...] = ()

    def to_policy(self) -> ProfilePolicy:
        return ProfilePolicy(
            name=self.name,
            servers=frozenset(self.servers),
            allow=self.allow,
            deny=self.deny,
            require_approval=self.require_approval,
            param_rules=self.param_rules,
            resource_rules=self.resource_rules,
            prompt_rules=self.prompt_rules,
        )


@dataclass(frozen=True, slots=True)
class ClientConfig:
    name: str
    enabled: bool
    adapter: str
    config_path: dict[str, str]
    root_key: str | None = None


@dataclass(frozen=True, slots=True)
class DaemonHttpConfig:
    """Optional loopback-only HTTP listener for drongod (SPEC-v0.3 §3.2, §7.1)."""

    enabled: bool = False
    bind_host: str = "127.0.0.1"
    bind_port: int | None = None


@dataclass(frozen=True, slots=True)
class DaemonConfig:
    """drongod daemon block; whole block omitted means everything defaulted/off."""

    http: DaemonHttpConfig = field(default_factory=DaemonHttpConfig)
    idle_ttl_ms: int = DEFAULT_DAEMON_IDLE_TTL_MS


@dataclass(frozen=True, slots=True)
class DrongoConfig:
    schema_version: str
    defaults: DefaultsConfig
    servers: dict[str, ServerConfig]
    profiles: dict[str, ProfileConfig]
    clients: dict[str, ClientConfig]
    daemon: DaemonConfig = field(default_factory=DaemonConfig)
    resource_rules: tuple[TargetRule, ...] = ()
    prompt_rules: tuple[TargetRule, ...] = ()
    redaction: tuple[RedactionRule, ...] = ()


@dataclass(frozen=True, slots=True)
class WorkspaceConfig:
    path: Path
    schema_version: str
    profile: str | None
    extra_deny: tuple[str, ...]
    extra_require_approval: tuple[str, ...] = ()
    extra_param_rules: tuple[ParamRule, ...] = ()
    extra_resource_rules: tuple[TargetRule, ...] = ()
    extra_prompt_rules: tuple[TargetRule, ...] = ()
    extra_sandbox_resources: dict[str, dict[str, int]] = field(default_factory=dict)
    extra_sandbox_seccomp: dict[str, SeccompPolicy] = field(default_factory=dict)
    extra_egress_allowlist: dict[str, EgressAllowlist] = field(default_factory=dict)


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
