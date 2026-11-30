"""Strict YAML decoding, workspace config discovery, and lazy per-server secret resolution."""

from __future__ import annotations

import math
import os
import platform
import re
import sys
import urllib.parse
from collections.abc import Hashable, Mapping
from pathlib import Path
from typing import Any

import yaml

from drongo.config.errors import ConfigError
from drongo.config.fs import atomic_write_text
from drongo.config.models import (
    DEFAULT_DAEMON_IDLE_TTL_MS,
    DEFAULT_MAX_LEASE_TTL_MS,
    REMOTE_TRANSPORTS,
    ClientConfig,
    DaemonConfig,
    DaemonHttpConfig,
    DefaultsConfig,
    DrongoConfig,
    IntegrityConfig,
    OAuthConfig,
    ProfileConfig,
    SandboxConfig,
    ServerConfig,
    WorkspaceConfig,
)
from drongo.config.paths import (
    ALLOWED_PLACEHOLDERS,
    build_placeholder_context,
    expand_placeholders,
    resolve_home_dir,
    validate_placeholders,
)
from drongo.config.redaction import RedactionRule, compile_mask_pattern
from drongo.policy import validate_pattern
from drongo.policy.parameters import ParamRule, normalize_host
from drongo.policy.targets import TargetRule
from drongo.policy.presets import expand_presets, preset_recommendations
from drongo.policy.seccomp import SeccompPolicy
from drongo.policy.network import EgressAllowlist

SUPPORTED_SCHEMA_VERSION = "0.1"
SUPPORTED_LIST_CHANGED_MODES = frozenset({"strict", "reverify"})
SUPPORTED_GUARANTEES = frozenset(
    {"dev_unpinned", "version_pinned", "artifact_pinned", "environment_pinned"}
)
SUPPORTED_CLIENT_ADAPTERS = frozenset({
    "codex-toml", "claude-code", "vscode-mcp-json",
    "opencode", "antigravity", "zcode", "qoder", "pi", "hermes",
})
SUPPORTED_CLIENT_PLATFORMS = frozenset({"darwin", "linux"})
SUPPORTED_VSCODE_ROOT_KEYS = frozenset({"servers", "mcpServers"})

#: v0.3 increments (SPEC-v0.3 §2.1, §4.1, §5.1, §7).
SUPPORTED_TRANSPORTS = frozenset({"stdio"}) | REMOTE_TRANSPORTS
SUPPORTED_ISOLATION_MODES = frozenset(
    {"per-session", "per-workspace", "per-profile", "shared"}
)
DEFAULT_ISOLATION_MODE = "per-session"
SUPPORTED_DISCOVERY_MODES = frozenset({"eager", "progressive"})
DEFAULT_DISCOVERY_MODE = "eager"
#: Loopback hosts a remote insecure-http URL may target (SPEC-v0.3 §2.1).
LOOPBACK_URL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
#: Hosts drongod's optional HTTP listener may bind (SPEC-v0.3 §7.1).
LOOPBACK_BIND_HOSTS = frozenset({"127.0.0.1", "localhost"})

#: Watchdog default for one-shot approvals (SPEC-v0.2 §3.1, §5.4).
DEFAULT_APPROVAL_TIMEOUT_MS = 60000

_SECRET_REF_RE = re.compile(r"^env:[A-Za-z_][A-Za-z0-9_]*$")
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SANDBOX_PATH_ROOTS = frozenset("${" + name + "}" for name in ALLOWED_PLACEHOLDERS)
_SANDBOX_PATH_INVALID = re.compile(r"[\\\x00-\x1f\x7f\ud800-\udfff]")

MINIMAL_CONFIG_YAML = """schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers: {}

profiles:
  default:
    description: "Minimal fail-closed baseline"
    servers: []
    allow: []
    deny: []

clients:
  pi:
    enabled: false
    adapter: pi
    config_path:
      linux: "${HOME}/.pi/agent/mcp-adapter.json"
      darwin: "${HOME}/.pi/agent/mcp-adapter.json"
"""


class _StrictSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys."""


def _construct_mapping_no_duplicates(
    loader: _StrictSafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, Hashable):
            raise ConfigError(f"Unhashable YAML mapping key: {key!r}")
        if key in mapping:
            raise ConfigError(f"Duplicate YAML key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_duplicates,
)


def _load_yaml_mapping(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Unable to read configuration file '{path}': {exc}") from exc

    try:
        loaded = yaml.load(raw_text, Loader=_StrictSafeLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ConfigError(f"Invalid YAML in '{path}'{location}.") from None

    if not isinstance(loaded, dict):
        raise ConfigError(f"Configuration root in '{path}' must be a YAML mapping.")
    for key in loaded:
        if not isinstance(key, str):
            raise ConfigError(f"All YAML keys in '{path}' must be strings, got {key!r}.")
    return loaded


def _require_mapping(obj: Any, *, field_name: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ConfigError(f"Field '{field_name}' must be a mapping.")
    for key in obj:
        if not isinstance(key, str):
            raise ConfigError(f"Keys in '{field_name}' must be strings, got {key!r}.")
    return obj


def _require_non_empty_str(obj: Any, *, field_name: str) -> str:
    if not isinstance(obj, str) or not obj:
        raise ConfigError(f"Field '{field_name}' must be a non-empty string.")
    return obj


def _require_str(obj: Any, *, field_name: str) -> str:
    if not isinstance(obj, str):
        raise ConfigError(f"Field '{field_name}' must be a string.")
    return obj


def _require_bool(obj: Any, *, field_name: str) -> bool:
    if not isinstance(obj, bool):
        raise ConfigError(f"Field '{field_name}' must be a boolean.")
    return obj


def _require_positive_int(obj: Any, *, field_name: str) -> int:
    if isinstance(obj, bool) or not isinstance(obj, int) or obj <= 0:
        raise ConfigError(f"Field '{field_name}' must be a positive integer.")
    return obj


def _require_str_list(obj: Any, *, field_name: str) -> tuple[str, ...]:
    if not isinstance(obj, list):
        raise ConfigError(f"Field '{field_name}' must be a list of strings.")
    result: list[str] = []
    for idx, item in enumerate(obj):
        if not isinstance(item, str):
            raise ConfigError(f"Item '{field_name}[{idx}]' must be a string.")
        result.append(item)
    return tuple(result)


def _reject_unknown_keys(
    mapping: Mapping[str, Any],
    allowed: frozenset[str],
    *,
    field_name: str,
) -> None:
    unknown = set(mapping) - allowed
    if unknown:
        raise ConfigError(
            f"Unknown key(s) in '{field_name}': {sorted(unknown)}."
        )


def _require_keys(
    mapping: Mapping[str, Any],
    required: frozenset[str],
    *,
    field_name: str,
) -> None:
    missing = required - set(mapping)
    if missing:
        raise ConfigError(
            f"Missing required key(s) in '{field_name}': {sorted(missing)}."
        )


def init_config(drongo_home: Path, *, force: bool = False) -> Path:
    """Initialize DRONGO_HOME with the minimal valid drongo.yaml."""
    config_path = drongo_home / "drongo.yaml"
    if config_path.exists() and not force:
        raise ConfigError(
            f"Configuration already exists at '{config_path}' (use --force to overwrite)."
        )
    atomic_write_text(config_path, MINIMAL_CONFIG_YAML)
    return config_path


def _parse_defaults(
    raw_defaults: Any,
    placeholder_ctx: Mapping[str, str],
) -> DefaultsConfig:
    defaults_map = _require_mapping(raw_defaults, field_name="defaults")
    required = frozenset(
        {
            "profile",
            "on_unknown_tool",
            "on_drift",
            "on_list_changed",
            "probe_timeout_ms",
            "audit_log",
        }
    )
    allowed = required | {"approval_timeout_ms", "max_lease_ttl_ms", "require_sandbox"}
    _reject_unknown_keys(defaults_map, allowed, field_name="defaults")
    _require_keys(defaults_map, required, field_name="defaults")

    profile = _require_non_empty_str(defaults_map["profile"], field_name="defaults.profile")
    on_unknown_tool = _require_str(
        defaults_map["on_unknown_tool"], field_name="defaults.on_unknown_tool"
    )
    if on_unknown_tool != "deny":
        raise ConfigError("Field 'defaults.on_unknown_tool' must be 'deny' (fail-closed).")

    on_drift = _require_str(defaults_map["on_drift"], field_name="defaults.on_drift")
    if on_drift != "block":
        raise ConfigError("Field 'defaults.on_drift' must be 'block' in v0.1.")

    on_list_changed = _require_str(
        defaults_map["on_list_changed"], field_name="defaults.on_list_changed"
    )
    if on_list_changed not in SUPPORTED_LIST_CHANGED_MODES:
        raise ConfigError(
            f"Field 'defaults.on_list_changed' must be one of {sorted(SUPPORTED_LIST_CHANGED_MODES)}."
        )

    probe_timeout_ms = _require_positive_int(
        defaults_map["probe_timeout_ms"], field_name="defaults.probe_timeout_ms"
    )
    # Optional since M09 (SPEC-v0.2 §3.1): omitted keeps the frozen default.
    approval_timeout_ms = _require_positive_int(
        defaults_map.get("approval_timeout_ms", DEFAULT_APPROVAL_TIMEOUT_MS),
        field_name="defaults.approval_timeout_ms",
    )
    audit_log_raw = _require_non_empty_str(
        defaults_map["audit_log"], field_name="defaults.audit_log"
    )
    audit_log_expanded = expand_placeholders(
        audit_log_raw,
        placeholder_ctx,
        field_name="defaults.audit_log",
    )

    max_lease_ttl_ms = _require_positive_int(
        defaults_map.get("max_lease_ttl_ms", DEFAULT_MAX_LEASE_TTL_MS),
        field_name="defaults.max_lease_ttl_ms",
    )
    if max_lease_ttl_ms > 2**31 - 1:
        raise ConfigError("Field 'defaults.max_lease_ttl_ms' exceeds 2147483647.")
    return DefaultsConfig(
        profile=profile,
        on_unknown_tool=on_unknown_tool,
        on_drift=on_drift,
        on_list_changed=on_list_changed,
        probe_timeout_ms=probe_timeout_ms,
        approval_timeout_ms=approval_timeout_ms,
        audit_log_raw=audit_log_raw,
        audit_log=Path(audit_log_expanded),
        max_lease_ttl_ms=max_lease_ttl_ms,
        require_sandbox=_require_bool(
            defaults_map.get("require_sandbox", False), field_name="defaults.require_sandbox"
        ),
    )


def _parse_daemon(raw_daemon: Any) -> DaemonConfig:
    """Parse the optional daemon block (SPEC-v0.3 §7.1); absent means all defaults."""
    if raw_daemon is None:
        return DaemonConfig()
    dmap = _require_mapping(raw_daemon, field_name="daemon")
    allowed = frozenset({"http", "idle_ttl_ms"})
    _reject_unknown_keys(dmap, allowed, field_name="daemon")

    idle_ttl_ms = DEFAULT_DAEMON_IDLE_TTL_MS
    if "idle_ttl_ms" in dmap and dmap["idle_ttl_ms"] is not None:
        idle_ttl_ms = _require_positive_int(
            dmap["idle_ttl_ms"], field_name="daemon.idle_ttl_ms"
        )

    http = DaemonHttpConfig()
    if "http" in dmap and dmap["http"] is not None:
        hmap = _require_mapping(dmap["http"], field_name="daemon.http")
        h_allowed = frozenset({"enabled", "bind_host", "bind_port"})
        _reject_unknown_keys(hmap, h_allowed, field_name="daemon.http")

        enabled = False
        if "enabled" in hmap and hmap["enabled"] is not None:
            enabled = _require_bool(hmap["enabled"], field_name="daemon.http.enabled")

        bind_host = "127.0.0.1"
        if "bind_host" in hmap and hmap["bind_host"] is not None:
            bind_host = _require_non_empty_str(
                hmap["bind_host"], field_name="daemon.http.bind_host"
            )
        # Fail closed on any non-loopback bind host the moment it is written,
        # enabled or not (SPEC-v0.3 §7.1): a bad value must never sit dormant.
        if bind_host not in LOOPBACK_BIND_HOSTS:
            raise ConfigError(
                f"Field 'daemon.http.bind_host' must be one of {sorted(LOOPBACK_BIND_HOSTS)} "
                f"(loopback only), got {bind_host!r}."
            )

        bind_port: int | None = None
        if "bind_port" in hmap and hmap["bind_port"] is not None:
            bind_port = _require_positive_int(
                hmap["bind_port"], field_name="daemon.http.bind_port"
            )
            if bind_port > 65535:
                raise ConfigError(
                    f"Field 'daemon.http.bind_port' must be 1..65535, got {bind_port}."
                )
        if enabled and bind_port is None:
            raise ConfigError(
                "Field 'daemon.http.bind_port' is required when daemon.http.enabled is true."
            )

        http = DaemonHttpConfig(enabled=enabled, bind_host=bind_host, bind_port=bind_port)

    return DaemonConfig(http=http, idle_ttl_ms=idle_ttl_ms)


def _parse_integrity(raw_integrity: Any, *, server_name: str) -> IntegrityConfig:
    field = f"servers.{server_name}.integrity"
    imap = _require_mapping(raw_integrity, field_name=field)
    allowed = frozenset({"guarantee", "package_manager", "oci_digest", "binary_digests"})
    _reject_unknown_keys(imap, allowed, field_name=field)
    _require_keys(imap, frozenset({"guarantee"}), field_name=field)

    guarantee = _require_str(imap["guarantee"], field_name=f"{field}.guarantee")
    if guarantee not in SUPPORTED_GUARANTEES:
        raise ConfigError(
            f"Field '{field}.guarantee' must be one of {sorted(SUPPORTED_GUARANTEES)}."
        )

    package_manager: str | None = None
    if "package_manager" in imap and imap["package_manager"] is not None:
        package_manager = _require_non_empty_str(
            imap["package_manager"], field_name=f"{field}.package_manager"
        )

    oci_digest: str | None = None
    if "oci_digest" in imap and imap["oci_digest"] is not None:
        oci_digest = _require_non_empty_str(imap["oci_digest"], field_name=f"{field}.oci_digest")
        if not _DIGEST_RE.match(oci_digest):
            raise ConfigError(
                f"Field '{field}.oci_digest' must match 'sha256:<64-hex>'."
            )

    binary_digests: dict[str, str] = {}
    if "binary_digests" in imap and imap["binary_digests"] is not None:
        bd_map = _require_mapping(imap["binary_digests"], field_name=f"{field}.binary_digests")
        for platform_key, digest_val in bd_map.items():
            if "/" not in platform_key or not platform_key:
                raise ConfigError(
                    f"Key '{platform_key}' in '{field}.binary_digests' must be '<os>/<arch>'."
                )
            digest_str = _require_non_empty_str(
                digest_val, field_name=f"{field}.binary_digests.{platform_key}"
            )
            if not _DIGEST_RE.match(digest_str):
                raise ConfigError(
                    f"Field '{field}.binary_digests.{platform_key}' must match 'sha256:<64-hex>'."
                )
            binary_digests[platform_key] = digest_str

    return IntegrityConfig(
        guarantee=guarantee,
        package_manager=package_manager,
        oci_digest=oci_digest,
        binary_digests=binary_digests,
    )


_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

_STDIO_ONLY_FIELDS = frozenset({"command", "args", "env_allowlist", "env", "sandbox"})
_REMOTE_ONLY_FIELDS = frozenset({"url", "headers", "tls_spki_sha256", "ca_bundle", "allow_insecure_http", "oauth", "egress_allowlist"})


def _validate_remote_url(name: str, raw_url: str, *, allow_insecure_http: bool) -> None:
    """Enforce SPEC-v0.3 §2.1: https default, loopback-only http exemption, no userinfo."""
    field = f"servers.{name}.url"
    try:
        split = urllib.parse.urlsplit(raw_url)
        port = split.port  # raises ValueError on out-of-range ports
    except ValueError as exc:
        raise ConfigError(f"Field '{field}' is not a valid URL: {exc}") from exc

    scheme = split.scheme.lower()
    if scheme not in ("https", "http"):
        raise ConfigError(
            f"Field '{field}' must use https:// (or loopback http:// under explicit "
            f"allow_insecure_http), got scheme {scheme!r}."
        )
    host = (split.hostname or "").lower()
    if not host:
        raise ConfigError(f"Field '{field}' must contain a non-empty host.")
    if split.username is not None or split.password is not None:
        raise ConfigError(
            f"Field '{field}' must not contain userinfo credentials; put them in "
            f"'servers.{name}.secrets' instead."
        )
    if scheme == "https":
        return
    # scheme == "http": plaintext is only tolerated for loopback test endpoints.
    if not allow_insecure_http:
        raise ConfigError(
            f"Field '{field}' uses plaintext http://, which is rejected by default; "
            f"set servers.{name}.allow_insecure_http: true to exempt a loopback test endpoint."
        )
    if host not in LOOPBACK_URL_HOSTS:
        raise ConfigError(
            f"Field '{field}' may only use plaintext http:// against a loopback host "
            f"({sorted(LOOPBACK_URL_HOSTS)}), got {host!r}."
        )


def _parse_sandbox_resources(raw: Any, *, field: str) -> dict[str, int]:
    resources = _require_mapping(raw, field_name=field)
    maximums = {
        "max_pids": 2**31 - 1,
        "max_memory_mb": (2**53 - 1) // 2**20,
        "max_cpu_seconds": 2**31 - 1,
        "max_file_size_mb": (2**53 - 1) // 2**20,
        "max_open_files": 2**31 - 1,
    }
    _reject_unknown_keys(resources, frozenset(maximums), field_name=field)
    if not resources or sys.platform != "linux":
        raise ConfigError(f"Field '{field}' requires nonempty Linux sandbox limits.")
    for key, value in resources.items():
        if type(value) is not int or not 0 < value <= maximums[key]:
            raise ConfigError(f"Field '{field}.{key}' must be a positive integer within range.")
    return resources


def _parse_seccomp(raw: Any, *, field: str) -> SeccompPolicy:
    section = _require_mapping(raw, field_name=field)
    _reject_unknown_keys(section, frozenset({"profile", "deny_syscalls"}), field_name=field)
    if sys.platform != "linux" or sys.byteorder != "little" or sys.maxsize != 2**63 - 1:
        raise ConfigError(f"Field '{field}' requires a supported Linux native ABI.")
    profile = _require_str(section.get("profile", "default"), field_name=f"{field}.profile")
    names = _require_str_list(section.get("deny_syscalls", []), field_name=f"{field}.deny_syscalls")
    policy = SeccompPolicy(profile, tuple(sorted(set(names))))
    try:
        policy.numbers(platform.machine())
    except ValueError as exc:
        raise ConfigError(f"Field '{field}': {exc}") from exc
    return policy


def _parse_egress(raw: Any, *, field: str) -> EgressAllowlist:
    entries = _require_str_list(raw, field_name=field)
    try:
        return EgressAllowlist.parse(entries)
    except ValueError as exc:
        raise ConfigError(f"Field '{field}': {exc}") from exc


def _parse_sandbox(raw: Any, *, field: str, isolation: str) -> SandboxConfig:
    path_fields = ("ro_paths", "rw_paths", "deny_paths")
    sandbox = _require_mapping(raw, field_name=field)
    _reject_unknown_keys(
        sandbox, frozenset((*path_fields, "enabled", "network", "env_passthrough", "resources", "seccomp", "egress_allowlist")),
        field_name=field,
    )
    enabled = _require_bool(sandbox.get("enabled", False), field_name=f"{field}.enabled")
    network = _require_str(sandbox.get("network", "none"), field_name=f"{field}.network")
    if network not in {"none", "outbound"}:
        raise ConfigError(f"Field '{field}.network' must be 'none' or 'outbound'.")
    resources = {}
    if "resources" in sandbox:
        if not enabled:
            raise ConfigError(f"Field '{field}.resources' requires an enabled sandbox.")
        resources = _parse_sandbox_resources(sandbox["resources"], field=f"{field}.resources")

    seccomp = None
    if "seccomp" in sandbox:
        if not enabled:
            raise ConfigError(f"Field '{field}.seccomp' requires an enabled sandbox.")
        seccomp = _parse_seccomp(sandbox["seccomp"], field=f"{field}.seccomp")

    egress = None
    if "egress_allowlist" in sandbox:
        if not enabled or network != "outbound" or sys.platform != "linux":
            raise ConfigError(f"Field '{field}.egress_allowlist' requires an enabled outbound Linux sandbox.")
        egress = _parse_egress(sandbox["egress_allowlist"], field=f"{field}.egress_allowlist")

    paths: dict[str, tuple[str, ...]] = {}
    for key in path_fields:
        values = _require_str_list(sandbox.get(key, []), field_name=f"{field}.{key}")
        for index, value in enumerate(values):
            location = f"{field}.{key}[{index}]"
            root, _, rest = value.partition("/")
            if (
                not (value.startswith("/") or root in _SANDBOX_PATH_ROOTS)
                or value.startswith("//")
                or "${" in rest
                or ".." in value.split("/")
                or _SANDBOX_PATH_INVALID.search(value)
            ):
                raise ConfigError(
                    f"Field '{location}' must be an absolute POSIX path or begin with "
                    "an approved path placeholder, without traversal or invalid characters."
                )
            if root == "${WORKSPACE}" and isolation in {"per-profile", "shared"}:
                raise ConfigError(f"Field '{location}' cannot use ${{WORKSPACE}} with '{isolation}'.")
        paths[key] = values

    env_passthrough = _require_str_list(
        sandbox.get("env_passthrough", []), field_name=f"{field}.env_passthrough"
    )
    for index, name in enumerate(env_passthrough):
        if not _ENV_NAME_RE.fullmatch(name):
            raise ConfigError(
                f"Invalid environment variable name in '{field}.env_passthrough[{index}]'."
            )
    return SandboxConfig(
        enabled=enabled,
        network=network,
        ro_paths=paths["ro_paths"],
        rw_paths=paths["rw_paths"],
        deny_paths=paths["deny_paths"],
        env_passthrough=env_passthrough,
        resources=resources,
        seccomp=seccomp,
        egress_allowlist=egress,
    )


def _parse_oauth(raw: Any, *, field: str) -> OAuthConfig:
    oauth = _require_mapping(raw, field_name=field)
    required = frozenset({"issuer", "client_id"})
    _reject_unknown_keys(oauth, required | {
        "enabled", "client_secret", "scopes", "token_store", "refresh_margin_sec",
    }, field_name=field)
    _require_keys(oauth, required, field_name=field)
    enabled = _require_bool(oauth.get("enabled", False), field_name=f"{field}.enabled")
    issuer = _require_str(oauth["issuer"], field_name=f"{field}.issuer")
    try:
        parsed = urllib.parse.urlsplit(issuer)
        enabled_port = parsed.port is None or parsed.port > 0
        valid = parsed.scheme == "https" and parsed.hostname and enabled_port
    except ValueError:
        valid = False
    if not valid or any(ch.isspace() or ord(ch) < 32 for ch in issuer) or any(
        ch in issuer for ch in "?#@\\"
    ):
        raise ConfigError(f"Field '{field}.issuer' must be an HTTPS issuer URL without credentials, query or fragment.")
    for key in ("client_id", "client_secret"):
        if key in oauth and not (
            isinstance(oauth[key], str) and _SECRET_REF_RE.fullmatch(oauth[key])
        ):
            raise ConfigError(f"Field '{field}.{key}' must use an env: reference.")
    scopes = _require_str_list(oauth.get("scopes", []), field_name=f"{field}.scopes")
    if any(not re.fullmatch(r"[\x21\x23-\x5b\x5d-\x7e]+", scope) for scope in scopes):
        raise ConfigError(f"Field '{field}.scopes' contains an invalid scope.")
    store = _require_str(oauth.get("token_store", "default"), field_name=f"{field}.token_store")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", store):
        raise ConfigError(f"Field '{field}.token_store' must be a storage label of 1–64 ASCII letters, digits, underscores or hyphens.")
    margin = _require_positive_int(oauth.get("refresh_margin_sec", 60), field_name=f"{field}.refresh_margin_sec")
    return OAuthConfig(enabled, issuer, oauth["client_id"], oauth.get("client_secret"), tuple(sorted(set(scopes))), store, margin)



def _parse_redaction(raw: Any, *, field: str) -> tuple[RedactionRule, ...]:
    block = _require_mapping(raw, field_name=field)
    _reject_unknown_keys(block, frozenset({"rules", "placeholder"}), field_name=field)

    def marker(value: Any, location: str) -> str:
        if not isinstance(value, str) or not re.fullmatch(r"\[REDACTED(?::[A-Z0-9_]{1,32})?\]", value):
            raise ConfigError(f"Field '{location}' must be a fixed redaction marker.")
        return value

    default = marker(block.get("placeholder", "[REDACTED]"), f"{field}.placeholder")
    rules = block.get("rules", [])
    if not isinstance(rules, list) or len(rules) > 16:
        raise ConfigError(f"Field '{field}.rules' must be a list of at most 16 rules.")
    parsed: dict[str, RedactionRule] = {}
    for index, entry in enumerate(rules):
        location = f"{field}.rules[{index}]"
        rule = _require_mapping(entry, field_name=location)
        _reject_unknown_keys(rule, frozenset({"name", "pattern", "fields", "replacement"}), field_name=location)
        name = rule.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) or name in parsed:
            raise ConfigError(f"Field '{location}.name' must be a unique rule identifier.")
        if ("pattern" in rule) == ("fields" in rule):
            raise ConfigError(f"Field '{location}' requires exactly one of 'pattern' or 'fields'.")
        replacement = marker(rule.get("replacement", default), f"{location}.replacement")
        if "pattern" in rule:
            pattern = _require_str(rule["pattern"], field_name=f"{location}.pattern")
            try:
                compiled = compile_mask_pattern(pattern)
            except ValueError as exc:
                raise ConfigError(f"Field '{location}.pattern': {exc}.") from None
            parsed[name] = RedactionRule(name, replacement, pattern=compiled)
        else:
            fields = _require_str_list(rule["fields"], field_name=f"{location}.fields")
            if not 0 < len(fields) <= 32 or any(not 0 < len(key) <= 128 or not key.isprintable() for key in fields):
                raise ConfigError(f"Field '{location}.fields' requires 1–32 printable field names.")
            parsed[name] = RedactionRule(name, replacement, fields=frozenset(key.casefold() for key in fields))
    return tuple(parsed.values())


def _parse_server(name: str, raw_server: Any) -> ServerConfig:
    if not name or any(ch in name for ch in (".", "*", "?")) or any(ch.isspace() for ch in name):
        raise ConfigError(
            f"Invalid server name {name!r}: must be non-empty and free of '.', '*', '?', whitespace."
        )
    field = f"servers.{name}"
    smap = _require_mapping(raw_server, field_name=field)
    allowed = frozenset(
        {
            "transport",
            "command",
            "args",
            "env_allowlist",
            "env",
            "secrets",
            "integrity",
            "isolation",
            "url",
            "headers",
            "tls_spki_sha256",
            "ca_bundle",
            "allow_insecure_http",
            "sandbox",
            "oauth",
            "egress_allowlist",
            "redaction",
        }
    )
    required = frozenset({"integrity"})
    _reject_unknown_keys(smap, allowed, field_name=field)
    _require_keys(smap, required, field_name=field)

    transport = smap.get("transport", "stdio")
    transport = _require_str(transport, field_name=f"{field}.transport")
    if transport not in SUPPORTED_TRANSPORTS:
        raise ConfigError(
            f"Field '{field}.transport' must be one of {sorted(SUPPORTED_TRANSPORTS)}."
        )
    is_remote = transport in REMOTE_TRANSPORTS

    for bad_key in sorted(_STDIO_ONLY_FIELDS & set(smap)):
        if is_remote:
            raise ConfigError(
                f"Field '{field}.{bad_key}' only applies to stdio servers and must not be "
                f"set for remote transport '{transport}'."
            )
    for bad_key in sorted(_REMOTE_ONLY_FIELDS & set(smap)):
        if not is_remote:
            raise ConfigError(
                f"Field '{field}.{bad_key}' only applies to remote servers and must not be "
                f"set for stdio transport."
            )

    command = ""
    args: tuple[str, ...] = ()
    env_allowlist: tuple[str, ...] = ()
    env_map: dict[str, str] = {}
    if not is_remote:
        if "command" not in smap:
            raise ConfigError(f"Missing required key(s) in '{field}': ['command'].")
        command = _require_non_empty_str(smap["command"], field_name=f"{field}.command")
        validate_placeholders(command, field_name=f"{field}.command")

        args = _require_str_list(smap.get("args", []), field_name=f"{field}.args")
        for idx, arg in enumerate(args):
            validate_placeholders(arg, field_name=f"{field}.args[{idx}]")

        env_allowlist = _require_str_list(
            smap.get("env_allowlist", []), field_name=f"{field}.env_allowlist"
        )
        for idx, var_name in enumerate(env_allowlist):
            if not var_name or "=" in var_name or any(ch.isspace() for ch in var_name):
                raise ConfigError(
                    f"Invalid env var name in '{field}.env_allowlist[{idx}]': {var_name!r}"
                )

        if "env" in smap:
            raw_env = _require_mapping(smap["env"], field_name=f"{field}.env")
            for k, v in raw_env.items():
                if not k or "=" in k or any(ch.isspace() for ch in k):
                    raise ConfigError(f"Invalid env key '{k}' in '{field}.env'.")
                val = _require_str(v, field_name=f"{field}.env.{k}")
                validate_placeholders(val, field_name=f"{field}.env.{k}")
                env_map[k] = val

    secrets_map: dict[str, str] = {}
    if "secrets" in smap:
        raw_secrets = _require_mapping(smap["secrets"], field_name=f"{field}.secrets")
        for k, v in raw_secrets.items():
            if is_remote:
                # Remote secret keys are HTTP header names (RFC 7230 token charset).
                if not _HEADER_TOKEN_RE.match(k):
                    raise ConfigError(
                        f"Invalid HTTP header name {k!r} in '{field}.secrets'."
                    )
            elif not k or "=" in k or any(ch.isspace() for ch in k):
                raise ConfigError(f"Invalid secret target key '{k}' in '{field}.secrets'.")
            ref = _require_non_empty_str(v, field_name=f"{field}.secrets.{k}")
            if not _SECRET_REF_RE.match(ref):
                raise ConfigError(
                    f"Field '{field}.secrets.{k}' must use 'env:<ENV_VAR_NAME>' reference syntax."
                )
            secrets_map[k] = ref

    url: str | None = None
    headers_map: dict[str, str] = {}
    tls_spki_sha256: str | None = None
    ca_bundle: str | None = None
    allow_insecure_http = False
    if is_remote:
        if "url" not in smap:
            raise ConfigError(f"Missing required key(s) in '{field}': ['url'].")
        url = _require_non_empty_str(smap["url"], field_name=f"{field}.url")
        validate_placeholders(url, field_name=f"{field}.url")
        allow_insecure_http = _require_bool(
            smap.get("allow_insecure_http", False), field_name=f"{field}.allow_insecure_http"
        )
        _validate_remote_url(name, url, allow_insecure_http=allow_insecure_http)

        if "headers" in smap:
            raw_headers = _require_mapping(smap["headers"], field_name=f"{field}.headers")
            for k, v in raw_headers.items():
                if not _HEADER_TOKEN_RE.match(k):
                    raise ConfigError(
                        f"Invalid HTTP header name {k!r} in '{field}.headers'."
                    )
                val = _require_non_empty_str(
                    v, field_name=f"{field}.headers.{k}"
                )
                validate_placeholders(val, field_name=f"{field}.headers.{k}")
                headers_map[k] = val

        if "tls_spki_sha256" in smap and smap["tls_spki_sha256"] is not None:
            tls_spki_sha256 = _require_non_empty_str(
                smap["tls_spki_sha256"], field_name=f"{field}.tls_spki_sha256"
            )
            if not _DIGEST_RE.match(tls_spki_sha256):
                raise ConfigError(
                    f"Field '{field}.tls_spki_sha256' must match 'sha256:<64-hex>'."
                )
        if "ca_bundle" in smap and smap["ca_bundle"] is not None:
            ca_bundle = _require_non_empty_str(
                smap["ca_bundle"], field_name=f"{field}.ca_bundle"
            )
            validate_placeholders(ca_bundle, field_name=f"{field}.ca_bundle")

        overlap = sorted(set(headers_map) & set(secrets_map))
        if overlap:
            raise ConfigError(
                f"Header name(s) {overlap} appear in both '{field}.headers' and "
                f"'{field}.secrets'; credentials must live in secrets only."
            )

    integrity = _parse_integrity(smap["integrity"], server_name=name)

    isolation: str | None = None
    if "isolation" in smap and smap["isolation"] is not None:
        isolation = _require_non_empty_str(smap["isolation"], field_name=f"{field}.isolation")
        if isolation not in SUPPORTED_ISOLATION_MODES:
            raise ConfigError(
                f"Field '{field}.isolation' must be one of {sorted(SUPPORTED_ISOLATION_MODES)}."
            )
    else:
        isolation = DEFAULT_ISOLATION_MODE

    sandbox = (
        _parse_sandbox(smap["sandbox"], field=f"{field}.sandbox", isolation=isolation)
        if "sandbox" in smap
        else None
    )
    oauth = _parse_oauth(smap["oauth"], field=f"{field}.oauth") if "oauth" in smap else None
    if oauth is not None and oauth.enabled:
        if allow_insecure_http or any(key.lower() == "authorization" for key in headers_map.keys() | secrets_map.keys()):
            raise ConfigError(f"Field '{field}.oauth' requires HTTPS and exclusive control of Authorization.")
    return ServerConfig(
        name=name,
        transport=transport,
        command=command,
        args=args,
        env_allowlist=env_allowlist,
        env=env_map,
        secrets=secrets_map,
        integrity=integrity,
        isolation=isolation,
        url=url,
        headers=headers_map,
        tls_spki_sha256=tls_spki_sha256,
        ca_bundle=ca_bundle,
        allow_insecure_http=allow_insecure_http,
        sandbox=sandbox,
        oauth=oauth,
        egress_allowlist=(_parse_egress(smap["egress_allowlist"], field=f"{field}.egress_allowlist")
                          if "egress_allowlist" in smap else None),
        redaction=_parse_redaction(smap.get("redaction", {}), field=f"{field}.redaction"),
    )


def _require_tool_patterns(value: Any, *, field_name: str) -> tuple[str, ...]:
    patterns = _require_str_list(value, field_name=field_name)
    for idx, pattern in enumerate(patterns):
        try:
            validate_pattern(pattern)
        except ValueError as exc:
            raise ConfigError(f"Invalid pattern in '{field_name}[{idx}]': {exc}") from exc
    return patterns


def _parse_param_rules(raw: Any, *, field: str) -> tuple[ParamRule, ...]:
    if not isinstance(raw, list):
        raise ConfigError(f"Field '{field}' must be a list.")
    rules: dict[str, ParamRule] = {}
    fields = frozenset({"name", "tool", "argument", "operator", "value", "on_failure"})
    for index, entry in enumerate(raw):
        location = f"{field}[{index}]"
        rule = _require_mapping(entry, field_name=location)
        _reject_unknown_keys(rule, fields, field_name=location)
        _require_keys(rule, fields, field_name=location)
        name = _require_non_empty_str(rule["name"], field_name=f"{location}.name")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) or name in rules:
            raise ConfigError(f"Field '{location}.name' must be a unique rule identifier.")
        tool = _require_tool_patterns([rule["tool"]], field_name=f"{location}.tool")[0]
        argument = _require_non_empty_str(rule["argument"], field_name=f"{location}.argument")
        argument_path = tuple(argument.split("."))
        if any(not re.fullmatch(r"[A-Za-z0-9_-]+", key) for key in argument_path):
            raise ConfigError(f"Field '{location}.argument' must be a dotted object path.")
        failure = _require_str(rule["on_failure"], field_name=f"{location}.on_failure")
        if failure not in {"deny", "require_approval"}:
            raise ConfigError(f"Field '{location}.on_failure' must tighten access.")
        operator = _require_str(rule["operator"], field_name=f"{location}.operator")
        value = _parse_param_operand(operator, rule["value"], field=location)
        rules[name] = ParamRule(name, tool, argument_path, operator, value, failure)
    return tuple(rules.values())


def _is_rule_scalar(value: Any) -> bool:
    return value is None or type(value) in {str, bool, int} or (
        type(value) is float and math.isfinite(value)
    )


def _parse_param_operand(operator: str, value: Any, *, field: str) -> Any:
    match operator:
        case "path_under":
            if (
                isinstance(value, str)
                and (value.startswith("/") or value == "${WORKSPACE}" or value.startswith("${WORKSPACE}/"))
                and ".." not in value.split("/")
                and not any(char in value for char in ("\x00", "\\"))
                and "${" not in value.removeprefix("${WORKSPACE}")
            ):
                return value
        case "host_in" | "host_not_in":
            if isinstance(value, list) and value:
                hosts = tuple(normalize_host(host) if isinstance(host, str) else None for host in value)
                if all(host is not None for host in hosts):
                    return hosts
        case "equals":
            if _is_rule_scalar(value):
                return value
        case "in" | "not_in":
            if isinstance(value, list) and value and all(map(_is_rule_scalar, value)):
                return tuple(value)
        case "glob":
            if isinstance(value, str) and value and "\x00" not in value:
                return value
        case "max_length":
            if type(value) is int and value >= 0:
                return value
    raise ConfigError(f"Field '{field}' has an invalid operator or operand.")


def _parse_target_rules(raw: Any, *, field: str, resource: bool,
                        tightening: bool = False) -> tuple[TargetRule, ...]:
    if not isinstance(raw, list):
        raise ConfigError(f"Field '{field}' must be a list.")
    required = frozenset({"name", "server", "target", "decision"})
    rules: dict[str, TargetRule] = {}
    for index, entry in enumerate(raw):
        location = f"{field}[{index}]"
        rule = _require_mapping(entry, field_name=location)
        _require_keys(rule, required, field_name=location)
        _reject_unknown_keys(rule, required | {"assertions"}, field_name=location)
        name = _require_non_empty_str(rule["name"], field_name=f"{location}.name")
        server = _require_non_empty_str(rule["server"], field_name=f"{location}.server")
        target = _require_non_empty_str(rule["target"], field_name=f"{location}.target")
        decision = _require_str(rule["decision"], field_name=f"{location}.decision")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) or name in rules:
            raise ConfigError(f"Field '{location}.name' must be a unique rule identifier.")
        if not re.fullmatch(r"(?:\*|[A-Za-z0-9_-]+)", server) or any(ord(c) < 32 for c in target):
            raise ConfigError(f"Field '{location}' has an invalid server or target selector.")
        allowed = {"DENY", "REQUIRE_APPROVAL"} if tightening else {"DENY", "REQUIRE_APPROVAL", "ALLOW"}
        if decision not in allowed:
            raise ConfigError(f"Field '{location}.decision' must be one of {sorted(allowed)}.")
        checks = rule.get("assertions", [])
        if not isinstance(checks, list):
            raise ConfigError(f"Field '{location}.assertions' must be a list.")
        normalized = []
        for number, check in enumerate(checks):
            check_field = f"{location}.assertions[{number}]"
            check = _require_mapping(check, field_name=check_field)
            _reject_unknown_keys(check, frozenset({"argument", "operator", "value"}), field_name=check_field)
            normalized.append({**check, "name": str(number), "tool": "*", "on_failure": "deny"})
        assertions = _parse_param_rules(normalized, field=f"{location}.assertions")
        valid_paths = {("uri",), ("scheme",), ("host",), ("path",), ("server",)} if resource else {("name",), ("server",)}
        for check in assertions:
            if check.argument not in valid_paths and (resource or len(check.argument) != 2 or check.argument[0] != "arguments"):
                raise ConfigError(f"Field '{location}.assertions' references an unsupported argument.")
        rules[name] = TargetRule(name, server, target, decision, assertions)
    return tuple(rules.values())


def _parse_profile(
    name: str,
    raw_profile: Any,
    *,
    defined_servers: set[str],
) -> ProfileConfig:
    if not name or any(ch.isspace() for ch in name):
        raise ConfigError(f"Invalid profile name: {name!r}")
    field = f"profiles.{name}"
    pmap = _require_mapping(raw_profile, field_name=field)
    allowed = frozenset(
        {"description", "servers", "allow", "deny", "require_approval", "discovery_mode", "param_rules", "resource_rules", "prompt_rules"}
    )
    required = frozenset({"servers", "allow", "deny"})
    _reject_unknown_keys(pmap, allowed, field_name=field)
    _require_keys(pmap, required, field_name=field)

    description = ""
    if "description" in pmap:
        description = _require_str(pmap["description"], field_name=f"{field}.description")

    discovery_mode = DEFAULT_DISCOVERY_MODE
    if "discovery_mode" in pmap and pmap["discovery_mode"] is not None:
        discovery_mode = _require_str(
            pmap["discovery_mode"], field_name=f"{field}.discovery_mode"
        )
        if discovery_mode not in SUPPORTED_DISCOVERY_MODES:
            raise ConfigError(
                f"Field '{field}.discovery_mode' must be one of "
                f"{sorted(SUPPORTED_DISCOVERY_MODES)}."
            )

    servers = _require_str_list(pmap["servers"], field_name=f"{field}.servers")
    for srv in servers:
        if srv not in defined_servers:
            raise ConfigError(
                f"Profile '{name}' references undefined server '{srv}'."
            )

    allow = _require_tool_patterns(pmap["allow"], field_name=f"{field}.allow")

    deny = _require_tool_patterns(pmap["deny"], field_name=f"{field}.deny")
    if name == "default" and "*" in deny:
        raise ConfigError(
            "The 'default' profile must not contain wildcard '*' in 'deny' "
            "(built-in default-deny handles unmatched tools)."
        )
    return ProfileConfig(
        name=name,
        description=description,
        servers=servers,
        allow=allow,
        deny=deny,
        require_approval=_require_tool_patterns(
            pmap.get("require_approval", []), field_name=f"{field}.require_approval"
        ),
        discovery_mode=discovery_mode,
        param_rules=_parse_param_rules(pmap.get("param_rules", []), field=f"{field}.param_rules"),
        resource_rules=_parse_target_rules(pmap.get("resource_rules", []), field=f"{field}.resource_rules", resource=True),
        prompt_rules=_parse_target_rules(pmap.get("prompt_rules", []), field=f"{field}.prompt_rules", resource=False),
    )


def _parse_client(name: str, raw_client: Any) -> ClientConfig:
    field = f"clients.{name}"
    cmap = _require_mapping(raw_client, field_name=field)
    allowed = frozenset({"enabled", "adapter", "config_path", "root_key"})
    required = frozenset({"enabled", "adapter", "config_path"})
    _reject_unknown_keys(cmap, allowed, field_name=field)
    _require_keys(cmap, required, field_name=field)

    enabled = _require_bool(cmap["enabled"], field_name=f"{field}.enabled")
    adapter = _require_str(cmap["adapter"], field_name=f"{field}.adapter")
    if adapter not in SUPPORTED_CLIENT_ADAPTERS:
        raise ConfigError(
            f"Field '{field}.adapter' must be one of {sorted(SUPPORTED_CLIENT_ADAPTERS)}."
        )

    raw_paths = _require_mapping(cmap["config_path"], field_name=f"{field}.config_path")
    if not raw_paths:
        raise ConfigError(f"Field '{field}.config_path' must not be empty.")
    _reject_unknown_keys(
        raw_paths,
        SUPPORTED_CLIENT_PLATFORMS,
        field_name=f"{field}.config_path",
    )
    config_path: dict[str, str] = {}
    for platform_name, path_tmpl in raw_paths.items():
        tmpl = _require_non_empty_str(
            path_tmpl, field_name=f"{field}.config_path.{platform_name}"
        )
        validate_placeholders(tmpl, field_name=f"{field}.config_path.{platform_name}")
        config_path[platform_name] = tmpl

    root_key: str | None = None
    if "root_key" in cmap and cmap["root_key"] is not None:
        if adapter != "vscode-mcp-json":
            raise ConfigError(
                f"Field '{field}.root_key' is only valid for adapter 'vscode-mcp-json'."
            )
        root_key = _require_str(cmap["root_key"], field_name=f"{field}.root_key")
        if root_key not in SUPPORTED_VSCODE_ROOT_KEYS:
            raise ConfigError(
                f"Field '{field}.root_key' must be one of {sorted(SUPPORTED_VSCODE_ROOT_KEYS)}."
            )

    return ClientConfig(
        name=name,
        enabled=enabled,
        adapter=adapter,
        config_path=config_path,
        root_key=root_key,
    )


def load_config(
    config_path: Path,
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> DrongoConfig:
    """Strictly parse and validate drongo.yaml without eagerly resolving secret values."""
    return _parse_config(_expand_config(_load_yaml_mapping(config_path)), cwd=cwd, env=env)


def _expand_config(raw: dict[str, Any]) -> dict[str, Any]:
    try:
        return expand_presets(raw)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None


def load_config_preview(
    config_path: Path,
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    recommendations: bool = False,
) -> dict[str, Any]:
    """Return a validated user-scope document or its separate preset recommendations."""
    raw = _load_yaml_mapping(config_path)
    expanded = _expand_config(raw)
    _parse_config(expanded, cwd=cwd, env=env)
    return preset_recommendations(raw) if recommendations else expanded


def _parse_config(root: dict[str, Any], *, cwd: Path | None, env: Mapping[str, str] | None) -> DrongoConfig:
    allowed_top = frozenset(
        {"schema_version", "defaults", "servers", "profiles", "clients", "daemon", "resource_rules", "prompt_rules", "redaction"}
    )
    required_top = frozenset({"schema_version", "defaults", "servers", "profiles"})
    _reject_unknown_keys(root, allowed_top, field_name="root")
    _require_keys(root, required_top, field_name="root")

    schema_version = _require_str(root["schema_version"], field_name="schema_version")
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        raise ConfigError(
            f"Unsupported schema_version {schema_version!r}; expected {SUPPORTED_SCHEMA_VERSION!r}."
        )

    placeholder_ctx = build_placeholder_context(cwd=cwd, env=env)
    defaults = _parse_defaults(root["defaults"], placeholder_ctx)

    raw_servers = _require_mapping(root["servers"], field_name="servers")
    servers = {
        srv_name: _parse_server(srv_name, raw_srv)
        for srv_name, raw_srv in raw_servers.items()
    }
    if defaults.require_sandbox:
        for server in servers.values():
            if not server.is_remote and (server.sandbox is None or not server.sandbox.enabled):
                raise ConfigError(
                    f"Field 'servers.{server.name}.sandbox.enabled' must be true "
                    "when 'defaults.require_sandbox' is true."
                )

    raw_profiles = _require_mapping(root["profiles"], field_name="profiles")
    defined_servers = set(servers)
    profiles = {
        prof_name: _parse_profile(prof_name, raw_prof, defined_servers=defined_servers)
        for prof_name, raw_prof in raw_profiles.items()
    }
    if "default" not in profiles:
        raise ConfigError("Configuration must define a 'default' profile.")
    if defaults.profile not in profiles:
        raise ConfigError(
            f"Field 'defaults.profile' references undefined profile '{defaults.profile}'."
        )

    raw_clients = _require_mapping(root.get("clients", {}), field_name="clients")
    clients = {
        client_name: _parse_client(client_name, raw_client)
        for client_name, raw_client in raw_clients.items()
    }

    daemon = _parse_daemon(root.get("daemon"))

    return DrongoConfig(
        schema_version=schema_version,
        defaults=defaults,
        servers=servers,
        profiles=profiles,
        clients=clients,
        daemon=daemon,
        resource_rules=_parse_target_rules(root.get("resource_rules", []), field="resource_rules", resource=True),
        prompt_rules=_parse_target_rules(root.get("prompt_rules", []), field="prompt_rules", resource=False),
        redaction=_parse_redaction(root.get("redaction", {}), field="redaction"),
    )


def resolve_server_secrets(
    server: ServerConfig,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Lazily resolve 'env:<VAR>' secret references for a single target server."""
    environ = os.environ if env is None else env
    resolved: dict[str, str] = {}
    for target_key, ref in server.secrets.items():
        if not ref.startswith("env:"):
            raise ConfigError(
                f"Unsupported secret reference scheme for '{server.name}.{target_key}'."
            )
        var_name = ref[4:]
        if var_name not in environ:
            raise ConfigError(
                f"Missing host environment variable '{var_name}' required by "
                f"servers.{server.name}.secrets.{target_key}."
            )
        resolved[target_key] = environ[var_name]
    return resolved


def find_workspace_config(cwd: Path, home: Path | None = None) -> Path | None:
    """Walk upward from CWD to locate .drongo.yaml, stopping at .git or HOME."""
    current = Path(os.path.realpath(cwd))
    home_real = Path(os.path.realpath(resolve_home_dir() if home is None else home))
    bounded_by_home = current == home_real or current.is_relative_to(home_real)

    while True:
        candidate = current / ".drongo.yaml"
        if candidate.is_file():
            return candidate
        if (current / ".git").exists():
            return None
        if bounded_by_home and current == home_real:
            return None
        parent = current.parent
        if parent == current:
            return None
        current = parent


def load_workspace_config(path: Path) -> WorkspaceConfig:
    """Strictly parse workspace .drongo.yaml, forbidding 'allow'."""
    root = _load_yaml_mapping(path)
    if "allow" in root:
        raise ConfigError(
            f"Workspace config '{path}' must not contain 'allow' field."
        )

    allowed = frozenset({
        "schema_version", "profile", "extra_deny", "extra_require_approval", "extra_param_rules", "extra_resource_rules", "extra_prompt_rules", "extra_sandbox_resources", "extra_sandbox_seccomp", "extra_egress_allowlist",
    })
    _reject_unknown_keys(root, allowed, field_name=str(path))
    _require_keys(root, frozenset({"schema_version"}), field_name=str(path))

    schema_version = _require_str(root["schema_version"], field_name="schema_version")
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        raise ConfigError(
            f"Unsupported workspace schema_version {schema_version!r} in '{path}'."
        )

    profile: str | None = None
    if "profile" in root and root["profile"] is not None:
        profile = _require_non_empty_str(root["profile"], field_name="profile")

    return WorkspaceConfig(
        path=path,
        schema_version=schema_version,
        profile=profile,
        extra_deny=_require_tool_patterns(root.get("extra_deny", []), field_name="extra_deny"),
        extra_require_approval=_require_tool_patterns(
            root.get("extra_require_approval", []), field_name="extra_require_approval"
        ),
        extra_param_rules=_parse_param_rules(
            root.get("extra_param_rules", []), field="extra_param_rules"
        ),
        extra_resource_rules=_parse_target_rules(root.get("extra_resource_rules", []), field="extra_resource_rules", resource=True, tightening=True),
        extra_prompt_rules=_parse_target_rules(root.get("extra_prompt_rules", []), field="extra_prompt_rules", resource=False, tightening=True),
        extra_egress_allowlist={
            name: _parse_egress(entries, field=f"extra_egress_allowlist.{name}")
            for name, entries in _require_mapping(
                root.get("extra_egress_allowlist", {}), field_name="extra_egress_allowlist"
            ).items()
        },
        extra_sandbox_seccomp={
            name: _parse_seccomp(policy, field=f"extra_sandbox_seccomp.{name}")
            for name, policy in _require_mapping(
                root.get("extra_sandbox_seccomp", {}), field_name="extra_sandbox_seccomp"
            ).items()
        },
        extra_sandbox_resources={
            name: _parse_sandbox_resources(limits, field=f"extra_sandbox_resources.{name}")
            for name, limits in _require_mapping(
                root.get("extra_sandbox_resources", {}), field_name="extra_sandbox_resources"
            ).items()
        },
    )
