"""Unit tests for drongo.config.loader and placeholder/path resolution."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from drongo.config import (
    EXIT_CONFIG_ERROR,
    ConfigError,
    find_workspace_config,
    load_config,
    load_workspace_config,
    resolve_drongo_home,
    resolve_drongo_state_dir,
    resolve_server_secrets,
    resolve_xdg_config_home,
)


SPEC_SAMPLE_YAML = """schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers:
  filesystem:
    transport: "stdio"
    command: "uvx"
    args:
      - "mcp-server-filesystem==1.2.0"
      - "${WORKSPACE}"
    env_allowlist: ["PATH", "LANG"]
    env:
      MCP_FS_READONLY: "true"
    integrity:
      guarantee: "version_pinned"
      package_manager: "uvx"
    isolation: "per-workspace"

  github:
    transport: "stdio"
    command: "npx"
    args:
      - "-y"
      - "@modelcontextprotocol/server-github@0.6.2"
    env_allowlist: ["PATH", "HOME"]
    secrets:
      GITHUB_PERSONAL_ACCESS_TOKEN: "env:GITHUB_PAT"
    integrity:
      guarantee: "artifact_pinned"
      package_manager: "oci"
      oci_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      binary_digests:
        "linux/amd64": "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    isolation: "shared"

profiles:
  default:
    description: "最小权限只读基线"
    servers: ["filesystem"]
    allow:
      - "filesystem.read_*"
      - "filesystem.list_*"
    deny: []

  coding:
    description: "代码阅读与仓库检索"
    servers: ["filesystem", "github"]
    allow:
      - "filesystem.read_*"
      - "filesystem.list_*"
      - "github.get_*"
    deny:
      - "filesystem.delete_*"

clients:
  codex:
    enabled: true
    adapter: "codex-toml"
    config_path:
      darwin: "${HOME}/.codex/config.toml"
      linux: "${HOME}/.codex/config.toml"
  claude_code:
    enabled: true
    adapter: "claude-code"
    config_path:
      darwin: "${HOME}/.claude.json"
      linux: "${HOME}/.claude.json"
  vscode:
    enabled: true
    adapter: "vscode-mcp-json"
    root_key: "servers"
    config_path:
      darwin: "${HOME}/Library/Application Support/Code/User/mcp.json"
      linux: "${HOME}/.config/Code/User/mcp.json"
"""


def test_load_spec_sample_config_and_lazy_secrets(tmp_path: Path) -> None:
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(SPEC_SAMPLE_YAML, encoding="utf-8")

    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir()
    env = {"HOME": str(tmp_path / "home")}

    # Must succeed even when GITHUB_PAT is unset in env (lazy secret resolution)
    cfg = load_config(cfg_path, cwd=ws_dir, env=env)
    assert cfg.schema_version == "0.1"
    assert cfg.defaults.audit_log == tmp_path / "home" / ".local" / "state" / "drongo" / "audit.jsonl"
    # Raw template args stay unexpanded on ServerConfig for cross-platform L1 hashing
    assert cfg.servers["filesystem"].args == ("mcp-server-filesystem==1.2.0", "${WORKSPACE}")
    assert cfg.servers["github"].integrity.oci_digest is not None
    assert "linux/amd64" in cfg.servers["github"].integrity.binary_digests

    # Missing secret fails closed only when resolving that target server
    with pytest.raises(ConfigError, match="GITHUB_PAT"):
        resolve_server_secrets(cfg.servers["github"], env=env)

    # Error message must not expose unrelated env values; valid resolution returns secret
    resolved = resolve_server_secrets(
        cfg.servers["github"],
        env={**env, "GITHUB_PAT": "ghp_super_secret_value"},
    )
    assert resolved == {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_super_secret_value"}


def test_xdg_and_state_dir_fallback_chain() -> None:
    home_env = {"HOME": "/tmp/fakehome"}
    assert resolve_xdg_config_home(home_env) == Path("/tmp/fakehome/.config")
    assert resolve_drongo_home(home_env) == Path("/tmp/fakehome/.config/drongo")
    assert resolve_drongo_state_dir(home_env) == Path("/tmp/fakehome/.local/state/drongo")

    xdg_env = {
        "HOME": "/tmp/fakehome",
        "XDG_CONFIG_HOME": "/tmp/cfg",
        "XDG_STATE_HOME": "/tmp/state",
    }
    assert resolve_drongo_home(xdg_env) == Path("/tmp/cfg/drongo")
    assert resolve_drongo_state_dir(xdg_env) == Path("/tmp/state/drongo")

    explicit_env = {**xdg_env, "DRONGO_HOME": "/tmp/dh", "DRONGO_STATE_DIR": "/tmp/ds"}
    assert resolve_drongo_home(explicit_env) == Path("/tmp/dh")
    assert resolve_drongo_state_dir(explicit_env) == Path("/tmp/ds")


@pytest.mark.parametrize(
    ("mutator", "desc"),
    [
        (lambda txt: txt.replace('schema_version: "0.1"', 'schema_version: 0.1'), "float version"),
        (lambda txt: txt + "\nunknown_top_key: 123\n", "unknown top key"),
        (lambda txt: txt.replace('on_unknown_tool: "deny"', 'on_unknown_tool: "allow"'), "non-deny unknown tool"),
        (lambda txt: txt.replace('on_drift: "block"', 'on_drift: "warn"'), "warn on_drift"),
        (lambda txt: txt.replace('deny: []', 'deny: ["*"]'), "default deny wildcard self-lock"),
        (lambda txt: txt.replace('${WORKSPACE}', '${UNSUPPORTED_VAR}'), "unknown placeholder"),
        (lambda txt: txt.replace('${WORKSPACE}', '${HOME'), "unclosed placeholder"),
        (lambda txt: txt.replace('"env:GITHUB_PAT"', '"literal_token"'), "non-env secret"),
        (lambda txt: txt.replace('MCP_FS_READONLY: "true"', 'MCP_FS_READONLY: true'), "non-string env"),
        (lambda txt: txt + "\ndefaults_extra:\n", "unknown key"),
    ],
)
def test_strict_config_rejects_invalid_specs(tmp_path: Path, mutator, desc: str) -> None:
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(mutator(SPEC_SAMPLE_YAML), encoding="utf-8")
    with pytest.raises(ConfigError, match="."):
        load_config(cfg_path, cwd=tmp_path, env={"HOME": str(tmp_path)})


def test_default_profile_allows_named_deny_rules(tmp_path: Path) -> None:
    updated_yaml = SPEC_SAMPLE_YAML.replace(
        '    allow:\n      - "filesystem.read_*"\n      - "filesystem.list_*"\n    deny: []',
        '    allow:\n      - "filesystem.*"\n    deny:\n      - "filesystem.delete_*"',
    )
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(updated_yaml, encoding="utf-8")
    cfg = load_config(cfg_path, cwd=tmp_path, env={"HOME": str(tmp_path)})
    assert cfg.profiles["default"].deny == ("filesystem.delete_*",)


def test_duplicate_yaml_keys_rejected(tmp_path: Path) -> None:
    dup_yaml = SPEC_SAMPLE_YAML + '\nschema_version: "0.1"\n'
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(dup_yaml, encoding="utf-8")
    with pytest.raises(ConfigError, match="Duplicate YAML key"):
        load_config(cfg_path, cwd=tmp_path, env={"HOME": str(tmp_path)})


def test_workspace_discovery_stops_at_git_and_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    # Forbidden parent above HOME has a .drongo.yaml -> must NEVER be read
    (tmp_path / ".drongo.yaml").write_text('schema_version: "0.1"\n', encoding="utf-8")

    # Case 1: inside HOME without .git -> stops at HOME, ignores tmp_path/.drongo.yaml
    work_no_git = home / "projects" / "app" / "src"
    work_no_git.mkdir(parents=True)
    assert find_workspace_config(work_no_git, home=home) is None

    # Case 2: .git boundary above subdir has no .drongo.yaml, while parent outside .git does
    outer = home / "outer"
    outer.mkdir()
    (outer / ".drongo.yaml").write_text('schema_version: "0.1"\n', encoding="utf-8")
    repo = outer / "repo"
    (repo / ".git").mkdir(parents=True)
    sub = repo / "pkg" / "deep"
    sub.mkdir(parents=True)
    assert find_workspace_config(sub, home=home) is None

    # Case 3: .drongo.yaml inside repo root IS found from deep subdir
    ws_file = repo / ".drongo.yaml"
    ws_file.write_text('schema_version: "0.1"\nextra_deny:\n  - "filesystem.write_*"\n', encoding="utf-8")
    found = find_workspace_config(sub, home=home)
    assert found == Path(os.path.realpath(ws_file))
    ws_cfg = load_workspace_config(found)
    assert ws_cfg.profile is None
    assert ws_cfg.extra_deny == ("filesystem.write_*",)


def test_profiles_take_an_optional_require_approval_list(tmp_path: Path) -> None:
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(SPEC_SAMPLE_YAML, encoding="utf-8")
    env = {"HOME": str(tmp_path), "DRONGO_STATE_DIR": str(tmp_path / "state")}

    # Omitted everywhere: v0.1 behaviour, nothing asks for approval.
    for profile in load_config(cfg_path, env=env).profiles.values():
        assert profile.require_approval == ()

    gated = SPEC_SAMPLE_YAML.replace(
        '    deny: []\n\n  coding:',
        '    deny: []\n    require_approval: ["filesystem.write_*"]\n\n  coding:',
    )
    cfg_path.write_text(gated, encoding="utf-8")
    default = load_config(cfg_path, env=env).profiles["default"]

    assert default.require_approval == ("filesystem.write_*",)
    assert default.to_policy().require_approval == ("filesystem.write_*",)
    assert default.deny == ()  # the default profile still must not carry deny rules
    assert default.allow == ("filesystem.read_*", "filesystem.list_*")


@pytest.mark.parametrize("value", ['"filesystem.*"', "null", "[42]", '["missing_dot"]'])
def test_require_approval_rejects_anything_but_a_list_of_valid_patterns(tmp_path: Path, value: str) -> None:
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(
        SPEC_SAMPLE_YAML.replace("    deny: []\n", f"    deny: []\n    require_approval: {value}\n"),
        encoding="utf-8",
    )

    with pytest.raises(ConfigError, match="require_approval") as exc_info:
        load_config(cfg_path, env={"HOME": str(tmp_path), "DRONGO_STATE_DIR": str(tmp_path / "state")})

    assert exc_info.value.exit_code == EXIT_CONFIG_ERROR


def test_workspace_config_takes_extra_require_approval_but_no_grant_field(tmp_path: Path) -> None:
    path = tmp_path / ".drongo.yaml"
    path.write_text(
        'schema_version: "0.1"\n'
        'extra_deny: ["filesystem.delete_*"]\n'
        'extra_require_approval: ["filesystem.write_*"]\n',
        encoding="utf-8",
    )
    workspace = load_workspace_config(path)
    assert workspace.extra_require_approval == ("filesystem.write_*",)
    assert workspace.extra_deny == ("filesystem.delete_*",)
    assert workspace.profile is None

    path.write_text('schema_version: "0.1"\n', encoding="utf-8")
    bare = load_workspace_config(path)
    assert bare.extra_require_approval == () and bare.extra_deny == ()

    # A workspace may tighten, never grant: both grant-shaped keys are refused.
    for field in ("allow", "require_approval"):
        path.write_text(f'schema_version: "0.1"\n{field}: ["*"]\n', encoding="utf-8")
        with pytest.raises(ConfigError, match=field) as exc_info:
            load_workspace_config(path)
        assert exc_info.value.exit_code == EXIT_CONFIG_ERROR

    path.write_text('schema_version: "0.1"\nextra_require_approval: "filesystem.*"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="extra_require_approval"):
        load_workspace_config(path)


@pytest.mark.parametrize(
    "mapping",
    [
        'sandbox: null',
        'sandbox: []',
        'sandbox: {enabled: "true"}',
        'sandbox: {network: null}',
        'sandbox: {unexpected: true}',
        'sandbox: {ro_paths: [""]}',
        'sandbox: {ro_paths: ["relative"]}',
        'sandbox: {ro_paths: ["//ambiguous/root"]}',
        'sandbox: {ro_paths: ["/tmp/../outside"]}',
        'sandbox: {ro_paths: ["${HOME}/../outside"]}',
        'sandbox: {ro_paths: ["${OTHER}/data"]}',
        'sandbox: {ro_paths: ["${HOME}suffix/data"]}',
        'sandbox: {ro_paths: ["/tmp/${WORKSPACE}"]}',
        'sandbox: {ro_paths: ["${HOME}/${XDG_CONFIG_HOME}"]}',
        'sandbox: {rw_paths: ["/tmp/\\0"]}',
        'sandbox: {deny_paths: ["/tmp/\\n"]}',
        'sandbox: {env_passthrough: ["/bin"]}',
        'sandbox: {env_passthrough: ["X=value"]}',
        'sandbox: {env_passthrough: ["X\\0"]}',
        'sandbox: {env_passthrough: [0]}',
    ],
)
def test_sandbox_rejects_invalid_fields(tmp_path: Path, mapping: str) -> None:
    path = tmp_path / "drongo.yaml"
    path.write_text(SPEC_SAMPLE_YAML.replace('  github:', f'    {mapping}\n\n  github:'))
    with pytest.raises(ConfigError, match=r"servers\.filesystem\.sandbox"):
        load_config(path)


def test_workspace_cannot_set_sandbox_configuration(tmp_path: Path) -> None:
    path = tmp_path / ".drongo.yaml"
    for setting in ('sandbox: {enabled: false}', 'require_sandbox: false', 'allow: []'):
        path.write_text(f'schema_version: "0.1"\n{setting}\n')
        with pytest.raises(ConfigError, match=setting.partition(":")[0]):
            load_workspace_config(path)
