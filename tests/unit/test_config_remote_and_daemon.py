"""Unit tests for v0.3 config increments: daemon block, remote servers, isolation, discovery."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from drongo.config import (
    DEFAULT_DAEMON_IDLE_TTL_MS,
    ConfigError,
    load_config,
)

_BASE_DEFAULTS = """\
defaults:
  profile: "default"
  on_unknown_tool: "deny"
  on_drift: "block"
  on_list_changed: "reverify"
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"
"""

_BASE_PROFILE = """\
profiles:
  default:
    servers: ["filesystem"]
    allow: ["filesystem.*"]
    deny: []
"""


def _config(servers_yaml: str, *, daemon_yaml: str = "", profiles: str | None = None) -> str:
    if profiles is None:
        names = re.findall(r"^  ([A-Za-z0-9_-]+):", servers_yaml, flags=re.M)
        profiles = (
            "profiles:\n"
            "  default:\n"
            "    servers: [" + ", ".join(f'"{n}"' for n in names) + "]\n"
            '    allow: ["*"]\n'
            "    deny: []\n"
        )
    text = 'schema_version: "0.1"\n\n' + _BASE_DEFAULTS + "\n"
    if daemon_yaml:
        text += daemon_yaml.rstrip("\n") + "\n\n"
    text += "servers:\n" + servers_yaml.rstrip("\n") + "\n\n"
    text += profiles.rstrip("\n") + "\n\nclients: {}\n"
    return text


def _load(tmp_path: Path, text: str):
    cfg_path = tmp_path / "drongo.yaml"
    cfg_path.write_text(text, encoding="utf-8")
    return load_config(cfg_path, cwd=tmp_path, env={"HOME": str(tmp_path)})


def _remote_server(extra: str = "", transport: str = "streamable_http") -> str:
    lines = [
        '  web:',
        f'    transport: "{transport}"',
        '    url: "https://mcp.example.com/mcp"',
        '    integrity:',
        '      guarantee: "dev_unpinned"',
    ]
    if extra:
        lines.append(extra.rstrip("\n"))
    return "\n".join(lines)


_STDIO_SERVER = (
    '  filesystem:\n'
    '    transport: "stdio"\n'
    '    command: "uvx"\n'
    '    args: ["mcp-server-filesystem==1.2.0"]\n'
    '    env_allowlist: ["PATH"]\n'
    '    integrity:\n'
    '      guarantee: "version_pinned"\n'
    '      package_manager: "uvx"\n'
)


# ---------------------------------------------------------------- daemon block


def test_daemon_block_defaults_when_absent(tmp_path: Path) -> None:
    cfg = _load(tmp_path, _config(_STDIO_SERVER))
    assert cfg.daemon.http.enabled is False
    assert cfg.daemon.http.bind_host == "127.0.0.1"
    assert cfg.daemon.http.bind_port is None
    assert cfg.daemon.idle_ttl_ms == DEFAULT_DAEMON_IDLE_TTL_MS


def test_daemon_block_explicit_values_and_null_subblock(tmp_path: Path) -> None:
    daemon = (
        'daemon:\n'
        '  http:\n'
        '    enabled: true\n'
        '    bind_host: "localhost"\n'
        '    bind_port: 8901\n'
        '  idle_ttl_ms: 1500\n'
    )
    cfg = _load(tmp_path, _config(_STDIO_SERVER, daemon_yaml=daemon))
    assert cfg.daemon.http.enabled is True
    assert cfg.daemon.http.bind_host == "localhost"
    assert cfg.daemon.http.bind_port == 8901
    assert cfg.daemon.idle_ttl_ms == 1500

    cfg = _load(tmp_path, _config(_STDIO_SERVER, daemon_yaml="daemon: null"))
    assert cfg.daemon.http.enabled is False


@pytest.mark.parametrize(
    "daemon_yaml",
    [
        'daemon:\n  http:\n    enabled: true\n    bind_host: "0.0.0.0"\n    bind_port: 8901\n',
        'daemon:\n  http:\n    enabled: false\n    bind_host: "0.0.0.0"\n',
        'daemon:\n  http:\n    enabled: false\n    bind_host: "192.168.1.10"\n',
        'daemon:\n  http:\n    enabled: false\n    bind_host: ""\n',
        'daemon:\n  http:\n    enabled: true\n    bind_host: "example.com"\n    bind_port: 8901\n',
        'daemon:\n  http:\n    enabled: true\n    bind_host: "127.0.0.1"\n    bind_port: 0\n',
        'daemon:\n  http:\n    enabled: true\n    bind_host: "127.0.0.1"\n    bind_port: 70000\n',
        'daemon:\n  http:\n    enabled: true\n    bind_host: "127.0.0.1"\n    bind_port: "8901"\n',
        'daemon:\n  http:\n    enabled: true\n    bind_host: "127.0.0.1"\n',
        'daemon:\n  idle_ttl_ms: 0\n',
        'daemon:\n  idle_ttl_ms: -1\n',
        'daemon:\n  idle_ttl_ms: 1.5\n',
        'daemon:\n  idle_ttl_ms: true\n',
        'daemon:\n  unknown_key: 1\n',
        'daemon:\n  http:\n    unknown: 1\n',
    ],
)
def test_daemon_block_fail_closed(tmp_path: Path, daemon_yaml: str) -> None:
    with pytest.raises(ConfigError):
        _load(tmp_path, _config(_STDIO_SERVER, daemon_yaml=daemon_yaml))


# ------------------------------------------------------------ remote transports


def test_remote_server_loads_with_defaults(tmp_path: Path) -> None:
    cfg = _load(tmp_path, _config(_remote_server()))
    server = cfg.servers["web"]
    assert server.transport == "streamable_http"
    assert server.is_remote is True
    assert server.url == "https://mcp.example.com/mcp"
    assert server.headers == {}
    assert server.secrets == {}
    assert server.tls_spki_sha256 is None
    assert server.ca_bundle is None
    assert server.allow_insecure_http is False
    assert server.isolation == "per-session"
    assert server.command == ""

    cfg = _load(
        tmp_path,
        _config(
            _remote_server(
                extra='    isolation: "shared"\n'
                '    headers:\n'
                '      X-Trace-Id: "abc"\n'
                '    secrets:\n'
                '      Authorization: "env:WEB_TOKEN"\n'
                '    tls_spki_sha256: "sha256:' + "a" * 64 + '"\n'
                '    ca_bundle: "${DRONGO_STATE_DIR}/ca.pem"\n'
            )
        ),
    )
    server = cfg.servers["web"]
    assert server.isolation == "shared"
    assert server.headers == {"X-Trace-Id": "abc"}
    assert server.secrets == {"Authorization": "env:WEB_TOKEN"}
    assert server.ca_bundle == "${DRONGO_STATE_DIR}/ca.pem"


def test_transport_defaults_to_stdio_when_omitted(tmp_path: Path) -> None:
    text = (
        'schema_version: "0.1"\n'
        "\n"
        + _BASE_DEFAULTS
        + "\nservers:\n"
        '  minimal:\n'
        '    command: "uvx"\n'
        '    args: ["mcp-server-filesystem==1.2.0"]\n'
        '    integrity:\n'
        '      guarantee: "version_pinned"\n'
        '      package_manager: "uvx"\n'
        "\n"
        "profiles:\n"
        "  default:\n"
        '    servers: ["minimal"]\n'
        '    allow: ["minimal.*"]\n'
        "    deny: []\n"
        "\n"
        "clients: {}\n"
    )
    cfg = _load(tmp_path, text)
    assert cfg.servers["minimal"].transport == "stdio"


def test_transport_must_be_sse_streamable_or_stdio(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="transport"):
        _load(tmp_path, _config(_remote_server(transport="websocket")))


def test_remote_rejects_stdio_only_fields(tmp_path: Path) -> None:
    for field, value in (
        ("command", '"uvx"'),
        ("args", '["x"]'),
        ("env_allowlist", '["PATH"]'),
        ("env", '{"A": "1"}'),
    ):
        extra = f"    {field}: {value}\n"
        with pytest.raises(ConfigError, match=field):
            _load(tmp_path, _config(_remote_server(extra=extra)))


def test_stdio_rejects_remote_only_fields(tmp_path: Path) -> None:
    variants = [
        '    url: "https://mcp.example.com/mcp"\n',
        '    headers:\n      X-Trace-Id: "abc"\n',
        '    tls_spki_sha256: "sha256:' + "a" * 64 + '"\n',
        '    ca_bundle: "/tmp/ca.pem"\n',
        '    allow_insecure_http: true\n',
    ]
    for extra in variants:
        with pytest.raises(ConfigError):
            _load(tmp_path, _config(_STDIO_SERVER + extra))


@pytest.mark.parametrize(
    "url",
    [
        "http://mcp.example.com/mcp",  # plaintext remote host
        "http://192.168.1.10:8080/mcp",  # plaintext non-loopback
        "https://user:secret@mcp.example.com/mcp",  # userinfo
        'ftp://mcp.example.com/mcp'.replace("ftp", "gopher"),  # unknown scheme
        "https://",  # empty host
    ],
)
def test_remote_url_fail_closed_by_default(tmp_path: Path, url: str) -> None:
    with pytest.raises(ConfigError):
        _load(tmp_path, _config(_remote_server().replace("https://mcp.example.com/mcp", url)))


def test_plaintext_http_requires_exemption_and_loopback(tmp_path: Path) -> None:
    # Loopback http without the explicit exemption -> rejected
    with pytest.raises(ConfigError, match="allow_insecure_http"):
        _load(
            tmp_path,
            _config(_remote_server().replace("https://mcp.example.com/mcp", "http://127.0.0.1:8080/mcp")),
        )
    # Exemption + loopback -> accepted
    extra = '    allow_insecure_http: true\n'
    cfg = _load(
        tmp_path,
        _config(_remote_server(extra=extra).replace("https://mcp.example.com/mcp", "http://localhost:8080/mcp")),
    )
    assert cfg.servers["web"].url == "http://localhost:8080/mcp"
    # Exemption + non-loopback -> still rejected
    with pytest.raises(ConfigError, match="loopback"):
        _load(
            tmp_path,
            _config(_remote_server(extra=extra).replace("https://mcp.example.com/mcp", "http://10.0.0.5/mcp")),
        )


def test_header_names_and_secret_conflicts(tmp_path: Path) -> None:
    # Invalid header token in headers
    with pytest.raises(ConfigError, match="header"):
        _load(tmp_path, _config(_remote_server(extra='    headers:\n      "Bad Header": "x"\n')))
    # Invalid header token as a secrets key (remote: keys are header names)
    with pytest.raises(ConfigError, match="header"):
        _load(tmp_path, _config(_remote_server(extra='    secrets:\n      "Bad Header": "env:T"\n')))
    # Empty header value
    with pytest.raises(ConfigError, match="headers.X-Empty"):
        _load(tmp_path, _config(_remote_server(extra='    headers:\n      X-Empty: ""\n')))
    # Same header in headers and secrets -> conflict
    dup = '    headers:\n      Authorization: "static"\n    secrets:\n      Authorization: "env:T"\n'
    with pytest.raises(ConfigError, match="secrets only"):
        _load(tmp_path, _config(_remote_server(extra=dup)))
    # Malformed tls digest
    with pytest.raises(ConfigError, match="sha256"):
        _load(tmp_path, _config(_remote_server(extra='    tls_spki_sha256: "sha256:abc"\n')))


# ------------------------------------------------- isolation and discovery mode


@pytest.mark.parametrize("mode", ["per-session", "per-workspace", "per-profile", "shared"])
def test_isolation_accepts_the_four_modes(tmp_path: Path, mode: str) -> None:
    cfg = _load(tmp_path, _config(_STDIO_SERVER + f'    isolation: "{mode}"\n'))
    assert cfg.servers["filesystem"].isolation == mode


@pytest.mark.parametrize("mode", ["per_workspace", "peridentity", "session", "", "*"])
def test_isolation_rejects_unknown_values(tmp_path: Path, mode: str) -> None:
    if mode == "":
        extra = '    isolation: ""\n'
    else:
        extra = f'    isolation: "{mode}"\n'
    with pytest.raises(ConfigError, match="isolation"):
        _load(tmp_path, _config(_STDIO_SERVER + extra))


def test_discovery_mode_default_and_validation(tmp_path: Path) -> None:
    cfg = _load(tmp_path, _config(_STDIO_SERVER))
    assert cfg.profiles["default"].discovery_mode == "eager"

    cfg = _load(
        tmp_path,
        _config(
            _STDIO_SERVER,
            profiles=(
                'profiles:\n'
                '  default:\n'
                '    servers: ["filesystem"]\n'
                '    allow: ["filesystem.*"]\n'
                '    deny: []\n'
                '    discovery_mode: "progressive"\n'
            ),
        ),
    )
    assert cfg.profiles["default"].discovery_mode == "progressive"

    with pytest.raises(ConfigError, match="discovery_mode"):
        _load(
            tmp_path,
            _config(
                _STDIO_SERVER,
                profiles=(
                    'profiles:\n'
                    '  default:\n'
                    '    servers: ["filesystem"]\n'
                    '    allow: ["filesystem.*"]\n'
                    '    deny: []\n'
                    '    discovery_mode: "lazy"\n'
                ),
            ),
        )
