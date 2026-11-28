"""Shared helpers for the v0.3 remote-upstream Golden Tests (GT-49..GT-51).

The loopback MCP test server lives in `tests/remote_mcp_server.py`; these helpers
build the drongo.yaml server blocks and profiles the sandbox harness needs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from conftest import DrongoSandbox
from remote_mcp_server import CERT_PATH, spki_pin

TOKEN = "Bearer super-secret-remote-token-42"


def remote_server_yaml(
    name: str,
    base_url: str,
    path: str = "/mcp",
    *,
    transport: str = "streamable_http",
    secrets: dict[str, str] | None = None,
    tls: bool = False,
    wrong_pin: bool = False,
    include_ca: bool = False,
) -> str:
    """A remote server block pointing at the loopback test server."""
    lines = [
        f"  {name}:",
        f'    transport: "{transport}"',
        f'    url: "{base_url}{path}"',
        '    allow_insecure_http: true',
    ]
    if secrets:
        lines.append("    secrets:")
        for header, ref in sorted(secrets.items()):
            lines.append(f'      {header}: "{ref}"')
    if tls:
        pin = "sha256:" + "0" * 64 if wrong_pin else spki_pin()
        lines.append(f'    tls_spki_sha256: "{pin}"')
        if include_ca:
            lines.append(f'    ca_bundle: "{CERT_PATH}"')
    lines += [
        "    integrity:",
        '      guarantee: "dev_unpinned"',
    ]
    return "\n".join(lines) + "\n"


def remote_profiles_yaml(server: str, allow: list[str], require_approval: list[str]) -> str:
    lines = [
        "  default:",
        '    description: "Remote upstream baseline"',
        f'    servers: ["{server}"]',
        "    allow:",
        *[f'      - "{pattern}"' for pattern in allow],
        "    deny: []",
    ]
    if require_approval:
        lines.append("    require_approval:")
        lines.extend(f'      - "{pattern}"' for pattern in require_approval)
    return "\n".join(lines) + "\n"


def arm_remote_config(
    sandbox: DrongoSandbox,
    *,
    server: RemoteMcpTestServer,
    name: str = "web",
    secrets: bool = True,
    tls: bool = False,
    wrong_pin: bool = False,
    include_ca: bool = False,
    allow: list[str] | None = None,
    require_approval: list[str] | None = None,
) -> None:
    """Write drongo.yaml for one remote server and inject the secret env var."""
    sandbox.write_config(
        remote_server_yaml(
            name,
            server.base_url,
            "/mcp" if server.transport == "streamable_http" else "/sse",
            transport=server.transport,
            secrets={"Authorization": f"env:{name.upper()}_TOKEN"} if secrets else None,
            tls=tls,
            wrong_pin=wrong_pin,
            include_ca=include_ca,
        ),
        profiles_yaml=remote_profiles_yaml(
            name,
            allow if allow is not None else ["web.remote_read", "web.remote_search"],
            require_approval or [],
        ),
    )
    if secrets:
        sandbox.env[f"{name.upper()}_TOKEN"] = TOKEN


async def trust_and_lock(sandbox: DrongoSandbox, name: str = "web") -> None:
    """Trust and lock the remote server with explicit consent; both must pass."""
    trusted = sandbox.run("trust", "server", name)
    assert trusted.code == 0, trusted.err
    locked = await sandbox.run_async("lock")
    assert locked.code == 0, locked.err
