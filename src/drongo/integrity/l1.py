"""L1 cross-platform launch hash: the single source of truth for l1_launch_hash.

The payload only contains cross-platform, Git-syncable configuration: raw unexpanded
strings exactly as written in drongo.yaml. It MUST NOT contain resolved secret values
or host-specific absolute paths (those live in local-exec-pins.json, never here).

v0.3 adds the remote-upstream branch (SPEC-v0.3 §2.3): url, static headers, secret
references, TLS policy and the protocol-version whitelist — same JCS canonicalization,
still zero secret material.

v0.5 includes the normalized sandbox declaration when present.
"""

from __future__ import annotations

import urllib.parse
from dataclasses import asdict
from typing import Any

from drongo.config import ServerConfig
from drongo.integrity.canonical import jcs_sha256
from drongo.protocol import SUPPORTED_PROTOCOL_VERSIONS

# Required in all stdio payloads. The sandbox declaration is conditional.
L1_PAYLOAD_FIELDS: tuple[str, ...] = (
    "transport",
    "command",
    "args",
    "env_allowlist",
    "env",
    "secrets",
    "integrity",
)

REMOTE_L1_PAYLOAD_FIELDS: tuple[str, ...] = (
    "transport",
    "url",
    "headers",
    "secrets",
    "tls",
    "protocol_versions",
)

#: Default ports are omitted from the normalized URL (SPEC-v0.3 §2.1).
_DEFAULT_PORTS: dict[str, int] = {"https": 443, "http": 80}


def normalize_remote_url(raw_url: str) -> str:
    """Canonical form shared by L1 hashing and (M13) runtime connections.

    scheme and host lowercased, default port dropped, fragment dropped, empty path
    becomes "/", query and percent-encoding preserved byte for byte. Operates on the
    raw unexpanded string so the hash is platform-independent.
    """
    split = urllib.parse.urlsplit(raw_url)
    scheme = split.scheme.lower()
    host = (split.hostname or "").lower()
    if split.hostname is not None and ":" in split.hostname:
        host = f"[{host}]"
    port: int | None = split.port
    if port is not None and _DEFAULT_PORTS.get(scheme) == port:
        port = None
    netloc = host if port is None else f"{host}:{port}"
    path = split.path or "/"
    query = f"?{split.query}" if split.query else ""
    return f"{scheme}://{netloc}{path}{query}"


def build_l1_launch_payload(server: ServerConfig) -> dict[str, Any]:
    """Build the cross-platform L1 payload: env KV + secret refs + integrity, zero secrets."""
    integrity_payload: dict[str, Any] = {
        "guarantee": server.integrity.guarantee,
        "package_manager": server.integrity.package_manager,
    }
    if server.integrity.oci_digest is not None:
        integrity_payload["oci_digest"] = server.integrity.oci_digest
    if server.integrity.binary_digests:
        integrity_payload["binary_digests"] = dict(
            sorted(server.integrity.binary_digests.items())
        )

    payload: dict[str, Any] = {
        "transport": server.transport,
        "command": server.command,
        "args": list(server.args),
        "env_allowlist": sorted(server.env_allowlist),
        "env": dict(sorted(server.env.items())),
        "secrets": dict(sorted(server.secrets.items())),
        "integrity": integrity_payload,
    }
    if server.sandbox is not None:
        sandbox = server.sandbox
        payload["sandbox"] = {
            "enabled": sandbox.enabled,
            "network": sandbox.network,
            "ro_paths": sorted(set(sandbox.ro_paths)),
            "rw_paths": sorted(set(sandbox.rw_paths)),
            "deny_paths": sorted(set(sandbox.deny_paths)),
            "env_passthrough": sorted(set(sandbox.env_passthrough)),
        }
        if sandbox.resources:
            payload["sandbox"]["resources"] = sandbox.resources
        if sandbox.seccomp is not None:
            payload["sandbox"]["seccomp"] = {
                "profile": sandbox.seccomp.profile,
                "deny_syscalls": list(sandbox.seccomp.deny_syscalls),
            }
        if sandbox.egress_allowlist is not None:
            payload["sandbox"]["egress_allowlist"] = list(sandbox.egress_allowlist.entries)
    return payload


def build_remote_l1_launch_payload(server: ServerConfig) -> dict[str, Any]:
    """Remote L1 payload (SPEC-v0.3 §2.3): endpoint, headers, secret refs, TLS policy.

    Only reference names and raw unexpanded literals enter the hash; resolved secret
    values and expanded host paths never do.
    """
    tls_payload: dict[str, Any] = {}
    if server.tls_spki_sha256 is not None:
        tls_payload["tls_spki_sha256"] = server.tls_spki_sha256
    if server.ca_bundle is not None:
        tls_payload["ca_bundle"] = server.ca_bundle

    payload: dict[str, Any] = {
        "transport": server.transport,
        "url": normalize_remote_url(server.url or ""),
        "headers": dict(sorted(server.headers.items())),
        "secrets": dict(sorted(server.secrets.items())),
        "tls": tls_payload,
        "protocol_versions": list(SUPPORTED_PROTOCOL_VERSIONS),
    }
    if server.egress_allowlist is not None:
        payload["egress_allowlist"] = list(server.egress_allowlist.entries)
    if server.oauth is not None:
        payload["oauth"] = asdict(server.oauth)
        payload["oauth"]["scopes"] = list(server.oauth.scopes)
    return payload


def compute_l1_launch_hash(server: ServerConfig) -> str:
    """Compute the canonical RFC 8785 (JCS) sha256:<hex> of the cross-platform L1 payload."""
    if server.transport == "stdio":
        return jcs_sha256(build_l1_launch_payload(server))
    return jcs_sha256(build_remote_l1_launch_payload(server))
