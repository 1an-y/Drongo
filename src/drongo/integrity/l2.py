"""L2 four-level supply-chain guarantee assessment, reported honestly and never overclaimed.

Levels (SPEC-v0.1.1 section 4.2): dev_unpinned < version_pinned < artifact_pinned <
environment_pinned. A version pin is never presented as an artifact hash check, and a
level whose evidence is missing from the config is reported as unsubstantiated.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from drongo.config import SUPPORTED_GUARANTEES, ServerConfig
from drongo.config.errors import ConfigError

GUARANTEE_DEV_UNPINNED = "dev_unpinned"
GUARANTEE_VERSION_PINNED = "version_pinned"
GUARANTEE_ARTIFACT_PINNED = "artifact_pinned"
GUARANTEE_ENVIRONMENT_PINNED = "environment_pinned"

# Ordered from weakest to strongest.
GUARANTEE_LEVELS: tuple[str, ...] = (
    GUARANTEE_DEV_UNPINNED,
    GUARANTEE_VERSION_PINNED,
    GUARANTEE_ARTIFACT_PINNED,
    GUARANTEE_ENVIRONMENT_PINNED,
)

STATE_OK = "ok"
STATE_DRIFT = "drift"
STATE_UNVERIFIED = "unverified"

_NAME_PART = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_EXTRAS_PART = r"(?:\[[0-9A-Za-z,._-]*\])?"
# PEP 440 exact release (optionally v-prefixed): no wildcard and no comparison operator.
_PEP440_EXACT = (
    r"v?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[0-9A-Za-z.]+)?"
)
# npm exact version: major.minor.patch with optional prerelease/build. Ranges such as
# ^1.0.0, ~1.2, 1.x, * and latest do not match.
_SEMVER_EXACT = r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"

_UVX_EQ_PIN_RE = re.compile(rf"^({_NAME_PART}){_EXTRAS_PART}==({_PEP440_EXACT})$")
_UVX_AT_PIN_RE = re.compile(rf"^({_NAME_PART}){_EXTRAS_PART}@({_PEP440_EXACT})$")
_NPM_PIN_RE = re.compile(rf"^((?:@[A-Za-z0-9._-]+/)?{_NAME_PART})@({_SEMVER_EXACT})$")

_NPM_PACKAGE_FLAGS: frozenset[str] = frozenset({"-p", "--package", "--packages"})


def _parse_uvx_pin(args: Sequence[str]) -> tuple[str, str] | None:
    """Return (package, version) for the first exact `pkg==ver` / `pkg@ver` uvx spec."""
    for idx, arg in enumerate(args):
        if arg == "--from":
            if idx + 1 >= len(args):
                return None
            candidate = args[idx + 1]
        elif arg.startswith("--from="):
            candidate = arg[len("--from=") :]
        elif arg.startswith("-"):
            continue
        else:
            candidate = arg

        for pattern in (_UVX_EQ_PIN_RE, _UVX_AT_PIN_RE):
            match = pattern.match(candidate)
            if match:
                return match.group(1), match.group(2)
    return None


def _parse_npx_pin(args: Sequence[str]) -> tuple[str, str] | None:
    """Return (package, version) for a single exactly pinned npx package spec."""
    explicit_packages: list[str] = []
    first_positional: str | None = None
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in _NPM_PACKAGE_FLAGS:
            idx += 1
            if idx < len(args):
                explicit_packages.append(args[idx])
        elif arg.startswith(("--package=", "--packages=", "-p=")):
            explicit_packages.append(arg.split("=", 1)[1])
        elif arg.startswith("-"):
            pass
        elif first_positional is None:
            first_positional = arg
        idx += 1

    # v0.1 models a single pinned package; multi-package invocations stay unsubstantiated.
    candidates = explicit_packages or ([first_positional] if first_positional else [])
    if len(candidates) != 1:
        return None
    match = _NPM_PIN_RE.match(candidates[0])
    if match:
        return match.group(1), match.group(2)
    return None


@dataclass(frozen=True, slots=True)
class L2Assessment:
    """Normalized view of a server's declared supply-chain guarantee and its evidence.

    v0.3 (SPEC-v0.3 §2.4): remote servers additionally carry TLS channel evidence.
    Channel pinning is recorded here but never upgrades the code-supply-chain level.
    """

    guarantee: str
    package_manager: str | None = None
    package: str | None = None
    version: str | None = None
    oci_digest: str | None = None
    binary_digests: dict[str, str] = field(default_factory=dict)
    tls_spki_sha256: str | None = None
    ca_bundle_sha256: str | None = None
    server_info: dict[str, str] | None = None

    @property
    def has_remote_channel_evidence(self) -> bool:
        return (
            self.tls_spki_sha256 is not None
            or self.ca_bundle_sha256 is not None
            or self.server_info is not None
        )

    @property
    def substantiated(self) -> bool:
        """True when the declared level is backed by evidence v0.1 can actually verify."""
        if self.guarantee == GUARANTEE_DEV_UNPINNED:
            return True
        if self.guarantee == GUARANTEE_VERSION_PINNED:
            return self.package is not None and self.version is not None
        if self.guarantee == GUARANTEE_ARTIFACT_PINNED:
            return self.oci_digest is not None or bool(self.binary_digests)
        # environment_pinned is reserved for a future version and cannot be delivered in v0.1.
        return False

    @property
    def payload(self) -> dict[str, Any]:
        """Deterministic L2 record stored as drongo.lock servers.<name>.l2."""
        payload: dict[str, Any] = {"guarantee": self.guarantee}
        if self.package_manager is not None:
            payload["package_manager"] = self.package_manager
        if self.guarantee == GUARANTEE_VERSION_PINNED:
            payload["package"] = self.package
            payload["version"] = self.version
        if self.guarantee == GUARANTEE_ARTIFACT_PINNED:
            if self.oci_digest is not None:
                payload["oci_digest"] = self.oci_digest
            if self.binary_digests:
                payload["binary_digests"] = dict(sorted(self.binary_digests.items()))
        # v0.3 remote channel evidence (SPEC-v0.3 §8): absent for stdio entries, so
        # existing lock bytes stay identical.
        if self.tls_spki_sha256 is not None:
            payload["tls_spki_sha256"] = self.tls_spki_sha256
        if self.ca_bundle_sha256 is not None:
            payload["ca_bundle_sha256"] = self.ca_bundle_sha256
        if self.server_info is not None:
            payload["server_info"] = dict(sorted(self.server_info.items()))
        return payload


def assess_l2(
    server: ServerConfig,
    *,
    ca_bundle_sha256: str | None = None,
) -> L2Assessment:
    """Derive the honest L2 level and evidence for a server from its raw config.

    `ca_bundle_sha256` is computed by the caller (it is file content, i.e. I/O) and
    only applies to remote servers; for stdio servers the field is rejected.
    """
    integrity = server.integrity
    if integrity.guarantee not in SUPPORTED_GUARANTEES:
        raise ConfigError(
            f"Unsupported integrity.guarantee {integrity.guarantee!r} for server '{server.name}'."
        )

    package: str | None = None
    version: str | None = None
    if integrity.guarantee == GUARANTEE_VERSION_PINNED:
        if integrity.package_manager == "uvx":
            pin = _parse_uvx_pin(server.args)
        elif integrity.package_manager == "npx":
            pin = _parse_npx_pin(server.args)
        else:
            pin = None
        if pin is not None:
            package, version = pin

    tls_spki_sha256: str | None = None
    bundle_sha256: str | None = None
    if server.transport != "stdio":
        tls_spki_sha256 = server.tls_spki_sha256
        # A configured bundle whose digest the caller could not compute (e.g. the file
        # is missing) records None: the missing evidence surfaces as L2 drift offline.
        bundle_sha256 = ca_bundle_sha256

    return L2Assessment(
        guarantee=integrity.guarantee,
        package_manager=integrity.package_manager,
        package=package,
        version=version,
        oci_digest=integrity.oci_digest,
        binary_digests=dict(sorted(integrity.binary_digests.items())),
        tls_spki_sha256=tls_spki_sha256,
        ca_bundle_sha256=bundle_sha256,
        server_info=None,
    )


def describe_l2(assessment: L2Assessment) -> str:
    """One-line, honest strength statement for a guarantee level (used by lock/verify/trust)."""
    text = _describe_guarantee(assessment)
    if assessment.has_remote_channel_evidence:
        parts: list[str] = []
        if assessment.tls_spki_sha256 is not None:
            parts.append(f"spki pinned ({assessment.tls_spki_sha256})")
        if assessment.ca_bundle_sha256 is not None:
            parts.append(f"ca_bundle pinned ({assessment.ca_bundle_sha256})")
        if assessment.server_info is not None:
            parts.append("server_info recorded")
        text += " | remote channel evidence: " + ", ".join(parts)
    return text


def _describe_guarantee(assessment: L2Assessment) -> str:
    guarantee = assessment.guarantee
    if guarantee == GUARANTEE_DEV_UNPINNED:
        return "dev_unpinned - LOWEST: no L2 supply-chain lock; only L1/L3/L4 are verified"

    if guarantee == GUARANTEE_VERSION_PINNED:
        manager = assessment.package_manager or "unspecified"
        if assessment.substantiated:
            return (
                f"version_pinned ({manager}) - WEAK: pins package "
                f"'{assessment.package}' == '{assessment.version}' only; this is a version pin, "
                "NOT an artifact hash, and cannot detect transitive dependency or "
                "remote resolution drift"
            )
        return (
            f"version_pinned ({manager}) - WEAK and UNSUBSTANTIATED: no exact "
            "package==version pin could be parsed from args"
        )

    if guarantee == GUARANTEE_ARTIFACT_PINNED:
        if not assessment.substantiated:
            return (
                "artifact_pinned - UNSUBSTANTIATED: neither oci_digest nor "
                "binary_digests is configured"
            )
        parts: list[str] = []
        if assessment.oci_digest is not None:
            parts.append(
                f"oci_digest {assessment.oci_digest} (v0.1 records the digest; "
                "image content is resolved by the container runtime)"
            )
        if assessment.binary_digests:
            platforms = ", ".join(sorted(assessment.binary_digests))
            parts.append(f"binary_digests for {platforms}")
        return (
            f"artifact_pinned - STRONGER: immutable sha256 digest(s): {'; '.join(parts)}; "
            "detects binary content replacement"
        )

    return (
        "environment_pinned - RESERVED: artifact + full dependency lock tree digest "
        "is not enforceable in v0.1"
    )


def ensure_lockable(assessment: L2Assessment, *, server_name: str) -> None:
    """Fail closed (Exit Code 3) when a declared level cannot be backed by evidence."""
    if assessment.substantiated:
        return
    if assessment.guarantee == GUARANTEE_VERSION_PINNED:
        raise ConfigError(
            f"Server '{server_name}' declares integrity.guarantee 'version_pinned' but "
            f"no exact package==version pin could be parsed from args for package_manager "
            f"'{assessment.package_manager}'. Locking would record an unbacked claim."
        )
    if assessment.guarantee == GUARANTEE_ARTIFACT_PINNED:
        raise ConfigError(
            f"Server '{server_name}' declares integrity.guarantee 'artifact_pinned' but "
            "configures neither oci_digest nor binary_digests."
        )
    raise ConfigError(
        f"Server '{server_name}' declares integrity.guarantee "
        "'environment_pinned', which is reserved for a future version and cannot be "
        "locked in v0.1."
    )


def check_host_binary_digest(
    assessment: L2Assessment,
    *,
    host_platform: str,
    local_sha256: str | None,
    local_error: str | None = None,
) -> tuple[str, str] | None:
    """Compare the host executable's sha256 against binary_digests[<os>/<arch>].

    Returns None when the guarantee has no binary_digests mapping, otherwise a
    (state, detail) pair with state in {ok, drift, unverified}.
    """
    if not assessment.binary_digests:
        return None
    expected = assessment.binary_digests.get(host_platform)
    if expected is None:
        return (
            STATE_UNVERIFIED,
            f"no binary_digests entry for host platform '{host_platform}' "
            f"(pinned: {', '.join(sorted(assessment.binary_digests))})",
        )
    if local_sha256 is None:
        return (
            STATE_UNVERIFIED,
            f"local executable unavailable, cannot verify '{host_platform}' digest "
            f"({local_error or 'not resolved'})",
        )
    if local_sha256 != expected:
        return (
            STATE_DRIFT,
            f"binary_digests['{host_platform}'] is {expected} but the local "
            f"executable hashes to {local_sha256}",
        )
    return STATE_OK, f"host binary digest matches binary_digests['{host_platform}'] ({expected})"
