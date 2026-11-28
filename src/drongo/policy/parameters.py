"""Pure lexical assertions over JSON tool arguments."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass

type RuleScalar = str | int | float | bool | None


@dataclass(frozen=True, slots=True)
class ParamRule:
    name: str
    tool: str
    argument: tuple[str, ...]
    operator: str
    value: RuleScalar | tuple[RuleScalar, ...]
    on_failure: str


_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_HTTP_AUTHORITY = re.compile(
    r"https?://(?P<authority>[^/?#]+)(?:[/?#].*)?", re.IGNORECASE | re.ASCII
)
_HOST_PORT = re.compile(r"(?:\[(?P<ipv6>[^\]]+)\]|(?P<host>[^:@\[\]]+))(?::(?P<port>[0-9]{1,5}))?")


def normalize_host(value: str) -> str | None:
    """Parse an ASCII DNS name or a plain IP literal without DNS resolution."""
    if not value.isascii() or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        name = value.lower().removesuffix(".")
        labels = name.split(".")
        if (
            len(name) <= 253
            and all(_DNS_LABEL.fullmatch(label) for label in labels)
            and not labels[-1].isdigit()
        ):
            return name
        return None


def _argument_host(value: str) -> str | None:
    if any(ord(char) <= 32 or ord(char) == 127 or char == "\\" for char in value):
        return None
    if "://" not in value:
        return normalize_host(value)
    url = _HTTP_AUTHORITY.fullmatch(value)
    authority = _HOST_PORT.fullmatch(url["authority"]) if url else None
    if authority is None:
        return None
    port = authority["port"]
    if port is not None and not 1 <= int(port) <= 65535:
        return None
    ipv6 = authority["ipv6"]
    if ipv6 is not None:
        return normalize_host(ipv6) if ":" in ipv6 else None
    return normalize_host(authority["host"])


def lexical_path(value: str, workspace: str) -> tuple[str, ...] | None:
    """Return absolute POSIX path segments, rejecting traversal before normalization."""
    if not value or "\x00" in value or "\\" in value:
        return None
    if not value.startswith("/"):
        if not workspace.startswith("/"):
            return None
        value = workspace + "/" + value
    parts = value.split("/")
    if ".." in parts:
        return None
    return tuple(part for part in parts if part not in {"", "."})


def _kind(value: object) -> type:
    return float if type(value) in {int, float} else type(value)


def assertion(rule: ParamRule, arguments: dict[str, object], workspace: str) -> bool | None:
    """Return pass, ordinary mismatch, or None for an invalid/missing operand."""
    subject: object = arguments
    for key in rule.argument:
        if not isinstance(subject, dict) or key not in subject:
            return None
        subject = subject[key]
    value = rule.value
    match rule.operator:
        case "path_under":
            if not isinstance(subject, str) or not isinstance(value, str):
                return None
            if value.startswith("${WORKSPACE}"):
                if not workspace.startswith("/"):
                    return None
                value = workspace + value.removeprefix("${WORKSPACE}")
            candidate, root = lexical_path(subject, workspace), lexical_path(value, workspace)
            if candidate is None or root is None:
                return None
            return candidate[:len(root)] == root
        case "host_in" | "host_not_in":
            if not isinstance(subject, str) or not isinstance(value, tuple):
                return None
            host = _argument_host(subject)
            if host is None:
                return None
            found = host in value
            return found if rule.operator == "host_in" else not found
        case "equals":
            return subject == value if _kind(subject) is _kind(value) else None
        case "in" | "not_in":
            if not isinstance(value, tuple):
                return None
            comparable = tuple(item for item in value if _kind(subject) is _kind(item))
            if not comparable:
                return None
            found = subject in comparable
            return found if rule.operator == "in" else not found
        case "glob":
            if isinstance(subject, str) and isinstance(value, str) and "\x00" not in subject:
                return fnmatch.fnmatchcase(subject, value)
        case "max_length":
            if isinstance(subject, (str, list)) and type(value) is int:
                return len(subject) <= value
    return None
