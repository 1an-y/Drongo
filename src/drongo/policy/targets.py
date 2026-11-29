"""Lexical resource and prompt operands. This module never resolves a URI."""

from dataclasses import dataclass
import fnmatch
import re

from drongo.policy.parameters import ParamRule, _HOST_PORT, lexical_path, normalize_host


@dataclass(frozen=True, slots=True)
class TargetRule:
    name: str
    server: str
    target: str
    decision: str
    assertions: tuple[ParamRule, ...] = ()


_URI = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):(?://([^/?#]*))?([^?#]*)([?#].*)?")


def target_operands(method: str, server: str, params: object) -> tuple[str, dict[str, object]] | None:
    if not isinstance(params, dict) or ("_meta" in params and not isinstance(params["_meta"], dict)):
        return None
    if method == "prompts/get":
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not name or any(ord(c) < 32 or ord(c) == 127 for c in name):
            return None
        if not isinstance(arguments, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in arguments.items()):
            return None
        try:
            for text in (name, *arguments, *arguments.values()):
                text.encode("utf-8")
        except UnicodeError:
            return None
        return name, {"name": name, "arguments": arguments, "server": server}

    uri = params.get("uri")
    if not isinstance(uri, str) or not uri.isascii() or any(ord(c) <= 32 or ord(c) == 127 or c in "\\%" for c in uri):
        return None
    match = _URI.fullmatch(uri)
    if match is None:
        return None
    scheme, authority, path, suffix = match.groups()
    scheme = scheme.lower()
    host = ""
    rendered = ""
    if authority:
        split = _HOST_PORT.fullmatch(authority)
        if not split:
            return None
        ipv6, raw_host, port = split.groups()
        host = normalize_host(ipv6 or raw_host)
        if host is None or (ipv6 is not None and ":" not in host) or (port is not None and not 1 <= int(port) <= 65535):
            return None
        default_port = {"https": 443, "http": 80}.get(scheme)
        rendered = f"[{host}]" if ipv6 else host
        if port is not None and int(port) != default_port:
            rendered += f":{int(port)}"
    if scheme in {"http", "https"} and not host:
        return None
    if scheme == "file":
        if host or suffix or not path.startswith("/"):
            return None
        parts = lexical_path(path, "/")
        if parts is None:
            return None
        path = "/" + "/".join(parts)
        authority = ""
    if ".." in path.split("/"):
        return None
    target = scheme + ":" + ("//" + rendered if authority is not None else "") + path + (suffix or "")
    return target, {"uri": target, "scheme": scheme, "host": host, "path": path, "server": server}


def matching_rules(rules: tuple[TargetRule, ...], server: str, target: str) -> tuple[TargetRule, ...]:
    return tuple(rule for rule in rules if rule.server in {server, "*"} and fnmatch.fnmatchcase(target, rule.target))
