"""Server drafts for `drongo import`: a client's MCP entries as drongo.yaml `servers:`.

Nothing that was plaintext in the client file is ever written. Every environment variable
the entry carried becomes a secret reference, `env:<SERVER>_<KEY>`, and its value is
dropped; the user exports the variable instead. What the entry only names (Codex
`env_vars`) is not secret and becomes the allow-list.

Integrity is drafted as the honest default, `dev_unpinned`. A stronger guarantee is the
user's claim to make; `drongo import` raises it to `version_pinned` only where M03's own
L2 assessment finds an exact pin in the arguments.

Every draft is checked by the real loader before it is shown or merged into drongo.yaml.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from drongo.config.errors import ConfigError
from drongo.config.fs import CONFIG_FILE_MODE
from drongo.config.loader import MINIMAL_CONFIG_YAML, load_config

ENV_REFERENCE_PREFIX = "env:"
_UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9_-]+")
_UNSAFE_IDENTIFIER_CHARS = re.compile(r"[^A-Za-z0-9]+")
# Keys that need no quotes in drongo.yaml, and none of YAML's own words that would change meaning.
_PLAIN_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_QUOTED_WORDS = frozenset(
    {"y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "true", "True", "TRUE", "false", "False", "FALSE", "on", "On", "ON", "off", "Off", "OFF", "null", "Null", "NULL", "~"}
)


def _identifier(*parts: str) -> str:
    """A valid environment variable name made from `parts`: upper-case, digits and `_`."""
    name = "_".join(part for part in (_UNSAFE_IDENTIFIER_CHARS.sub("_", p.upper()).strip("_") for p in parts) if part)
    return "_" + name if name[:1].isdigit() else name


def env_reference(server: str, key: str) -> str:
    """The secret reference that replaces the plaintext value of `key` in `server`'s entry."""
    return f"{ENV_REFERENCE_PREFIX}{_identifier(server, key)}"


def server_name(entry_key: str) -> str:
    """The drongo.yaml server name for an MCP entry: the entry's key, made safe."""
    name = _UNSAFE_NAME_CHARS.sub("-", entry_key).strip("-")
    if not name:
        raise ConfigError(
            f"MCP entry '{entry_key}' has no usable name for a drongo.yaml server; "
            "nothing was imported."
        )
    return name


def _text(value: Any, where: str) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    raise ConfigError(f"{where} must be a string; nothing was imported.")


def draft_servers(entries: Mapping[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Turn the MCP entries of a client file into raw `servers:` mappings, keyed by server
    name, plus notes on what was renamed, merged or left out."""
    drafts: dict[str, dict[str, Any]] = {}
    notes: list[str] = []
    for key in sorted(entries):
        entry = entries[key]
        where = f"MCP entry '{key}'"
        if not isinstance(entry, Mapping):
            raise ConfigError(f"{where} is not an object; nothing was imported.")
        if "command" not in entry and "url" not in entry:
            notes.append(
                f"{where} was left out: it has neither a 'command' (stdio) nor a 'url' "
                "(remote); nothing was imported."
            )
            continue
        name = server_name(key)
        if name in drafts:
            raise ConfigError(
                f"{where} and another entry would both be imported as server '{name}'; "
                "rename one of them first. Nothing was imported."
            )
        if name != key:
            notes.append(f"{where} is imported as server '{name}'")

        args = entry.get("args", [])
        if not isinstance(args, list):
            raise ConfigError(f"{where}: 'args' must be an array; nothing was imported.")
        if "command" not in entry:
            server = _draft_remote_server(name, entry, where, notes)
        else:
            server = _draft_stdio_server(name, entry, where, notes)
        if "secrets" in server:
            references = list(server["secrets"].values())
            if len(references) != len(set(references)):
                raise ConfigError(
                    f"{where}: multiple secret keys normalize to the same environment reference."
                )
        server["integrity"] = {"guarantee": "dev_unpinned"}
        drafts[name] = server
    return drafts, notes


_REMOTE_TYPE_TO_TRANSPORT: dict[str, str] = {"http": "streamable_http", "sse": "sse", "streamable_http": "streamable_http"}


def _draft_remote_server(
    name: str, entry: Mapping[str, Any], where: str, notes: list[str]
) -> dict[str, Any]:
    """A remote MCP entry (no command, a URL) as a drongo.yaml server draft (SPEC-v0.3 §2).

    Every header the entry carried — including any plaintext auth header — becomes a
    secret environment reference; the value itself is dropped and never echoed back.
    """
    url = _text(entry.get("url"), f"{where}: 'url'").strip()
    if not url:
        raise ConfigError(f"{where}: 'url' is empty; nothing was imported.")
    entry_type = entry.get("type")
    if entry_type is None:
        transport = "streamable_http"
        notes.append(
            f"{where}: no 'type' given; imported as 'streamable_http' (MCP's preferred remote transport)"
        )
    else:
        transport = _REMOTE_TYPE_TO_TRANSPORT.get(str(entry_type))
        if transport is None:
            raise ConfigError(
                f"{where}: 'type' must be one of {sorted(_REMOTE_TYPE_TO_TRANSPORT)} "
                f"for a URL entry, got {entry_type!r}; nothing was imported."
            )
    server: dict[str, Any] = {"transport": transport, "url": url}

    variables = entry.get("env")
    if variables:
        # A URL entry has no child process to receive environment variables; anything
        # the entry declares there cannot be applied and is reported, not silently dropped.
        raise ConfigError(
            f"{where}: a remote (URL) entry cannot carry 'env' variables; move them into "
            "'headers' or drop them. Nothing was imported."
        )

    headers = entry.get("headers")
    if headers:
        if not isinstance(headers, Mapping):
            raise ConfigError(f"{where}: 'headers' must be an object; nothing was imported.")
        secrets: dict[str, str] = {}
        for header in sorted(headers):
            value = _text(headers[header], f"{where}: 'headers.{header}'")
            if not value:
                raise ConfigError(f"{where}: 'headers.{header}' is empty; nothing was imported.")
            secrets[header] = env_reference(name, header)
        server["secrets"] = secrets
        notes.append(f"{where}: header values were converted to secret environment references")
    return server


def _draft_stdio_server(
    name: str, entry: Mapping[str, Any], where: str, notes: list[str]
) -> dict[str, Any]:
    server: dict[str, Any] = {
        "transport": "stdio",
        "command": _text(entry["command"], f"{where}: 'command'"),
        "args": [_text(arg, f"{where}: 'args' item") for arg in entry.get("args", [])],
    }
    if not server["command"]:
        raise ConfigError(f"{where}: 'command' is empty; nothing was imported.")

    variables = entry.get("env")
    if variables:
        if not isinstance(variables, Mapping):
            raise ConfigError(f"{where}: 'env' must be an object; nothing was imported.")
        # The variable keeps its name as the target key; the reference is what the
        # user has to export. The value itself is never copied.
        server["secrets"] = {
            str(variable): env_reference(name, str(variable)) for variable in sorted(variables)
        }
    named = entry.get("env_vars")
    if named:
        if not isinstance(named, list) or not all(isinstance(item, str) for item in named):
            raise ConfigError(f"{where}: 'env_vars' must be an array of names; nothing was imported.")
        server["env_allowlist"] = sorted(set(named))
    headers = entry.get("headers")
    if headers:
        if not isinstance(headers, Mapping):
            raise ConfigError(f"{where}: 'headers' must be an object; nothing was imported.")
        secrets = server.setdefault("secrets", {})
        for header in sorted(headers):
            if header in secrets:
                raise ConfigError(f"{where}: '{header}' occurs in both env and headers.")
            secrets[header] = env_reference(name, header)
        notes.append(f"{where}: header values were converted to secret environment references")
    return server


def secret_references(servers: Mapping[str, Mapping[str, Any]]) -> list[tuple[str, str, str]]:
    """(server, variable, reference name) for every secret reference in the drafts, sorted."""
    return sorted(
        (name, variable, reference[len(ENV_REFERENCE_PREFIX) :])
        for name, server in servers.items()
        for variable, reference in server.get("secrets", {}).items()
    )


# -- rendering and merging -----------------------------------------------------------------


def _key(value: Any) -> str:
    """A mapping key the way drongo.yaml writes them: bare when it is a plain name."""
    text = str(value)
    if _PLAIN_KEY_RE.fullmatch(text) and text not in _QUOTED_WORDS:
        return text
    return json.dumps(text, ensure_ascii=False)


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    # A JSON string is a valid YAML double-quoted scalar.
    return json.dumps(value if isinstance(value, str) else str(value), ensure_ascii=False)


def _render_mapping(mapping: Mapping[str, Any], indent: int, step: int) -> list[str]:
    lines: list[str] = []
    pad = " " * indent
    for key, value in mapping.items():
        name = _key(key)
        if isinstance(value, Mapping):
            lines.append(f"{pad}{name}:")
            lines.extend(_render_mapping(value, indent + step, step))
        elif isinstance(value, (list, tuple)):
            lines.append(f"{pad}{name}: [" + ", ".join(_scalar(item) for item in value) + "]")
        else:
            lines.append(f"{pad}{name}: {_scalar(value)}")
    return lines


def render_servers(
    servers: Mapping[str, Mapping[str, Any]], *, indent: int = 2, step: int = 2
) -> str:
    """A `servers:` block for the drafts, in server name order. `indent` is where the server
    names sit, `step` how much further each nesting level goes."""
    lines = ["servers:"]
    for name in sorted(servers):
        lines.append(" " * indent + _key(name) + ":")
        lines.extend(_render_mapping(servers[name], indent + step, step))
    return "\n".join(lines) + "\n"


def _last_line(node: yaml.Node) -> int:
    """The last line (0-based) on which `node` has content; trailing blank lines and
    comments that follow a block are not content."""
    if isinstance(node, yaml.MappingNode) and node.value:
        return max(_last_line(child) for pair in node.value for child in pair)
    if isinstance(node, yaml.SequenceNode) and node.value:
        return max(_last_line(child) for child in node.value)
    return node.end_mark.line


def _mapping_key(node: yaml.Node, key: str) -> yaml.Node | None:
    if not isinstance(node, yaml.MappingNode):
        return None
    for key_node, value_node in node.value:
        if isinstance(key_node, yaml.ScalarNode) and key_node.value == key:
            return value_node
    return None


def _layout(root: yaml.Node, section: yaml.Node) -> tuple[int, int]:
    """Where the children of `servers` sit (the indent) and by how much each further
    nesting level goes (the step), read off the file; 2 spaces each when it says nothing."""
    if isinstance(section, yaml.MappingNode) and section.value:
        indent = section.value[0][0].start_mark.column
        first = section.value[0][1]
        if isinstance(first, yaml.MappingNode) and first.value:
            return indent, max(2, first.value[0][0].start_mark.column - indent)
        return indent, 2
    if isinstance(root, yaml.MappingNode):
        for _, value_node in root.value:
            if isinstance(value_node, yaml.MappingNode) and value_node.value:
                step = value_node.value[0][0].start_mark.column
                return step, step
    return 2, 2


def merge_servers(text: str, servers: Mapping[str, Mapping[str, Any]]) -> str:
    """Put `servers` under the file's existing `servers:` key; every other byte stays
    where it is, comments and key order included."""
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        raise ConfigError(f"drongo.yaml cannot be parsed: {exc}") from exc
    section = _mapping_key(root, "servers")
    if section is None:
        raise ConfigError("drongo.yaml has no 'servers' key to import into.")

    newline = "\r\n" if "\r\n" in text else "\n"
    if not isinstance(section, yaml.MappingNode):
        raise ConfigError("drongo.yaml declares 'servers' as something other than a mapping.")
    indent, step = _layout(root, section)
    if not section.value:
        # `servers: {}`: the empty pair of braces gives way to a block.
        block = render_servers(servers, indent=indent, step=step)
        body = "".join(line.replace("\n", newline) for line in block.splitlines(keepends=True)[1:])
        return text[: section.start_mark.index] + newline + body + text[section.end_mark.index :]

    if section.flow_style:
        raise ConfigError(
            "drongo.yaml declares 'servers' in flow style; write it as a block before importing."
        )
    present = {
        key_node.value
        for key_node, _ in section.value
        if isinstance(key_node, yaml.ScalarNode)
    }
    clash = sorted(present & set(servers))
    if clash:
        raise ConfigError(f"Server(s) {clash} are already defined in drongo.yaml.")

    block = render_servers(servers, indent=indent, step=step).splitlines(keepends=True)
    lines = text.splitlines(keepends=True)
    at = _last_line(section) + 1
    if at == len(lines) and lines and not lines[-1].endswith("\n"):
        lines[-1] += newline
    lines[at:at] = [line.replace("\n", newline) for line in block[1:]]  # [1:]: the key itself stays
    return "".join(lines)


def _loads_clean(text: str, *, cwd: Path | None, env: Mapping[str, str] | None) -> None:
    """Raise ConfigError unless `text` is a valid drongo.yaml (checked by the real loader)."""
    with tempfile.TemporaryDirectory(prefix="drongo-import-") as directory:
        candidate = Path(directory) / "drongo.yaml"
        candidate.write_text(text, encoding="utf-8")
        load_config(candidate, cwd=cwd, env=env)


def validate_servers(
    servers: Mapping[str, Mapping[str, Any]], *, cwd: Path | None, env: Mapping[str, str] | None
) -> None:
    """Check the drafts the way they will be read: as the `servers:` of a minimal configuration."""
    _loads_clean(merge_servers(MINIMAL_CONFIG_YAML, servers), cwd=cwd, env=env)


def write_merged_config(
    path: Path, text: str, *, cwd: Path | None, env: Mapping[str, str] | None
) -> None:
    """Atomically replace drongo.yaml with `text`, only once it has loaded as a valid
    configuration. The file keeps the mode it had."""
    directory = path.parent
    fd, raw_tmp = tempfile.mkstemp(dir=str(directory), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, path.stat().st_mode & 0o777 if path.exists() else CONFIG_FILE_MODE)
        load_config(tmp_path, cwd=cwd, env=env)
        os.replace(tmp_path, path)
        directory_fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
