"""Adapter contract: how the ownership matrix sees and edits one client configuration file.

An adapter never decides *whether* an entry changes; the engine does that. It only knows
how a particular client formats its file, and how to read, write and remove one entry
while leaving everything else in the file exactly as it was.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any, ClassVar
from urllib.parse import urlsplit

from drongo.config import ClientConfig, ServerConfig
from drongo.sync.errors import SyncValidationError

#: What every managed entry launches: the proxy, never the upstream itself.
PROXY_COMMAND = "drongo"
UPSTREAM_FIELDS = frozenset({
    "cwd", "env", "headers", "url", "http_headers", "env_http_headers", "bearer_token_env_var",
})
NATIVE_CONNECTION_FIELDS = UPSTREAM_FIELDS | {
    "command", "args", "type", "env_vars", "environment", "serverUrl", "httpUrl",
    "qoder_url", "oauth", "authType", "legacySseFallback", "transport",
}
PROXY_SUBCOMMAND = "wrap"

#: Host variables the proxy process itself needs, by name only. They let it find its
#: configuration and state the same way it would from an interactive shell.
PROXY_ENV_VARS: tuple[str, ...] = (
    "HOME",
    "PATH",
    "DRONGO_HOME",
    "DRONGO_STATE_DIR",
    "DRONGO_PROFILE",
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
)


def loopback_origin(endpoint: str) -> str:
    """Only a plain loopback origin can become a downstream transport URL."""
    try:
        url = urlsplit(endpoint)
        if (
            url.scheme == "http"
            and url.hostname in {"localhost", "127.0.0.1"}
            and url.port is not None and url.port > 0
            and endpoint == f"http://{url.hostname}:{url.port}" + url.path
            and url.path in {"", "/"}
        ):
            return f"http://{url.hostname}:{url.port}"
    except ValueError:
        pass
    raise SyncValidationError("--endpoint requires a loopback HTTP origin with an explicit port")


def proxy_args(server: str) -> list[str]:
    """The arguments every managed entry carries after the command."""
    return [PROXY_SUBCOMMAND, server]


def looks_managed(entry: Any) -> bool:
    """True when an entry already launches `drongo wrap ...`, whoever wrote it."""
    return (
        isinstance(entry, dict)
        and entry.get("command") == PROXY_COMMAND
        and isinstance(entry.get("args"), list)
        and entry["args"][:1] == [PROXY_SUBCOMMAND]
    )


def proxy_env_vars(server: ServerConfig) -> list[str]:
    """Host variable names the proxy and the upstream need, sorted and without duplicates.

    Names only: the proxy copies allow-listed variables and resolves secret references
    from its own environment, so it must be started with those names available.
    """
    secret_names = {ref[4:] for ref in server.secrets.values() if ref.startswith("env:")}
    return sorted(set(server.env_allowlist) | secret_names | set(PROXY_ENV_VARS))


def validate_native_import(entry: dict[str, Any]) -> dict[str, Any]:
    """Refuse credentials embedded in URLs or client-specific OAuth objects."""
    url = entry.get("url")
    if isinstance(url, str):
        try:
            parts = urlsplit(url.strip())
        except ValueError:
            raise SyncValidationError("Client MCP URL is invalid.") from None
        if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
            raise SyncValidationError(
                "Client MCP URL contains userinfo, query or fragment; move credentials to headers."
            )
    if entry.get("oauth") not in (None, False) or entry.get("authType") == "oauth":
        raise SyncValidationError("Client MCP OAuth configuration cannot be imported; use headers.")
    return entry


class ClientAdapter(ABC):
    """Reads and edits the MCP section of one client's configuration file."""

    #: The `adapter:` value in drongo.yaml that selects this adapter.
    name: ClassVar[str]
    #: True when a new file may only be created inside an already existing directory.
    create_needs_parent: ClassVar[bool] = False

    def import_entry(self, entry: Any) -> Any:
        """Normalize the client-specific transport fields for import only."""
        return entry

    def entry_matches(self, entry: Any, declared: dict[str, Any] | None) -> bool:
        return entry == declared

    def is_proxy(self, entry: Any) -> bool:
        return looks_managed(entry)

    # -- document level ---------------------------------------------------------

    @abstractmethod
    def parse(self, data: bytes) -> Any:
        """Parse the whole file; raises SyncValidationError when it cannot be understood."""

    @abstractmethod
    def empty_document(self) -> Any:
        """A document for a file that does not exist yet."""

    @abstractmethod
    def serialize(self, document: Any) -> bytes:
        """Render the document back to bytes, validating the result before returning it."""

    # -- entry level --------------------------------------------------------------

    @abstractmethod
    def get_entry(self, document: Any, server: str) -> Any | None:
        """The entry named `server` as plain Python values, or None when there is none."""

    @abstractmethod
    def entries(self, document: Any) -> dict[str, Any]:
        """Every entry in the client's MCP section, as plain Python values."""

    @abstractmethod
    def set_entry(
        self, document: Any, server: str, declared: dict[str, Any], *, replace: bool = False
    ) -> None:
        """Insert the entry, or update it in place keeping whatever keys the user added.

        With `replace`, an existing entry is swapped for `declared` whole: used when a
        tampered entry is overwritten with --force, so that nothing of it remains.
        """

    @abstractmethod
    def remove_entry(self, document: Any, server: str) -> bool:
        """Delete the entry; False when it was not there."""

    @abstractmethod
    def declared_entry(
        self, server: str, env_vars: Sequence[str] = (), *, url: str | None = None
    ) -> dict[str, Any]:
        """The entry Drongo would write for `server`: only the proxy launch command."""


def make_adapter(client: ClientConfig) -> ClientAdapter:
    """Build the adapter a client's `adapter:` setting asks for."""
    from drongo.sync.adapters.codex_toml import CodexTomlAdapter
    from drongo.sync.adapters.json_clients import (
        ClaudeCodeAdapter,
        VscodeMcpJsonAdapter,
    )

    from drongo.sync.adapters.hermes_yaml import HermesYamlAdapter
    from drongo.sync.adapters.json_clients import MCP_JSON_LAYOUTS, NativeJsonAdapter

    if client.adapter == "pi":
        raise SyncValidationError(
            "Pi MCP is disabled: no installed extension schema has been verified."
        )
    if client.adapter == HermesYamlAdapter.name:
        return HermesYamlAdapter()
    if client.adapter in MCP_JSON_LAYOUTS:
        return NativeJsonAdapter(client.adapter)
    if client.adapter == CodexTomlAdapter.name:
        return CodexTomlAdapter()
    if client.adapter == ClaudeCodeAdapter.name:
        return ClaudeCodeAdapter()
    if client.adapter == VscodeMcpJsonAdapter.name:
        return VscodeMcpJsonAdapter(root_key=client.root_key or VscodeMcpJsonAdapter.default_root_key)
    raise SyncValidationError(
        f"Client '{client.name}' uses unsupported adapter '{client.adapter}'."
    )
