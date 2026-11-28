"""Hermes uses a YAML mcp_servers mapping and selects the transport by command or URL."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from drongo.config.client_yaml import YamlClientDocument
from drongo.config.errors import ConfigError
from drongo.sync.adapters.base import (
    NATIVE_CONNECTION_FIELDS,
    PROXY_COMMAND,
    ClientAdapter,
    proxy_args,
    validate_native_import,
)
from drongo.sync.errors import SyncValidationError


class HermesYamlAdapter(ClientAdapter):
    name = "hermes"

    def parse(self, data: bytes) -> YamlClientDocument:
        try:
            return YamlClientDocument.parse(data.decode("utf-8"), "mcp_servers")
        except (ConfigError, UnicodeError) as exc:
            raise SyncValidationError("Invalid or unsupported Hermes client YAML.") from exc

    def empty_document(self) -> YamlClientDocument:
        return self.parse(b"")

    def serialize(self, document: YamlClientDocument) -> bytes:
        try:
            return document.serialize().encode("utf-8")
        except ConfigError as exc:
            raise SyncValidationError(str(exc)) from exc

    def entries(self, document: YamlClientDocument) -> dict[str, Any]:
        return document.entries

    def get_entry(self, document: YamlClientDocument, server: str) -> Any:
        return document.entries.get(server)

    def set_entry(
        self, document: YamlClientDocument, server: str, declared: dict[str, Any], *,
        replace: bool = False,
    ) -> None:
        existing = document.entries.get(server)
        if not replace and isinstance(existing, dict):
            extras = {
                key: value for key, value in existing.items() if key not in NATIVE_CONNECTION_FIELDS
            }
            declared = {**extras, **declared}
        document.changes[server] = declared

    def remove_entry(self, document: YamlClientDocument, server: str) -> bool:
        if server not in document.entries:
            return False
        document.changes[server] = None
        return True

    def declared_entry(
        self, server: str, env_vars: Sequence[str] = (), *, url: str | None = None,
    ) -> dict[str, Any]:
        if url is not None:
            return {"url": url}
        return {"command": PROXY_COMMAND, "args": proxy_args(server)}

    def entry_matches(self, entry: Any, declared: dict[str, Any] | None) -> bool:
        return isinstance(entry, dict) and {
            key: value for key, value in entry.items() if key in NATIVE_CONNECTION_FIELDS
        } == declared

    def import_entry(self, entry: Any) -> Any:
        if not isinstance(entry, dict):
            return entry
        if "url" in entry and "transport" in entry:
            entry = {**entry, "type": entry["transport"]}
        return validate_native_import(entry)
