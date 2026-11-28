"""Read and patch a client's YAML mapping without rewriting neighboring settings."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import yaml

from drongo.config.errors import ConfigError


class _UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in mapping:
                raise ConfigError("Client YAML contains a duplicate mapping key.")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _read(text: str) -> tuple[dict, yaml.MappingNode | None]:
    try:
        data = yaml.load(text, Loader=_UniqueLoader)
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except (yaml.YAMLError, TypeError, ValueError) as exc:
        raise ConfigError("Invalid client YAML.") from exc
    if root is None:
        return {}, None
    if not isinstance(data, dict) or not isinstance(root, yaml.MappingNode):
        raise ConfigError("Client YAML must contain one mapping.")
    return data, root


def _content_end(node: yaml.Node) -> int:
    if isinstance(node, yaml.MappingNode) and node.value and not node.flow_style:
        return _content_end(node.value[-1][1])
    if isinstance(node, yaml.SequenceNode) and node.value and not node.flow_style:
        return _content_end(node.value[-1])
    return node.end_mark.index


@dataclass
class YamlClientDocument:
    text: str
    key: str
    root: yaml.MappingNode | None
    values: dict[str, Any]
    changes: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def parse(cls, text: str, key: str) -> YamlClientDocument:
        values, root = _read(text)
        # YAML aliases share source marks. Reject aliases in the edited document before
        # using those marks to splice a source range.
        try:
            if any(
                isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None
                for event in yaml.parse(text, Loader=yaml.SafeLoader)
            ):
                raise ConfigError("Client YAML with anchors or aliases cannot be patched safely.")
        except yaml.YAMLError as exc:
            raise ConfigError("Invalid client YAML.") from exc
        section = values.get(key)
        if key in values and (not isinstance(section, dict)
                              or not all(isinstance(name, str) for name in section)):
            raise ConfigError(f"'{key}' must be a mapping with string keys.")
        return cls(text, key, root, values)

    @property
    def entries(self) -> dict[str, Any]:
        return self.values.get(self.key, {})

    def serialize(self) -> str:
        if not self.changes:
            return self.text
        expected = dict(self.entries)
        for name, value in self.changes.items():
            if value is None:
                expected.pop(name)
            else:
                expected[name] = value
        try:
            output = self._patch(expected)
        except (TypeError, ValueError) as exc:
            raise ConfigError("Client MCP entries must use JSON-compatible values.") from exc
        actual, _ = _read(output)
        if actual != {**self.values, self.key: expected}:
            raise ConfigError("Client YAML patch changed unexpected settings.")
        return output

    def _patch(self, expected: dict) -> str:
        text = self.text
        newline = "\r\n" if "\r\n" in text else "\n"
        root = self.root
        pair = next(((k, v) for k, v in root.value if k.value == self.key), None) if root else None
        if pair is None:
            rendered = json.dumps(expected, ensure_ascii=False, allow_nan=False)
            if root is None:
                sep = newline if text and not text.endswith("\n") else ""
                return text + sep + f"{self.key}: {rendered}" + newline
            if root.flow_style:
                at = root.end_mark.index - 1
                sep = ", " if root.value and not text[:at].rstrip().endswith(",") else ""
                return text[:at] + sep + f"{self.key}: {rendered}" + text[at:]
            at = self._after_line(_content_end(root))
            sep = "" if text[:at].endswith("\n") else newline
            return text[:at] + sep + f"{self.key}: {rendered}" + newline + text[at:]

        key_node, section = pair
        if section.flow_style:
            start, end = section.start_mark.index, section.end_mark.index
            return text[:start] + json.dumps(expected, ensure_ascii=False, allow_nan=False) + text[end:]

        edits: list[tuple[int, int, str]] = []
        if not expected:
            colon = text.index(":", key_node.end_mark.index)
            edits.append((colon + 1, colon + 1, " {}"))
        for key, node in section.value:
            if key.value not in self.changes:
                continue
            change = self.changes[key.value]
            start = text.rfind("\n", 0, key.start_mark.index) + 1
            end = self._after_line(_content_end(node))
            patch = "" if change is None else self._line(key.value, change, key.start_mark.column, newline)
            edits.append((start, end, patch))
        additions = [(name, value) for name, value in self.changes.items() if name not in self.entries]
        if additions:
            indent = section.value[0][0].start_mark.column
            at = self._after_line(_content_end(section))
            sep = "" if text[:at].endswith("\n") else newline
            edits.append((at, at, sep + "".join(self._line(*item, indent, newline) for item in additions)))
        for start, end, patch in sorted(edits, reverse=True):
            text = text[:start] + patch + text[end:]
        return text

    def _after_line(self, end: int) -> int:
        if end and self.text[end - 1] == "\n":
            return end
        newline = self.text.find("\n", end)
        return len(self.text) if newline < 0 else newline + 1

    @staticmethod
    def _line(name: str, value: Any, indent: int, newline: str) -> str:
        return " " * indent + json.dumps(name, ensure_ascii=False) + ": " + json.dumps(
            value, ensure_ascii=False, allow_nan=False,
        ) + newline
