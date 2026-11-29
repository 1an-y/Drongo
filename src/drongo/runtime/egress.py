"""Egress redaction: keep injected secrets out of `tools/call` responses (SPEC-v0.2 §7).

A poisoned (or simply careless) upstream can echo back the environment values Drongo
injected, feeding them straight into the model context. Before a `tools/call` response
reaches the client, every string inside it is scanned for the session's own resolved
secret values and their common encodings -- standard and URL-safe Base64 with and
without padding, URL percent-encoding -- and each hit is replaced with
`[REDACTED:SECRET:<KEY_NAME>]`.

Fail-closed properties: the scan is exact-match only (honest about what it cannot see --
split values, custom encodings, or credentials Drongo never held), the response stays a
valid JSON-RPC frame with the same structure and ID, and hits are counted per secret key
name so the audit can record what was masked without ever recording the values.
"""

from __future__ import annotations

import base64
import urllib.parse
from collections.abc import Mapping
from typing import Any

from drongo.config.redaction import RedactionRule
from drongo.protocol import make_error_response
from drongo.storage.redact import REDACTED, known_secret_values

#: A shorter value would false-positive on ordinary text, so it is never scanned
#: (the same threshold the storage redaction registry applies).
MIN_SECRET_LENGTH = 4


def _encoding_variants(value: str) -> list[str]:
    """The secret value and the encodings a poisoned tool might hand it back in."""
    raw = value.encode("utf-8")
    standard = base64.b64encode(raw).decode("ascii")
    url_safe = base64.urlsafe_b64encode(raw).decode("ascii")
    variants = [
        value,
        standard,
        url_safe,
        standard.rstrip("="),
        url_safe.rstrip("="),
        urllib.parse.quote(value, safe=""),
        urllib.parse.quote_plus(value),
    ]
    seen: set[str] = set()
    ordered: list[str] = []
    for variant in variants:
        if variant not in seen:
            seen.add(variant)
            ordered.append(variant)
    return ordered


def redact_secret_values(
    value: Any,
    secrets: Mapping[str, str],
    *,
    redact_keys: bool = False,
) -> tuple[Any, dict[str, int]]:
    """Replace every secret value and encoding variant inside `value`'s strings.

    Returns `(redacted_value, hits)` where `hits` counts replacements per secret key
    name (key names only -- never the values). Longer needles win over shorter ones;
    the same value held under two key names is attributed to the alphabetically first.
    """
    needles: dict[str, str] = {}  # variant -> key name (first key wins on duplicates)
    for key_name in sorted(secrets):
        raw = secrets[key_name]
        if not isinstance(raw, str) or len(raw) < MIN_SECRET_LENGTH:
            continue
        for variant in _encoding_variants(raw):
            needles.setdefault(variant, key_name)
    ordered = sorted(needles.items(), key=lambda pair: (-len(pair[0]), pair[1]))
    if not ordered:
        return value, {}

    hits: dict[str, int] = {}

    def walk(item: Any) -> Any:
        if isinstance(item, str):
            out = item
            for needle, key_name in ordered:
                if needle in out:
                    count = out.count(needle)
                    out = out.replace(needle, f"[REDACTED:SECRET:{key_name}]")
                    hits[key_name] = hits.get(key_name, 0) + count
            return out
        if isinstance(item, dict):
            return {(walk(key) if redact_keys else key): walk(child) for key, child in item.items()}
        if isinstance(item, list):
            return [walk(child) for child in item]
        return item

    return walk(value), hits


def add_custom_masks(value: Any, rules: tuple[RedactionRule, ...]) -> Any:
    """Bound aggregate work and replace the entire value if the budget is exceeded."""
    if not rules:
        return value
    nodes = 8192
    remaining = 256 * 1024
    fields: dict[str, str] = {}
    patterns = []
    for rule in rules:
        for name in rule.fields:
            fields.setdefault(name, rule.replacement)
        if rule.pattern is not None:
            patterns.append((rule.pattern, rule.replacement))

    def walk(item: Any, depth: int) -> Any:
        nonlocal nodes, remaining
        nodes -= 1
        if nodes < 0 or depth > 48:
            raise ValueError('redaction traversal budget')
        if isinstance(item, str):
            if len(item) > 64 * 1024:
                return REDACTED
            for pattern, marker in patterns:
                remaining -= len(item)
                if remaining < 0:
                    raise ValueError('redaction text budget')
                item = pattern.sub(marker, item)
                if len(item) > 64 * 1024:
                    return REDACTED
            return item
        if isinstance(item, Mapping):
            return {key: fields[key.casefold()] if key.casefold() in fields else walk(child, depth + 1)
                    for key, child in item.items()}
        if isinstance(item, (list, tuple)):
            return [walk(child, depth + 1) for child in item]
        return item

    try:
        return walk(value, 0)
    except (ValueError, TypeError, AttributeError, RecursionError):
        return REDACTED


def mask_response(payload: Mapping[str, Any], rules: tuple[RedactionRule, ...]) -> dict[str, Any]:
    result = dict(payload)
    values = {key: result[key] for key in ('result', 'params') if key in result}
    error = result.get('error')
    if isinstance(error, Mapping):
        values['error'] = {key: value for key, value in error.items() if key != 'code'}
    masked = add_custom_masks(values, rules)
    if not isinstance(masked, dict):
        if 'id' in result:
            return make_error_response(result['id'], -32603, 'Response redaction budget exhausted')
        return {**result, 'params': {'message': REDACTED}}
    if isinstance(error, Mapping):
        replacement = masked.pop('error')
        if isinstance(replacement, dict):
            result['error'] = {**error, **replacement}
        else:
            result['error'] = {'code': error['code'], 'message': REDACTED}
    return {**result, **masked}


# Keep the identifiers, status and metrics consumed by audit tail/stats stable.
_AUDIT_FIELDS = frozenset({
    'server', 'session', 'state', 'tool', 'method', 'code', 'exec_id', 'approval_id',
    'lease_id', 'mode', 'profile', 'profile_source', 'reason_present', 'duration_ms',
    'approval_wait_ms', 'redactions', 'total', 'pages', 'passes', 'tools', 'trigger',
    'frozen', 'revoked_leases', 'unknown_executions',
})


def mask_audit_fields(fields: dict[str, Any], rules: tuple[RedactionRule, ...]) -> dict[str, Any]:
    if not rules:
        return fields
    fixed = {key: value for key, value in fields.items() if key in _AUDIT_FIELDS}
    extra = {key: value for key, value in fields.items() if key not in _AUDIT_FIELDS}
    secrets = {str(index): value for index, value in enumerate(sorted(known_secret_values()))}
    extra, _ = redact_secret_values(extra, secrets, redact_keys=True)
    cleaned = add_custom_masks(extra, rules)
    return {**fixed, **(cleaned if isinstance(cleaned, dict) else {'details': REDACTED})}
