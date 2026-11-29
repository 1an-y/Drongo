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
