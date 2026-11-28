"""Unit tests for M10: the egress redaction scan and the dispatch ledger lifecycle
(pre-dispatch transaction, UNKNOWN gate, response close-out)."""

from __future__ import annotations

import base64
import urllib.parse

import pytest
from conftest import DrongoSandbox, error_code, lock_for_wrap, wrapped

from drongo.runtime.egress import MIN_SECRET_LENGTH, redact_secret_values
from drongo.storage import SQLiteWALStateStore

SECRET = "gt10 Secret!@# Value 42"
B64 = base64.b64encode(SECRET.encode()).decode()
B64URL = base64.urlsafe_b64encode(SECRET.encode()).decode()
QUOTE = urllib.parse.quote(SECRET, safe="")
QUOTE_PLUS = urllib.parse.quote_plus(SECRET)


# -- the redaction scan ------------------------------------------------------------------


def test_plain_value_is_replaced() -> None:
    redacted, hits = redact_secret_values({"note": f"token={SECRET}"}, {"TOKEN": SECRET})

    assert redacted == {"note": "token=[REDACTED:SECRET:TOKEN]"}
    assert hits == {"TOKEN": 1}


def test_all_encoding_variants_are_replaced() -> None:
    payload = {
        "a": SECRET,
        "b": B64,
        "c": B64URL,
        "d": B64URL.rstrip("="),
        "e": QUOTE,
        "f": QUOTE_PLUS,
    }

    redacted, hits = redact_secret_values(payload, {"KEY": SECRET})

    assert set(redacted.values()) == {"[REDACTED:SECRET:KEY]"}
    assert sum(hits.values()) == len(payload)


def test_redaction_reaches_nested_lists_dicts_and_is_idempotent_on_structure() -> None:
    payload = {"outer": {"inner": [{"deep": SECRET}, "plain"]}, "n": 3, "keep": True}

    redacted, hits = redact_secret_values(payload, {"KEY": SECRET})

    assert redacted == {"outer": {"inner": [{"deep": "[REDACTED:SECRET:KEY]"}, "plain"]}, "n": 3, "keep": True}
    assert hits == {"KEY": 1}


def test_the_longest_variant_wins_over_its_unpadded_prefix() -> None:
    payload = {"x": B64}  # the unpadded needle is a substring of the padded one

    redacted, hits = redact_secret_values(payload, {"KEY": SECRET})

    assert redacted["x"] == "[REDACTED:SECRET:KEY]"
    assert hits == {"KEY": 1}  # one replacement, not two overlapping ones


def test_values_under_the_min_length_guard_are_never_scanned() -> None:
    assert len("abc") < MIN_SECRET_LENGTH
    redacted, hits = redact_secret_values({"a": "abc", "b": B64}, {"SHORT": "abc"})

    assert redacted == {"a": "abc", "b": B64} and hits == {}


def test_two_keys_sharing_a_value_attribute_the_first_key_name() -> None:
    redacted, hits = redact_secret_values({"x": SECRET}, {"zeta": SECRET, "alpha": SECRET})

    assert redacted["x"] == "[REDACTED:SECRET:alpha]"
    assert hits == {"alpha": 1}


def test_non_string_scalars_and_secret_free_payloads_pass_through() -> None:
    payload = {"n": 5, "flag": False, "nil": None, "s": "nothing to see"}

    assert redact_secret_values(payload, {"KEY": SECRET}) == (payload, {})


def test_quote_and_plus_variants_differ_and_both_hit() -> None:
    assert QUOTE != QUOTE_PLUS and " " not in QUOTE and "+" in QUOTE_PLUS
    redacted, hits = redact_secret_values({"q1": QUOTE, "q2": QUOTE_PLUS}, {"KEY": SECRET})

    assert set(redacted.values()) == {"[REDACTED:SECRET:KEY]"}
    assert sum(hits.values()) == 2


# -- the ledger lifecycle through a live session -------------------------------------------


def _ledger_records(sandbox: DrongoSandbox) -> list[dict]:
    store = SQLiteWALStateStore(sandbox.state_dir)
    try:
        return store.list_executions()
    finally:
        store.close()


async def test_a_forwarded_allow_call_is_dispatched_and_completed(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        assert (await proxy.call_tool("read_file")).error is None
        records = _ledger_records(sandbox)
        assert len(records) == 1 and records[0]["state"] == "COMPLETED"
        assert records[0]["dispatched_at"] is not None and records[0]["finished_at"] is not None

        assert (await proxy.call_tool("read_file")).error is None  # a second dispatch of the same args is fine
        records = _ledger_records(sandbox)
        assert len(records) == 2 and all(r["state"] == "COMPLETED" for r in records)

    assert proxy.exit_code == 0


async def test_an_upstream_error_closes_the_record_as_failed(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml())
    await lock_for_wrap(sandbox)
    sandbox.update_behavior(error_text="boom with details")  # after the lock: set_behavior replaces

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file"]
        refused = await proxy.call_tool("read_file")

        assert error_code(refused) == -32000 and "boom with details" in refused.raw["error"]["message"]
        records = _ledger_records(sandbox)
        assert records[0]["state"] == "FAILED"
        assert records[0]["error_code"] == -32000 and records[0]["finished_at"] is not None

    assert proxy.exit_code == 0
