"""GT-43: injected secrets never leave through a tools/call response (SPEC-v0.2 §10.4).

The upstream's environment carries the secret in plain form plus Base64 (standard,
URL-safe, unpadded) and URL percent-encoding variants. The `echo_env` tool echoes the
whole environment back (nested strings in a successful result), and with the mock's
`error_text` switch a tools/call returns an upstream JSON-RPC error carrying the same
values. The client receives `[REDACTED:SECRET:SECRET_VALUE]` on both paths, the response
stays a valid frame with its own ID, and the audit records key names and counts only.
"""

from __future__ import annotations

import base64
import urllib.parse

from conftest import DrongoSandbox, error_code, lock_for_wrap, wrapped

SECRET = "gt43 Secret!@# Value 42"
B64 = base64.b64encode(SECRET.encode()).decode("ascii")
B64URL = base64.urlsafe_b64encode(SECRET.encode()).decode("ascii")
B64URL_UNPADDED = B64URL.rstrip("=")
QUOTE = urllib.parse.quote(SECRET, safe="")
QUOTE_PLUS = urllib.parse.quote_plus(SECRET)
TOKEN = "[REDACTED:SECRET:SECRET_VALUE]"
ALL_FORMS = (SECRET, B64, B64URL, B64URL_UNPADDED, QUOTE, QUOTE_PLUS)


def _configured(sandbox: DrongoSandbox) -> None:
    """The injected secret plus its encodings as plain env entries; echo_env dumps them."""
    sandbox.set_tools(["read_file", "write_file", "echo_env"])
    sandbox.write_config(
        sandbox.mock_server_yaml(
            extra_args=["--echo-env"],
            env={
                "GT43_B64": B64,
                "GT43_B64URL": B64URL,
                "GT43_B64URL_UNPADDED": B64URL_UNPADDED,
                "GT43_QUOTE": QUOTE,
                "GT43_QUOTE_PLUS": QUOTE_PLUS,
            },
            secrets={"SECRET_VALUE": "env:GT43_SECRET"},
            env_allowlist=("PATH", "GT43_SECRET"),
        ),
        profiles_yaml='  default:\n    description: "everything allowed"\n    servers: ["mock"]\n    allow: ["mock.*"]\n    deny: []\n',
    )
    sandbox.env["GT43_SECRET"] = SECRET


def _assert_no_secret_form(text: str) -> None:
    for form in ALL_FORMS:
        assert form not in text, form


async def test_gt43_successful_result_is_redacted(sandbox: DrongoSandbox) -> None:
    _configured(sandbox)
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["echo_env", "read_file", "write_file"]

        echoed = await proxy.call_tool("echo_env")

        assert echoed.error is None
        echoed_text = repr(echoed.raw["result"])
        assert echoed_text.count(TOKEN) >= 6  # the env dict and its text dump, per variant
        _assert_no_secret_form(echoed_text)
        # The response keeps its structure and the client's own ID.
        assert "content" in echoed.raw["result"] and "env" in echoed.raw["result"]
        assert isinstance(echoed.raw["id"], int)

    assert proxy.exit_code == 0
    audit_text = sandbox.audit_path.read_text(encoding="utf-8")
    _assert_no_secret_form(audit_text)
    (record,) = sandbox.audit_records("EGRESS_REDACTED")
    assert record["redactions"] == ["SECRET_VALUE=14"]  # names + counts, never values
    assert record["total"] == 14
    assert record["outcome"] == "DENIED"


async def test_gt43_upstream_error_is_redacted(sandbox: DrongoSandbox) -> None:
    _configured(sandbox)
    await lock_for_wrap(sandbox)
    # After the lock: set_behavior inside lock_for_wrap replaces the behavior file.
    sandbox.update_behavior(error_text=f"upstream boom: {SECRET} | {B64} | {QUOTE}")

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["echo_env", "read_file", "write_file"]

        failed = await proxy.call_tool("read_file")

        assert error_code(failed) == -32000
        assert failed.raw["error"]["message"] == f"upstream boom: {TOKEN} | {TOKEN} | {TOKEN}"
        _assert_no_secret_form(repr(failed.raw["error"]))
        assert isinstance(failed.raw["id"], int)

    assert proxy.exit_code == 0
    audit_text = sandbox.audit_path.read_text(encoding="utf-8")
    _assert_no_secret_form(audit_text)
    (record,) = sandbox.audit_records("EGRESS_REDACTED")
    assert record["redactions"] == ["SECRET_VALUE=3"]
    assert record["total"] == 3


async def test_gt43_responses_without_secrets_are_untouched(sandbox: DrongoSandbox) -> None:
    _configured(sandbox)
    await lock_for_wrap(sandbox)
    sandbox.update_behavior(error_text="plain failure without any secret")

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["echo_env", "read_file", "write_file"]

        failed = await proxy.call_tool("read_file")

        assert error_code(failed) == -32000
        assert failed.raw["error"]["message"] == "plain failure without any secret"
        assert sandbox.audit_records("EGRESS_REDACTED") == []  # nothing matched, nothing audited

    assert proxy.exit_code == 0
