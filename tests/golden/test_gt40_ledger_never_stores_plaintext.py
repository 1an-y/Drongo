"""GT-40: the ledger holds hashes and a masked preview, never plaintext (SPEC-v0.2 §10.3).

A call whose arguments carry a plaintext secret (the very value the proxy injected), a
password-shaped key and a long padding: `state.db` contains none of the sensitive values,
`args_jcs_sha256` is exactly the RFC 8785 digest of the arguments, the preview is capped
at 512 characters and shows the masked shape, and neither the audit log nor the approval
CLI ever prints an argument value.
"""

from __future__ import annotations

import asyncio
import hashlib
import json

import rfc8785
from conftest import APPROVAL_PROFILES_YAML, DrongoSandbox, lock_for_wrap, wrapped

from drongo.storage import SQLiteWALStateStore

SECRET = "ghp_gt40plainTextSecretToken"
# Key order matters: the 600-character filler sorts LAST, so both sensitive values are
# inside the 512-character preview and only the filler is cut.
ARGS = {
    "echo": SECRET,
    "password": "hunter2-gt40-password",
    "zap": "x" * 600,
}


def _configured(sandbox: DrongoSandbox) -> None:
    server = sandbox.mock_server_yaml(secrets={"SECRET_VALUE": "env:GT40_SECRET"})
    sandbox.write_config(server, profiles_yaml=APPROVAL_PROFILES_YAML, approval_timeout_ms=8000)
    sandbox.env["GT40_SECRET"] = SECRET


async def test_gt40_ledger_stores_hashes_and_a_masked_preview_only(sandbox: DrongoSandbox) -> None:
    _configured(sandbox)
    await lock_for_wrap(sandbox)

    async with wrapped(sandbox) as proxy:
        assert await proxy.reach_ready() == ["read_file", "write_file"]
        call = asyncio.create_task(proxy.call_tool("write_file", ARGS))

        approval_id = ""
        preview = ""
        for _ in range(200):
            store = SQLiteWALStateStore(sandbox.state_dir)
            try:
                pending = store.list_approvals(statuses=("PENDING",))
                if pending:
                    approval_id = pending[0]["approval_id"]
                    preview = pending[0]["args_preview_redacted"]
                    break
            finally:
                store.close()
            await asyncio.sleep(0.01)
        assert approval_id, "no pending approval appeared"

        db_bytes = (sandbox.state_dir / "state.db").read_bytes()
        expected_hash = f"sha256:{hashlib.sha256(rfc8785.dumps(ARGS)).hexdigest()}"
        store = SQLiteWALStateStore(sandbox.state_dir)
        record = store.get_approval(approval_id)
        store.close()

        assert record["args_jcs_sha256"] == expected_hash
        assert len(record["args_preview_redacted"]) <= 512
        assert record["args_preview_redacted"].endswith("…[truncated]")
        assert record["args_preview_redacted"].count("[REDACTED]") == 2  # echoed secret + password value
        assert record["l3_tool_hash"].startswith("sha256:")

        # Nothing sensitive landed anywhere on disk, and the audit kept to names.
        assert SECRET.encode() not in db_bytes
        assert b"hunter2-gt40-password" not in db_bytes
        audit_text = sandbox.audit_path.read_text(encoding="utf-8")
        for forbidden in (SECRET, "hunter2-gt40-password"):
            assert forbidden not in audit_text
        assert sandbox.audit_records("APPROVAL_CREATED")[0]["args_jcs_sha256"] == expected_hash

        # The CLI shows the same masked preview -- never the values.
        listed = await asyncio.wait_for(
            asyncio.to_thread(sandbox.run, "approve", "list"), timeout=20
        )
        assert listed.code == 0 and record["args_preview_redacted"] in listed.out
        for forbidden in (SECRET, "hunter2-gt40-password"):
            assert forbidden not in listed.out + listed.err

        allowed = await asyncio.wait_for(
            asyncio.to_thread(sandbox.run, "approve", "allow", approval_id, "--reason", "checked"),
            timeout=20,
        )
        result = await asyncio.wait_for(call, timeout=15)
        assert allowed.code == 0 and result.error is None  # approved calls forward normally

    assert proxy.exit_code == 0
    assert [call["params"]["name"] for call in sandbox.recorded_requests("tools/call")] == ["write_file"]
