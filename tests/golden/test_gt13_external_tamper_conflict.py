"""GT-13: a managed entry that someone changed by hand is never overwritten silently.

After a sync, the managed entry is edited in all three client files. `drongo plan` reports
the conflict (exit code 5); `drongo sync` refuses to write (exit code 5) and leaves every
file exactly as it is; only an explicit `--force` overwrites the tampered entries.
"""

from __future__ import annotations

import json
from typing import Any

import tomlkit
from conftest import CLIENT_ORDER, DrongoSandbox, managed_entry

TAMPERED_ARGS = ["wrap", "mock", "--extra"]


def _tamper(path, client: str) -> None:
    """What a hand edit looks like: the managed entry's arguments are changed in place."""
    text = path.read_text(encoding="utf-8")
    if client == "codex":
        document = tomlkit.parse(text)
        array = tomlkit.array()
        for argument in TAMPERED_ARGS:
            array.append(tomlkit.string(argument))
        document["mcp_servers"]["mock"]["args"] = array
        path.write_text(tomlkit.dumps(document), encoding="utf-8")
        return
    document = json.loads(text)
    document["mcpServers" if client == "claude_code" else "servers"]["mock"]["args"] = TAMPERED_ARGS
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def test_gt13_external_tampering_is_a_conflict_until_forced(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(
        sandbox.mock_server_yaml() + sandbox.mock_server_yaml(name="other"), clients=CLIENT_ORDER
    )
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {})
    # Trusted, so that the ownership conflict is the most severe thing the plan finds.
    assert sandbox.run("trust", "server", "mock").code == 0
    assert sandbox.run("trust", "server", "other").code == 0
    assert sandbox.run("lock").code == 0
    assert sandbox.run("sync", "--all").code == 0

    for name in CLIENT_ORDER:
        _tamper(sandbox.client_paths[name], name)
    tampered = {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER}
    assert all(b'"--extra"' in data for data in tampered.values())

    plan = sandbox.run("plan")

    assert plan.code == 5, plan.out
    assert plan.out.count("CONFLICT_DRIFT") == 3 and plan.out.count("settle with --force") == 3
    assert "3 conflict(s) in client files (exit code 5)" in plan.out

    refused = sandbox.run("sync", "--all")

    assert refused.code == 5, refused.out
    assert "--force" in refused.err and "nothing was written" in refused.err
    assert {name: sandbox.client_paths[name].read_bytes() for name in CLIENT_ORDER} == tampered
    assert sandbox.journal_states() == ["COMMITTED"]  # no second transaction: nothing was attempted

    forced = sandbox.run("sync", "--all", "--force")

    assert forced.code == 0, forced.err
    assert forced.out.count("UPDATE") == 3
    for name in CLIENT_ORDER:
        document: Any = sandbox.client_entries(name)
        assert document["mock"] == managed_entry("mock", name)
    assert sandbox.journal_states() == ["COMMITTED", "COMMITTED"]
    settled = sandbox.run("sync", "--all")
    assert settled.code == 0 and "nothing to do" in settled.out
