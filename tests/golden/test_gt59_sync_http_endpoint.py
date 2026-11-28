"""GT-59 validates endpoint previews and journaled, lossless client updates."""

import json

from conftest import CLIENT_ORDER, DrongoSandbox

from drongo.sync.digest import jcs_sha256

_ENDPOINT = "http://127.0.0.1:43845"
_URL = f"{_ENDPOINT}/mcp/mock"


def test_gt59_plan_and_sync_http_endpoint_uses_existing_ownership(
    sandbox: DrongoSandbox,
) -> None:
    token = "downstream-fixture-token-keep-private"
    sandbox.write_config(
        sandbox.mock_server_yaml(secrets={"API_TOKEN": "env:UPSTREAM_TOKEN"}),
        clients=CLIENT_ORDER,
    )
    sandbox.env["UPSTREAM_TOKEN"] = "upstream-fixture-token-keep-private"
    sandbox.state_dir.mkdir(exist_ok=True)
    (sandbox.state_dir / "drongod.token").write_text(token)
    for client in CLIENT_ORDER:
        sandbox.write_client(client, {"other": {"command": "keep", "args": ["me"]}})

    first = sandbox.run("sync", "--all")
    assert first.code == 0, first.err
    originals = {
        client: sandbox.client_paths[client].read_bytes() for client in CLIENT_ORDER
    }
    preview = sandbox.run("plan", "--json", "--endpoint", _ENDPOINT)
    assert preview.code in {0, 6}, (
        preview.err
    )  # lock trust is independent of the sync preview
    plan = json.loads(preview.out)
    assert token not in preview.out and sandbox.env["UPSTREAM_TOKEN"] not in preview.out
    for client in plan["sync"]["clients"]:
        assert "error" not in client, client
        [change] = client["actions"]
        assert change["declared"]["url"] == _URL
        assert "command" not in change["declared"]
    assert originals == {
        client: sandbox.client_paths[client].read_bytes() for client in CLIENT_ORDER
    }

    committed = sandbox.run("sync", "--all", "--endpoint", _ENDPOINT)
    assert committed.code == 0, committed.err
    for client in CLIENT_ORDER:
        entries = sandbox.client_entries(client)
        expected = {"url": _URL}
        if client != "codex":
            expected["type"] = "http"
        assert entries["mock"] == expected
        assert entries["other"] == {"command": "keep", "args": ["me"]}
        assert sandbox.sync_state()[(client, "mock")] == jcs_sha256(expected)
        assert token.encode() not in sandbox.client_paths[client].read_bytes()
    assert sandbox.journal_states()[-1] == "COMMITTED"

    rolled = sandbox.run("sync", "--rollback")
    assert rolled.code == 0, rolled.err
    assert originals == {
        client: sandbox.client_paths[client].read_bytes() for client in CLIENT_ORDER
    }


def test_gt59_read_only_plan_masks_manually_configured_authorization(
    sandbox: DrongoSandbox,
) -> None:
    token = "private-fixture-auth-token"
    sandbox.write_config(sandbox.mock_server_yaml(), clients=["claude_code"])
    path = sandbox.write_client(
        "claude_code",
        {
            "mock": {
                "type": "http",
                "url": _URL,
                "headers": {"Authorization": f"Bearer {token}"},
            },
        },
    )
    previous = path.read_bytes()
    result = sandbox.run("plan", "--json", "--endpoint", _ENDPOINT)
    assert result.code in {0, 6}, result.err
    assert token not in result.out and token not in result.err
    assert path.read_bytes() == previous
