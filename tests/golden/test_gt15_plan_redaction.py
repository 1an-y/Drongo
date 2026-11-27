"""GT-15: `drongo plan` never shows a secret value.

The client files hold unmanaged entries with plaintext environment variables and headers.
`plan --verbose` and `plan --json` show those entries with every sensitive value masked as
"[REDACTED]" -- key names stay, values never reach the terminal.
"""

from __future__ import annotations

import json

from conftest import CLIENT_ORDER, DrongoSandbox, unmanaged_entry

TOKEN = "ghp_plainTextGitHubToken0123456789"
API_KEY = "sk-live-plainTextApiKey9876543210"
AUTHORIZATION = "Bearer eyJhbGciOiJIUzI1NiJ9.plaintextJwtPayload"
PASSWORD = "hunter2-secret-password"


def _unmanaged_with_secrets() -> dict:
    return {
        "type": "stdio",
        "command": "npx",
        "args": ["-y", "some-server"],
        "env": {"GITHUB_TOKEN": TOKEN, "API_KEY": API_KEY, "PASSWORD": PASSWORD},
        "headers": {"Authorization": AUTHORIZATION, "X-Api-Key": API_KEY},
    }


def test_gt15_plan_output_masks_every_secret_value(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), clients=CLIENT_ORDER)
    for name in CLIENT_ORDER:
        sandbox.write_client(name, {"mock": _unmanaged_with_secrets()})
    secrets = (TOKEN, API_KEY, AUTHORIZATION, PASSWORD, AUTHORIZATION.removeprefix("Bearer "))
    # Trusted, so that the conflict about these entries is the most severe thing the plan finds.
    assert sandbox.run("trust", "server", "mock").code == 0

    verbose = sandbox.run("plan", "--verbose")
    as_json = sandbox.run("plan", "--json")

    for result in (verbose, as_json):
        assert result.code == 5, result.out
        assert not any(secret in result.out or secret in result.err for secret in secrets), result.out
        assert "[REDACTED]" in result.out

    assert verbose.out.count("SKIP_UNMANAGED") == 3 and verbose.out.count("current:") == 3
    document = json.loads(as_json.out)  # one JSON document, nothing else on stdout
    assert document["exit_code"] == 5
    currents = [
        action["current"]
        for row in document["sync"]["clients"]
        for action in row["actions"]
        if action["server"] == "mock"
    ]
    assert len(currents) == 3
    for current in currents:
        assert current["command"] == "npx" and current["args"] == ["-y", "some-server"]  # not secret: shown
        assert current["env"] == {"GITHUB_TOKEN": "[REDACTED]", "API_KEY": "[REDACTED]", "PASSWORD": "[REDACTED]"}
        assert current["headers"] == {"Authorization": "[REDACTED]", "X-Api-Key": "[REDACTED]"}
    assert json.dumps(document).count("[REDACTED]") == 3 * 5

    # The same holds for everything `sync` says about the conflict.
    refused = sandbox.run("sync", "--all")
    assert refused.code == 5
    assert not any(secret in refused.out or secret in refused.err for secret in secrets)
