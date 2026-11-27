"""GT-29 verifies on-disk modes and redaction at the console entrypoint."""

from __future__ import annotations

from stat import S_IMODE

from conftest import DrongoSandbox, unmanaged_entry

_ENV_VALUE = "gt29-private-value-under-ordinary-env-key"
_HEADER_VALUE = "gt29-private-authorization-value"


def test_gt29_private_state_and_unexpected_exception_redaction(sandbox: DrongoSandbox) -> None:
    sandbox.write_config(sandbox.mock_server_yaml(), clients=("claude_code",))
    sandbox.write_client(
        "claude_code",
        {"notes": {**unmanaged_entry(), "env": {"CUSTOM_VALUE": _ENV_VALUE},
                   "headers": {"Authorization": _HEADER_VALUE}}},
    )
    backups = sandbox.state_dir / "backups"
    backups.mkdir(parents=True)
    sandbox.state_dir.chmod(0o755)
    backups.chmod(0o755)
    lock = sandbox.state_dir / "sync.lock"
    lock.touch(mode=0o644)

    launcher = """
from drongo.storage import AuditSink
from drongo.sync.engine import SyncEngine

def read_secrets(self):
    path = self.client_path(self.config.clients["claude_code"])
    import json
    entry = json.loads(path.read_bytes())["mcpServers"]["notes"]
    return entry["env"]["CUSTOM_VALUE"], entry["headers"]["Authorization"]

record = AuditSink.record

def audit(self, event, **fields):
    values = read_secrets(engine[0])
    return record(self, event, details={"env": {"CUSTOM_VALUE": values[0]},
                                        "headers": {"Authorization": values[1]},
                                        "message": " ".join(values)}, **fields)

engine = []
plan = SyncEngine._plan

def remember(self, *args):
    engine.append(self)
    return plan(self, *args)

SyncEngine._plan = remember
AuditSink.record = audit
"""
    synced = sandbox.run_patched(launcher, "sync", "--all")
    assert synced.returncode == 0, synced.stderr
    (backup,) = (backups / "claude_code").glob("*.bak")
    assert _ENV_VALUE.encode() in backup.read_bytes()
    for directory in (sandbox.state_dir, backups, backup.parent):
        assert S_IMODE(directory.stat().st_mode) == 0o700
    for file in (lock, sandbox.state_dir / "sync-state.json",
                 sandbox.state_dir / "sync-journal.json", sandbox.audit_path, backup):
        assert S_IMODE(file.stat().st_mode) == 0o600

    crashed = sandbox.run_patched(launcher + """
def fail(self, *args):
    remember(self, *args)
    raise RuntimeError("unexpected failure: " + " ".join(read_secrets(self)))

SyncEngine._plan = fail
""", "sync", "--dry-run")
    assert crashed.returncode == 70
    assert "Traceback" in crashed.stderr
    assert "RuntimeError: unexpected failure: [REDACTED] [REDACTED]" in crashed.stderr
    audit = sandbox.audit_path.read_text()
    assert "SYNC_COMMITTED" in audit and "[REDACTED]" in audit
    output = synced.stdout + synced.stderr + crashed.stdout + crashed.stderr + audit
    assert _ENV_VALUE not in output and _HEADER_VALUE not in output
