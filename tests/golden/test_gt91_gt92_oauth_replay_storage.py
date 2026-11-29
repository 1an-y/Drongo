"""OAuth configuration and durable credential/replay security contracts."""

import sqlite3
from contextlib import closing

import pytest

from drongo.config.errors import ConfigError
from drongo.config.loader import _parse_server
from drongo.integrity.l1 import compute_l1_launch_hash
from drongo.storage import sqlite_state
from drongo.storage.oauth import CredentialStoreError, OAuthTokenStore
from drongo.storage.redact import register_secret_values
from drongo.storage.sqlite_state import ReplayCursorError, SQLiteWALStateStore


@pytest.mark.parametrize("transport", ["streamable_http", "sse"])
def test_gt91_oauth_config_is_bound_to_l1_and_rejects_plaintext(transport):
    raw = {"transport": transport, "url": "https://mcp.example", "integrity": {"guarantee": "dev_unpinned"}}
    old_hash = compute_l1_launch_hash(_parse_server("remote", raw))
    raw["oauth"] = {
        "enabled": True, "issuer": "https://auth.example", "client_id": "env:CLIENT_ID",
        "client_secret": "env:CLIENT_SECRET", "scopes": ["write", "read", "read"],
    }
    server = _parse_server("remote", raw)
    assert server.oauth.scopes == ("read", "write")
    assert compute_l1_launch_hash(server) != old_hash
    raw["oauth"]["client_secret"] = "plaintext-test-secret"
    with pytest.raises(ConfigError, match="env: reference") as error:
        _parse_server("remote", raw)
    assert "plaintext-test-secret" not in str(error.value)
    with pytest.raises(ConfigError, match="only applies to remote"):
        _parse_server("local", {"command": "node", "integrity": raw["integrity"], "oauth": raw["oauth"]})


def test_gt92_private_credentials_and_bounded_redacted_replay(tmp_path, monkeypatch, capsys):
    key = "fa" * 32
    credentials = OAuthTokenStore(tmp_path, "mock", key_hex=key)
    record = {"access_token": "access-test-secret", "refresh_token": "refresh-test-secret"}
    credentials.save(record)
    assert credentials.load() == record
    [file] = (tmp_path / "oauth").iterdir()
    assert file.stat().st_mode & 0o777 == 0o600
    assert all(value.encode() not in file.read_bytes() for value in record.values())
    with pytest.raises(CredentialStoreError, match="authentication"):
        OAuthTokenStore(tmp_path, "mock", key_hex="11" * 32).load()
    credentials.delete()
    assert credentials.load() is None
    register_secret_values(record.values())
    monkeypatch.setattr(sqlite_state, "REPLAY_MAX_EVENTS", 2)
    now = 1000.0
    monkeypatch.setattr(sqlite_state.time, "time", lambda: now)
    with closing(SQLiteWALStateStore(tmp_path)) as store:
        first, _ = store.add_replay_event("session", "stream", "message", {})
        second, _ = store.add_replay_event("session", "stream", "message", {})
        third, data = store.add_replay_event("session", "stream", "message", {**record, "text": record["access_token"]})
        assert b"test-secret" not in data
        assert store.read_replay("session", second) == ("stream", [(third, data)])
        with pytest.raises(ReplayCursorError):
            store.read_replay("session", first)
        with pytest.raises(ReplayCursorError):
            store.read_replay("other", second)
        now += sqlite_state.REPLAY_TTL_SECONDS
        with pytest.raises(ReplayCursorError):
            store.read_replay("session", third)
    with closing(sqlite3.connect(tmp_path / "state.db")) as db:
        assert db.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall() == [(1,), (2,), (3,)]
        assert db.execute("SELECT count(*) FROM sse_replay").fetchone() == (0,)
    assert capsys.readouterr() == ("", "")
