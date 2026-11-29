"""Concurrent OAuth refresh and fail-closed reauthorization."""

import asyncio
import time

import pytest

from drongo.storage.oauth import OAuthTokenStore
from drongo.transport.oauth import InvalidGrant, OAuthError, OAuthSession


class Issuer:
    def __init__(self):
        self.calls = 0
        self.failure = None

    async def metadata(self):
        return {}

    async def token(self, metadata, form, *, refresh_token):
        self.calls += 1
        await asyncio.sleep(0.01)
        assert form == {"grant_type": "refresh_token", "refresh_token": refresh_token}
        if self.failure:
            raise self.failure
        return dict(access_token="fresh-token", refresh_token="rotated-token", expires_at=time.time() + 30)


def setup_session(tmp_path):
    store = OAuthTokenStore(tmp_path, "server/scope", key_hex="ef" * 32)
    store.save(dict(access_token="old-token", refresh_token="original-token", expires_at=time.time() - 10))
    issuer = Issuer()
    def session():
        return OAuthSession(issuer, store.load, store.save, store.exclusive, lambda record: None, 60)
    return store, issuer, session


async def test_gt93_multi_session_single_flight_and_rotated_refresh_token(tmp_path):
    store, issuer, session = setup_session(tmp_path)
    independent = [session() for _ in range(12)]
    assert await asyncio.gather(*(client.access() for client in independent)) == ["fresh-token"] * 12
    assert issuer.calls == 1
    assert store.load()["refresh_token"] == "rotated-token"
    assert await independent[0].access("old-token") == "fresh-token"
    assert issuer.calls == 1


@pytest.mark.parametrize("failure", [InvalidGrant("invalid grant"), OAuthError("network error")])
async def test_gt94_failure_latches_until_explicit_reauthorization(tmp_path, failure):
    store, issuer, session = setup_session(tmp_path)
    issuer.failure = failure
    clients = [session() for _ in range(6)]
    result = await asyncio.gather(*(client.access() for client in clients), return_exceptions=True)
    assert all(isinstance(error, OAuthError) for error in result)
    assert issuer.calls == 1
    assert store.load() == {"invalid": True}
    assert all("original-token" not in str(error) for error in result)
    async with store.exclusive():
        store.save(dict(access_token="new-login-token", refresh_token=None, expires_at=time.time() + 180))
    assert await clients[0].access() == "new-login-token"
    assert issuer.calls == 1
