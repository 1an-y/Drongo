"""Validate loopback/manual callbacks and PKCE binding."""

import asyncio
import base64
import hashlib
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from drongo.cli import auth
from drongo.storage.oauth import OAuthTokenStore
from drongo.transport.oauth import OAuthError


class LoginIssuer:
    async def metadata(self):
        return {}

    def authorization_url(self, metadata, **fields):
        self.fields = fields
        return "https://issuer.example/authorize?" + urlencode(fields)

    async def token(self, metadata, form):
        assert form["grant_type"] == "authorization_code"
        assert form["code"] == "one-time-code"
        assert form["redirect_uri"] == self.fields["redirect_uri"]
        digest = hashlib.sha256(form["code_verifier"].encode()).digest()
        assert base64.urlsafe_b64encode(digest).decode().rstrip("=") == self.fields["challenge"]
        return {"access_token": "access-token"}


@pytest.mark.parametrize("mode", ["code", "callback-url", "loopback"])
async def test_pkce_login_modes(tmp_path, monkeypatch, capsys, mode):
    issuer = LoginIssuer()
    store = OAuthTokenStore(tmp_path, "upstream", key_hex="11" * 32)
    monkeypatch.setattr(auth.sys.stdin, "isatty", lambda: True)
    monkeypatch.setenv("DISPLAY", ":test")
    tasks = []

    async def callback(query):
        redirect = urlsplit(query["redirect_uri"][0])
        reader, writer = await asyncio.open_connection(redirect.hostname, redirect.port)
        params = urlencode({"state": query["state"][0], "code": "one-time-code"})
        writer.write(f"GET {redirect.path}?{params} HTTP/1.1\r\nHost: {redirect.netloc}\r\n\r\n".encode())
        await writer.drain()
        await reader.read()
        writer.close()
        await writer.wait_closed()

    def launch(url):
        assert mode == "loopback"
        tasks.append(asyncio.create_task(callback(parse_qs(urlsplit(url).query))))
        return True

    def prompt(_):
        assert mode != "loopback"
        if mode == "code":
            return "one-time-code"
        return issuer.fields["redirect_uri"] + "?" + urlencode({"code": "one-time-code", "state": issuer.fields["state"]})

    monkeypatch.setattr(auth.webbrowser, "open", launch)
    monkeypatch.setattr(auth.getpass, "getpass", prompt)
    await auth._login(issuer, store, manual=mode != "loopback")
    await asyncio.gather(*tasks)
    assert store.load() == {"access_token": "access-token"}
    assert "one-time-code" not in capsys.readouterr().err


def test_callback_must_match_state_and_redirect():
    redirect = "http://127.0.0.1:1234/callback"
    with pytest.raises(OAuthError, match="Invalid OAuth callback"):
        auth._callback_code(redirect + "?state=wrong&code=abc", redirect, "expected", manual=True)
    with pytest.raises(OAuthError, match="Invalid OAuth callback"):
        auth._callback_code(redirect + "?state=expected&code=abc&code=def", redirect, "expected")


async def test_oauth_401_does_not_resend_tools_call():
    import httpx
    from drongo.transport.remote_http import RemoteEndpoint, RemoteTransportError, RemoteUpstream

    calls = []
    rejected = []

    async def access(previous):
        rejected.append(previous)
        return "new-token" if previous else "old-token"

    async def response(request):
        calls.append(request.headers["Authorization"])
        return httpx.Response(401 if len(calls) == 1 else 200)

    endpoint = RemoteEndpoint("https://mcp.example", "streamable_http", oauth_access=access)
    upstream = RemoteUpstream(endpoint)
    async with httpx.AsyncClient(transport=httpx.MockTransport(response)) as client:
        with pytest.raises(RemoteTransportError, match="original request was not replayed"):
            async with upstream._stream(client, "POST", endpoint.url, headers={}):
                pytest.fail("unsafe request was replayed")
        assert calls == ["Bearer old-token"]
        assert rejected == [None, "old-token"]
