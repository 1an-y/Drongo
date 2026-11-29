"""Explicit OAuth login and composition of transport authentication with private storage."""

from __future__ import annotations

import asyncio
import base64
import getpass
import hashlib
import json
import os
import secrets
import sys
import time
import warnings
import webbrowser
from collections.abc import Mapping
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

from drongo.protocol.errors import NetworkPolicyDenied
from drongo.config import ConfigError, load_config, resolve_drongo_state_dir
from drongo.runtime.egress import redact_secret_values
from drongo.storage.oauth import CredentialStoreError, OAuthTokenStore
from drongo.storage.redact import register_secret_values
from drongo.transport.oauth import AuthorizationServer, OAuthError, OAuthSession

_CALLBACK_TIMEOUT = 90


def _oauth_components(server, endpoint, env: Mapping[str, str] | None):
    cfg = server.oauth
    values = os.environ if env is None else env

    def resolve(reference):
        value = values.get(reference.removeprefix("env:"))
        if not value:
            raise ConfigError("OAuth client credential environment variable is missing.")
        return value

    client_id = resolve(cfg.client_id)
    client_secret = resolve(cfg.client_secret) if cfg.client_secret is not None else None
    binding = json.dumps([server.name, cfg.issuer, endpoint.url, client_id, cfg.scopes, cfg.token_store])
    store = OAuthTokenStore(resolve_drongo_state_dir(env), binding, key_hex=values.get("DRONGO_OAUTH_STORE_KEY"))
    issuer = AuthorizationServer(cfg.issuer, endpoint.url, client_id, client_secret, cfg.scopes, endpoint)
    return issuer, store


def authenticated_endpoint(server, endpoint, env):
    try:
        issuer, store = _oauth_components(server, endpoint, env)
    except CredentialStoreError as exc:
        raise ConfigError(str(exc)) from None
    known = set(filter(None, [issuer.client_secret]))

    def remember(record):
        access = record.get("access_token")
        values = [access, f"Bearer {access}" if access else None, record.get("refresh_token")]
        known.update(value for value in values if value)
        register_secret_values(known)

    def redact(value):
        return redact_secret_values(value, {f"OAUTH_{index}": secret for index, secret in enumerate(sorted(known))}, redact_keys=True)[0]

    auth = OAuthSession(issuer, store.load, store.save, store.exclusive, remember, server.oauth.refresh_margin_sec)
    return replace(endpoint, oauth_access=auth.access, oauth_redact=redact)


def _callback_code(value: str, redirect: str, state: str, *, manual: bool = False) -> str:
    try:
        if manual and "://" not in value:
            code = value
        else:
            parsed = urlsplit(value)
            if parsed.fragment or parsed._replace(query="").geturl() != redirect:
                raise ValueError
            params = parse_qs(parsed.query, strict_parsing=True)
            if len(params.get("state", [])) != 1 or not secrets.compare_digest(params["state"][0], state):
                raise ValueError
            if "error" in params or len(params.get("code", [])) != 1:
                raise ValueError
            code = params["code"][0]
        if not code or len(code) > 4096 or any(ch.isspace() or ord(ch) < 32 for ch in code):
            raise ValueError
        return code
    except (ValueError, TypeError):
        raise OAuthError("Invalid OAuth callback or authorization code.") from None


async def _login(issuer, store, *, manual: bool) -> None:
    if not sys.stdin.isatty():
        raise OAuthError("OAuth login requires an interactive terminal.")
    metadata = await issuer.metadata()
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(32)
    received = asyncio.get_running_loop().create_future()
    callbacks = set()

    async def callback(reader, writer):
        task = asyncio.current_task()
        callbacks.add(task)
        try:
            async with asyncio.timeout(3):
                head = (await reader.readuntil(b"\r\n\r\n")).decode("ascii")
                request, *headers = head.split("\r\n")
                method, target, version = request.split(" ")
                hosts = [line.partition(":")[2].strip() for line in headers if line.lower().startswith("host:")]
                if method != "GET" or version not in {"HTTP/1.0", "HTTP/1.1"} or hosts != [authority]:
                    raise ValueError
                code = _callback_code(f"http://{authority}{target}", redirect, state)
                if received.done():
                    raise ValueError
                received.set_result(code)
                status, body = b"200 OK", b"Authorization code received. Return to Drongo."
        except (ValueError, TimeoutError, OAuthError, UnicodeError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            status, body = b"400 Bad Request", b"Invalid authorization callback."
        except asyncio.CancelledError:
            writer.close()
            raise
        try:
            writer.write(b"HTTP/1.1 " + status + b"\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()
            callbacks.discard(task)

    listener = await asyncio.start_server(callback, "127.0.0.1", 0, limit=8192, start_serving=False)
    try:
        authority = f"127.0.0.1:{listener.sockets[0].getsockname()[1]}"
        redirect = f"http://{authority}/callback"
        url = issuer.authorization_url(metadata, redirect_uri=redirect, challenge=challenge, state=state)
        await listener.start_serving()
        print(f"Open this authorization URL in your browser:\n{url}", file=sys.stderr)
        launched = False
        if not manual and (sys.platform == "darwin" or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            try:
                launched = webbrowser.open(url)
            except webbrowser.Error:
                pass
        code = None
        if launched:
            try:
                code = await asyncio.wait_for(asyncio.shield(received), _CALLBACK_TIMEOUT)
            except TimeoutError:
                print("Loopback callback timed out. Complete authorization manually.", file=sys.stderr)
        if code is None:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    value = getpass.getpass("Paste the authorization code or complete callback URL: ").strip()
            except EOFError:
                raise OAuthError("OAuth login cancelled.") from None
            except getpass.GetPassWarning:
                raise OAuthError("OAuth login needs a terminal that can disable input echo.") from None
            code = _callback_code(value, redirect, state, manual=True)
        async with store.exclusive():
            record = await issuer.token(metadata, {"grant_type": "authorization_code", "code": code,
                                                   "redirect_uri": redirect, "code_verifier": verifier})
            store.save(record)
    finally:
        listener.close()
        await listener.wait_closed()
        for task in list(callbacks):
            task.cancel()
        await asyncio.gather(*callbacks, return_exceptions=True)


async def run_auth(*, drongo_home, env, cwd, action, name, manual=False) -> int:
    from drongo.cli.probe import build_remote_endpoint

    config = load_config(drongo_home / "drongo.yaml", env=env, cwd=cwd)
    servers = {name: server for name, server in config.servers.items() if server.oauth and server.oauth.enabled}
    if name is not None and name not in servers:
        raise ConfigError("The selected server has no enabled OAuth configuration.")
    if action == "status" and not servers:
        print("No OAuth-enabled servers.")
    for server in ([servers[name]] if name is not None else servers.values()):
        try:
            endpoint = build_remote_endpoint(server, env=env, cwd=cwd, resolved_secrets={}, attach_oauth=False)
            issuer, store = _oauth_components(server, endpoint, env)
            if action == "login":
                await _login(issuer, store, manual=manual)
                print(f"[{server.name}] Authorized.")
            elif action == "logout":
                async with store.exclusive():
                    store.delete()
                print(f"[{server.name}] Logged out.")
            else:
                record = store.load()
                if not record or record.get("invalid"):
                    status = "login required"
                else:
                    status = "authorized" if record["expires_at"] > time.time() else "expired"
                print(f"[{server.name}] {status}")
        except (OAuthError, CredentialStoreError, NetworkPolicyDenied) as exc:
            raise ConfigError(str(exc)) from None
    return 0
