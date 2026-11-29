"""OAuth authorization server negotiation and single-flight token refresh."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from urllib.parse import quote_plus, urlencode, urlsplit

import httpx

from drongo.transport.remote_http import RemoteEndpoint, build_ssl_context, egress_transport, preflight_tls_pin
from drongo.protocol.errors import NetworkPolicyDenied


class OAuthError(Exception):
    """A safe authentication failure, without remote bodies or URL parameters."""


class InvalidGrant(OAuthError):
    pass


def _origin(url: str) -> tuple[str, str, int]:
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.fragment or parsed.port == 0 or any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url):
            raise ValueError
        return parsed.scheme, parsed.hostname, parsed.port or 443
    except (ValueError, TypeError):
        raise OAuthError("OAuth endpoints must be unambiguous HTTPS URLs.") from None


@dataclass(frozen=True, slots=True)
class AuthorizationServer:
    issuer: str
    resource: str
    client_id: str = field(repr=False)
    client_secret: str | None = field(repr=False)
    scopes: tuple[str, ...]
    tls: RemoteEndpoint

    async def _request(self, url: str, mapper: Callable, *, post: dict | None = None, auth=None) -> dict:
        if _origin(url) != _origin(self.issuer):
            raise OAuthError("OAuth metadata endpoint is outside the configured issuer origin.")
        try:
            if self.tls.tls_spki_sha256 and _origin(url) == _origin(self.tls.url):
                await preflight_tls_pin(self.tls)
            async with asyncio.timeout(10):
                context = build_ssl_context(ca_bundle=self.tls.ca_bundle)
                async with httpx.AsyncClient(verify=context, transport=egress_transport(self.tls, context),
                                             follow_redirects=False, trust_env=False) as client:
                    async with client.stream("GET" if post is None else "POST", url, data=post, auth=auth,
                                             headers={"Accept": "application/json"}) as response:
                        if response.status_code not in {200, 400, 401}:
                            raise OAuthError(f"OAuth endpoint returned HTTP {response.status_code}.")
                        body = bytearray()
                        async for chunk in response.aiter_bytes():
                            body.extend(chunk)
                            if len(body) > 64 * 1024:
                                raise OAuthError("OAuth response exceeds its size limit.")
                        return mapper(response.status_code, bytes(body))
        except (OAuthError, NetworkPolicyDenied):
            raise
        except Exception:
            raise OAuthError("OAuth HTTPS request failed.") from None

    async def metadata(self) -> dict:
        parsed = urlsplit(self.issuer)
        discovery = f"https://{parsed.netloc}/.well-known/oauth-authorization-server{parsed.path}"

        def validate(status, data):
            meta = json.loads(data)
            if status != 200 or not isinstance(meta, dict) or meta.get("issuer") != self.issuer:
                raise OAuthError("OAuth issuer metadata does not match the configured issuer.")
            for key in ("authorization_endpoint", "token_endpoint"):
                uri = meta.get(key)
                if not isinstance(uri, str) or _origin(uri) != _origin(self.issuer):
                    raise OAuthError("OAuth metadata endpoint is outside the configured issuer origin.")
            if "S256" not in meta.get("code_challenge_methods_supported", ()):
                raise OAuthError("OAuth issuer must advertise PKCE S256 support.")
            return meta

        return await self._request(discovery, validate)

    def authorization_url(self, metadata, *, redirect_uri, challenge, state) -> str:
        endpoint = metadata["authorization_endpoint"]
        if urlsplit(endpoint).query:
            raise OAuthError("OAuth authorization endpoint must not supply query parameters.")
        return endpoint + "?" + urlencode({
            "response_type": "code", "client_id": self.client_id, "redirect_uri": redirect_uri,
            "code_challenge": challenge, "code_challenge_method": "S256", "state": state,
            "scope": " ".join(self.scopes), "resource": self.resource,
        })

    async def token(self, metadata, form, *, refresh_token=None) -> dict:
        def validate(status, data):
            result = json.loads(data)
            if not isinstance(result, dict):
                raise OAuthError("Invalid OAuth token response.")
            if status in {400, 401} and result.get("error") == "invalid_grant":
                raise InvalidGrant("OAuth grant is invalid. Run drongo auth login again.")
            if status != 200:
                raise OAuthError(f"OAuth token exchange returned HTTP {status}.")
            access = result.get("access_token")
            refresh = result.get("refresh_token", refresh_token)
            expires = result.get("expires_in")
            if (not isinstance(access, str) or len(access) < 4 or not re.fullmatch(r"[A-Za-z0-9._~+/\-]+=*", access)
                or not isinstance(result.get("token_type"), str) or result["token_type"].lower() != "bearer"
                or isinstance(expires, bool) or not isinstance(expires, (int, float))
                or not math.isfinite(expires) or not 0 < expires <= 2**31
                or (refresh is not None and (not isinstance(refresh, str) or len(refresh) < 4))
                or ("scope" in result and (not isinstance(result["scope"], str)
                                          or set(result["scope"].split()) != set(self.scopes)))):
                raise OAuthError("Invalid or scope-mismatched OAuth token response.")
            return {"access_token": access, "refresh_token": refresh, "expires_at": time.time() + expires}

        data = {**form, "client_id": self.client_id, "resource": self.resource}
        auth = None
        if self.client_secret is not None:
            methods = metadata.get("token_endpoint_auth_methods_supported", ["client_secret_basic"])
            if "client_secret_basic" in methods:
                auth = (quote_plus(data.pop("client_id")), quote_plus(self.client_secret))
            elif "client_secret_post" in methods:
                data["client_secret"] = self.client_secret
            else:
                raise OAuthError("OAuth issuer advertises no supported confidential client authentication method.")
        return await self._request(metadata["token_endpoint"], validate, post=data, auth=auth)


@dataclass(slots=True)
class OAuthSession:
    server: AuthorizationServer
    load: Callable[[], dict | None]
    save: Callable[[dict], None]
    exclusive: Callable[[], AbstractAsyncContextManager]
    remember: Callable[[dict], None]
    margin: int
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def access(self, rejected: str | None = None) -> str:
        async with self.lock, self.exclusive():
            record = self.load()
            if not record or record.get("invalid"):
                raise OAuthError("OAuth authorization is unavailable. Run drongo auth login.")
            self.remember(record)
            access = record["access_token"]
            remaining = record["expires_at"] - time.time()
            if (rejected is not None and rejected != access and remaining > 0) or (
                rejected is None and remaining > 0 and time.time() < record.get("refresh_at", record["expires_at"] - self.margin)
            ):
                return access
            refresh = record["refresh_token"]
            if refresh is None:
                if rejected is None and remaining > 0:
                    return access
                self.save({"invalid": True})
                raise OAuthError("OAuth access token cannot be refreshed. Run drongo auth login.")
            try:
                updated = await self.server.token(await self.server.metadata(), {
                    "grant_type": "refresh_token", "refresh_token": refresh,
                }, refresh_token=refresh)
            except OAuthError:
                self.save({"invalid": True})
                raise
            now = time.time()
            updated["refresh_at"] = max(updated["expires_at"] - self.margin, (now + updated["expires_at"]) / 2)
            self.remember(updated)
            self.save(updated)
            return updated["access_token"]
