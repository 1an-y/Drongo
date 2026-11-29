"""Authenticated, private OAuth token envelopes using the host OpenSSL CLI."""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import hmac
import json
import os
import shutil
import stat
import subprocess
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any


class CredentialStoreError(Exception):
    """The OAuth credential store failed closed."""


_FORMAT = b"drongo-oauth-v1\x00"
_LIMIT = 128 * 1024


class OAuthTokenStore:
    def __init__(self, state_dir: Path, binding: str, *, key_hex: str | None) -> None:
        try:
            master = bytes.fromhex(key_hex or "")
        except ValueError:
            master = b""
        if len(master) != 32:
            raise CredentialStoreError("OAuth requires a 32-byte hex DRONGO_OAUTH_STORE_KEY.")
        self._binding = binding.encode()
        self._passphrase = hmac.digest(master, b"drongo oauth encryption", "sha256").hex().encode()
        self._mac_key = hmac.digest(master, b"drongo oauth authentication", "sha256")
        self._directory = state_dir / "oauth"
        self._name = hashlib.sha256(self._binding).hexdigest()

    def _open_directory(self) -> int:
        self._directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        details = os.fstat(fd)
        if details.st_uid != os.getuid() or stat.S_IMODE(details.st_mode) != 0o700:
            os.close(fd)
            raise CredentialStoreError("OAuth credential directory must be owned by this user and mode 0700.")
        return fd

    def _crypt(self, data: bytes, *, decrypt: bool = False) -> bytes:
        binary = shutil.which("openssl", path=os.defpath)
        if binary is None:
            raise CredentialStoreError("OAuth credential storage requires host OpenSSL support.")
        read_fd, write_fd = os.pipe()
        try:
            try:
                os.write(write_fd, self._passphrase + b"\n")
            finally:
                os.close(write_fd)
            command = [binary, "enc", "-aes-256-ctr", "-pbkdf2", "-iter", "10000", "-md", "sha256",
                       "-pass", f"fd:{read_fd}"]
            if decrypt:
                command.append("-d")
            result = subprocess.run(command, input=data, capture_output=True, check=True,
                                    pass_fds=(read_fd,), env={}, timeout=5)
            return result.stdout
        except (OSError, subprocess.SubprocessError):
            raise CredentialStoreError("OAuth credential encryption backend failed.") from None
        finally:
            os.close(read_fd)

    def _tag(self, ciphertext: bytes) -> bytes:
        return hmac.digest(self._mac_key, _FORMAT + self._binding + b"\x00" + ciphertext, "sha256")

    def load(self) -> dict[str, Any] | None:
        try:
            directory = self._open_directory()
            try:
                fd = os.open(self._name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            except FileNotFoundError:
                return None
            finally:
                os.close(directory)
            with os.fdopen(fd, "rb") as file:
                details = os.fstat(file.fileno())
                if not stat.S_ISREG(details.st_mode) or details.st_uid != os.getuid() or stat.S_IMODE(details.st_mode) != 0o600:
                    raise CredentialStoreError("OAuth credential file must be owned by this user and mode 0600.")
                envelope = file.read(_LIMIT + 1)
            tag = envelope[len(_FORMAT):len(_FORMAT) + 32]
            ciphertext = envelope[len(_FORMAT) + 32:]
            if len(envelope) > _LIMIT or not envelope.startswith(_FORMAT) or not hmac.compare_digest(tag, self._tag(ciphertext)):
                raise CredentialStoreError("OAuth credential envelope failed authentication.")
            record = json.loads(self._crypt(ciphertext, decrypt=True))
            if not isinstance(record, dict):
                raise CredentialStoreError("Invalid OAuth credential record.")
            return record
        except (ValueError, OSError):
            raise CredentialStoreError("Could not read OAuth credentials.") from None

    def save(self, record: dict[str, Any]) -> None:
        data = json.dumps(record, allow_nan=False).encode()
        if len(data) > _LIMIT - 128:
            raise CredentialStoreError("OAuth credential record is too large.")
        ciphertext = self._crypt(data)
        try:
            directory = self._open_directory()
            try:
                fd, temporary = tempfile.mkstemp(dir=self._directory, prefix=".sealed-")
                name = Path(temporary).name
                try:
                    with os.fdopen(fd, "wb") as file:
                        file.write(_FORMAT + self._tag(ciphertext) + ciphertext)
                        file.flush()
                        os.fsync(file.fileno())
                    os.replace(name, self._name, src_dir_fd=directory, dst_dir_fd=directory)
                    os.fsync(directory)
                finally:
                    Path(temporary).unlink(missing_ok=True)
            finally:
                os.close(directory)
        except OSError:
            raise CredentialStoreError("Could not save OAuth credentials.") from None

    def delete(self) -> None:
        try:
            directory = self._open_directory()
            try:
                try:
                    os.unlink(self._name, dir_fd=directory)
                except FileNotFoundError:
                    return
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError:
            raise CredentialStoreError("Could not delete OAuth credentials.") from None

    @asynccontextmanager
    async def exclusive(self):
        """Serialize refresh, login writes and logout across local Drongo processes."""
        try:
            directory = self._open_directory()
            try:
                fd = os.open(f"{self._name}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                             0o600, dir_fd=directory)
            finally:
                os.close(directory)
        except OSError:
            raise CredentialStoreError("Could not open the OAuth refresh lock.") from None
        try:
            details = os.fstat(fd)
            if not stat.S_ISREG(details.st_mode) or details.st_uid != os.getuid() or stat.S_IMODE(details.st_mode) != 0o600:
                raise CredentialStoreError("OAuth refresh lock must be owned by this user and mode 0600.")
            async with asyncio.timeout(30):
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        await asyncio.sleep(0.025)
            yield
        except (OSError, TimeoutError):
            raise CredentialStoreError("OAuth credential lock unavailable.") from None
        finally:
            os.close(fd)
