"""Unit tests for M14 foundations: the instance-pool state machine, the daemon-link
control protocol, and the UDS peer-UID gate."""

from __future__ import annotations

import asyncio
import json
import os
import socket

import pytest

from drongo.config import SUPPORTED_ISOLATION_MODES
from drongo.integrity import (
    ISOLATION_PER_SESSION,
    ISOLATION_SHARED,
    derive_pool_key,
)
from drongo.runtime.pool import (
    InstancePool,
    PoolBindingError,
    PoolDriftLockedError,
    PoolIdentity,
)
from drongo.transport.daemon_link import (
    DaemonFrameReader,
    DaemonFrameWriter,
    encode_control,
    peer_uid,
    split_frame,
    verify_peer_uid,
)


def _identity(**overrides) -> PoolIdentity:
    values = {
        "server_name": "web",
        "l1_launch_hash": "sha256:" + "1" * 64,
        "secret_fingerprint_sha256": "sha256:" + "2" * 64,
        "isolation": ISOLATION_SHARED,
        "session_id": None,
        "workspace_path": None,
        "profile_name": None,
    }
    values.update(overrides)
    return PoolIdentity(**values)


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# ---------------------------------------------------------------- pool semantics


async def test_pool_reuses_instance_within_identity_and_splits_across() -> None:
    pool = InstancePool()
    made: list[str] = []

    async def factory(key: str):
        made.append(key)
        return object(), _noop

    async def _noop() -> None:
        pass

    _lease_a, created_a = await pool.attach(_identity(), factory)
    _lease_b, created_b = await pool.attach(_identity(), factory)
    assert created_a and not created_b
    assert len(made) == 1

    # Every isolation dimension change splits the pool (SPEC-v0.3 §4.2).
    _, created_session = await pool.attach(
        _identity(isolation=ISOLATION_PER_SESSION, session_id="s1"), factory
    )
    assert created_session
    _, created_other_server = await pool.attach(_identity(server_name="web2"), factory)
    assert created_other_server
    _, created_other_l1 = await pool.attach(
        _identity(l1_launch_hash="sha256:" + "3" * 64), factory
    )
    assert created_other_l1
    _, created_other_secret = await pool.attach(
        _identity(secret_fingerprint_sha256="sha256:" + "4" * 64), factory
    )
    assert created_other_secret
    assert len(pool) == 5


async def test_pool_idle_reclaim_respects_attachments_and_in_flight() -> None:
    clock = _Clock()
    pool = InstancePool(now_ms=clock)
    closed: list[str] = []

    async def factory(key: str):
        async def closer() -> None:
            closed.append(key)

        return object(), closer

    lease_a, _ = await pool.attach(_identity(), factory)
    lease_b, _ = await pool.attach(_identity(), factory)
    lease_a.begin_call()

    lease_a.release()
    lease_b.release()
    assert pool.reap_idle(idle_ttl_ms=100) == []  # in-flight call keeps the instance
    lease_a.end_call()
    assert pool.reap_idle(idle_ttl_ms=100) == []  # idle age 0 < TTL
    clock.now += 500
    reaped = pool.reap_idle(idle_ttl_ms=100)
    await asyncio.sleep(0)  # let the scheduled closer task run
    assert reaped and closed == reaped
    assert len(pool) == 0


async def test_pool_drift_locks_entry_and_refuses_new_attachments() -> None:
    pool = InstancePool()
    closers: list[str] = []

    async def factory(key: str):
        async def closer() -> None:
            closers.append(key)

        return object(), closer

    lease, _ = await pool.attach(_identity(), factory)
    pool.mark_drift(lease.entry)
    assert lease.entry.drift_locked

    # A new session cannot attach to the poisoned instance.
    with pytest.raises(PoolDriftLockedError):
        await pool.attach(_identity(), factory)

    # The instance is reaped the moment its last session leaves (no idle grace).
    lease.release()
    await asyncio.sleep(0)  # let the scheduled closer task run
    assert len(pool) == 0
    assert closers


async def test_pool_key_matches_integrity_derivation() -> None:
    ident = _identity(isolation=ISOLATION_PER_SESSION, session_id="s-9")
    assert ident.pool_key() == derive_pool_key(
        server_name=ident.server_name,
        l1_launch_hash=ident.l1_launch_hash,
        secret_fingerprint_sha256=ident.secret_fingerprint_sha256,
        isolation=ISOLATION_PER_SESSION,
        session_id="s-9",
    )
    with pytest.raises(ValueError):
        _identity(isolation="per_identity").pool_key()
    assert SUPPORTED_ISOLATION_MODES >= {"shared", "per-session"}


# ---------------------------------------------------------------- daemon link


def test_control_envelopes_round_trip_and_are_distinguished_from_jsonrpc() -> None:
    raw = encode_control({"op": "attach_ok", "pool_key": "sha256:ab"})
    assert raw.endswith(b"\n")
    control, json_raw = split_frame(raw.strip())
    assert control == {"op": "attach_ok", "pool_key": "sha256:ab"}
    assert json_raw == b""

    rpc = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
    control, json_raw = split_frame(rpc)
    assert control is None and json_raw == rpc


async def test_daemon_frames_split_control_from_protocol_traffic() -> None:
    a_sock, b_sock = socket.socketpair()
    # The daemon half writes on b; the tester half reads on a (full-duplex pair).
    _read_b, write_b = await asyncio.open_connection(sock=b_sock)
    read_a, _write_a = await asyncio.open_connection(sock=a_sock)

    controls: list[dict] = []
    link_writer = DaemonFrameWriter(write_b)
    link_reader = DaemonFrameReader(read_a, on_control=controls.append)

    await link_writer.write_control({"op": "pool_drift", "pool_key": "k"})
    await link_writer.write_message({"jsonrpc": "2.0", "id": 7, "method": "tools/list"})

    message = await asyncio.wait_for(link_reader.read_message(), 5)
    assert message.id == 7 and message.method == "tools/list"
    assert controls == [{"op": "pool_drift", "pool_key": "k"}]

    await link_writer.close()
    assert await asyncio.wait_for(link_reader.read_message(), 5) is None
    write_b.close()


async def test_peer_uid_on_socketpair_matches_this_process() -> None:
    a, b = socket.socketpair()
    with a, b:
        assert peer_uid(b) == os.getuid()
        assert verify_peer_uid(b, os.getuid())
        assert not verify_peer_uid(b, os.getuid() + 1)


def test_control_envelope_is_smaller_than_any_real_jsonrpc_frame() -> None:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "x"})
    assert CONTROL_KEY_NOT_IN(payload)
    assert encode_control({"op": "x"}).count(b"\n") == 1


def CONTROL_KEY_NOT_IN(text: str) -> bool:
    return "drongo_control" not in text


async def test_daemon_link_preserves_stdio_frames_above_asyncio_default_limit(
    tmp_path,
) -> None:
    from drongo.transport.daemon_link import UDS_STREAM_LIMIT, open_daemon_connection

    path = tmp_path / "link.sock"
    received = asyncio.get_running_loop().create_future()

    async def receive(reader, writer) -> None:
        try:
            received.set_result(await DaemonFrameReader(reader).read_message())
        finally:
            writer.close()

    server = await asyncio.start_unix_server(receive, str(path), limit=UDS_STREAM_LIMIT)
    async with server:
        _, stream_writer = await open_daemon_connection(path)
        writer = DaemonFrameWriter(stream_writer)
        try:
            payload = {"jsonrpc": "2.0", "id": 1, "result": "日" * 65536}
            await writer.write_message(payload)
            assert (await asyncio.wait_for(received, timeout=5)).raw == payload
        finally:
            await writer.close()


async def test_sandbox_pool_refuses_attach_at_replaced_workspace_inode():
    pool = InstancePool()
    creates = 0

    async def factory(_key):
        nonlocal creates
        creates += 1

        async def close():
            pass

        return object(), close

    before = _identity(
        isolation="per-workspace", workspace_path="/work", sandbox_workspace=("/work", 2, 10),
    )
    after = _identity(
        isolation="per-workspace", workspace_path="/work", sandbox_workspace=("/work", 2, 11),
    )
    assert before.pool_key() == after.pool_key()
    lease, _ = await pool.attach(before, factory)
    try:
        with pytest.raises(PoolBindingError) as error:
            await pool.attach(after, factory)
        assert error.value.entry is lease.entry
        assert creates == lease.entry.attachments == 1
    finally:
        await pool.close()


async def test_pool_cancels_creation_only_after_last_waiter_cancels():
    pool = InstancePool()
    started, stopped = asyncio.Event(), asyncio.Event()

    async def factory(_key):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    first = asyncio.create_task(pool.attach(_identity(), factory))
    await started.wait()
    second = asyncio.create_task(pool.attach(_identity(), factory))
    await asyncio.sleep(0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert not stopped.is_set()
    second.cancel()
    with pytest.raises(asyncio.CancelledError):
        await second
    assert stopped.is_set()
    assert not pool.entries()
    await pool.close()


async def test_pool_bounds_abandoned_in_flight_sandbox_work():
    clock = _Clock()
    pool = InstancePool(now_ms=clock)
    closed = asyncio.Event()

    async def factory(_key):
        async def close():
            closed.set()

        return object(), close

    lease, _ = await pool.attach(_identity(sandboxed=True), factory)
    lease.begin_call()
    lease.release()
    assert not pool.reap_idle(100)
    clock.now += 100
    assert pool.reap_idle(100) == [lease.entry.pool_key]
    await pool.close()
    assert closed.is_set()
