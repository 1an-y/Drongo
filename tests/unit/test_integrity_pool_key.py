"""Unit tests for v0.3 pool-key derivation and secret fingerprinting (SPEC-v0.3 §4.2)."""

from __future__ import annotations

import pytest

from drongo.integrity import (
    ISOLATION_PER_PROFILE,
    ISOLATION_PER_SESSION,
    ISOLATION_PER_WORKSPACE,
    ISOLATION_SHARED,
    derive_pool_key,
    fingerprint_secrets,
)

_L1 = "sha256:" + "1" * 64
_L1_OTHER = "sha256:" + "2" * 64
_FP = "sha256:" + "3" * 64


# ------------------------------------------------------- fingerprint_secrets


def test_fingerprint_is_stable_sorted_and_value_sensitive() -> None:
    a = fingerprint_secrets({"Authorization": "token-a", "X-Api-Key": "key-1"})
    b = fingerprint_secrets({"X-Api-Key": "key-1", "Authorization": "token-a"})
    assert a == b  # key order is irrelevant
    assert a.startswith("sha256:")

    changed_value = fingerprint_secrets({"Authorization": "token-a", "X-Api-Key": "key-2"})
    assert changed_value != a  # a value change changes the fingerprint

    renamed = fingerprint_secrets({"Authorization2": "token-a", "X-Api-Key": "key-1"})
    assert renamed != a  # key rename changes the fingerprint


def test_fingerprint_never_contains_the_value() -> None:
    fp = fingerprint_secrets({"Authorization": "super-secret-value-12345"})
    assert "super-secret-value-12345" not in fp


def test_fingerprint_of_empty_secrets_is_a_stable_constant() -> None:
    assert fingerprint_secrets({}) == fingerprint_secrets({})


# ------------------------------------------------------------ derive_pool_key


def _key(**overrides) -> str:
    kwargs = {
        "server_name": "web",
        "l1_launch_hash": _L1,
        "secret_fingerprint_sha256": _FP,
        "isolation": ISOLATION_SHARED,
        "session_id": None,
        "workspace_path": None,
        "profile_name": None,
    }
    kwargs.update(overrides)
    return derive_pool_key(**kwargs)


@pytest.mark.parametrize(
    "isolation",
    [ISOLATION_PER_SESSION, ISOLATION_PER_WORKSPACE, ISOLATION_PER_PROFILE, ISOLATION_SHARED],
)
def test_pool_key_is_stable_within_a_configuration(isolation: str) -> None:
    kwargs = {"isolation": isolation}
    if isolation == ISOLATION_PER_SESSION:
        kwargs["session_id"] = "sess-1"
    elif isolation == ISOLATION_PER_WORKSPACE:
        kwargs["workspace_path"] = "/repo"
    elif isolation == ISOLATION_PER_PROFILE:
        kwargs["profile_name"] = "coding"
    first, second = _key(**kwargs), _key(**kwargs)
    assert first == second
    assert first.startswith("sha256:")


def test_pool_keys_differ_across_isolation_modes() -> None:
    keys = {
        _key(isolation=ISOLATION_PER_SESSION, session_id="s"),
        _key(isolation=ISOLATION_PER_WORKSPACE, workspace_path="/r"),
        _key(isolation=ISOLATION_PER_PROFILE, profile_name="p"),
        _key(isolation=ISOLATION_SHARED),
    }
    assert len(keys) == 4


def test_pool_keys_differ_across_dimension_values() -> None:
    assert _key(isolation=ISOLATION_PER_SESSION, session_id="s1") != _key(
        isolation=ISOLATION_PER_SESSION, session_id="s2"
    )
    assert _key(isolation=ISOLATION_PER_WORKSPACE, workspace_path="/a") != _key(
        isolation=ISOLATION_PER_WORKSPACE, workspace_path="/b"
    )
    assert _key(isolation=ISOLATION_PER_PROFILE, profile_name="a") != _key(
        isolation=ISOLATION_PER_PROFILE, profile_name="b"
    )


def test_shared_pool_still_splits_on_l1_secret_and_name_changes() -> None:
    base = _key(isolation=ISOLATION_SHARED)
    assert base != _key(isolation=ISOLATION_SHARED, l1_launch_hash=_L1_OTHER)
    assert base != _key(isolation=ISOLATION_SHARED, secret_fingerprint_sha256="sha256:" + "9" * 64)
    assert base != _key(isolation=ISOLATION_SHARED, server_name="web2")


def test_missing_dimension_is_a_programming_error() -> None:
    with pytest.raises(ValueError):
        _key(isolation=ISOLATION_PER_SESSION)
    with pytest.raises(ValueError):
        _key(isolation=ISOLATION_PER_WORKSPACE)
    with pytest.raises(ValueError):
        _key(isolation=ISOLATION_PER_PROFILE)


def test_unknown_isolation_mode_rejected() -> None:
    with pytest.raises(ValueError, match="isolation"):
        _key(isolation="per_identity")


def test_fingerprint_and_pool_key_integration_split_on_value_change() -> None:
    """GT-47 core chain: same env: reference, different resolved value -> different pool."""
    fp_before = fingerprint_secrets({"Authorization": "token-v1"})
    fp_after = fingerprint_secrets({"Authorization": "token-v2"})
    assert fp_before != fp_after

    pool_before = derive_pool_key(
        server_name="web",
        l1_launch_hash=_L1,
        secret_fingerprint_sha256=fp_before,
        isolation=ISOLATION_SHARED,
    )
    pool_after = derive_pool_key(
        server_name="web",
        l1_launch_hash=_L1,
        secret_fingerprint_sha256=fp_after,
        isolation=ISOLATION_SHARED,
    )
    assert pool_before != pool_after
