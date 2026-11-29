from contextlib import closing

import pytest

from drongo.storage import EmergencyFrozenError, SQLiteWALStateStore


def test_freeze_leaves_unrelated_dispatch_alone_and_rejects_new_dispatch(tmp_path):
    with closing(SQLiteWALStateStore(tmp_path)) as store:
        managed = store.open_session("mock", profile="default", mode="live")
        standalone = store.open_session("mock", profile="default", mode="live")
        managed_args = dict(server_name="mock", tool_name="write", args_jcs_sha256="a" * 64)
        managed_id, _ = store.dispatch_execution(session_id=managed.session_id, **managed_args)
        standalone_id, _ = store.dispatch_execution(
            session_id=standalone.session_id, **{**managed_args, "args_jcs_sha256": "b" * 64},
        )
        assert store.set_emergency_freeze(True, terminated_sessions={managed.session_id}) == (0, 1)
        assert not store.finish_execution(managed_id, state="COMPLETED")
        assert store.get_execution(managed_id)["state"] == "UNKNOWN"
        assert store.finish_execution(standalone_id, state="COMPLETED")
        with pytest.raises(EmergencyFrozenError):
            store.dispatch_execution(session_id=managed.session_id, **{**managed_args, "tool_name": "other"})
        store.set_emergency_freeze(False, terminated_sessions=set())
        _, blocker = store.dispatch_execution(session_id=managed.session_id, **managed_args)
        assert blocker == managed_id
