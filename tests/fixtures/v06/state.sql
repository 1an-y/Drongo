BEGIN TRANSACTION;
CREATE TABLE approval_leases (
        lease_id TEXT PRIMARY KEY,
        approval_id TEXT NOT NULL UNIQUE REFERENCES approvals(approval_id),
        session_id TEXT REFERENCES sessions(session_id),
        workspace_path TEXT NOT NULL,
        server_name TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        l3_tool_hash TEXT NOT NULL,
        scope TEXT NOT NULL CHECK (scope IN ('tool', 'path_prefix')),
        path_prefix_hash TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT,
        revoked_at TEXT,
        CHECK ((session_id IS NULL) = (expires_at IS NOT NULL)),
        CHECK ((path_prefix_hash IS NOT NULL) = (scope = 'path_prefix'))
    );
INSERT INTO "approval_leases" VALUES('976b7104c59b4670abe30c4b9e4fbe2c','compat-approval',NULL,'/','web','remote_write','sha256:a4de43651fb322751c58e8c1342f07d937e79b2785ef69b0ecd1c852a6345f22','tool',NULL,'2026-11-29T04:43:34.340943Z','2026-11-29T04:53:34.340943Z',NULL);
CREATE TABLE approvals (
        approval_id           TEXT PRIMARY KEY,
        session_id            TEXT NOT NULL REFERENCES sessions(session_id),
        server_name           TEXT NOT NULL,
        tool_name             TEXT NOT NULL,
        l3_tool_hash          TEXT NOT NULL,
        args_jcs_sha256       TEXT NOT NULL,
        args_preview_redacted TEXT NOT NULL,
        status                TEXT NOT NULL CHECK (status IN
                            ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED', 'CONSUMED')),
        created_at            TEXT NOT NULL,
        expires_at            TEXT NOT NULL,
        decided_at            TEXT,
        decided_by            TEXT,
        decision_reason       TEXT
    );
INSERT INTO "approvals" VALUES('compat-approval','84c57e95a3a04f18ab772e3a732bb1f8','web','remote_write','sha256:a4de43651fb322751c58e8c1342f07d937e79b2785ef69b0ecd1c852a6345f22','sha256:0000000000000000000000000000000000000000000000000000000000000000','{}','APPROVED','2026-11-29T04:43:34.340862Z','2099-01-01T00:00:00.000000Z','2026-11-29T04:43:34.340943Z','cli',NULL);
CREATE TABLE lease_candidates (
        approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id),
        path_prefix_hash TEXT
    );
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
INSERT INTO "schema_migrations" VALUES(1,'2026-11-29T04:43:34.340293Z');
INSERT INTO "schema_migrations" VALUES(2,'2026-11-29T04:43:34.340531Z');
INSERT INTO "schema_migrations" VALUES(3,'2026-11-29T04:43:34.340660Z');
CREATE TABLE sessions (
        session_id      TEXT PRIMARY KEY,
        server_name     TEXT NOT NULL,
        workspace_path  TEXT NOT NULL,
        profile_name    TEXT NOT NULL,
        fsm_state       TEXT NOT NULL CHECK (fsm_state IN
                            ('STARTING', 'VERIFYING_INITIAL', 'READY', 'REVERIFYING', 'DRIFT_LOCKED', 'CLOSED')),
        drift_reason    TEXT,
        pid             INTEGER NOT NULL,
        started_at      TEXT NOT NULL,
        heartbeat_at    TEXT NOT NULL,
        closed_at       TEXT
    );
INSERT INTO "sessions" VALUES('84c57e95a3a04f18ab772e3a732bb1f8','web','/','default','CLOSED',NULL,1663518,'2026-11-29T04:43:34.340796Z','2026-11-29T04:43:34.341289Z','2026-11-29T04:43:34.341284Z');
CREATE TABLE sse_replay (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        stream_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload BLOB NOT NULL,
        created_at REAL NOT NULL
    );
INSERT INTO "sse_replay" VALUES(1,'84c57e95a3a04f18ab772e3a732bb1f8','["web", "2025-11-25", "reply", "legacy"]','anchor',X'7B7D',1795927414.3411121);
INSERT INTO "sse_replay" VALUES(2,'84c57e95a3a04f18ab772e3a732bb1f8','["web", "2025-11-25", "reply", "legacy"]','message',X'7B226A736F6E727063223A2022322E30222C20226964223A2039392C2022726573756C74223A207B226F6B223A20747275657D7D',1795927414.3412638);
CREATE TABLE tool_executions (
        exec_id         TEXT PRIMARY KEY,
        session_id      TEXT NOT NULL REFERENCES sessions(session_id),
        approval_id     TEXT REFERENCES approvals(approval_id),
        server_name     TEXT NOT NULL,
        tool_name       TEXT NOT NULL,
        args_jcs_sha256 TEXT NOT NULL,
        state           TEXT NOT NULL CHECK (state IN
                            ('PREPARED', 'DISPATCHED', 'COMPLETED', 'FAILED', 'UNKNOWN', 'RESOLVED')),
        dispatched_at   TEXT,
        finished_at     TEXT,
        error_code      INTEGER,
        resolution_note TEXT
    , lease_id TEXT REFERENCES approval_leases(lease_id));
INSERT INTO "tool_executions" VALUES('compat-call','84c57e95a3a04f18ab772e3a732bb1f8',NULL,'web','remote_write','sha256:1111111111111111111111111111111111111111111111111111111111111111','COMPLETED','2026-11-29T04:43:34.341045Z','2026-11-29T04:43:34.341066Z',NULL,NULL,NULL);
CREATE INDEX idx_approvals_pending ON approvals(status, expires_at);
CREATE INDEX idx_exec_unknown ON tool_executions(server_name, tool_name, args_jcs_sha256, state);
CREATE INDEX idx_leases_binding ON approval_leases(server_name, tool_name, l3_tool_hash, workspace_path);
CREATE TRIGGER clear_decided_lease_candidate AFTER UPDATE OF status ON approvals
    WHEN NEW.status <> 'PENDING'
    BEGIN
        DELETE FROM lease_candidates WHERE approval_id = NEW.approval_id;
    END;
CREATE INDEX idx_replay_stream ON sse_replay(session_id, stream_id, event_id);
CREATE INDEX idx_replay_expiry ON sse_replay(created_at);
DELETE FROM "sqlite_sequence";
INSERT INTO "sqlite_sequence" VALUES('sse_replay',2);
COMMIT;
