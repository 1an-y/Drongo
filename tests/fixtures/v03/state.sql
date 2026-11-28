-- SQLite v1 dump generated with Drongo v0.3.0 (2950ccb), using synthetic history.
BEGIN TRANSACTION;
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
INSERT INTO "approvals" VALUES('v03-approval','d882493423a745c79c07e50ab97715c6','mock','write_file','sha256:cae49076c046f0b068898151c4e9f84a9c5e9fa37a2da7b15b569fb4f7c1b1f3','sha256:8d3bc7619ba613ad7227cc9bb3c15c4e4a13700d8fdbd66ccc25269ae19bbeca','[REDACTED]','DENIED','2026-11-28T22:52:35.223409Z','2099-01-01T00:00:00.000000Z','2026-11-28T22:52:35.223489Z','fixture',NULL);
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
INSERT INTO "schema_migrations" VALUES(1,'2026-11-28T22:52:35.223298Z');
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
INSERT INTO "sessions" VALUES('d882493423a745c79c07e50ab97715c6','mock','/legacy/v03','default','CLOSED',NULL,0,'2026-11-28T22:52:35.223409Z','2026-11-28T22:52:35.223573Z','2026-11-28T22:52:35.223569Z');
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
    );
INSERT INTO "tool_executions" VALUES('0c0eab563cf24e2ba744fb580eca61f6','d882493423a745c79c07e50ab97715c6',NULL,'mock','read_file','sha256:8d3bc7619ba613ad7227cc9bb3c15c4e4a13700d8fdbd66ccc25269ae19bbeca','UNKNOWN','2026-11-28T22:52:35.223522Z',NULL,NULL,NULL);
CREATE INDEX idx_approvals_pending ON approvals(status, expires_at);
CREATE INDEX idx_exec_unknown ON tool_executions(server_name, tool_name, args_jcs_sha256, state);
COMMIT;
