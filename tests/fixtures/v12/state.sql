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
INSERT INTO "approval_leases" VALUES('8263b5b1efa343b1b27213739a51d4a4','v12-approval',NULL,'/','mock','read_file','sha256:a5b375405a486b4b36578f719ce952961e65881531b74518beb4681ed1204387','tool',NULL,'2026-11-29T17:20:34.354366Z','2026-11-29T17:21:34.354366Z',NULL);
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
INSERT INTO "approvals" VALUES('v12-approval','7088dd2c8a7542d7a6e6a09b536f64e5','mock','read_file','sha256:a5b375405a486b4b36578f719ce952961e65881531b74518beb4681ed1204387','sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','{}','CONSUMED','2026-11-29T17:20:34.354267Z','2026-11-29T17:25:34.354267Z','2026-11-29T17:20:34.354465Z','runtime','dispatched');
CREATE TABLE emergency_control (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), frozen INTEGER NOT NULL CHECK (frozen IN (0, 1)));
INSERT INTO "emergency_control" VALUES(1,0);
CREATE TABLE lease_candidates (
        approval_id TEXT PRIMARY KEY REFERENCES approvals(approval_id),
        path_prefix_hash TEXT
    );
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
INSERT INTO "schema_migrations" VALUES(1,'2026-11-29T17:20:34.353711Z');
INSERT INTO "schema_migrations" VALUES(2,'2026-11-29T17:20:34.353971Z');
INSERT INTO "schema_migrations" VALUES(3,'2026-11-29T17:20:34.354097Z');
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
INSERT INTO "sessions" VALUES('7088dd2c8a7542d7a6e6a09b536f64e5','mock','/','default','CLOSED',NULL,1,'2026-11-29T17:20:34.354231Z','2026-11-29T17:20:34.354704Z','2026-11-29T17:20:34.354700Z');
CREATE TABLE sse_replay (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT NOT NULL,
        stream_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload BLOB NOT NULL,
        created_at REAL NOT NULL
    );
INSERT INTO "sse_replay" VALUES(1,'7088dd2c8a7542d7a6e6a09b536f64e5','["mock","2025-11-25","reply","v12-fixture"]','anchor',X'7B7D',1795972834.3545556);
INSERT INTO "sse_replay" VALUES(2,'7088dd2c8a7542d7a6e6a09b536f64e5','["mock","2025-11-25","reply","v12-fixture"]','message',X'7B226A736F6E727063223A2022322E30222C20226964223A2031372C2022726573756C74223A207B22656D706C6F7965655F6964223A20226C65676163792D666978747572652D656D706C6F796565227D7D',1795972834.3546767);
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
INSERT INTO "tool_executions" VALUES('v12-execution','7088dd2c8a7542d7a6e6a09b536f64e5','v12-approval','mock','read_file','sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','COMPLETED','2026-11-29T17:20:34.354465Z','2026-11-29T17:20:34.354524Z',NULL,NULL,NULL);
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
