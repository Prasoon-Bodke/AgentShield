-- Migration 002: Isolated audit_test schema for automated DB tests (Member 3).
-- Mirrors public.security_events DDL and the row-level BEFORE UPDATE OR DELETE trigger.
-- Intentionally omits the BEFORE TRUNCATE trigger so test cleanup can run:
--   TRUNCATE TABLE audit_test.security_events;  (as admin, NEVER in public!)
-- Idempotent and safe to run repeatedly.

CREATE SCHEMA IF NOT EXISTS audit_test;

CREATE TABLE IF NOT EXISTS audit_test.security_events (
    event_id TEXT PRIMARY KEY CHECK (btrim(event_id) <> ''),
    seq BIGSERIAL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    session_id TEXT NOT NULL CHECK (btrim(session_id) <> ''),
    role TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_args_summary TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('ALLOW', 'BLOCK', 'WARN')),
    layer TEXT NOT NULL CHECK (btrim(layer) <> ''),
    reason TEXT NOT NULL,
    executed BOOLEAN NOT NULL DEFAULT FALSE,
    approval_id TEXT CHECK (approval_id IS NULL OR btrim(approval_id) <> ''),
    latency_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (latency_ms >= 0),
    result JSONB,
    error TEXT,
    stage TEXT,
    owasp_category TEXT,
    root_intent TEXT,
    canon TEXT,
    prev_hash TEXT,
    row_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_test_security_events_timestamp_desc
    ON audit_test.security_events (timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_audit_test_security_events_session_id
    ON audit_test.security_events (session_id);

CREATE INDEX IF NOT EXISTS idx_audit_test_security_events_verdict
    ON audit_test.security_events (verdict);

CREATE INDEX IF NOT EXISTS idx_audit_test_security_events_stage
    ON audit_test.security_events (stage);

CREATE INDEX IF NOT EXISTS idx_audit_test_security_events_owasp_category
    ON audit_test.security_events (owasp_category);

CREATE INDEX IF NOT EXISTS idx_audit_test_security_events_seq_desc
    ON audit_test.security_events (seq DESC);

CREATE INDEX IF NOT EXISTS idx_audit_test_security_events_approval_id
    ON audit_test.security_events (approval_id)
    WHERE approval_id IS NOT NULL;

CREATE OR REPLACE FUNCTION public.audit_append_only_fn()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'audit log is append-only';
END;
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'audit_test'
          AND c.relname = 'security_events'
          AND t.tgname = 'audit_append_only'
          AND NOT t.tgisinternal
    ) THEN
        CREATE TRIGGER audit_append_only
            BEFORE UPDATE OR DELETE ON audit_test.security_events
            FOR EACH ROW
            EXECUTE FUNCTION public.audit_append_only_fn();
    END IF;
END $$;

-- Grant minimal privileges on audit_test to agent_writer if present.
DO $$
DECLARE
    seq_name TEXT;
BEGIN
    REVOKE ALL ON SCHEMA audit_test FROM PUBLIC;
    REVOKE ALL ON TABLE audit_test.security_events FROM PUBLIC;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_writer') THEN
        GRANT USAGE ON SCHEMA audit_test TO agent_writer;
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_test.security_events FROM agent_writer;
        GRANT INSERT, SELECT ON TABLE audit_test.security_events TO agent_writer;

        seq_name := pg_get_serial_sequence('audit_test.security_events', 'seq');
        IF seq_name IS NOT NULL THEN
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %s TO agent_writer', seq_name);
        END IF;
    END IF;
END $$;
