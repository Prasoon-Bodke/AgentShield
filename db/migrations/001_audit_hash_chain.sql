-- Migration 001: Make public.security_events append-only and hash-chained (Member 3).
-- Idempotent migration safe to run repeatedly on Supabase / PostgreSQL 11+.
--
-- Order of operations:
--   1. Remove legacy test- rows BEFORE installing the append-only trigger (skipped if trigger exists).
--   2. Add hash-chain and RP-2 metadata columns (IF NOT EXISTS).
--   3. Backfill/chain any legacy rows with NULL row_hash in timestamp order starting at 'GENESIS'.
--   4. Install row-level BEFORE UPDATE OR DELETE trigger (audit_append_only)
--      and statement-level BEFORE TRUNCATE trigger (audit_append_only_truncate).
--   5. Revoke UPDATE, DELETE, TRUNCATE from agent_writer while keeping INSERT and SELECT.
--
-- Do NOT store credentials or secrets here.

-- 1. Delete legacy test- rows only before the append-only trigger is installed.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = 'security_events'
          AND t.tgname = 'audit_append_only'
          AND NOT t.tgisinternal
    ) THEN
        DELETE FROM public.security_events
        WHERE event_id LIKE 'test-%' OR session_id LIKE 'test-%';
    END IF;
END $$;

-- 2. Add RP-2 metadata and hash-chain columns idempotently.
ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS seq BIGSERIAL;

ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS stage TEXT;

ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS owasp_category TEXT;

ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS root_intent TEXT;

ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS canon TEXT;

ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS prev_hash TEXT;

ALTER TABLE public.security_events
    ADD COLUMN IF NOT EXISTS row_hash TEXT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint con
        JOIN pg_class rel ON rel.oid = con.conrelid
        JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
        WHERE nsp.nspname = 'public'
          AND rel.relname = 'security_events'
          AND con.conname = 'security_events_seq_key'
    ) THEN
        ALTER TABLE public.security_events
            ADD CONSTRAINT security_events_seq_key UNIQUE (seq);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_security_events_stage
    ON public.security_events (stage);

CREATE INDEX IF NOT EXISTS idx_security_events_owasp_category
    ON public.security_events (owasp_category);

CREATE INDEX IF NOT EXISTS idx_security_events_seq_desc
    ON public.security_events (seq DESC);

-- 3. Chain any legacy rows (row_hash IS NULL) once in timestamp order starting at GENESIS.
--    Skipped entirely once all rows have row_hash populated (idempotent on reruns).
DO $$
DECLARE
    v_has_unchained BOOLEAN;
    v_prev_hash TEXT := 'GENESIS';
    v_canon TEXT;
    v_row_hash TEXT;
    rec RECORD;
BEGIN
    SELECT EXISTS (
        SELECT 1 FROM public.security_events WHERE row_hash IS NULL
    ) INTO v_has_unchained;

    IF NOT v_has_unchained THEN
        RETURN;
    END IF;

    -- Acquire the same advisory lock used by app/audit.py to prevent concurrent chain forks.
    PERFORM pg_advisory_xact_lock(hashtext('public.security_events'));

    -- Continue from the latest already-chained row if any exist.
    SELECT row_hash INTO v_prev_hash
    FROM public.security_events
    WHERE row_hash IS NOT NULL
    ORDER BY seq DESC
    LIMIT 1;

    IF v_prev_hash IS NULL THEN
        v_prev_hash := 'GENESIS';
    END IF;

    FOR rec IN
        SELECT
            event_id,
            timestamp,
            session_id,
            role,
            tool_name,
            tool_args_summary,
            verdict,
            layer,
            reason,
            executed,
            approval_id,
            latency_ms,
            result,
            error,
            stage,
            owasp_category,
            root_intent
        FROM public.security_events
        WHERE row_hash IS NULL
        ORDER BY timestamp ASC, event_id ASC
    LOOP
        -- Build canonical JSON with alphabetically sorted keys and compact separators
        -- matching Python json.dumps(..., sort_keys=True, separators=(",", ":")).
        v_canon :=
            '{'
            || '"approval_id":' || COALESCE(to_json(rec.approval_id)::text, 'null')
            || ',"error":' || COALESCE(to_json(rec.error)::text, 'null')
            || ',"event_id":' || to_json(rec.event_id)::text
            || ',"executed":' || to_json(rec.executed)::text
            || ',"latency_ms":' || to_json(rec.latency_ms)::text
            || ',"layer":' || to_json(rec.layer)::text
            || ',"owasp_category":' || COALESCE(to_json(rec.owasp_category)::text, 'null')
            || ',"reason":' || to_json(rec.reason)::text
            || ',"result":' || COALESCE(rec.result::text, 'null')
            || ',"role":' || to_json(rec.role)::text
            || ',"root_intent":' || COALESCE(to_json(rec.root_intent)::text, 'null')
            || ',"session_id":' || to_json(rec.session_id)::text
            || ',"stage":' || COALESCE(to_json(rec.stage)::text, 'null')
            || ',"timestamp":' || to_json(to_char(rec.timestamp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"'))::text
            || ',"tool_args_summary":' || to_json(rec.tool_args_summary)::text
            || ',"tool_name":' || to_json(rec.tool_name)::text
            || ',"verdict":' || to_json(rec.verdict)::text
            || '}';

        v_row_hash := encode(sha256(convert_to(v_prev_hash || v_canon, 'UTF8')), 'hex');

        UPDATE public.security_events
        SET canon = v_canon,
            prev_hash = v_prev_hash,
            row_hash = v_row_hash
        WHERE event_id = rec.event_id;

        v_prev_hash := v_row_hash;
    END LOOP;
END $$;

-- 4. Install append-only trigger function and row/truncate triggers (production schema).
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
        WHERE n.nspname = 'public'
          AND c.relname = 'security_events'
          AND t.tgname = 'audit_append_only'
          AND NOT t.tgisinternal
    ) THEN
        CREATE TRIGGER audit_append_only
            BEFORE UPDATE OR DELETE ON public.security_events
            FOR EACH ROW
            EXECUTE FUNCTION public.audit_append_only_fn();
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relname = 'security_events'
          AND t.tgname = 'audit_append_only_truncate'
          AND NOT t.tgisinternal
    ) THEN
        CREATE TRIGGER audit_append_only_truncate
            BEFORE TRUNCATE ON public.security_events
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.audit_append_only_fn();
    END IF;
END $$;

-- 5. Enforce least-privilege grants for agent_writer (INSERT + SELECT only; no UPDATE/DELETE/TRUNCATE).
DO $$
DECLARE
    seq_name TEXT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_writer') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.security_events FROM agent_writer;
        GRANT INSERT, SELECT ON TABLE public.security_events TO agent_writer;

        seq_name := pg_get_serial_sequence('public.security_events', 'seq');
        IF seq_name IS NOT NULL THEN
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE %s TO agent_writer', seq_name);
        END IF;
    END IF;
END $$;
