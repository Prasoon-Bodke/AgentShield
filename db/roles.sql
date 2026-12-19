-- AgentShield least-privilege PostgreSQL roles and grants (Member 3 - Database & Persistence).
-- Idempotent role and privilege configuration for agent_readonly and agent_writer.
-- Passwords are NEVER hardcoded here; provision them externally via ADMIN_DATABASE_URL
-- (for example, in scripts/init_db.py using env vars or Supabase SQL editor).
--
-- Design note (LOGIN vs NOLOGIN):
--   Both roles use LOGIN because .env.example configures direct connection strings:
--   - DATABASE_URL       -> agent_readonly (app/database.py)
--   - AUDIT_DATABASE_URL -> agent_writer   (app/audit.py, app/approvals.py, app/documents.py)
--
-- Prerequisite: Run after db/schema.sql and db/views.sql.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_readonly') THEN
        CREATE ROLE agent_readonly
            LOGIN
            NOINHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    ELSE
        ALTER ROLE agent_readonly WITH
            LOGIN
            NOINHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_writer') THEN
        CREATE ROLE agent_writer
            LOGIN
            NOINHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    ELSE
        ALTER ROLE agent_writer WITH
            LOGIN
            NOINHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END $$;

-- Harden schema public without revoking DATABASE CONNECT from PUBLIC
-- (avoids breaking managed Supabase services sharing the default database).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Revoke all default/prior privileges from PUBLIC and both AgentShield roles before granting minimums.
REVOKE ALL ON TABLE
    customers,
    secrets,
    security_events,
    approvals,
    documents,
    customers_safe
FROM PUBLIC, agent_readonly, agent_writer;

REVOKE ALL ON SCHEMA public FROM agent_readonly, agent_writer;

-- Revoke identity sequence access from PUBLIC and both AgentShield roles.
DO $$
DECLARE
    seq_name TEXT;
BEGIN
    FOR seq_name IN
        SELECT s FROM unnest(ARRAY[
            pg_get_serial_sequence('public.customers', 'id'),
            pg_get_serial_sequence('public.secrets', 'id')
        ]) AS s
        WHERE s IS NOT NULL
    LOOP
        EXECUTE format(
            'REVOKE ALL ON SEQUENCE %s FROM PUBLIC, agent_readonly, agent_writer',
            seq_name
        );
    END LOOP;
END $$;

-- Conditionally revoke access from Supabase API roles if they exist in this Postgres instance.
DO $$
DECLARE
    role_name TEXT;
    seq_name TEXT;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['anon', 'authenticated']
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
            EXECUTE format(
                'REVOKE ALL ON TABLE customers, secrets, security_events, approvals, documents, customers_safe FROM %I',
                role_name
            );
            EXECUTE format(
                'REVOKE CREATE ON SCHEMA public FROM %I',
                role_name
            );
            FOR seq_name IN
                SELECT s FROM unnest(ARRAY[
                    pg_get_serial_sequence('public.customers', 'id'),
                    pg_get_serial_sequence('public.secrets', 'id')
                ]) AS s
                WHERE s IS NOT NULL
            LOOP
                EXECUTE format(
                    'REVOKE ALL ON SEQUENCE %s FROM %I',
                    seq_name,
                    role_name
                );
            END LOOP;
        END IF;
    END LOOP;
END $$;

-- Grant CONNECT on the current database without hardcoding its name.
DO $$
BEGIN
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO agent_readonly, agent_writer',
        current_database()
    );
END $$;

-- Minimal grants for agent_readonly (app/database.py: read-only masked customer queries only).
GRANT USAGE ON SCHEMA public TO agent_readonly;
GRANT SELECT ON TABLE customers_safe TO agent_readonly;

-- Minimal grants for agent_writer (app/audit.py, app/approvals.py, app/documents.py).
GRANT USAGE ON SCHEMA public TO agent_writer;
GRANT INSERT, SELECT ON TABLE security_events TO agent_writer;
GRANT INSERT, SELECT ON TABLE approvals TO agent_writer;
GRANT UPDATE (status, decided_by, decided_at) ON TABLE approvals TO agent_writer;
GRANT INSERT, SELECT ON TABLE documents TO agent_writer;
