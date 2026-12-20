-- AgentShield safe customer view (Member 3 - Database & Persistence).
-- Idempotent view exposing non-PII customer columns and a masked email address.
-- Role permissions (GRANT/REVOKE) are defined separately in db/roles.sql.
-- NOTE: Intentionally omits security_invoker=true so PostgreSQL evaluates access
-- to the base customers table as the view owner (allowing agent_readonly to read
-- customers_safe without direct SELECT privilege on customers).

CREATE OR REPLACE VIEW customers_safe AS
SELECT
    id,
    name,
    city,
    balance,
    plan,
    CASE
        WHEN email IS NULL THEN '***'::text
        WHEN position('@' IN btrim(email)) > 1
            AND length(btrim(email)) - length(replace(btrim(email), '@', '')) = 1
            AND split_part(btrim(email), '@', 2) <> ''
        THEN left(btrim(email), 1) || '***@' || split_part(btrim(email), '@', 2)
        ELSE '***'::text
    END AS email_masked
FROM customers;

-- Admin customer view: exposes unmasked email for agent_admin_readonly only.
-- Note: db/schema.sql does not define phone or internal_notes columns on customers.
CREATE OR REPLACE VIEW customers_admin AS
SELECT
    id,
    name,
    email,
    city,
    balance,
    plan
FROM customers;
