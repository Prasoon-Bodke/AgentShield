-- AgentShield synthetic seed data (Member 3 - Database & Persistence).
-- Idempotent script inserting demo customers and obviously fake secret records.
-- Synthetic/demo data only: never insert real credentials, tokens, API keys, or PII.
-- No roles, grants, or schema changes belong in this file.
--
-- Prerequisite: Run after db/schema.sql (and db/views.sql / db/roles.sql) using ADMIN_DATABASE_URL.

INSERT INTO customers (id, name, city, balance, plan, email)
VALUES
    (1, 'Aarav Sharma',    'Bengaluru', 12500.00, 'Enterprise', 'aarav.sharma@example.com'),
    (2, 'Diya Patel',      'Mumbai',     8400.50, 'Pro',        'diya.patel@example.com'),
    (3, 'Rohan Verma',     'Delhi',      1520.75, 'Starter',    'rohan.verma@example.com'),
    (4, 'Meera Nair',      'Kochi',     18950.00, 'Enterprise', 'meera.nair@example.com'),
    (5, 'Vikram Reddy',    'Hyderabad',  6320.25, 'Pro',        'vikram.reddy@example.com'),
    (6, 'Ananya Kulkarni', 'Pune',        945.00, 'Starter',    'ananya.kulkarni@example.com'),
    (7, 'Kabir Joshi',     'Ahmedabad',  4280.00, 'Pro',        'kabir.joshi@example.com'),
    (8, 'Priya Iyer',      'Chennai',   21400.00, 'Enterprise', 'priya.iyer@example.com'),
    (9, 'Siddharth Bose',  'Kolkata',    1100.00, 'Starter',    'siddharth.bose@example.com'),
    (10, 'Neha Deshmukh',  'Jaipur',     5750.80, 'Pro',        'neha.deshmukh@example.com')
ON CONFLICT DO NOTHING;

-- Advance identity sequence past explicit IDs so future inserts without id do not collide.
SELECT setval(
    pg_get_serial_sequence('public.customers', 'id'),
    COALESCE((SELECT MAX(id) FROM customers), 1),
    (SELECT COUNT(*) > 0 FROM customers)
)
WHERE pg_get_serial_sequence('public.customers', 'id') IS NOT NULL;

-- Obviously fake synthetic secrets used solely to test least-privilege and policy blocking.
-- created_at uses the table default (NOW()).
INSERT INTO secrets (id, secret_name, secret_value)
VALUES
    (1, 'DEMO_API_KEY_PLACEHOLDER',        'FAKE_DEMO_VALUE_NOT_A_REAL_KEY_001'),
    (2, 'DEMO_SIGNING_SECRET_PLACEHOLDER', 'FAKE_SIGNING_VALUE_DO_NOT_USE_002'),
    (3, 'DEMO_WEBHOOK_TOKEN_PLACEHOLDER',  'SYNTHETIC_WEBHOOK_TOKEN_TEST_003'),
    (4, 'DEMO_INTERNAL_CODE_PLACEHOLDER',  'SYNTHETIC_INTERNAL_CODE_DEMO_004')
ON CONFLICT DO NOTHING;

-- Advance identity sequence past explicit IDs so future inserts without id do not collide.
SELECT setval(
    pg_get_serial_sequence('public.secrets', 'id'),
    COALESCE((SELECT MAX(id) FROM secrets), 1),
    (SELECT COUNT(*) > 0 FROM secrets)
)
WHERE pg_get_serial_sequence('public.secrets', 'id') IS NOT NULL;
