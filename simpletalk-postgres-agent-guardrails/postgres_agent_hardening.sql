-- Production PostgreSQL 16/17 Hardening Blueprint for AI Agent / MCP SQL Access
-- Companion DDL for Simple Talk (Redgate) technical article pitch.

-- 1. Create a dedicated, non-privileged role for AI agent queries
CREATE ROLE ai_agent_ro LOGIN PASSWORD 'REPLACE_WITH_ROTATED_SECRET'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION
    CONNECTION LIMIT 10;

-- 2. Enforce session-level resource and read-only guardrails directly on the role
ALTER ROLE ai_agent_ro SET default_transaction_read_only = on;
ALTER ROLE ai_agent_ro SET statement_timeout = '2000ms';
ALTER ROLE ai_agent_ro SET lock_timeout = '500ms';
ALTER ROLE ai_agent_ro SET idle_in_transaction_session_timeout = '5000ms';
ALTER ROLE ai_agent_ro SET work_mem = '8MB';
ALTER ROLE ai_agent_ro SET temp_file_limit = '32MB';

-- 3. Lock down default schema privileges and expose ONLY curated analytics views
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM ai_agent_ro;

CREATE SCHEMA IF NOT EXISTS agent_views;
GRANT USAGE ON SCHEMA agent_views TO ai_agent_ro;

-- Column-masked, PII-free view with security_barrier to prevent leaky-function side channels
CREATE OR REPLACE VIEW agent_views.orders_public_v
WITH (security_barrier = true) AS
SELECT
    id,
    tenant_id,
    region,
    amount_cents,
    status,
    created_at::date AS created_day
FROM public.orders;

GRANT SELECT ON agent_views.orders_public_v TO ai_agent_ro;

-- 4. Lock search_path so unqualified queries only resolve inside agent_views
ALTER ROLE ai_agent_ro SET search_path = agent_views;

-- 5. Optional multi-tenant Row-Level Security (RLS) bound to per-request tenant context
-- Application sets `SET LOCAL app.tenant_id = '42'` inside the agent's read-only transaction.
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_agent_tenant_isolation
    ON public.orders
    FOR SELECT
    TO ai_agent_ro
    USING (tenant_id = current_setting('app.tenant_id', true)::int);

-- 6. Audit every agent query via pgaudit (requires shared_preload_libraries = 'pgaudit')
-- ALTER ROLE ai_agent_ro SET pgaudit.log = 'read, ddl, write';
-- ALTER ROLE ai_agent_ro SET pgaudit.log_parameter = on;
