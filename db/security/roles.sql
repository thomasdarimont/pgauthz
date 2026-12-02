-- Role setup for authorization API access control.
--
-- Application roles (NOLOGIN — used via SET ROLE or inheritance):
--   authz_reader   — access checks and search queries
--   authz_auditor  — reader + audit trail queries (compliance/security teams)
--   authz_recorder — feed the action log only (record_event; ADR 0012)
--   authz_writer   — reader + recorder + write tuples (application backends)
--   authz_admin    — full control including store management
--
-- Connection roles (LOGIN) — pgauthzd connects and SET LOCAL ROLEs per request
-- (created in db/security/initdb on first boot; re-created below on re-init):
--   authzen_direct — read-only (INHERITs authz_reader); pgauthzd decision-only
--   pgauthzd_rw    — read+write (INHERITs authz_writer); pgauthzd full
--
-- Role hierarchy:
--
--   authz_reader ─┬─→ authz_auditor ──┬─→ authz_admin
--                 └─→ authz_writer ───┘
--   authz_recorder ──→ authz_writer
--
-- Note: authz_eval (condition expression sandbox) is created in
-- schema.sql because core_internal.sql depends on it at load time.

------------------------------------------------------------------------
-- Revoke default PUBLIC execute on all authz functions.
-- After this, only explicitly granted roles can call anything.
------------------------------------------------------------------------
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA authz FROM PUBLIC;

------------------------------------------------------------------------
-- Create roles (idempotent)
------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_reader') THEN
        CREATE ROLE authz_reader NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_writer') THEN
        CREATE ROLE authz_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_auditor') THEN
        CREATE ROLE authz_auditor NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_admin') THEN
        CREATE ROLE authz_admin NOLOGIN;
    END IF;
    -- Dedicated privilege for contextual-tuple checks (see grants below):
    -- callers can inject ephemeral tuples into a decision, so this is kept
    -- separate from the general authz_reader and granted only to trusted PDPs.
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_contextual_reader') THEN
        CREATE ROLE authz_contextual_reader NOLOGIN;
    END IF;
    -- Action-log recorder (ADR 0012): may report what a principal actually did
    -- (record_event / record_events_jsonb / reserve_event) and nothing else —
    -- an application that only feeds the log never needs tuple-write rights.
    -- Granted TO authz_writer below (a writer can record).
    --
    -- SECURITY-SENSITIVE PEP ROLE: the log is what a recorder CLAIMS happened
    -- and temporal gates decide on it, so a holder can move a gate (report an
    -- approval, record denials, spend a quota). Grant it to enforcement points
    -- and ingestion services only — never to end-user-facing clients — exactly
    -- as authz_writer. Narrow a service with grant_recorder_actions.
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_recorder') THEN
        CREATE ROLE authz_recorder NOLOGIN;
    END IF;
    -- Sharing role (migration 0017): authz.grant / authz.revoke ONLY — the
    -- engine checks the actor's sharing right under the store's grant rules
    -- before writing, so this role can be handed to the application tier
    -- that lets END USERS share, without giving it write_tuple (which writes
    -- anything). Granted TO authz_writer below (a writer can share).
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_sharer') THEN
        CREATE ROLE authz_sharer NOLOGIN;
    END IF;
    -- Non-superuser owner of the schema and its objects (see the
    -- ownership transfer at the end of this file).
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_owner') THEN
        CREATE ROLE authz_owner NOLOGIN;
    END IF;
    -- Dedicated BYPASSRLS role that OWNS the authz._rls_* helper functions
    -- (SECURITY-AUDIT F11 / migration 0006). Those helpers are the only path
    -- that may see/modify expired tuples (the RLS SELECT policy hides them);
    -- they run as this role via SECURITY DEFINER. Never LOGIN; EXECUTE granted
    -- only to authz_owner, so app roles cannot call them and thereby sidestep
    -- the namespace/type checks the public write functions perform first.
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_rls_bypass') THEN
        CREATE ROLE authz_rls_bypass NOLOGIN BYPASSRLS;
    ELSE
        ALTER ROLE authz_rls_bypass NOLOGIN BYPASSRLS;
    END IF;
END
$$;

-- Privileges the bypass helpers need for their DML + the audit trigger that
-- fires as this role (the audit trigger function is not SECURITY DEFINER).
GRANT USAGE ON SCHEMA authz TO authz_rls_bypass;
GRANT SELECT, INSERT, UPDATE, DELETE ON authz.tuples       TO authz_rls_bypass;
GRANT SELECT                         ON authz.types, authz.relations TO authz_rls_bypass;
GRANT INSERT                         ON authz.tuples_audit TO authz_rls_bypass;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA authz TO authz_rls_bypass;
-- The audit trigger (_audit_tuple) fires as this role during the helpers' DML
-- and falls back to _effective_role() for performed_by when the
-- authz.performed_by GUC is unset. (COALESCE short-circuits when it IS set, so
-- this is only the fallback; _effective_role reads the `role` GUC / session_user,
-- which SECURITY DEFINER does not alter, so it still returns the true caller.)
GRANT EXECUTE ON FUNCTION authz._effective_role() TO authz_rls_bypass;

-- Role hierarchy: auditor and writer inherit reader, admin inherits writer + auditor.
GRANT authz_reader TO authz_auditor;
GRANT authz_reader TO authz_writer;
GRANT authz_writer TO authz_admin;
GRANT authz_auditor TO authz_admin;
-- A writer can record events; a pure recorder cannot write tuples.
GRANT authz_recorder TO authz_writer;
GRANT authz_sharer   TO authz_writer;

-- AuthZEN Go service (authzen-direct): connects directly and calls the
-- read API (evaluation + search). A dedicated non-superuser LOGIN role
-- that INHERITs authz_reader — read-only, no SET ROLE in the service.
-- Created in db/security/initdb on first boot; created here too so
-- existing databases pick it up on re-init.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authzen_direct') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE authzen_direct LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT authz_reader TO authzen_direct;
-- The direct backend also serves the native /pgauthz/v1 audit + watch
-- changefeed, which need auditor privileges. authz_auditor INHERITs
-- authz_reader and adds only READ access to the audit trail (no writes), so a
-- decision-only (read-only) instance keeps its can't-write guarantee.
GRANT authz_auditor TO authzen_direct;
-- Contextual-tuple checks (native /pgauthz/v1/check with contextual_tuples, and
-- the compat OPA callback) evaluate ephemeral tuples in a single request. The
-- capability is gated behind authz_contextual_reader — kept away from the
-- general authz_reader. authzen_direct is JWT-authenticated and
-- trusted (behind OPA on the compat path), so it is the intended trusted-backend
-- grantee. Ephemeral tuples never persist and only affect that request's answer.
GRANT authz_contextual_reader TO authzen_direct;

-- pgauthzd FULL-profile role: the read-write instance connects here. INHERITs
-- authz_writer (hence authz_reader + auditor's readable audit trail), so one
-- connection serves reads, the native /pgauthz/v1 write path, and watch. This
-- is the writer counterpart to authzen_direct (read-only): the security
-- boundary is the ROLE — a decision-only instance uses authzen_direct and
-- physically cannot write; only the full instance uses this writer role.
-- Multi-tenant per-app namespace isolation still works: grant the per-app
-- reader/writer roles TO pgauthzd_rw and the service SET LOCAL ROLEs to them
-- per request (membership provides SET ROLE); the default (no per-app role)
-- writes as authz_writer.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pgauthzd_rw') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE pgauthzd_rw LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT authz_writer  TO pgauthzd_rw;
GRANT authz_auditor TO pgauthzd_rw;

-- pgauthzd admin login: the full instance that serves the admin API
-- (ADMIN_API_ENABLED — issuer bindings, later stores/models for configuration
-- as code) connects as this role, which INHERITs authz_admin (and through it
-- writer + auditor). pgauthzd asserts the membership at startup. An instance
-- without the admin API keeps pgauthzd_rw: the admin tier is granted only
-- where management is served.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'pgauthzd_admin') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE pgauthzd_admin LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT authz_admin TO pgauthzd_admin;
-- authz_namespace_bypass: a role that decides namespace access by other means
-- (the console per person, the admin API per credential) is not bound to the
-- per-application namespace grants. Created here, before its first grant — on
-- a fresh cluster the order matters (CI installs from scratch; a dev cluster
-- already had the role and hid a grant placed above its creation).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authz_namespace_bypass') THEN
        CREATE ROLE authz_namespace_bypass NOLOGIN;
    END IF;
END
$$;
GRANT authz_namespace_bypass TO pgauthzd_admin;   -- management crosses the per-application namespaces (the takeout walks every type)
-- The admin API runs tests.authz.yaml fixtures (POST /pgauthz/v1/admin/models/test)
-- in ephemeral stores; a fixture's contextual_tuples go through the gated
-- injection functions, so the admin pool holds the contextual-reader grant.
GRANT authz_contextual_reader TO pgauthzd_admin;

-- Playground BFF metadata/explore role: a dedicated read-only LOGIN role for the
-- web playground's ENGINE_DSN. It INHERITs authz_reader (check/explain/describe_model)
-- AND gets direct SELECT on the metadata tables, because the playground browses
-- stores/types/relations/conditions/tuples directly (not only via functions). Never
-- point ENGINE_DSN at a superuser outside the demo — use this role.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_metadata') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE authz_metadata LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT authz_reader TO authz_metadata;
GRANT SELECT ON authz.stores, authz.types, authz.relations, authz.conditions, authz.tuples TO authz_metadata;

-- Playground action-log reset role: a dedicated LOGIN role for the playground's
-- ENGINE_RESET_DSN that may do ONE thing — authz.purge_events (SECURITY DEFINER),
-- so a temporal-gate demo can be repeated. It inherits nothing else: no reads,
-- no writes, no model. Demo-only; do not create it outside the demo stack.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_playground_reset') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE authz_playground_reset LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT USAGE ON SCHEMA authz TO authz_playground_reset;

-- Management console role (console/): the LOGIN role behind the console BFF's
-- ENGINE_DSN. The console authorizes every screen and action against its own
-- store first (examples/models/console — "may alice edit the model of
-- store:demo?", with the person's directory memberships as contextual tuples)
-- and only then performs it in the managed store, attributing the write to the
-- person via the authz.performed_by GUC. The role therefore needs the admin
-- tier (model_* functions, registry publish/apply, store creation, tuple
-- writes), contextual-tuple checks for its own gate, and SELECT on the
-- metadata tables for browsing — the console store is the actual gate. Keep
-- it off any instance that is not running the console.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_console') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE authz_console LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT authz_admin             TO authz_console;
GRANT authz_contextual_reader TO authz_console;
-- The console decides namespace access per person (its console store), so it
-- is not bound to the per-application namespace grants (namespace_access);
-- the role is created above, before its first grant.
GRANT authz_namespace_bypass  TO authz_console;
GRANT SELECT ON authz.stores, authz.types, authz.relations, authz.conditions, authz.tuples,
                authz.models_view, authz.type_restrictions_view, authz.model_registry,
                authz.tuples_audit, authz.models_audit, authz.conditions_audit,
                authz.model_gates_audit, authz.grant_rules_audit, authz.relation_constraints_audit,
                authz.recorder_actions, authz.store_groups TO authz_console;  -- audit listing + model change history (Activity tab), last-change times, recorder allowlists (Operations tab), store groups (ADR 0017)

-- Watch/changefeed consumer role: a dedicated read-only LOGIN role for the
-- watch-API example (examples/watch). Granted authz_auditor (which INHERITs
-- authz_reader) so the consumer can SET ROLE authz_auditor and read the
-- changefeed (authz.watch_changes) — least privilege, never a superuser.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_watcher') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE authz_watcher LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT authz_auditor TO authz_watcher;

-- Action-log ingestion service role (examples/events/): a dedicated LOGIN
-- role that INHERITs ONLY authz_recorder — it can record events and nothing
-- else (no reads, no tuple writes). The least-privilege identity for a queue
-- consumer / outbox relay that feeds the action log over SQL (ADR 0012);
-- the HTTP alternative is a JWT carrying RECORDER_ROLE. PEP-only credential.
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'authz_recorder_svc') THEN
        -- Dev password — override in production deployments.
        CREATE ROLE authz_recorder_svc LOGIN PASSWORD 'authz';
    END IF;
END
$$;
GRANT authz_recorder TO authz_recorder_svc;

-- ── Condition-evaluation hardening ──────────────────────────────────
-- Condition expressions are arbitrary SQL evaluated in a sandbox
-- (_exec_condition runs as the zero-privilege authz_eval role). That role
-- already cannot read tables or files (verified: file/table access is denied);
-- the residual risk is resource exhaustion. Two complementary bounds:
--
-- 1. Time — arm a statement_timeout on the service LOGIN roles as a generous
--    hang-backstop. NOTE: this is per-role and applies to EVERY statement on
--    those connections (every check, listing, batch write, and the service's
--    own schema introspection) — not only condition evaluation. So it must be
--    larger than the slowest LEGITIMATE operation: time-travel
--    (audit_check_access, ~seconds) and broad list_objects/list_subjects can
--    take seconds on large stores. 60s reclaims a truly-stuck connection
--    without tripping those. A timed-out condition fails closed: the cancel
--    aborts the check (never a silent allow). Tune per deployment; for large
--    listings prefer pagination (p_limit) and object/user wildcards (O(1)).
ALTER ROLE authzen_direct      SET statement_timeout = '60s';
ALTER ROLE pgauthzd_rw         SET statement_timeout = '60s';
ALTER ROLE pgauthzd_admin      SET statement_timeout = '60s';
ALTER ROLE authz_metadata      SET statement_timeout = '60s';
ALTER ROLE authz_watcher       SET statement_timeout = '60s';
ALTER ROLE authz_console       SET statement_timeout = '60s';
ALTER ROLE authz_recorder_svc  SET statement_timeout = '60s';

-- 2. Capability — pg_sleep is a PUBLIC builtin and the one obvious
--    hang-via-DoS primitive reachable from the sandbox; revoke it (and its
--    siblings) from PUBLIC. Superusers bypass grants and are unaffected; no
--    non-superuser authorization path needs to sleep. NOTE: this is
--    database-wide for non-superusers — if pgauthz shares its database with
--    other applications that legitimately call pg_sleep, drop these REVOKEs.
--    (Blocking named functions is defense-in-depth, not a substitute for the
--    statement_timeout above — arbitrary expensive pure-SQL needs no builtin.)
REVOKE EXECUTE ON FUNCTION pg_catalog.pg_sleep(double precision)               FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION pg_catalog.pg_sleep_for(interval)                   FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION pg_catalog.pg_sleep_until(timestamp with time zone) FROM PUBLIC;

-- All roles need schema access.
GRANT USAGE ON SCHEMA authz TO authz_auditor, authz_reader, authz_writer, authz_admin, authz_contextual_reader, authz_recorder, authz_sharer;

------------------------------------------------------------------------
-- authz_sharer: share on behalf of an end user (migration 0017). EXECUTE on
-- authz.grant / authz.revoke only — the functions decide under the
-- store's grant rules; no reads, no unconditional tuple writes.
------------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION authz.grant(text, text, text, text, text, text, text, text, text, text, jsonb, timestamptz, jsonb) TO authz_sharer;
GRANT EXECUTE ON FUNCTION authz.revoke(text, text, text, text, text, text, text, text, text, jsonb) TO authz_sharer;
GRANT EXECUTE ON FUNCTION authz.apply_grants(text, text, text, jsonb, jsonb, jsonb) TO authz_sharer;
-- Rendering what an actor may do is a READ: reader (and sharer) may ask.
GRANT EXECUTE ON FUNCTION authz.grant_options(text, text, text, text, text, jsonb) TO authz_reader, authz_sharer;
GRANT EXECUTE ON FUNCTION authz.can_grant(text, text, text, text, text, text, jsonb) TO authz_reader, authz_sharer;
GRANT EXECUTE ON FUNCTION authz.can_revoke(text, text, text, text, text, text, jsonb) TO authz_reader, authz_sharer;
GRANT EXECUTE ON FUNCTION authz.list_grant_rules(text) TO authz_reader, authz_sharer;
-- Relation constraints (migration 0025): the caps are model data a sharer's dialog renders.
GRANT EXECUTE ON FUNCTION authz.list_relation_constraints(text) TO authz_reader, authz_sharer;
GRANT EXECUTE ON FUNCTION authz.relation_usage(text, text, text, text, int, text, jsonb) TO authz_reader, authz_sharer;
GRANT EXECUTE ON FUNCTION authz.grant_options_batch(text, jsonb) TO authz_reader, authz_sharer;

------------------------------------------------------------------------
-- authz_recorder: feed the action log (ADR 0012). EXECUTE on the two record
-- functions only — no reads, no tuple writes.
------------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION authz.record_event(text, text, text, text, text, text, text, jsonb, timestamptz, text, text) TO authz_recorder;
GRANT EXECUTE ON FUNCTION authz.record_events_jsonb(text, jsonb, text) TO authz_recorder;
-- The strict tier: decide + record under a per-subject lock (the PEP's attempt).
GRANT EXECUTE ON FUNCTION authz.reserve_event(text, text, text, text, text, text, jsonb, jsonb, text, timestamptz, text, boolean) TO authz_recorder;

------------------------------------------------------------------------
-- authz_auditor: audit trail and time-travel queries (compliance/security)
------------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION authz.audit_list_user(text, text, text, timestamptz, timestamptz) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.audit_list_object(text, text, text, timestamptz, timestamptz) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.audit_check_access(text, text, text, text, text, text, timestamptz, jsonb) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.audit_list_actions(text, text, text, text, text, timestamptz, jsonb) TO authz_auditor;
-- Watch / changefeed (reads the audit log) — auditor-level privilege.
GRANT EXECUTE ON FUNCTION authz.watch_changes(text, timestamptz, bigint, int, interval, text[], text[], text[], timestamptz) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.watch_cursor(text) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.watch_safe_until(interval) TO authz_auditor;
-- Action log inspection (ADR 0012) — per-principal behaviour, auditor-level.
GRANT EXECUTE ON FUNCTION authz.list_events(text, text, text, text, text, text, text, text, timestamptz, timestamptz, timestamptz, bigint, int) TO authz_auditor;
-- Data subject requests: the export reveals everything about a person (auditor).
GRANT EXECUTE ON FUNCTION authz.export_subject(text, text, text, text[], boolean, boolean, boolean, int) TO authz_auditor;

------------------------------------------------------------------------
-- authz_reader: access checks and search queries
------------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION authz.check_access(text, text, text, text, text, text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_with_context(text, text, text, text, text, text, jsonb) TO authz_reader;
-- Contextual-tuple checks let the caller inject EPHEMERAL tuples into a
-- decision (e.g. "would alice be a viewer if this grant existed?"). That is
-- powerful for trusted backend/PDP usage, but if exposed to user-controlled
-- clients a caller could inject the very grant being tested. So they live
-- behind a SEPARATE role — authz_contextual_reader — NOT the general
-- authz_reader. Grant authz_contextual_reader only
-- to trusted callers; never to a role reachable by untrusted clients.
--   e.g.  GRANT authz_contextual_reader TO <trusted_backend_role>;
-- (REVOKE from authz_reader too, in case an older install granted it there.)
REVOKE EXECUTE ON FUNCTION authz.check_access_with_contextual_tuples(text, text, text, text, text, text, jsonb, authz.tuple_input[]) FROM authz_reader;
REVOKE EXECUTE ON FUNCTION authz.check_access_with_contextual_tuples_jsonb(text, text, text, text, text, text, jsonb, jsonb) FROM authz_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_with_contextual_tuples(text, text, text, text, text, text, jsonb, authz.tuple_input[]) TO authz_contextual_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_with_contextual_tuples_jsonb(text, text, text, text, text, text, jsonb, jsonb) TO authz_contextual_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_batch_with_contextual_tuples_jsonb(text, jsonb, jsonb, jsonb) TO authz_contextual_reader;
-- The search and explain counterparts: the same injection, so the same role.
GRANT EXECUTE ON FUNCTION authz.list_objects_with_contextual_tuples_jsonb(text, text, text, text, text, jsonb, jsonb, int, int, text) TO authz_contextual_reader;
GRANT EXECUTE ON FUNCTION authz.list_subjects_with_contextual_tuples_jsonb(text, text, text, text, text, jsonb, jsonb, int, int, text) TO authz_contextual_reader;
GRANT EXECUTE ON FUNCTION authz.list_actions_with_contextual_tuples_jsonb(text, text, text, text, text, jsonb, jsonb) TO authz_contextual_reader;
GRANT EXECUTE ON FUNCTION authz.explain_access_with_contextual_tuples_jsonb(text, text, text, text, text, text, jsonb, jsonb, boolean, boolean) TO authz_contextual_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_batch(text, jsonb, jsonb, text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_batch_typed(text, authz.access_check[], jsonb, text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_batch_typed_jsonb(text, jsonb, jsonb, text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_objects(text, text, text, text, text, jsonb, int, int, text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_subject_objects(text, text, text, text[], text[], int) TO authz_reader;   -- the takeout question, as rows
GRANT EXECUTE ON FUNCTION authz.list_subjects(text, text, text, text, text, jsonb, int, int, text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_actions(text, text, text, text, text, jsonb) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.validate_condition(text, text, jsonb, jsonb) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.evaluate_condition(text, text, jsonb, jsonb) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.explain_access(text, text, text, text, text, text, jsonb, boolean, boolean) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.check_access_detailed(text, text, text, text, text, text, jsonb) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.describe_model(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.export_model(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.model_status(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.model_rollout_status(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_model_versions(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.model_owner(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_model_consumers(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.plan_model_apply(text, text, integer) TO authz_reader;
-- Freshness token (ADR 0009): the reader-side guard for at_least_as_fresh reads.
GRANT EXECUTE ON FUNCTION authz.assert_fresh(int, pg_lsn) TO authz_reader;
-- Engine/tenant stats (ADR 0010): pgauthzd samples this for per-store gauges.
GRANT EXECUTE ON FUNCTION authz.store_stats(int) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_stores() TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_store_groups() TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_store_group_audit(text, int) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.store_id(text) TO authz_reader;   -- the store's incarnation, stamped on decision-log lines
GRANT EXECUTE ON FUNCTION authz.list_recorder_actions(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_namespaces(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.tuple_stats(text) TO authz_reader;
-- Temporal gate retention requirement (ADR 0012): readiness runbooks compare it with the retention schedule.
GRANT EXECUTE ON FUNCTION authz.gate_windows(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.max_gate_window(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.events_readiness(text) TO authz_reader;

------------------------------------------------------------------------
-- authz_writer: tuple management (inherits reader grants above)
------------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION authz.write_tuple(text, text, text, text, text, text, text, text, jsonb, text, timestamptz) TO authz_writer;
GRANT EXECUTE ON FUNCTION authz.delete_tuple(text, text, text, text, text, text, text, text) TO authz_writer;
GRANT EXECUTE ON FUNCTION authz.write_tuples(text, authz.tuple_input[], text) TO authz_writer;
GRANT EXECUTE ON FUNCTION authz.write_tuples_jsonb(text, jsonb, text) TO authz_writer;
GRANT EXECUTE ON FUNCTION authz.delete_tuples(text, authz.tuple_input[], text) TO authz_writer;
GRANT EXECUTE ON FUNCTION authz.delete_tuples_jsonb(text, jsonb, text) TO authz_writer;
GRANT EXECUTE ON FUNCTION authz.delete_user_tuples(text, text, text, text, boolean) TO authz_writer;
GRANT EXECUTE ON FUNCTION authz.write_tuples_checked(text, jsonb, jsonb, jsonb, text) TO authz_writer;
-- Freshness token (ADR 0009): the writer mints it post-commit (primary-only —
-- it errors on a standby, so only the full/writer instance ever calls it).
GRANT EXECUTE ON FUNCTION authz.freshness_token() TO authz_writer;

------------------------------------------------------------------------
-- authz_admin: store lifecycle and namespace management
-- (inherits writer + reader grants above)
------------------------------------------------------------------------
-- No direct table grants — all access goes through SECURITY DEFINER functions.
-- This prevents any HTTP bridge from exposing table endpoints directly.
GRANT EXECUTE ON FUNCTION authz.grant_namespace_access(text, text, text, boolean, boolean) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.revoke_namespace_access(text, text, text, boolean, boolean) TO authz_admin;
-- Per-recorder action allowlists (ADR 0012, migration 0013).
GRANT EXECUTE ON FUNCTION authz.grant_recorder_actions(text, text, text[]) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.revoke_recorder_actions(text, text, text[]) TO authz_admin;
-- Issuer bindings (migration 0023): reading is reader tier (policy, not
-- secrets — pgauthzd instances poll it); writing is admin tier.
GRANT EXECUTE ON FUNCTION authz.issuer_bindings_revision() TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_issuer_bindings() TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.resolve_issuer(text) TO authz_reader;
GRANT EXECUTE ON FUNCTION authz.list_issuer_bindings_audit(text, int, bigint, text[]) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.count_issuer_bindings_audit(text, text[]) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.issuer_binding_history_groups(text) TO authz_auditor;
GRANT EXECUTE ON FUNCTION authz.set_issuer_binding(text, text[], text[], jsonb, jsonb, boolean, text, text, text, text, text, text[], jsonb, text, text, boolean, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.delete_issuer_binding(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.find_redundant_tuples(text, text, text, jsonb) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.cleanup_redundant_tuples(text, text, text, jsonb, boolean) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.cleanup_expired_tuples(text, interval, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.ensure_audit_partitions(int) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.ensure_event_partitions(int) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.drop_event_partitions_before(date, boolean) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.purge_events(text, timestamptz, boolean) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.erase_subject(text, text, text, boolean, boolean, text) TO authz_admin;   -- data subject erasure (crosses namespaces, removes history)
GRANT EXECUTE ON FUNCTION authz.purge_events(text, timestamptz, boolean) TO authz_playground_reset;   -- demo reset (see above)
GRANT EXECUTE ON FUNCTION authz.create_store(text, text) TO authz_admin;
-- store groups (ADR 0017): the admin tier shapes tenancy
GRANT EXECUTE ON FUNCTION authz.create_store_group(text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.update_store_group(text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.delete_store_group(text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.set_store_group(text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.grant_model_consumer(text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.revoke_model_consumer(text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.set_model_owner(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.update_store(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.retire_store(text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.delete_store(text, boolean) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.delete_store_receipt(text, boolean) TO authz_admin;   -- delete_store + the receipt (incarnation, time)
GRANT EXECUTE ON FUNCTION authz.store_deletions(text) TO authz_admin;                  -- the receipts of a name
GRANT EXECUTE ON FUNCTION authz.model_register_type(text, text, int, text, text, text[]) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_remove_type(text, text, boolean, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_add_grant_rule(text, text, text, text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_drop_grant_rule(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_set_relation_constraint(text, text, text, integer, integer, integer) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_drop_relation_constraint(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_set_type_labels(text, text, text[]) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_add_type_labels(text, text, text[]) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_remove_type_labels(text, text, text[]) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_register_relation(text, text, text, jsonb) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_set_relation_metadata(text, text, jsonb) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_set_type_namespace(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.infer_relation_kinds(text, boolean) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_set_payload_schema(text, text, jsonb) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_add_rule(text, text, text, text, text, text, text, integer, text, boolean, boolean) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_remove_rule(text, integer) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_remove_rules(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_add_type_restriction(text, text, text, text, text, boolean, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_remove_type_restriction(text, integer) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.model_remove_type_restrictions(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.import_openfga_model(text, jsonb) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.import_openfga_tuples(text, jsonb) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.create_condition(text, text, text, text, jsonb, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.create_condition_sql(text, text, text, jsonb, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.create_condition_cel(text, text, text, jsonb, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.delete_condition(text, text) TO authz_admin;
-- Temporal gates (ADR 0012): model changes, admin-only.
GRANT EXECUTE ON FUNCTION authz.add_gate(text, text, text, text, jsonb) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.drop_gate(text, text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.publish_model(text, text, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.publish_model_definition(text, jsonb, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.publish_model_openfga(text, jsonb, text) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.apply_model(text, text, integer) TO authz_admin;
GRANT EXECUTE ON FUNCTION authz.apply_model(text[], text, integer) TO authz_admin;

------------------------------------------------------------------------
-- SECURITY DEFINER: all public functions run as the owning role
-- (authz_owner, a non-superuser — see the ownership transfer below) so
-- application roles need no direct table access.
------------------------------------------------------------------------
ALTER FUNCTION authz.check_access(text, text, text, text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.check_access_with_context(text, text, text, text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.check_access_with_contextual_tuples(text, text, text, text, text, text, jsonb, authz.tuple_input[]) SECURITY DEFINER;
ALTER FUNCTION authz.check_access_batch_typed(text, authz.access_check[], jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.check_access_batch(text, jsonb, jsonb, text) SECURITY DEFINER;
-- jsonb-input wrappers: keep the whole public API uniformly SECURITY DEFINER
-- (they only validate + delegate to the variants above, but this makes the
-- posture explicit and gets them search_path pinning below). See SECURITY-AUDIT F1.
ALTER FUNCTION authz.check_access_with_contextual_tuples_jsonb(text, text, text, text, text, text, jsonb, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.check_access_batch_with_contextual_tuples_jsonb(text, jsonb, jsonb, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.list_objects_with_contextual_tuples_jsonb(text, text, text, text, text, jsonb, jsonb, int, int, text) SECURITY DEFINER;
ALTER FUNCTION authz.list_subjects_with_contextual_tuples_jsonb(text, text, text, text, text, jsonb, jsonb, int, int, text) SECURITY DEFINER;
ALTER FUNCTION authz.list_actions_with_contextual_tuples_jsonb(text, text, text, text, text, jsonb, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.explain_access_with_contextual_tuples_jsonb(text, text, text, text, text, text, jsonb, jsonb, boolean, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.check_access_batch_typed_jsonb(text, jsonb, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.list_objects(text, text, text, text, text, jsonb, int, int, text) SECURITY DEFINER;
ALTER FUNCTION authz.list_subject_objects(text, text, text, text[], text[], int) SECURITY DEFINER;
ALTER FUNCTION authz.list_subjects(text, text, text, text, text, jsonb, int, int, text) SECURITY DEFINER;
ALTER FUNCTION authz.list_actions(text, text, text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.validate_condition(text, text, jsonb, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.evaluate_condition(text, text, jsonb, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.audit_check_access(text, text, text, text, text, text, timestamptz, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.audit_list_actions(text, text, text, text, text, timestamptz, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.audit_list_user(text, text, text, timestamptz, timestamptz) SECURITY DEFINER;
ALTER FUNCTION authz.audit_list_object(text, text, text, timestamptz, timestamptz) SECURITY DEFINER;
ALTER FUNCTION authz.watch_changes(text, timestamptz, bigint, int, interval, text[], text[], text[], timestamptz) SECURITY DEFINER;
ALTER FUNCTION authz.watch_cursor(text) SECURITY DEFINER;
ALTER FUNCTION authz.watch_safe_until(interval) SECURITY DEFINER;   -- reads pg_stat_activity as authz_owner (pg_read_all_stats)
ALTER FUNCTION authz.explain_access(text, text, text, text, text, text, jsonb, boolean, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.check_access_detailed(text, text, text, text, text, text, jsonb) SECURITY DEFINER;
-- Freshness-token primitives (ADR 0009). Owner (authz_owner) is granted
-- pg_read_all_stats below so assert_fresh can read pg_stat_wal_receiver.
ALTER FUNCTION authz.freshness_token() SECURITY DEFINER;
ALTER FUNCTION authz.assert_fresh(int, pg_lsn) SECURITY DEFINER;
ALTER FUNCTION authz.store_stats(int) SECURITY DEFINER;
ALTER FUNCTION authz.list_stores() SECURITY DEFINER;
ALTER FUNCTION authz.list_store_groups() SECURITY DEFINER;
ALTER FUNCTION authz.list_store_group_audit(text, int) SECURITY DEFINER;
ALTER FUNCTION authz.store_id(text) SECURITY DEFINER;
ALTER FUNCTION authz.list_recorder_actions(text) SECURITY DEFINER;
ALTER FUNCTION authz.list_namespaces(text) SECURITY DEFINER;
ALTER FUNCTION authz.tuple_stats(text) SECURITY DEFINER;
ALTER FUNCTION authz.gate_windows(text) SECURITY DEFINER;
ALTER FUNCTION authz.max_gate_window(text) SECURITY DEFINER;
ALTER FUNCTION authz.events_readiness(text) SECURITY DEFINER;
ALTER FUNCTION authz.describe_model(text) SECURITY DEFINER;
ALTER FUNCTION authz.write_tuple(text, text, text, text, text, text, text, text, jsonb, text, timestamptz) SECURITY DEFINER;
ALTER FUNCTION authz.delete_tuple(text, text, text, text, text, text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.write_tuples(text, authz.tuple_input[], text) SECURITY DEFINER;
ALTER FUNCTION authz.write_tuples_jsonb(text, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.delete_tuples(text, authz.tuple_input[], text) SECURITY DEFINER;
ALTER FUNCTION authz.delete_tuples_jsonb(text, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.delete_user_tuples(text, text, text, text, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.write_tuples_checked(text, jsonb, jsonb, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.grant_namespace_access(text, text, text, boolean, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.revoke_namespace_access(text, text, text, boolean, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.grant_recorder_actions(text, text, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.revoke_recorder_actions(text, text, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.issuer_bindings_revision() SECURITY DEFINER;
ALTER FUNCTION authz.list_issuer_bindings() SECURITY DEFINER;
ALTER FUNCTION authz.resolve_issuer(text) SECURITY DEFINER;
ALTER FUNCTION authz.list_issuer_bindings_audit(text, int, bigint, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.count_issuer_bindings_audit(text, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.issuer_binding_history_groups(text) SECURITY DEFINER;
ALTER FUNCTION authz.set_issuer_binding(text, text[], text[], jsonb, jsonb, boolean, text, text, text, text, text, text[], jsonb, text, text, boolean, text) SECURITY DEFINER;
ALTER FUNCTION authz.delete_issuer_binding(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.find_redundant_tuples(text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.cleanup_redundant_tuples(text, text, text, jsonb, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.cleanup_expired_tuples(text, interval, text) SECURITY DEFINER;
ALTER FUNCTION authz.ensure_audit_partitions(int) SECURITY DEFINER;
-- Action log (ADR 0012).
ALTER FUNCTION authz.record_event(text, text, text, text, text, text, text, jsonb, timestamptz, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.record_events_jsonb(text, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.reserve_event(text, text, text, text, text, text, jsonb, jsonb, text, timestamptz, text, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.list_events(text, text, text, text, text, text, text, text, timestamptz, timestamptz, timestamptz, bigint, int) SECURITY DEFINER;
ALTER FUNCTION authz.ensure_event_partitions(int) SECURITY DEFINER;
ALTER FUNCTION authz.drop_event_partitions_before(date, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.purge_events(text, timestamptz, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.export_subject(text, text, text, text[], boolean, boolean, boolean, int) SECURITY DEFINER;
ALTER FUNCTION authz.erase_subject(text, text, text, boolean, boolean, text) SECURITY DEFINER;
ALTER FUNCTION authz.create_store(text, text) SECURITY DEFINER;
ALTER FUNCTION authz.create_store_group(text, text) SECURITY DEFINER;
ALTER FUNCTION authz.update_store_group(text, text) SECURITY DEFINER;
ALTER FUNCTION authz.delete_store_group(text) SECURITY DEFINER;
ALTER FUNCTION authz.set_store_group(text, text) SECURITY DEFINER;
ALTER FUNCTION authz.grant_model_consumer(text, text) SECURITY DEFINER;
ALTER FUNCTION authz.revoke_model_consumer(text, text) SECURITY DEFINER;
ALTER FUNCTION authz.set_model_owner(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.update_store(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.retire_store(text) SECURITY DEFINER;
ALTER FUNCTION authz.delete_store(text, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.delete_store_receipt(text, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.store_deletions(text) SECURITY DEFINER;
ALTER FUNCTION authz.model_register_type(text, text, int, text, text, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.model_remove_type(text, text, boolean, text) SECURITY DEFINER;
ALTER FUNCTION authz.model_add_grant_rule(text, text, text, text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.model_drop_grant_rule(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.model_set_relation_constraint(text, text, text, integer, integer, integer) SECURITY DEFINER;
ALTER FUNCTION authz.model_drop_relation_constraint(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.grant(text, text, text, text, text, text, text, text, text, text, jsonb, timestamptz, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.revoke(text, text, text, text, text, text, text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.apply_grants(text, text, text, jsonb, jsonb, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.grant_options(text, text, text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.can_grant(text, text, text, text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.can_revoke(text, text, text, text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.list_grant_rules(text) SECURITY DEFINER;
ALTER FUNCTION authz.list_relation_constraints(text) SECURITY DEFINER;
ALTER FUNCTION authz.relation_usage(text, text, text, text, int, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.grant_options_batch(text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.model_set_type_labels(text, text, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.model_add_type_labels(text, text, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.model_remove_type_labels(text, text, text[]) SECURITY DEFINER;
ALTER FUNCTION authz.model_register_relation(text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.model_set_relation_metadata(text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.model_set_type_namespace(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.infer_relation_kinds(text, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.model_set_payload_schema(text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.model_add_rule(text, text, text, text, text, text, text, integer, text, boolean, boolean) SECURITY DEFINER;
ALTER FUNCTION authz.model_remove_rule(text, integer) SECURITY DEFINER;
ALTER FUNCTION authz.model_remove_rules(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.model_add_type_restriction(text, text, text, text, text, boolean, text) SECURITY DEFINER;
ALTER FUNCTION authz.model_remove_type_restriction(text, integer) SECURITY DEFINER;
ALTER FUNCTION authz.model_remove_type_restrictions(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.import_openfga_model(text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.import_openfga_tuples(text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.create_condition(text, text, text, text, jsonb, text, text) SECURITY DEFINER;
-- The lang-specific wrappers delegate to create_condition; making them definer
-- keeps the API uniform and prevents inlining from running them as the caller.
-- See SECURITY-AUDIT F2.
ALTER FUNCTION authz.create_condition_sql(text, text, text, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.create_condition_cel(text, text, text, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.delete_condition(text, text) SECURITY DEFINER;
ALTER FUNCTION authz.add_gate(text, text, text, text, jsonb) SECURITY DEFINER;
ALTER FUNCTION authz.drop_gate(text, text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.export_model(text) SECURITY DEFINER;
ALTER FUNCTION authz.model_status(text) SECURITY DEFINER;
ALTER FUNCTION authz.model_rollout_status(text) SECURITY DEFINER;
ALTER FUNCTION authz.list_model_versions(text) SECURITY DEFINER;
ALTER FUNCTION authz.model_owner(text) SECURITY DEFINER;
ALTER FUNCTION authz.list_model_consumers(text) SECURITY DEFINER;
ALTER FUNCTION authz.publish_model(text, text, text) SECURITY DEFINER;
ALTER FUNCTION authz.publish_model_definition(text, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.publish_model_openfga(text, jsonb, text) SECURITY DEFINER;
ALTER FUNCTION authz.apply_model(text, text, integer) SECURITY DEFINER;
ALTER FUNCTION authz.apply_model(text[], text, integer) SECURITY DEFINER;
ALTER FUNCTION authz.plan_model_apply(text, text, integer) SECURITY DEFINER;

------------------------------------------------------------------------
-- Pin search_path on every SECURITY DEFINER function so a caller's
-- search_path cannot influence name resolution inside trusted code
-- (standard definer-function hardening). pg_temp must be listed last:
-- explain_access / audit_check_access reference their session temp
-- tables (_access_trace, _snapshot_tuples) unqualified, and an
-- implicit pg_temp would otherwise be searched FIRST for relations.
--
-- Only definer functions are pinned: search_path is dynamically
-- scoped, so internal helpers called from a pinned entry point resolve
-- under the pinned path too — and a SET clause would prevent inlining
-- of the hot-path helper functions.
--
-- Runs dynamically over pg_proc so newly added definer functions are
-- covered on the next init without touching this file.
------------------------------------------------------------------------
DO $$
DECLARE
    f record;
BEGIN
    FOR f IN
        SELECT p.oid::regprocedure AS sig
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'authz'
           AND p.prosecdef
    LOOP
        EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, authz, pg_temp', f.sig);
    END LOOP;
END
$$;

------------------------------------------------------------------------
-- The condition sandbox stays owned by authz_eval, so authz_owner does
-- not own it and (PUBLIC execute having been revoked above) needs an
-- explicit grant to call it. The sandbox boundary is unaffected:
-- _exec_condition still RUNS as authz_eval; this only lets the engine
-- invoke it. Every other internal function is owned by authz_owner, so
-- no other grant is needed.
------------------------------------------------------------------------
GRANT EXECUTE ON FUNCTION authz._exec_condition(text, jsonb, jsonb) TO authz_owner;

------------------------------------------------------------------------
-- Transfer ownership to the non-superuser authz_owner.
--
-- The database is bootstrapped by the superuser 'authz', so everything
-- it created is superuser-owned — which means every SECURITY DEFINER
-- function would run with superuser privileges. Reassign the schema and
-- all its objects to authz_owner so definer functions run with only the
-- privileges they actually need: ownership of the authz tables and
-- functions, nothing more. Defense in depth — a flaw in a definer
-- function cannot escalate to superuser.
--
-- REASSIGN OWNED is not usable here: 'authz' is the bootstrap superuser
-- and owns system-required objects, which it refuses to reassign. So we
-- transfer the authz schema's own objects explicitly.
--
-- The condition sandbox (_exec_condition, owned by the zero-privilege
-- authz_eval role) is deliberately excluded so it keeps running with no
-- table/function access. The database itself stays owned by 'authz'.
--
-- Objects created later through the API functions (store/partition
-- management) are owned by authz_owner automatically, because those
-- functions now run as authz_owner.
------------------------------------------------------------------------
ALTER SCHEMA authz OWNER TO authz_owner;

DO $$
DECLARE
    r record;
BEGIN
    -- Tables (incl. partitions), partitioned tables, views, matviews.
    FOR r IN
        SELECT c.oid::regclass AS obj,
               CASE c.relkind WHEN 'v' THEN 'VIEW'
                              WHEN 'm' THEN 'MATERIALIZED VIEW'
                              ELSE 'TABLE' END AS kind
          FROM pg_catalog.pg_class c
          JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'authz'
           AND c.relkind IN ('r', 'p', 'v', 'm')
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO authz_owner', r.kind, r.obj);
    END LOOP;

    -- Standalone types (composite/base/domain/enum). Excludes array
    -- types and tables' implicit row types, which follow their table.
    FOR r IN
        SELECT t.oid::regtype AS obj
          FROM pg_catalog.pg_type t
          JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname = 'authz'
           AND t.typtype IN ('c', 'b', 'd', 'e')
           AND t.typcategory <> 'A'
           AND (t.typrelid = 0
                OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c
                            WHERE c.oid = t.typrelid AND c.relkind = 'c'))
    LOOP
        EXECUTE format('ALTER TYPE %s OWNER TO authz_owner', r.obj);
    END LOOP;

    -- Routines, except the condition sandbox (stays on authz_eval) and the
    -- expiry RLS-bypass helpers (owned by authz_rls_bypass — see below).
    FOR r IN
        SELECT p.oid::regprocedure AS obj
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'authz'
           AND p.proname <> '_exec_condition'
           AND p.proname NOT LIKE '\_rls\_%'
    LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO authz_owner', r.obj);
    END LOOP;
END
$$;

------------------------------------------------------------------------
-- Freshness tokens (ADR 0009): authz.assert_fresh reads the standby's replay
-- timeline from pg_stat_wal_receiver, whose received_tli is only visible to a
-- role with pg_read_all_stats. The function is SECURITY DEFINER and runs as its
-- owner (authz_owner), so grant the stats role to authz_owner — bounded to
-- monitoring stats, no data access. Without it the guard degrades safely to
-- 'unknown' (caller routes to the primary), never a false 'fresh'.
------------------------------------------------------------------------
GRANT pg_read_all_stats TO authz_owner;

------------------------------------------------------------------------
-- Expiry RLS-bypass helpers (SECURITY-AUDIT F11): OWN them by
-- authz_rls_bypass and make them SECURITY DEFINER, so they run with
-- BYPASSRLS while their authz_owner callers do not. Dynamic over the
-- authz._rls_* prefix so a new helper is covered automatically (mirrors the
-- search_path pin). EXECUTE only to authz_owner — never app roles. Pin
-- search_path here too (this runs AFTER the general pin loop above).
--
-- CRITICAL: without the explicit re-own these functions would stay owned by
-- the bootstrap superuser and, being SECURITY DEFINER, would run as superuser.
------------------------------------------------------------------------
DO $$
DECLARE
    f record;
BEGIN
    FOR f IN
        SELECT p.oid::regprocedure AS sig
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'authz'
           AND p.proname LIKE '\_rls\_%'
    LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO authz_rls_bypass', f.sig);
        EXECUTE format('ALTER FUNCTION %s SECURITY DEFINER', f.sig);
        EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, authz, pg_temp', f.sig);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO authz_owner', f.sig);
    END LOOP;
END
$$;
