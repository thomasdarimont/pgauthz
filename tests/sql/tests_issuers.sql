-- Issuer bindings (migration 0023, engine/issuers*.sql): set/replace/delete
-- with validation, the audit trail, the revision pgauthzd polls, and the
-- role tiers.
SELECT _test_reset();

DO $$
DECLARE
    v_rev0 bigint := authz.issuer_bindings_revision();
    v_rev  bigint;
    v_row  record;
    v_err  text;
BEGIN
    DELETE FROM authz.issuer_bindings WHERE issuer LIKE 'https://test-issuer%';

    -- ib_01: a binding is created and read back
    v_rev := authz.set_issuer_binding('https://test-issuer/a', ARRAY['docs', 'tenant-.*'], ARRAY['app_.*'],
                 '{"docs-service": "app_docs"}', '{"docs-service": ["docs", "tenant-.*"]}', true, 'the docs IdP', 'alice');
    SELECT * INTO v_row FROM authz.list_issuer_bindings() WHERE issuer = 'https://test-issuer/a';
    PERFORM _test_assert('ib_01_set_and_list', v_row.stores::text || '|' || v_row.updated_by || '|' || v_row.enabled::text, '{docs,tenant-.*}|alice|true');
    PERFORM _test_assert('ib_02_revision_bumped', (v_rev > v_rev0)::text, 'true');
    PERFORM _test_assert('ib_03_revision_function', (authz.issuer_bindings_revision() = v_rev)::text, 'true');

    -- ib_04: a PUT replaces the whole row and bumps again
    v_rev0 := v_rev;
    v_rev := authz.set_issuer_binding('https://test-issuer/a', ARRAY['docs'], '{}', '{}', '{}', false, NULL, 'bob');
    SELECT * INTO v_row FROM authz.list_issuer_bindings() WHERE issuer = 'https://test-issuer/a';
    PERFORM _test_assert('ib_04_replace', v_row.stores::text || '|' || v_row.db_roles::text || '|' || v_row.enabled::text || '|' || v_row.updated_by, '{docs}|{}|false|bob');
    -- the replace keeps who created the row and when; updated_* move
    PERFORM _test_assert('ib_04b_created_kept', v_row.created_by || '|' || (v_row.created_at <= v_row.updated_at)::text, 'alice|true');
    PERFORM _test_assert('ib_05_revision_bumped_again', (v_rev > v_rev0)::text, 'true');

    -- ib_06: the audit trail has both changes, newest first, with the actor
    PERFORM _test_assert('ib_06_audit',
        (SELECT string_agg(action || ':' || performed_by || ':' || enabled::text, ',' ORDER BY seq)
           FROM authz.list_issuer_bindings_audit('https://test-issuer/a')), 'INSERT:alice:true,UPDATE:bob:false');

    -- ib_06b: the history pages by seq (newest first, then below the last seen), and counts
    PERFORM _test_assert('ib_06b_audit_paged',
        (SELECT string_agg(action, ',' ORDER BY seq DESC) FROM authz.list_issuer_bindings_audit('https://test-issuer/a', 1))
        || '|' || (SELECT string_agg(action, ',') FROM authz.list_issuer_bindings_audit('https://test-issuer/a', 10,
                      (SELECT max(seq) FROM authz.list_issuer_bindings_audit('https://test-issuer/a', 1))))
        || '|' || authz.count_issuer_bindings_audit('https://test-issuer/a')::text,
        'UPDATE|INSERT|2');

    -- ib_07..10: validation
    BEGIN
        PERFORM authz.set_issuer_binding('https://test-issuer/b', ARRAY['tenant-('], '{}', '{}', '{}');
        v_err := 'no error';
    EXCEPTION WHEN OTHERS THEN v_err := 'error';
    END;
    PERFORM _test_assert('ib_07_invalid_store_pattern_refused', v_err, 'error');
    BEGIN
        PERFORM authz.set_issuer_binding('https://test-issuer/b', ARRAY['docs'], '{}', '{}', '{"svc": ["hr"]}');
        v_err := 'no error';
    EXCEPTION WHEN invalid_parameter_value THEN v_err := SQLERRM;
    END;
    PERFORM _test_assert('ib_08_pep_client_outside_stores_refused', (v_err LIKE '%not covered by the stores binding%')::text, 'true');
    BEGIN
        PERFORM authz.set_issuer_binding('https://test-issuer/b', ARRAY['docs', 'tenant-.*'], '{}', '{}', '{"svc": ["tenant-1", "docs"]}');
        v_err := 'no error';
    EXCEPTION WHEN OTHERS THEN v_err := 'error';
    END;
    PERFORM _test_assert('ib_09_pep_client_plain_name_covered_by_pattern', v_err, 'no error');
    BEGIN
        PERFORM authz.set_issuer_binding('https://test-issuer/b', '{}', '{}', '{"svc": 5}', '{}');
        v_err := 'no error';
    EXCEPTION WHEN invalid_parameter_value THEN v_err := 'error';
    END;
    PERFORM _test_assert('ib_10_client_db_roles_shape', v_err, 'error');
    BEGIN
        PERFORM authz.set_issuer_binding('   ', '{}');
        v_err := 'no error';
    EXCEPTION WHEN invalid_parameter_value THEN v_err := 'error';
    END;
    PERFORM _test_assert('ib_11_empty_issuer_refused', v_err, 'error');

    -- ib_12: delete falls back to the environment; recorded; bumps
    v_rev0 := authz.issuer_bindings_revision();
    PERFORM _test_assert('ib_12_delete', authz.delete_issuer_binding('https://test-issuer/a', 'carol')::text, 'true');
    PERFORM _test_assert('ib_13_delete_gone', (SELECT count(*) FROM authz.list_issuer_bindings() WHERE issuer = 'https://test-issuer/a')::text, '0');
    PERFORM _test_assert('ib_14_delete_audited', (SELECT action || ':' || performed_by FROM authz.list_issuer_bindings_audit('https://test-issuer/a', 1)), 'DELETE:carol');
    PERFORM _test_assert('ib_15_delete_bumps', (authz.issuer_bindings_revision() > v_rev0)::text, 'true');
    PERFORM _test_assert('ib_16_delete_missing_false', authz.delete_issuer_binding('https://test-issuer/none')::text, 'false');

    -- ib_17: tiers — readers poll, auditors read history, admins write
    PERFORM _test_assert('ib_17_role_tiers',
        has_function_privilege('authz_reader', 'authz.list_issuer_bindings()', 'EXECUTE')::text || ','
        || has_function_privilege('authz_reader', 'authz.issuer_bindings_revision()', 'EXECUTE')::text || ','
        || has_function_privilege('authz_reader', 'authz.set_issuer_binding(text, text[], text[], jsonb, jsonb, boolean, text, text, text, text, text, text[], jsonb, text, text, boolean, text)', 'EXECUTE')::text || ','
        || has_function_privilege('authz_admin', 'authz.set_issuer_binding(text, text[], text[], jsonb, jsonb, boolean, text, text, text, text, text, text[], jsonb, text, text, boolean, text)', 'EXECUTE')::text || ','
        || has_function_privilege('authz_auditor', 'authz.list_issuer_bindings_audit(text, int, bigint, text[])', 'EXECUTE')::text,
        'true,true,false,true,true');

    DELETE FROM authz.issuer_bindings WHERE issuer LIKE 'https://test-issuer%';
    DELETE FROM authz.issuer_bindings_audit WHERE issuer LIKE 'https://test-issuer%';
END;
$$;

-- Group issuers (ADR 0017, migration 0029): a row names a group instead of
-- patterns and carries its own anchor; its stores are the group's members
-- as they are now; the validation; a group with issuers is not deleted.
DO $$
DECLARE v_err text; v_row record; v_rev0 bigint; v_rev bigint;
BEGIN
    DELETE FROM authz.issuer_bindings WHERE issuer LIKE 'https://test-group-issuer%';
    PERFORM authz.delete_store('gi_store', p_purge_audit => true) FROM (SELECT 1) x WHERE EXISTS (SELECT 1 FROM authz.stores WHERE name = 'gi_store');
    DELETE FROM authz.store_groups WHERE name = 'gi_tenant';
    PERFORM authz.create_store_group('gi_tenant', 'group issuer test');
    PERFORM authz.create_store('gi_store');

    -- a group issuer with its anchor; the listing resolves the group's stores (none yet)
    PERFORM authz.set_issuer_binding('https://test-group-issuer/a', p_enabled => true, p_description => 'tenant idp', p_performed_by => 'user:tenant_admin',
        p_store_group => 'gi_tenant', p_jwks_url => 'https://idp.tenant/jwks', p_audience => 'authz-api', p_audiences => ARRAY['https://api.example'],
        p_admin => '[{"decide":{"store":"console"}},{"clients":["ci"],"decide":{"store":"console","subject_type":"service_account","subject_claim":"azp"}}]');
    SELECT * INTO v_row FROM authz.list_issuer_bindings() WHERE issuer = 'https://test-group-issuer/a';
    PERFORM _test_assert('gi_01_row', v_row.store_group || '|' || v_row.jwks_url || '|' || v_row.audience || '|' || v_row.audiences::text || '|' || v_row.stores::text || '|' || jsonb_array_length(v_row.admin)::text,
        'gi_tenant|https://idp.tenant/jwks|authz-api|{https://api.example}|{}|2');
    -- membership changes the reach and bumps the revision pgauthzd polls
    v_rev0 := authz.issuer_bindings_revision();
    PERFORM authz.set_store_group('gi_store', 'gi_tenant');
    SELECT * INTO v_row FROM authz.list_issuer_bindings() WHERE issuer = 'https://test-group-issuer/a';
    PERFORM _test_assert('gi_02_stores_follow_membership', v_row.stores::text, '{gi_store}');
    PERFORM _test_assert('gi_03_membership_bumps_revision', (authz.issuer_bindings_revision() > v_rev0)::text, 'true');
    -- the audit carries the anchor
    PERFORM _test_assert('gi_04_audit', (SELECT jwks_url || '|' || store_group FROM authz.issuer_bindings_audit WHERE issuer = 'https://test-group-issuer/a' ORDER BY seq DESC LIMIT 1), 'https://idp.tenant/jwks|gi_tenant');

    -- validation: patterns with a group, an anchor without a group, http, no audience, non-delegated admin rules, unknown group
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-group-issuer/b', p_stores => ARRAY['x'], p_store_group => 'gi_tenant'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_05_group_xor_patterns', v_err, 'a group issuer binds the group''s stores: stores must be empty when store_group is set');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-group-issuer/b', p_jwks_url => 'https://x/jwks', p_audience => 'a'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_06_anchor_needs_group', (position('needs a store group' in v_err) > 0)::text, 'true');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-group-issuer/b', p_store_group => 'gi_tenant', p_jwks_url => 'http://x/jwks', p_audience => 'a'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_07_https_only', v_err, 'jwks_url must be an https:// URL');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-group-issuer/b', p_store_group => 'gi_tenant', p_jwks_url => 'https://x/jwks'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_08_anchor_needs_audience', (position('needs an audience' in v_err) > 0)::text, 'true');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-group-issuer/b', p_store_group => 'gi_tenant', p_admin => '[{"clients":["tf"],"scope":"platform"}]'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_09_admin_delegates_only', (position('delegate only' in v_err) > 0)::text, 'true');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-group-issuer/b', p_store_group => 'gi_tenant', p_admin => '[{"decide":{"store":"console"},"capabilities":["test"]}]'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_10_admin_no_caps', (position('no capabilities' in v_err) > 0)::text, 'true');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-group-issuer/b', p_store_group => 'gi_nope'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_11_unknown_group', v_err, 'Unknown store group: gi_nope');
    -- a group with issuers is not deleted; without them it is
    PERFORM authz.set_store_group('gi_store', NULL);
    v_err := NULL; BEGIN PERFORM authz.delete_store_group('gi_tenant'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('gi_12_group_with_issuers_stays', v_err, 'store group gi_tenant still has 1 issuer(s): remove them first');
    PERFORM authz.delete_issuer_binding('https://test-group-issuer/a');
    PERFORM _test_assert('gi_13_group_deleted', authz.delete_store_group('gi_tenant')::text, 'true');
    PERFORM authz.delete_store('gi_store', p_purge_audit => true);
END;
$$;

-- Aliases (migration 0031): a short handle stands for the issuer URL
-- wherever an issuer is referenced.
DO $$
DECLARE v_err text; v_row record;
BEGIN
    PERFORM authz.set_issuer_binding('https://test-alias/a', ARRAY['docs'], p_alias => 'Tenant-A');
    SELECT * INTO v_row FROM authz.list_issuer_bindings() WHERE issuer = 'https://test-alias/a';
    PERFORM _test_assert('al_01_lowercased', v_row.alias, 'tenant-a');
    PERFORM _test_assert('al_02_resolve_alias', authz.resolve_issuer('tenant-a'), 'https://test-alias/a');
    PERFORM _test_assert('al_03_resolve_url', authz.resolve_issuer('https://test-alias/a'), 'https://test-alias/a');
    PERFORM _test_assert('al_04_resolve_unknown', COALESCE(authz.resolve_issuer('nope'), 'NULL'), 'NULL');
    -- (earlier runs leave audit rows behind: compare the alias's view with the URL's, not a fixed count)
    PERFORM _test_assert('al_05_audit_by_alias',
        ((SELECT count(*) FROM authz.list_issuer_bindings_audit('tenant-a')) = (SELECT count(*) FROM authz.list_issuer_bindings_audit('https://test-alias/a'))
         AND (SELECT count(*) FROM authz.list_issuer_bindings_audit('tenant-a')) >= 1)::text, 'true');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-alias/b', ARRAY['docs'], p_alias => 'tenant-a'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('al_06_unique', v_err, 'alias tenant-a already names issuer https://test-alias/a');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-alias/b', ARRAY['docs'], p_alias => 'bad alias!'); EXCEPTION WHEN OTHERS THEN v_err := SQLERRM; END;
    PERFORM _test_assert('al_07_format', (position('letters, digits' in v_err) > 0)::text, 'true');
    -- a replace keeps or changes the alias; clearing it frees the name
    PERFORM authz.set_issuer_binding('https://test-alias/a', ARRAY['docs']);
    PERFORM _test_assert('al_08_cleared', COALESCE(authz.resolve_issuer('tenant-a'), 'NULL'), 'NULL');
    PERFORM authz.set_issuer_binding('https://test-alias/a', ARRAY['docs'], p_alias => 'tenant_a');
    PERFORM _test_assert('al_09_delete_by_alias', authz.delete_issuer_binding('tenant_a')::text, 'true');
    PERFORM _test_assert('al_10_gone', (SELECT count(*) FROM authz.list_issuer_bindings() WHERE issuer = 'https://test-alias/a')::text, '0');
END;
$$;

-- Ownership precondition (review P1): a write names the store group it
-- authorized against; a row owned otherwise by then refuses the write
-- (ZA003) — a cross-group transfer cannot be slipped past the check, and a
-- concurrent transfer fails the later write instead of being overwritten.
-- The audit readers narrow to the groups a reader manages.
DO $$
DECLARE v_err text; v_state text;
        v_iss text := 'https://test-own/idp-' || extract(epoch FROM clock_timestamp())::bigint::text;  -- the audit is immutable: a fresh issuer per run
BEGIN
    PERFORM authz.create_store_group('own_a'); PERFORM authz.create_store_group('own_b');
    PERFORM authz.set_issuer_binding(v_iss, p_store_group => 'own_a', p_jwks_url => 'https://test-own/jwks', p_audience => 'a', p_expect_group => '');
    -- group b's admin, having authorized against b, cannot take the row (it is a's)
    v_state := NULL; BEGIN PERFORM authz.set_issuer_binding(v_iss, p_store_group => 'own_b', p_jwks_url => 'https://test-own/jwks', p_audience => 'a', p_expect_group => 'own_b');
    EXCEPTION WHEN OTHERS THEN v_state := SQLSTATE; v_err := SQLERRM; END;
    PERFORM _test_assert('own_01_other_group_refused', v_state || ' ' || (position('owned by group own_a' in v_err) > 0)::text, 'ZA003 true');
    -- a write that expects a row where none is (deleted meanwhile) is refused too
    v_state := NULL; BEGIN PERFORM authz.set_issuer_binding('https://test-own/none', p_store_group => 'own_b', p_jwks_url => 'https://test-own/jwks', p_audience => 'a', p_expect_group => 'own_b');
    EXCEPTION WHEN OTHERS THEN v_state := SQLSTATE; END;
    PERFORM _test_assert('own_02_vanished_refused', v_state, 'ZA003');
    -- the platform (authorized against a, the row as it is) transfers it to b
    PERFORM authz.set_issuer_binding(v_iss, p_store_group => 'own_b', p_jwks_url => 'https://test-own/jwks', p_audience => 'a', p_expect_group => 'own_a');
    PERFORM _test_assert('own_03_transferred', (SELECT store_group FROM authz.list_issuer_bindings() WHERE issuer = v_iss), 'own_b');
    -- the history: group a's admins see the rows written under a, b's those under b
    PERFORM _test_assert('own_04_audit_by_group',
        (SELECT count(*) FROM authz.list_issuer_bindings_audit(v_iss, 10, NULL, ARRAY['own_a']))::text || '/' ||
        (SELECT count(*) FROM authz.list_issuer_bindings_audit(v_iss, 10, NULL, ARRAY['own_b']))::text || '/' ||
        authz.count_issuer_bindings_audit(v_iss, ARRAY['own_a', 'own_b'])::text || '/' ||
        authz.count_issuer_bindings_audit(v_iss)::text, '1/1/2/2');
    -- create-only (a NEW row, as the caller found none): the row exists → refused, untouched;
    -- update-only on a row that is gone → refused
    v_state := NULL; v_err := NULL; BEGIN PERFORM authz.set_issuer_binding(v_iss, p_store_group => 'own_a', p_jwks_url => 'https://test-own/jwks', p_audience => 'a', p_expect_exists => false);
    EXCEPTION WHEN OTHERS THEN v_state := SQLSTATE; v_err := SQLERRM; END;
    PERFORM _test_assert('own_04b_create_only_conflict', v_state || ' ' || (position('already exists, owned by group own_b' in v_err) > 0)::text, 'ZA003 true');
    PERFORM _test_assert('own_04c_row_untouched', (SELECT store_group FROM authz.list_issuer_bindings() WHERE issuer = v_iss), 'own_b');
    v_state := NULL; BEGIN PERFORM authz.set_issuer_binding(v_iss || '-gone', p_store_group => 'own_b', p_jwks_url => 'https://test-own/jwks', p_audience => 'a', p_expect_group => 'own_b', p_expect_exists => true);
    EXCEPTION WHEN OTHERS THEN v_state := SQLSTATE; END;
    PERFORM _test_assert('own_04d_update_only_missing', v_state, 'ZA003');
    -- update-only as the owner, then the history names both groups the row belonged to
    PERFORM authz.set_issuer_binding(v_iss, p_store_group => 'own_b', p_jwks_url => 'https://test-own/jwks', p_audience => 'a', p_description => 'b edit', p_expect_group => 'own_b', p_expect_exists => true);
    PERFORM _test_assert('own_04e_update_only_ok', (SELECT description FROM authz.list_issuer_bindings() WHERE issuer = v_iss), 'b edit');
    PERFORM _test_assert('own_04f_history_groups', (SELECT string_agg(g, ',') FROM authz.issuer_binding_history_groups(v_iss) g), 'own_a,own_b');
    -- the delete holds the same precondition
    v_state := NULL; BEGIN PERFORM authz.delete_issuer_binding(v_iss, NULL, 'own_a'); EXCEPTION WHEN OTHERS THEN v_state := SQLSTATE; END;
    PERFORM _test_assert('own_05_delete_wrong_group', v_state, 'ZA003');
    PERFORM _test_assert('own_06_delete_right_group', authz.delete_issuer_binding(v_iss, NULL, 'own_b')::text, 'true');
    PERFORM authz.delete_store_group('own_a'); PERFORM authz.delete_store_group('own_b');
END;
$$;

-- DPoP mode (migration 0032): a row may ask for sender-constrained tokens —
-- 'optional' or 'required', never 'off' (a row only tightens); NULL = as the
-- instance says. The audit keeps what was set.
DO $$
DECLARE v_err text; v_row record;
        v_iss text := 'https://test-dpop/idp-' || extract(epoch FROM clock_timestamp())::bigint::text;
BEGIN
    PERFORM authz.set_issuer_binding(v_iss, ARRAY['docs']);
    SELECT * INTO v_row FROM authz.list_issuer_bindings() WHERE issuer = v_iss;
    PERFORM _test_assert('dp_01_default_null', COALESCE(v_row.dpop, 'NULL'), 'NULL');
    PERFORM authz.set_issuer_binding(v_iss, ARRAY['docs'], p_dpop => ' Required ');
    SELECT * INTO v_row FROM authz.list_issuer_bindings() WHERE issuer = v_iss;
    PERFORM _test_assert('dp_02_required_normalised', v_row.dpop, 'required');
    PERFORM _test_assert('dp_03_audited', (SELECT dpop FROM authz.issuer_bindings_audit WHERE issuer = v_iss ORDER BY seq DESC LIMIT 1), 'required');
    PERFORM authz.set_issuer_binding(v_iss, ARRAY['docs'], p_dpop => 'optional');
    PERFORM _test_assert('dp_04_optional', (SELECT dpop FROM authz.list_issuer_bindings() WHERE issuer = v_iss), 'optional');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding(v_iss, ARRAY['docs'], p_dpop => 'off'); EXCEPTION WHEN invalid_parameter_value THEN v_err := SQLERRM; END;
    PERFORM _test_assert('dp_05_off_refused', (position('never switch it off' in v_err) > 0)::text, 'true');
    v_err := NULL; BEGIN PERFORM authz.set_issuer_binding(v_iss, ARRAY['docs'], p_dpop => 'always'); EXCEPTION WHEN invalid_parameter_value THEN v_err := 'refused'; END;
    PERFORM _test_assert('dp_06_unknown_refused', v_err, 'refused');
    PERFORM _test_assert('dp_07_refusals_changed_nothing', (SELECT dpop FROM authz.list_issuer_bindings() WHERE issuer = v_iss), 'optional');
    -- the table refuses 'off' for a direct edit too
    v_err := NULL; BEGIN UPDATE authz.issuer_bindings SET dpop = 'off' WHERE issuer = v_iss; EXCEPTION WHEN check_violation THEN v_err := 'refused'; END;
    PERFORM _test_assert('dp_08_check_constraint', v_err, 'refused');
    -- a replace without the mode clears it (the function takes the whole row)
    PERFORM authz.set_issuer_binding(v_iss, ARRAY['docs']);
    PERFORM _test_assert('dp_09_cleared', COALESCE((SELECT dpop FROM authz.list_issuer_bindings() WHERE issuer = v_iss), 'NULL'), 'NULL');
    PERFORM authz.delete_issuer_binding(v_iss);
END;
$$;

SELECT _test_report('issuer bindings');
