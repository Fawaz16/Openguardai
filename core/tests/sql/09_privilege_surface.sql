-- The privilege surface, asserted from the catalogue. These tests fail if a
-- future migration or grant quietly widens access.
\ir ../fixtures/synthetic_pack.sql

-- Roles.
SELECT og_test.ok(
  (SELECT bool_and(NOT rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls)
     FROM pg_roles WHERE rolname LIKE 'openguard\_%'),
  'every openguard role is NOLOGIN, non-superuser, cannot create roles or databases, cannot bypass RLS');

-- Ownership: the owner role owns everything; no application role owns anything.
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname IN ('og_audit', 'og_core', 'og_ident', 'og_guidance', 'og_kpi', 'og_meta')
                 AND c.relowner <> 'openguard_owner'::regrole),
  'every Core table and view is owned by openguard_owner (not a superuser, not an application role)');
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
               WHERE n.nspname IN ('og_audit', 'og_core', 'og_ident', 'og_guidance', 'og_kpi')
                 AND p.proowner <> 'openguard_owner'::regrole),
  'every Core function is owned by openguard_owner');

-- PUBLIC can do nothing.
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace,
                     aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
               WHERE n.nspname IN ('og_audit', 'og_core', 'og_ident', 'og_guidance', 'og_kpi')
                 AND a.grantee = 0),
  'PUBLIC has EXECUTE on no Core function');
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
               WHERE n.nspname IN ('og_audit', 'og_core', 'og_ident', 'og_guidance', 'og_kpi', 'og_meta')
                 AND a.grantee = 0),
  'PUBLIC has USAGE on no Core schema');

-- SECURITY DEFINER hygiene: every definer function pins its search_path.
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
               WHERE n.nspname LIKE 'og\_%' AND p.prosecdef
                 AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) c WHERE c LIKE 'search_path=%')),
  'every SECURITY DEFINER function pins search_path (no search-path hijack)');

-- Append-only tables are guarded against DELETE and TRUNCATE alike.
SELECT og_test.ok(
  NOT EXISTS (
    SELECT 1 FROM pg_trigger t
     WHERE t.tgfoid = 'og_core.forbid_mutation'::regproc AND (t.tgtype & 32) = 0
       AND NOT EXISTS (SELECT 1 FROM pg_trigger t2
                        WHERE t2.tgrelid = t.tgrelid AND t2.tgfoid = t.tgfoid AND (t2.tgtype & 32) <> 0)),
  'every table protected from row mutation is also protected from TRUNCATE');

-- openguard_guidance: three objects, nothing else.
SELECT og_test.ok(
  NOT has_schema_privilege('openguard_guidance', 'og_core', 'USAGE')
  AND NOT has_schema_privilege('openguard_guidance', 'og_ident', 'USAGE')
  AND NOT has_schema_privilege('openguard_guidance', 'og_audit', 'USAGE')
  AND NOT has_schema_privilege('openguard_guidance', 'og_kpi', 'USAGE'),
  'guidance has no USAGE on og_core, og_ident, og_audit or og_kpi');
SELECT og_test.ok(
  (SELECT array_agg(p.proname ORDER BY p.proname)
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname LIKE 'og\_%' AND n.nspname <> 'og_test'
      AND has_function_privilege('openguard_guidance', p.oid, 'EXECUTE'))
  = ARRAY['record_inference']::name[],
  'guidance can execute exactly one function: record_inference');

-- No role but the owner can write any Core table directly, except governance on governed content.
SELECT og_test.ok(
  NOT EXISTS (
    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     CROSS JOIN unnest(ARRAY['openguard_app', 'openguard_guidance', 'openguard_verifier', 'openguard_reidentifier']) r
     WHERE n.nspname IN ('og_audit', 'og_core', 'og_ident', 'og_guidance', 'og_kpi') AND c.relkind IN ('r', 'v')
       AND (has_table_privilege(r, c.oid, 'INSERT') OR has_table_privilege(r, c.oid, 'UPDATE')
         OR has_table_privilege(r, c.oid, 'DELETE') OR has_table_privilege(r, c.oid, 'TRUNCATE'))),
  'app, guidance, verifier and re-identifier hold no direct write privilege on any Core table');
SELECT og_test.ok(
  (SELECT array_agg(DISTINCT c.relname ORDER BY c.relname)
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'og_core' AND c.relkind = 'r'
      AND (has_table_privilege('openguard_governance', c.oid, 'INSERT')
        OR has_table_privilege('openguard_governance', c.oid, 'UPDATE')
        OR has_table_privilege('openguard_governance', c.oid, 'DELETE')))
  = ARRAY['approved_procedure', 'authority', 'intake_attribute', 'principal', 'reason_code',
          'resource', 'resource_class', 'rule', 'rule_set']::name[],
  'governance can write governed content and nothing else (no sessions, decisions, ledger)');

-- The verifier cannot write anywhere, including through a definer function.
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
               WHERE n.nspname LIKE 'og\_%' AND p.prosecdef
                 AND has_function_privilege('openguard_verifier', p.oid, 'EXECUTE')),
  'the verifier can execute no SECURITY DEFINER function, so verification cannot write');

-- Identifiers: one door.
SELECT og_test.ok(
  (SELECT array_agg(r ORDER BY r) FROM unnest(ARRAY['openguard_app', 'openguard_guidance', 'openguard_governance',
                                                     'openguard_verifier', 'openguard_reidentifier']) r
    WHERE has_schema_privilege(r, 'og_ident', 'USAGE'))
  = ARRAY['openguard_reidentifier'],
  'only the re-identifier role can enter og_ident');
SELECT og_test.ok(
  NOT has_table_privilege('openguard_reidentifier', 'og_ident.subject_identity', 'SELECT'),
  '...and even it cannot SELECT identifiers: only the audited reidentify() function reads them');

-- The ledger: nobody appends directly.
SELECT og_test.ok(
  NOT EXISTS (SELECT 1 FROM unnest(ARRAY['openguard_app', 'openguard_guidance', 'openguard_governance',
                                         'openguard_verifier', 'openguard_reidentifier']) r
               WHERE has_function_privilege(r, 'og_audit.append_event(og_audit.event_type, uuid, text, jsonb)', 'EXECUTE')),
  'no role can call append_event: events come only from Core triggers and functions');
