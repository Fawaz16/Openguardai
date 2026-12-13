-- 010 · TRUNCATE guards for every append-only table.
--
-- Row-level BEFORE DELETE triggers do not fire on TRUNCATE. Every table that
-- og_core.forbid_mutation protects at row level also needs a statement-level
-- TRUNCATE guard, or the owner could empty it in one statement.
-- tests/sql/09_privilege_surface.sql asserts that no protected table lacks one,
-- so a table added by a later migration cannot silently miss it.

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN
    SELECT DISTINCT c.oid::regclass AS tbl, c.relname
      FROM pg_catalog.pg_trigger t
      JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
     WHERE t.tgfoid = 'og_core.forbid_mutation'::regproc
       AND NOT t.tgisinternal
       AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t2
                        WHERE t2.tgrelid = c.oid
                          AND t2.tgfoid = 'og_core.forbid_mutation'::regproc
                          AND (t2.tgtype & 32) <> 0)   -- TRIGGER_TYPE_TRUNCATE
  LOOP
    EXECUTE format(
      'CREATE TRIGGER %I BEFORE TRUNCATE ON %s FOR EACH STATEMENT EXECUTE FUNCTION og_core.forbid_mutation()',
      r.relname || '_no_truncate', r.tbl);
  END LOOP;
END
$$;
