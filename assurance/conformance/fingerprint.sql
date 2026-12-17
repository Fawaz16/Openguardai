-- Catalogue fingerprint of the Core's controls (GRD-06 rule 3: enforcement may only go up).
--
-- Shared by every pack's conformance (assurance/conformance/enforcement.sh, check E3).
-- It is printed for a Core-only database and for Core + Pack, and the two must
-- be identical. A Domain Pack supplies governed content (rows); it may never
-- change a function, trigger, constraint, privilege, view, policy, setting or
-- extension. Any such change shows up as a differing line. Run as a superuser
-- so every catalogue row is visible.
--
-- Excluded on purpose: og_test (the test harness, installed only where tests
-- run) and governed content, which is data and is the Pack's job to supply.

\pset format unaligned
\pset tuples_only on
WITH og AS (
  SELECT oid, nspname FROM pg_namespace WHERE nspname LIKE 'og\_%' AND nspname <> 'og_test'
), rels AS (
  SELECT c.oid, c.relname, c.relkind, og.nspname FROM pg_class c JOIN og ON og.oid = c.relnamespace
)
SELECT line FROM (
  SELECT format('schema %s owner=%s acl=%s', nspname, n.nspowner::regrole, n.nspacl)
    FROM pg_namespace n WHERE n.oid IN (SELECT oid FROM og)
  UNION ALL
  SELECT format('rel %s.%s kind=%s owner=%s acl=%s rls=%s/%s', r.nspname, r.relname, r.relkind, c.relowner::regrole,
                c.relacl, c.relrowsecurity, c.relforcerowsecurity)
    FROM rels r JOIN pg_class c ON c.oid = r.oid WHERE r.relkind IN ('r', 'v', 'm', 'S', 'p', 'f')
  UNION ALL
  SELECT format('col %s.%s.%s %s notnull=%s default=%s acl=%s', r.nspname, r.relname, a.attname,
                format_type(a.atttypid, a.atttypmod), a.attnotnull, pg_get_expr(d.adbin, d.adrelid), a.attacl)
    FROM rels r JOIN pg_attribute a ON a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
   WHERE r.relkind IN ('r', 'v', 'p')
  UNION ALL
  SELECT format('con %s %s %s', co.conrelid::regclass, co.conname, pg_get_constraintdef(co.oid))
    FROM pg_constraint co WHERE co.connamespace IN (SELECT oid FROM og)
  UNION ALL
  SELECT format('idx %s', pg_get_indexdef(i.indexrelid))
    FROM pg_index i WHERE i.indrelid IN (SELECT oid FROM rels)
  UNION ALL
  SELECT format('trg %s %s enabled=%s def=%s', t.tgrelid::regclass, t.tgname, t.tgenabled, md5(pg_get_triggerdef(t.oid)))
    FROM pg_trigger t WHERE NOT t.tgisinternal AND t.tgrelid IN (SELECT oid FROM rels)
  UNION ALL
  SELECT format('fn %s src=%s secdef=%s volatile=%s cfg=%s owner=%s acl=%s', p.oid::regprocedure, md5(p.prosrc),
                p.prosecdef, p.provolatile, p.proconfig, p.proowner::regrole, p.proacl)
    FROM pg_proc p WHERE p.pronamespace IN (SELECT oid FROM og)
  UNION ALL
  SELECT format('view %s def=%s', r.oid::regclass, md5(pg_get_viewdef(r.oid))) FROM rels r WHERE r.relkind IN ('v', 'm')
  UNION ALL
  SELECT format('rule %s %s', ru.ev_class::regclass, ru.rulename)
    FROM pg_rewrite ru WHERE ru.ev_class IN (SELECT oid FROM rels) AND ru.rulename <> '_RETURN'
  UNION ALL
  SELECT format('policy %s %s', po.polrelid::regclass, po.polname) FROM pg_policy po WHERE po.polrelid IN (SELECT oid FROM rels)
  UNION ALL
  SELECT format('event_trigger %s %s enabled=%s', evtname, evtevent, evtenabled) FROM pg_event_trigger
  UNION ALL
  SELECT format('extension %s %s', extname, extversion) FROM pg_extension
  UNION ALL
  SELECT format('default_acl %s %s %s', d.defaclrole::regrole, d.defaclnamespace, d.defaclacl) FROM pg_default_acl d
  UNION ALL
  SELECT format('nonsystem_schema %s', nspname) FROM pg_namespace
   WHERE nspname NOT LIKE 'pg\_%' AND nspname NOT IN ('information_schema', 'public', 'og_test')
     AND nspname NOT LIKE 'og\_%'
  UNION ALL
  -- ALTER DATABASE ... SET session_replication_role = replica would silently disable every trigger.
  SELECT format('db_setting %s', s.setconfig) FROM pg_db_role_setting s
   WHERE s.setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database())
  UNION ALL
  SELECT format('db_acl %s', datacl) FROM pg_database WHERE datname = current_database()
) x(line)
ORDER BY line COLLATE "C";
