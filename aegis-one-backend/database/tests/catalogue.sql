-- Structural checks, so a table added later cannot forget its protection.
SELECT t.is('every table with organization_id enforces row-level security, bar one known exception',
  (SELECT string_agg(c.relname, ',' ORDER BY c.relname) FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'organization_id'
   WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition AND NOT (c.relrowsecurity AND c.relforcerowsecurity)),
  'refresh_tokens');  -- looked up by secret hash during sign-in, before an organization is known
SELECT t.is('no service role can reach a partition directly',
  (SELECT count(*) FROM pg_class c, unnest(ARRAY['aegis_app', 'aegis_detect']) r WHERE c.relispartition AND c.relkind = 'r' AND has_table_privilege(r, c.oid, 'SELECT, INSERT, UPDATE, DELETE')), 0::bigint);
SELECT t.is('no service role is superuser or bypasses security',
  (SELECT count(*) FROM pg_roles WHERE rolname LIKE 'aegis%' AND (rolsuper OR rolbypassrls)), 0::bigint);
SELECT t.is('references between tenant tables always include the organization',
  (SELECT string_agg(conrelid::regclass || '.' || conname, ', ') FROM pg_constraint k
   WHERE contype = 'f' AND conrelid::regclass::text NOT LIKE 'security_events_%'
     AND confrelid::regclass::text NOT IN ('organizations', 'response_playbooks')
     AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = conrelid AND attname = 'organization_id')
     AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = confrelid AND attname = 'organization_id')
     AND NOT (SELECT attnum FROM pg_attribute WHERE attrelid = conrelid AND attname = 'organization_id') = ANY (conkey)), NULL::text);
SELECT t.is('only owners can close the organization', (SELECT string_agg(role_code, ',') FROM role_permissions WHERE permission_code = 'org:manage'), 'OWNER');
SELECT t.is('viewers can only read', (SELECT count(*) FROM role_permissions WHERE role_code = 'VIEWER' AND permission_code NOT LIKE '%:read'), 0::bigint);
SELECT t.is('analysts cannot approve response actions', (SELECT count(*) FROM role_permissions WHERE role_code = 'ANALYST' AND permission_code = 'actions:approve'), 0::bigint);
SELECT t.refused('a model cannot go live without published metrics', $$UPDATE ml_models SET status = 'active'$$, 'check constraint');
