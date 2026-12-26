-- Run once per cluster by a superuser, before the first migration. Passwords are set separately,
-- from the secret store:  ALTER ROLE aegis_app PASSWORD ...
-- None of these roles is a superuser or can bypass row-level security.
DO $$
DECLARE r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['aegis_owner', 'aegis_app', 'aegis_detect'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS', r);
    END IF;
  END LOOP;
END $$;
-- aegis_owner   owns the tables and runs Flyway. The running application never uses it.
-- aegis_app     the Java service.
-- aegis_detect  the Python detection worker: may add events, detections and anomalies, nothing else.
