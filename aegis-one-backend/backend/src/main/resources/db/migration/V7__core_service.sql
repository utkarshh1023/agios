-- What the Java service turned out to need once it existed.

ALTER TABLE assets ADD COLUMN checks jsonb NOT NULL DEFAULT '[]',           -- results of the last outside check
                   ADD COLUMN facts jsonb NOT NULL DEFAULT '{}',            -- certificate, addresses, open ports
                   ADD COLUMN expected_ports int[] NOT NULL DEFAULT '{}',
                   ADD COLUMN software_checked_at timestamptz;
ALTER TABLE vulnerabilities ADD COLUMN title varchar(300);
ALTER TABLE vulnerabilities DROP CONSTRAINT vulnerabilities_cve_id_check;   -- some package advisories have no CVE number
ALTER TABLE vulnerabilities ADD CHECK (cve_id ~ '^[A-Z]+-[A-Za-z0-9-]+$');
ALTER TABLE asset_vulnerabilities ADD COLUMN fix text NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN correlation_keys text[] NOT NULL DEFAULT '{}',  -- ip:..., user:..., host:...
                   ADD COLUMN next_steps text[] NOT NULL DEFAULT '{}',
                   ADD COLUMN evidence jsonb NOT NULL DEFAULT '{}';
CREATE INDEX ON alerts USING gin (correlation_keys);
ALTER TABLE incidents ADD COLUMN playbook_code varchar(40);
ALTER TABLE response_actions ADD COLUMN title varchar(120) NOT NULL, ADD COLUMN target varchar(300) NOT NULL;
ALTER TABLE cloud_accounts ADD COLUMN checks jsonb NOT NULL DEFAULT '[]';
ALTER TABLE cloud_findings ADD COLUMN category varchar(40) NOT NULL, ADD COLUMN resource varchar(300) NOT NULL, ADD COLUMN region varchar(30) NOT NULL;
ALTER TABLE reports ADD COLUMN title varchar(200) NOT NULL, ADD COLUMN body jsonb;
ALTER TABLE reports DROP CONSTRAINT reports_check;
ALTER TABLE reports ADD CHECK (status <> 'ready' OR body IS NOT NULL);
ALTER TABLE ai_conversations ADD COLUMN questions int NOT NULL DEFAULT 0;

CREATE TABLE asset_links (  -- "the shop uses this database", told by a person or read from the cloud
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  from_asset_id   uuid NOT NULL,
  to_asset_id     uuid NOT NULL,
  relation        varchar(16) NOT NULL CHECK (relation IN ('has_access_to', 'connects_to', 'depends_on', 'owns', 'can_access')),
  weakness        varchar(24) CHECK (weakness IN ('excessive_permission', 'public_exposure', 'weak_access_control', 'misconfiguration')),
  note            varchar(500) NOT NULL DEFAULT '',
  fix             varchar(500) NOT NULL DEFAULT '',
  source          varchar(8) NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'cloud')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, from_asset_id, to_asset_id, relation),
  FOREIGN KEY (organization_id, from_asset_id) REFERENCES assets (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, to_asset_id) REFERENCES assets (organization_id, id) ON DELETE CASCADE,
  CHECK (from_asset_id <> to_asset_id),
  CHECK (weakness IS NULL OR note <> '')
);
SELECT app.protect_tenant_table('asset_links');

-- security_invoker: the view obeys the row-level security of whoever reads it, not of its owner.
CREATE VIEW asset_overview WITH (security_invoker = true) AS
SELECT x.*, CASE WHEN x.last_scanned_at IS NULL AND x.software_checked_at IS NULL AND x.risk = 0 THEN 'unknown'
                 WHEN x.risk >= 80 THEN 'at_risk' WHEN x.risk >= 35 THEN 'attention' ELSE 'healthy' END AS status
FROM (
  SELECT a.*, f.n AS open_findings, least(100, greatest(f.top, h.hot, k.failed * 12))::int AS risk
  FROM assets a
  CROSS JOIN LATERAL (SELECT count(*)::int AS n, coalesce(max(v.priority_score), 0)::int AS top FROM asset_vulnerabilities v
                      WHERE v.organization_id = a.organization_id AND v.asset_id = a.id AND v.status IN ('open', 'in_progress')) f
  CROSS JOIN LATERAL (SELECT CASE WHEN EXISTS (SELECT 1 FROM alerts l WHERE l.organization_id = a.organization_id AND l.asset_id = a.id
                      AND l.status IN ('open', 'acknowledged') AND l.severity IN ('critical', 'high')) THEN 85 ELSE 0 END AS hot) h
  CROSS JOIN LATERAL (SELECT count(*)::int AS failed FROM jsonb_array_elements(a.checks) c WHERE NOT (c ->> 'passed')::boolean) k
  WHERE a.archived_at IS NULL) x;
GRANT SELECT ON asset_overview TO aegis_app;

-- Background jobs need to know which organizations have work. These functions give ids and nothing else.
-- They run as the owner, who otherwise sees no rows either, so it gets one narrow read policy per table.
CREATE POLICY owner_lists_work ON organizations FOR SELECT TO aegis_owner USING (true);
CREATE POLICY owner_lists_work ON detections FOR SELECT TO aegis_owner USING (alert_id IS NULL);
CREATE POLICY owner_lists_work ON anomalies FOR SELECT TO aegis_owner USING (alert_id IS NULL);
CREATE FUNCTION app.active_organizations() RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
  AS $$ SELECT id FROM organizations WHERE status = 'active' $$;
CREATE FUNCTION app.organizations_with_detections() RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
  AS $$ SELECT organization_id FROM detections WHERE alert_id IS NULL UNION SELECT organization_id FROM anomalies WHERE alert_id IS NULL $$;
REVOKE ALL ON FUNCTION app.active_organizations(), app.organizations_with_detections() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.active_organizations(), app.organizations_with_detections() TO aegis_app;


-- Removes event partitions that ended more than the given number of days ago. Never fewer than 30 days.
CREATE FUNCTION app.drop_old_events(days int) RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE part record; dropped int := 0;
BEGIN
  FOR part IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'security_events'::regclass AND c.relname ~ '^security_events_\d{4}_\d{2}$' LOOP
    IF to_date(right(part.relname, 7), 'YYYY_MM') + interval '1 month' < now() - make_interval(days => greatest(days, 30)) THEN
      EXECUTE format('DROP TABLE %I', part.relname);
      dropped := dropped + 1;
    END IF;
  END LOOP;
  RETURN dropped;
END $$;
REVOKE ALL ON FUNCTION app.drop_old_events(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.drop_old_events(int) TO aegis_app;

-- As in V3, but it also works when events of that month already wait in the default partition.
CREATE OR REPLACE FUNCTION app.ensure_event_partition(month date) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE first_day timestamptz := date_trunc('month', month)::timestamp AT TIME ZONE 'UTC'; next timestamptz := (date_trunc('month', month) + interval '1 month')::timestamp AT TIME ZONE 'UTC';
        part text := 'security_events_' || to_char(month, 'YYYY_MM');
BEGIN
  IF to_regclass(part) IS NULL THEN
    LOCK TABLE security_events IN ACCESS EXCLUSIVE MODE;
    IF to_regclass(part) IS NOT NULL THEN RETURN; END IF;  -- another instance was faster
    EXECUTE format('CREATE TABLE %I (LIKE security_events INCLUDING ALL)', part);
    EXECUTE format('WITH moved AS (DELETE FROM security_events_default WHERE occurred_at >= %L AND occurred_at < %L RETURNING *) INSERT INTO %I SELECT * FROM moved', first_day, next, part);
    EXECUTE format('ALTER TABLE security_events ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)', part, first_day, next);
  END IF;
END $$;
