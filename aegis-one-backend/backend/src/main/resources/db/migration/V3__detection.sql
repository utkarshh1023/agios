-- Event ingestion, detection rules, machine-learning results and alerts.

CREATE TABLE log_sources (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  name            varchar(100) NOT NULL,
  kind            varchar(20) NOT NULL,
  timezone        varchar(64) NOT NULL DEFAULT 'UTC',
  key_hash        char(64) NOT NULL UNIQUE,
  key_prefix      varchar(16) NOT NULL,
  is_active       boolean NOT NULL DEFAULT true,
  last_seen_at    timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, name)
);

-- Split by month, so old events are removed by dropping a partition instead of a slow DELETE.
CREATE TABLE security_events (
  id              uuid NOT NULL DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  occurred_at     timestamptz NOT NULL,
  received_at     timestamptz NOT NULL DEFAULT now(),
  dedupe_key      char(64) NOT NULL,
  source_id       uuid,
  source_kind     varchar(20) NOT NULL,
  category        varchar(24) NOT NULL,
  action          varchar(40) NOT NULL,
  outcome         varchar(10) NOT NULL DEFAULT 'unknown' CHECK (outcome IN ('success', 'failure', 'unknown')),
  host            varchar(255),
  username        varchar(255),
  source_ip       inet,
  source_country  char(2),
  destination_ip  inet,
  destination_port int CHECK (destination_port BETWEEN 0 AND 65535),
  process         varchar(255),
  command         text,
  bytes_out       bigint,
  message         text NOT NULL,
  raw             text NOT NULL,
  attributes      jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (organization_id, id, occurred_at),
  UNIQUE (organization_id, dedupe_key, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX ON security_events (organization_id, occurred_at DESC);
CREATE INDEX ON security_events (organization_id, source_ip, action, occurred_at);
CREATE INDEX ON security_events (organization_id, username, action, occurred_at);
CREATE INDEX ON security_events (organization_id, host, occurred_at);
CREATE TABLE security_events_default PARTITION OF security_events DEFAULT;

-- A scheduled job calls this for the coming months. Access is granted on the parent only: a query
-- sent straight to a partition would not pass through the parent's isolation policy.
CREATE FUNCTION app.ensure_event_partition(month date) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE first_day date := date_trunc('month', month)::date; part text := 'security_events_' || to_char(month, 'YYYY_MM');
BEGIN
  IF to_regclass(part) IS NULL THEN
    EXECUTE format('CREATE TABLE %I PARTITION OF security_events FOR VALUES FROM (%L) TO (%L)',
                   part, first_day::timestamp AT TIME ZONE 'UTC', (first_day + interval '1 month') AT TIME ZONE 'UTC');
  END IF;
END $$;
REVOKE ALL ON FUNCTION app.ensure_event_partition(date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.ensure_event_partition(date) TO aegis_app;

CREATE TABLE threat_indicators (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid REFERENCES organizations ON DELETE CASCADE,  -- null: from a public feed, visible to all
  kind            varchar(12) NOT NULL CHECK (kind IN ('ip', 'cidr', 'domain', 'url', 'sha256')),
  value           varchar(2000) NOT NULL,
  source          varchar(80) NOT NULL,
  confidence      smallint CHECK (confidence BETWEEN 0 AND 100),
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz,
  UNIQUE NULLS NOT DISTINCT (organization_id, kind, value, source)
);

CREATE TABLE detection_rules (  -- the organization's settings for a built-in rule; its logic lives in the worker
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  rule_code       varchar(16) NOT NULL,
  enabled         boolean NOT NULL DEFAULT true,
  severity        varchar(14) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  parameters      jsonb NOT NULL DEFAULT '{}',
  updated_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, rule_code)
);

CREATE TABLE detection_suppressions (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  rule_code       varchar(16) NOT NULL,
  field           varchar(16) NOT NULL CHECK (field IN ('source_ip', 'username', 'host')),
  value           varchar(255) NOT NULL,
  reason          text NOT NULL,
  created_by      uuid REFERENCES users ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz,
  FOREIGN KEY (organization_id, rule_code) REFERENCES detection_rules ON DELETE CASCADE
);

CREATE TABLE ml_models (  -- shared registry: which model exists, and how it did when tested
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name          varchar(60) NOT NULL,
  version       varchar(20) NOT NULL,
  algorithm     varchar(60) NOT NULL,
  dataset       varchar(200) NOT NULL,
  dataset_hash  char(64) NOT NULL,
  artifact_hash char(64) NOT NULL,
  metrics       jsonb NOT NULL,                       -- precision, recall, F1, false-positive rate, sample sizes
  status        varchar(12) NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate', 'shadow', 'active', 'retired')),
  trained_at    timestamptz NOT NULL,
  UNIQUE (name, version),
  CHECK (status = 'candidate' OR metrics ?& ARRAY['precision', 'recall', 'f1', 'false_positive_rate'])
);

-- A rule fired. The worker writes the row; the Java service turns it into an alert and fills alert_id.
CREATE TABLE detections (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  rule_code       varchar(16) NOT NULL,
  entity          varchar(300) NOT NULL,
  severity        varchar(14) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  title           varchar(300) NOT NULL,
  explanation     text NOT NULL,
  techniques      text[] NOT NULL DEFAULT '{}',       -- MITRE ATT&CK ids
  evidence        jsonb NOT NULL DEFAULT '{}',
  event_ids       uuid[] NOT NULL,
  detected_at     timestamptz NOT NULL DEFAULT now(),
  alert_id        uuid
);
CREATE INDEX unprocessed_detections ON detections (detected_at) WHERE alert_id IS NULL;

CREATE TABLE anomalies (  -- a model found something unusual. Never shown as a confirmed threat.
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  model_id        uuid NOT NULL REFERENCES ml_models,
  entity          varchar(300) NOT NULL,
  score           numeric(5,4) NOT NULL CHECK (score BETWEEN 0 AND 1),
  uncertainty     varchar(10) NOT NULL CHECK (uncertainty IN ('low', 'medium', 'high')),
  contributions   jsonb NOT NULL,                     -- which features moved the score, and by how much
  context         jsonb NOT NULL,
  next_steps      text[] NOT NULL DEFAULT '{}',
  event_ids       uuid[] NOT NULL,
  detected_at     timestamptz NOT NULL DEFAULT now(),
  feedback        varchar(16) CHECK (feedback IN ('useful', 'false_positive')),
  alert_id        uuid
);
CREATE INDEX ON anomalies (organization_id, detected_at DESC);

CREATE TABLE incidents (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  number          int NOT NULL,                       -- INC-12, counted per organization
  title           varchar(200) NOT NULL,
  summary         text NOT NULL DEFAULT '',
  severity        varchar(14) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  status          varchar(16) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
  origin          varchar(12) NOT NULL CHECK (origin IN ('manual', 'correlation')),
  assignee_id     uuid,
  created_by      uuid REFERENCES users ON DELETE SET NULL,
  resolution      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  resolved_at     timestamptz,
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, number),
  FOREIGN KEY (organization_id, assignee_id) REFERENCES organization_members (organization_id, user_id) ON DELETE SET NULL (assignee_id),
  CHECK (status NOT IN ('resolved', 'closed') OR (resolution IS NOT NULL AND resolved_at IS NOT NULL))
);
CREATE INDEX ON incidents (organization_id, status, created_at DESC);

CREATE TABLE alerts (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  origin          varchar(12) NOT NULL CHECK (origin IN ('rule', 'anomaly', 'cloud', 'surface')),
  rule_code       varchar(16),
  certainty       varchar(12) NOT NULL CHECK (certainty IN ('confirmed', 'potential')),
  title           varchar(300) NOT NULL,
  explanation     text NOT NULL,
  severity        varchar(14) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  status          varchar(16) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'false_positive')),
  entity          varchar(300) NOT NULL,
  techniques      text[] NOT NULL DEFAULT '{}',
  asset_id        uuid,
  incident_id     uuid,
  assignee_id     uuid,
  event_count     int NOT NULL DEFAULT 0,
  first_seen_at   timestamptz NOT NULL,
  last_seen_at    timestamptz NOT NULL,
  acknowledged_at timestamptz,
  closed_at       timestamptz,
  closed_reason   text,
  UNIQUE (organization_id, id),
  CHECK (origin <> 'anomaly' OR certainty = 'potential'),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id) ON DELETE SET NULL (asset_id),
  FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id) ON DELETE SET NULL (incident_id),
  FOREIGN KEY (organization_id, assignee_id) REFERENCES organization_members (organization_id, user_id) ON DELETE SET NULL (assignee_id)
);
CREATE INDEX ON alerts (organization_id, status, severity, last_seen_at DESC);
CREATE INDEX ON alerts (organization_id, incident_id);
CREATE UNIQUE INDEX one_active_alert ON alerts (organization_id, rule_code, entity) WHERE status IN ('open', 'acknowledged') AND rule_code IS NOT NULL;
ALTER TABLE detections ADD FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id) ON DELETE SET NULL (alert_id);
ALTER TABLE anomalies  ADD FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id) ON DELETE SET NULL (alert_id);

-- Holds a copy of each event, not a link, so the evidence outlives the event retention period.
CREATE TABLE alert_events (
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  alert_id        uuid NOT NULL,
  event_id        uuid NOT NULL,
  occurred_at     timestamptz NOT NULL,
  snapshot        jsonb NOT NULL,
  PRIMARY KEY (organization_id, alert_id, event_id),
  FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id) ON DELETE CASCADE
);

SELECT app.protect_tenant_table(t::regclass) FROM unnest(ARRAY['log_sources', 'detection_rules', 'detection_suppressions',
  'incidents', 'alerts', 'alert_events']) t;
SELECT app.protect_tenant_table('security_events', 'SELECT');
SELECT app.protect_tenant_table(t::regclass, 'SELECT, UPDATE') FROM unnest(ARRAY['detections', 'anomalies']) t;

ALTER TABLE threat_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE threat_indicators FORCE ROW LEVEL SECURITY;
CREATE POLICY read_own_and_public ON threat_indicators FOR SELECT USING (organization_id IS NULL OR organization_id = app.current_org());
CREATE POLICY tenant_isolation ON threat_indicators USING (organization_id = app.current_org()) WITH CHECK (organization_id = app.current_org());
GRANT SELECT, INSERT, UPDATE, DELETE ON threat_indicators TO aegis_app;

GRANT SELECT ON ml_models TO aegis_app, aegis_detect;
GRANT SELECT ON log_sources, detection_rules, detection_suppressions, threat_indicators TO aegis_detect;
GRANT SELECT, INSERT ON security_events, detections, anomalies TO aegis_detect;
