-- AI analyst, compliance, reports, notifications and the security score.

CREATE TABLE ai_conversations (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  user_id         uuid NOT NULL,
  title           varchar(200) NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, user_id) REFERENCES organization_members (organization_id, user_id) ON DELETE CASCADE
);

CREATE TABLE ai_messages (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  conversation_id uuid NOT NULL,
  author          varchar(10) NOT NULL CHECK (author IN ('person', 'analyst')),
  -- For the analyst: a list of statements. Each has a kind (confirmed_finding, potential_risk, inference,
  -- recommendation, not_available) and the records it rests on.
  content         jsonb NOT NULL,
  provider        varchar(20),
  model           varchar(80),
  input_tokens    int,
  output_tokens   int,
  created_at      timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, conversation_id) REFERENCES ai_conversations (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX ON ai_messages (organization_id, conversation_id, created_at);

CREATE TABLE ai_chunks (  -- searchable text of the organization's own records
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  record_type     varchar(30) NOT NULL,
  record_id       varchar(80) NOT NULL,
  required_permission varchar(40) NOT NULL REFERENCES permissions,  -- filtered by what the asker may read
  body            text NOT NULL,
  embedding       vector(1024) NOT NULL,
  embedding_model varchar(80) NOT NULL,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, record_type, record_id)
);
CREATE INDEX ON ai_chunks USING hnsw (embedding vector_cosine_ops);

CREATE TABLE compliance_frameworks (
  code     varchar(20) PRIMARY KEY,
  name     varchar(120) NOT NULL,
  version  varchar(40) NOT NULL,
  licence_note text NOT NULL                          -- what we may show of the original text
);
CREATE TABLE compliance_controls (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  framework_code varchar(20) NOT NULL REFERENCES compliance_frameworks,
  reference      varchar(20) NOT NULL,                -- the framework's own number
  summary        text NOT NULL,                       -- our own words, not the standard's text
  verification   varchar(10) NOT NULL CHECK (verification IN ('automated', 'human', 'both')),
  check_codes    text[] NOT NULL DEFAULT '{}',
  UNIQUE (framework_code, reference),
  CHECK (verification = 'human' OR cardinality(check_codes) > 0)
);

CREATE TABLE compliance_assessments (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  control_id      uuid NOT NULL REFERENCES compliance_controls,
  automated_result varchar(12) CHECK (automated_result IN ('pass', 'fail', 'no_data')),
  human_result    varchar(16) CHECK (human_result IN ('met', 'not_met', 'not_applicable')),
  reviewed_by     uuid REFERENCES users ON DELETE SET NULL,
  reviewed_at     timestamptz,
  note            text NOT NULL DEFAULT '',
  updated_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, control_id),
  CHECK (human_result IS NULL OR reviewed_at IS NOT NULL)
);

CREATE TABLE compliance_evidence (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  assessment_id   uuid NOT NULL,
  origin          varchar(10) NOT NULL CHECK (origin IN ('automated', 'uploaded')),
  title           varchar(200) NOT NULL,
  detail          jsonb NOT NULL DEFAULT '{}',
  storage_key     varchar(200) UNIQUE,
  sha256          char(64),
  collected_at    timestamptz NOT NULL DEFAULT now(),
  valid_until     date,
  added_by        uuid REFERENCES users ON DELETE SET NULL,
  FOREIGN KEY (organization_id, assessment_id) REFERENCES compliance_assessments (organization_id, id) ON DELETE CASCADE,
  CHECK (origin <> 'uploaded' OR (storage_key IS NOT NULL AND sha256 IS NOT NULL))
);

CREATE TABLE reports (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  kind            varchar(20) NOT NULL CHECK (kind IN ('executive', 'vulnerability', 'incident', 'cloud', 'compliance')),
  parameters      jsonb NOT NULL DEFAULT '{}',
  status          varchar(10) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'ready', 'failed')),
  storage_key     varchar(200),
  sha256          char(64),
  requested_by    uuid REFERENCES users ON DELETE SET NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  finished_at     timestamptz,
  CHECK (status <> 'ready' OR storage_key IS NOT NULL)
);
CREATE INDEX ON reports (organization_id, created_at DESC);

CREATE TABLE notifications (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  user_id         uuid NOT NULL,
  kind            varchar(30) NOT NULL,
  title           varchar(200) NOT NULL,
  link            varchar(300),
  created_at      timestamptz NOT NULL DEFAULT now(),
  read_at         timestamptz,
  FOREIGN KEY (organization_id, user_id) REFERENCES organization_members (organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX ON notifications (organization_id, user_id, created_at DESC);

CREATE TABLE security_score_settings (
  organization_id uuid PRIMARY KEY REFERENCES organizations ON DELETE CASCADE,
  weights         jsonb NOT NULL,
  updated_by      uuid REFERENCES users ON DELETE SET NULL,
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE security_score_snapshots (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  score           smallint CHECK (score BETWEEN 0 AND 100),  -- null: too little is measured to give one
  coverage        smallint NOT NULL CHECK (coverage BETWEEN 0 AND 100),
  factors         jsonb NOT NULL,                     -- every input, so any past score can be explained
  formula_version varchar(10) NOT NULL,
  calculated_at   timestamptz NOT NULL DEFAULT now(),
  CHECK (score IS NOT NULL OR coverage < 50)
);
CREATE INDEX ON security_score_snapshots (organization_id, calculated_at DESC);

SELECT app.protect_tenant_table(t::regclass) FROM unnest(ARRAY['ai_conversations', 'ai_chunks', 'compliance_assessments',
  'compliance_evidence', 'reports', 'notifications', 'security_score_settings']) t;
SELECT app.protect_tenant_table(t::regclass, 'SELECT, INSERT') FROM unnest(ARRAY['ai_messages', 'security_score_snapshots']) t;
GRANT SELECT ON compliance_frameworks, compliance_controls TO aegis_app;
