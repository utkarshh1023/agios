-- Evidence, timeline, playbooks and approved response actions.

CREATE TABLE incident_timeline (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  incident_id     uuid NOT NULL,
  kind            varchar(16) NOT NULL CHECK (kind IN ('created', 'note', 'status', 'assignment', 'evidence', 'alert', 'analysis', 'action')),
  body            text NOT NULL,
  actor_id        uuid REFERENCES users ON DELETE SET NULL,  -- null: the system
  occurred_at     timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX ON incident_timeline (organization_id, incident_id, occurred_at);

CREATE TABLE incident_evidence (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  incident_id     uuid NOT NULL,
  filename        varchar(255) NOT NULL,
  media_type      varchar(100) NOT NULL,
  size_bytes      bigint NOT NULL CHECK (size_bytes > 0),
  sha256          char(64) NOT NULL,
  storage_key     varchar(200) NOT NULL UNIQUE,       -- random; never the uploaded file name
  description     text NOT NULL DEFAULT '',
  added_by        uuid REFERENCES users ON DELETE SET NULL,
  added_at        timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX ON incident_evidence (organization_id, incident_id);

CREATE TABLE response_playbooks (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid REFERENCES organizations ON DELETE CASCADE,  -- null: supplied with the product
  code            varchar(40) NOT NULL,
  name            varchar(120) NOT NULL,
  description     text NOT NULL,
  steps           jsonb NOT NULL,
  version         int NOT NULL DEFAULT 1,
  UNIQUE NULLS NOT DISTINCT (organization_id, code, version)
);

CREATE TABLE response_actions (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  incident_id     uuid NOT NULL,
  playbook_id     uuid REFERENCES response_playbooks,
  action_type     varchar(40) NOT NULL,
  parameters      jsonb NOT NULL,
  parameters_hash char(64) NOT NULL,                  -- approval covers exactly these parameters
  impact          text NOT NULL,                      -- shown to the approver in plain language
  status          varchar(12) NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed', 'approved', 'rejected', 'expired', 'running', 'succeeded', 'failed')),
  proposed_by     uuid REFERENCES users ON DELETE SET NULL,  -- null: suggested by the system
  proposed_at     timestamptz NOT NULL DEFAULT now(),
  decided_by      uuid REFERENCES users ON DELETE RESTRICT,
  decided_at      timestamptz,
  expires_at      timestamptz NOT NULL,
  finished_at     timestamptz,
  result          jsonb,
  FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id) ON DELETE CASCADE,
  -- Nothing runs without a named person's approval.
  CHECK (status IN ('proposed', 'expired') OR (decided_by IS NOT NULL AND decided_at IS NOT NULL))
);
CREATE INDEX ON response_actions (organization_id, incident_id);

CREATE FUNCTION app.guard_response_action() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'proposed' THEN
      RAISE EXCEPTION 'A new action starts as a proposal';
    END IF;
    -- Row-level security hides other organizations' playbooks, so one of theirs is simply not found.
    IF NEW.playbook_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM response_playbooks WHERE id = NEW.playbook_id) THEN
      RAISE EXCEPTION 'Unknown playbook';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status <> 'proposed' AND (NEW.parameters, NEW.parameters_hash, NEW.action_type, NEW.incident_id, NEW.decided_by)
     IS DISTINCT FROM (OLD.parameters, OLD.parameters_hash, OLD.action_type, OLD.incident_id, OLD.decided_by) THEN
    RAISE EXCEPTION 'A decided action cannot be changed. Propose a new one';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status AND (OLD.status, NEW.status) NOT IN
     (('proposed', 'approved'), ('proposed', 'rejected'), ('proposed', 'expired'), ('approved', 'expired'),
      ('approved', 'running'), ('running', 'succeeded'), ('running', 'failed')) THEN
    RAISE EXCEPTION 'An action cannot go from % to %', OLD.status, NEW.status;
  END IF;
  IF NEW.status = 'running' AND NEW.expires_at <= now() THEN
    RAISE EXCEPTION 'The approval has expired';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard_action BEFORE INSERT OR UPDATE ON response_actions FOR EACH ROW EXECUTE FUNCTION app.guard_response_action();

SELECT app.protect_tenant_table('incident_timeline', 'SELECT, INSERT');
SELECT app.protect_tenant_table('incident_evidence', 'SELECT, INSERT');
SELECT app.protect_tenant_table('response_actions', 'SELECT, INSERT, UPDATE');
ALTER TABLE response_playbooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_playbooks FORCE ROW LEVEL SECURITY;
CREATE POLICY read_own_and_builtin ON response_playbooks FOR SELECT USING (organization_id IS NULL OR organization_id = app.current_org());
CREATE POLICY tenant_isolation ON response_playbooks USING (organization_id = app.current_org()) WITH CHECK (organization_id = app.current_org());
GRANT SELECT, INSERT, UPDATE, DELETE ON response_playbooks TO aegis_app;
