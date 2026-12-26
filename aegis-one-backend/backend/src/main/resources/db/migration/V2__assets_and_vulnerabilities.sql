-- Attack surface and vulnerability management.
-- Tenant rows point at each other through (organization_id, id), so a row can never refer to
-- another organization's row, even if application code passes the wrong id.

CREATE TABLE scan_authorizations (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  scope_kind      varchar(12) NOT NULL CHECK (scope_kind IN ('domain', 'cidr')),
  scope_value     varchar(255) NOT NULL,
  method          varchar(16) NOT NULL CHECK (method IN ('dns_txt', 'cloud_account', 'reviewed_letter')),
  challenge       varchar(80),
  status          varchar(12) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'revoked')),
  requested_by    uuid REFERENCES users ON DELETE SET NULL,
  verified_at     timestamptz,
  expires_at      timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, scope_kind, scope_value),
  CHECK (status <> 'verified' OR (verified_at IS NOT NULL AND expires_at IS NOT NULL)),
  CHECK (scope_kind <> 'cidr' OR (scope_value::cidr IS NOT NULL AND method <> 'dns_txt'))
);

CREATE TABLE assets (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  kind             varchar(20) NOT NULL CHECK (kind IN ('domain', 'ip', 'server', 'application', 'database', 'storage', 'cloud_resource')),
  name             varchar(255) NOT NULL,
  address          varchar(255),                      -- host name or IP address, when it has one
  environment      varchar(16) NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging', 'development', 'other')),
  criticality      smallint NOT NULL DEFAULT 3 CHECK (criticality BETWEEN 1 AND 5),
  business_impact  smallint NOT NULL DEFAULT 3 CHECK (business_impact BETWEEN 1 AND 5),
  internet_exposed boolean,                           -- null: not known yet
  owner_id         uuid,
  authorization_id uuid,
  source           varchar(16) NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'discovery', 'cloud', 'agent')),
  tags             text[] NOT NULL DEFAULT '{}',
  risk_score       smallint CHECK (risk_score BETWEEN 0 AND 100),
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  last_scanned_at  timestamptz,
  archived_at      timestamptz,
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, kind, name),
  FOREIGN KEY (organization_id, owner_id) REFERENCES organization_members (organization_id, user_id) ON DELETE SET NULL (owner_id),
  FOREIGN KEY (organization_id, authorization_id) REFERENCES scan_authorizations (organization_id, id) ON DELETE SET NULL (authorization_id)
);
CREATE INDEX ON assets USING gin (name gin_trgm_ops);

CREATE TABLE asset_scans (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id  uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  asset_id         uuid NOT NULL,
  kind             varchar(16) NOT NULL CHECK (kind IN ('dns', 'tls', 'http_headers', 'services')),
  status           varchar(12) NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'completed', 'failed', 'refused')),
  requested_by     uuid REFERENCES users ON DELETE SET NULL,   -- null: scheduled
  authorization_id uuid,                                      -- what allowed this scan, kept as a record
  result           jsonb,
  error            text,
  queued_at        timestamptz NOT NULL DEFAULT now(),
  started_at       timestamptz,
  finished_at      timestamptz,
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id) ON DELETE CASCADE,
  CHECK (status NOT IN ('completed', 'failed') OR finished_at IS NOT NULL)
);
CREATE INDEX ON asset_scans (organization_id, asset_id, queued_at DESC);

-- Last line of defence for the rule "never scan what nobody proved they own". The service checks
-- this first and gives a friendly message; the database refuses regardless.
CREATE FUNCTION app.require_scan_authorization() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a assets; s scan_authorizations; host text;
BEGIN
  IF (SELECT is_demo FROM organizations WHERE id = NEW.organization_id) THEN
    RAISE EXCEPTION 'Demo organizations cannot scan';
  END IF;
  SELECT * INTO a FROM assets WHERE organization_id = NEW.organization_id AND id = NEW.asset_id;
  SELECT * INTO s FROM scan_authorizations WHERE organization_id = NEW.organization_id AND id = a.authorization_id;
  IF s.id IS NULL OR s.status <> 'verified' OR s.expires_at <= now() THEN
    RAISE EXCEPTION 'This asset has no current scan authorization';
  END IF;
  host := lower(coalesce(a.address, a.name));
  IF s.scope_kind = 'domain' THEN
    IF NOT (host = lower(s.scope_value) OR right(host, length(s.scope_value) + 1) = '.' || lower(s.scope_value)) THEN
      RAISE EXCEPTION 'The asset is outside the authorized domain';
    END IF;
  ELSIF NOT (host::inet <<= s.scope_value::cidr) THEN
    RAISE EXCEPTION 'The asset is outside the authorized address range';
  END IF;
  NEW.authorization_id := s.id;
  RETURN NEW;
END $$;
CREATE TRIGGER scan_authorization BEFORE INSERT ON asset_scans FOR EACH ROW EXECUTE FUNCTION app.require_scan_authorization();

CREATE TABLE asset_changes (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  asset_id        uuid NOT NULL,
  scan_id         uuid,
  field           varchar(60) NOT NULL,
  old_value       jsonb,
  new_value       jsonb,
  changed_at      timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, scan_id) REFERENCES asset_scans (organization_id, id) ON DELETE SET NULL (scan_id)
);
CREATE INDEX ON asset_changes (organization_id, asset_id, changed_at DESC);

CREATE TABLE asset_software (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  asset_id        uuid NOT NULL,
  ecosystem       varchar(20) NOT NULL,               -- cpe, npm, maven, pypi, ...
  name            varchar(255) NOT NULL,
  version         varchar(100) NOT NULL,
  source          varchar(16) NOT NULL CHECK (source IN ('manual', 'lockfile', 'sbom', 'agent')),
  UNIQUE (organization_id, asset_id, ecosystem, name, version),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id) ON DELETE CASCADE
);

-- Public vulnerability intelligence, shared by every organization. Only the feed importer writes it.
CREATE TABLE vulnerabilities (
  cve_id         varchar(24) PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  description    text NOT NULL,
  cvss_version   varchar(4),
  cvss_score     numeric(3,1) CHECK (cvss_score BETWEEN 0 AND 10),
  cvss_vector    varchar(255),
  cvss_source    varchar(60),                         -- who scored it: NVD, the vendor or CISA
  severity       varchar(14) CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),  -- null: nobody has scored it
  epss           numeric(6,5) CHECK (epss BETWEEN 0 AND 1),
  known_exploited_since date,                         -- in CISA's catalogue
  nvd_status     varchar(40),
  published_at   timestamptz,
  modified_at    timestamptz,
  source_refs    jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX ON vulnerabilities USING gin (description gin_trgm_ops);

CREATE TABLE vulnerability_affected (
  id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  cve_id    varchar(24) NOT NULL REFERENCES vulnerabilities ON DELETE CASCADE,
  source    varchar(20) NOT NULL,                     -- nvd, osv, ghsa, cve_record
  ecosystem varchar(20) NOT NULL,
  name      varchar(255) NOT NULL,
  introduced varchar(100),
  fixed     varchar(100),
  last_affected varchar(100)
);
CREATE INDEX ON vulnerability_affected (ecosystem, name);
CREATE INDEX ON vulnerability_affected (cve_id);

CREATE TABLE asset_vulnerabilities (  -- one CVE on one asset, tracked until it is closed
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  asset_id        uuid NOT NULL,
  cve_id          varchar(24) NOT NULL REFERENCES vulnerabilities,
  matched_on      varchar(400) NOT NULL,              -- the evidence, such as "log4j-core 2.14.1 < 2.15.0"
  confidence      varchar(10) NOT NULL CHECK (confidence IN ('confirmed', 'potential')),
  status          varchar(16) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'remediated', 'accepted_risk', 'false_positive')),
  priority_score  smallint NOT NULL CHECK (priority_score BETWEEN 0 AND 100),
  priority_reason jsonb NOT NULL,
  assignee_id     uuid,
  due_on          date,
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  closed_at       timestamptz,
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, asset_id, cve_id),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, assignee_id) REFERENCES organization_members (organization_id, user_id) ON DELETE SET NULL (assignee_id)
);
CREATE INDEX ON asset_vulnerabilities (organization_id, status, priority_score DESC);

CREATE TABLE asset_vulnerability_history (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  asset_vulnerability_id uuid NOT NULL,
  from_status     varchar(16),
  to_status       varchar(16) NOT NULL,
  note            text,
  actor_id        uuid REFERENCES users ON DELETE SET NULL,
  changed_at      timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, asset_vulnerability_id) REFERENCES asset_vulnerabilities (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX ON asset_vulnerability_history (organization_id, asset_vulnerability_id);

SELECT app.protect_tenant_table(t::regclass) FROM unnest(ARRAY['scan_authorizations', 'assets', 'asset_scans',
  'asset_software', 'asset_vulnerabilities']) t;
SELECT app.protect_tenant_table(t::regclass, 'SELECT, INSERT') FROM unnest(ARRAY['asset_changes', 'asset_vulnerability_history']) t;
GRANT SELECT, INSERT, UPDATE ON vulnerabilities TO aegis_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON vulnerability_affected TO aegis_app;
GRANT SELECT ON assets TO aegis_detect;
