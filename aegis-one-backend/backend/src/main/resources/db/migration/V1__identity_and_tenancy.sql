-- Identity, organizations, access control and the audit trail.
CREATE SCHEMA app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public, app TO aegis_app, aegis_detect;

-- The service sets these with SET LOCAL at the start of every transaction. Unset means "no tenant",
-- which matches no row, so forgetting to set it fails closed.
CREATE FUNCTION app.current_org() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT nullif(current_setting('app.organization_id', true), '')::uuid $$;
CREATE FUNCTION app.current_user_id() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;

-- Every tenant table goes through this one function, so none can be protected differently by accident.
CREATE FUNCTION app.protect_tenant_table(t regclass, grants text DEFAULT 'SELECT, INSERT, UPDATE, DELETE')
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('CREATE POLICY tenant_isolation ON %s USING (organization_id = app.current_org())
                  WITH CHECK (organization_id = app.current_org())', t);
  EXECUTE format('GRANT %s ON %s TO aegis_app', grants, t);
END $$;

CREATE TABLE users (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email            citext NOT NULL UNIQUE,
  full_name        varchar(120) NOT NULL,
  password_hash    varchar(255) NOT NULL,             -- Argon2id
  email_verified_at timestamptz,
  is_platform_admin boolean NOT NULL DEFAULT false,   -- the Super Admin role
  status           varchar(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  failed_logins    int NOT NULL DEFAULT 0,
  locked_until     timestamptz,
  mfa_enabled      boolean NOT NULL DEFAULT false,
  mfa_secret       text,                              -- encrypted by the application
  mfa_last_step    bigint,                            -- stops a code being used twice
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_login_at    timestamptz,
  CHECK (NOT mfa_enabled OR mfa_secret IS NOT NULL)
);

CREATE TABLE organizations (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        varchar(160) NOT NULL,
  slug        varchar(63) NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'),
  is_demo     boolean NOT NULL DEFAULT false,         -- sample data exists only inside demo organizations
  status      varchar(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'closing')),
  settings    jsonb NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION app.demo_flag_is_permanent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.is_demo <> OLD.is_demo THEN
    RAISE EXCEPTION 'An organization cannot change between demo and real';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER demo_flag BEFORE UPDATE ON organizations FOR EACH ROW EXECUTE FUNCTION app.demo_flag_is_permanent();

CREATE TABLE roles (
  code        varchar(32) PRIMARY KEY,
  name        varchar(60) NOT NULL,
  description text NOT NULL
);
CREATE TABLE permissions (
  code        varchar(40) PRIMARY KEY,
  description text NOT NULL
);
CREATE TABLE role_permissions (
  role_code       varchar(32) NOT NULL REFERENCES roles ON DELETE CASCADE,
  permission_code varchar(40) NOT NULL REFERENCES permissions ON DELETE CASCADE,
  PRIMARY KEY (role_code, permission_code)
);

CREATE TABLE organization_members (
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  user_id         uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  role_code       varchar(32) NOT NULL REFERENCES roles,
  status          varchar(16) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  joined_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, user_id)
);
CREATE INDEX ON organization_members (user_id);

CREATE TABLE organization_invitations (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  email           citext NOT NULL,
  role_code       varchar(32) NOT NULL REFERENCES roles,
  token_hash      char(64) NOT NULL UNIQUE,
  invited_by      uuid REFERENCES users ON DELETE SET NULL,
  expires_at      timestamptz NOT NULL,
  accepted_at     timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX one_open_invitation ON organization_invitations (organization_id, email) WHERE accepted_at IS NULL;

-- One row per issued refresh token. All tokens of one sign-in share a family: if a used token
-- comes back, someone copied it, and the whole family is revoked.
CREATE TABLE refresh_tokens (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  family_id       uuid NOT NULL,
  user_id         uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  organization_id uuid REFERENCES organizations ON DELETE CASCADE,
  token_hash      char(64) NOT NULL UNIQUE,
  issued_at       timestamptz NOT NULL DEFAULT now(),
  expires_at      timestamptz NOT NULL,
  used_at         timestamptz,
  revoked_at      timestamptz,
  ip              inet,
  user_agent      varchar(300)
);
CREATE INDEX ON refresh_tokens (family_id);
CREATE INDEX ON refresh_tokens (user_id);

CREATE TABLE user_tokens (  -- email verification and password reset links
  token_hash  char(64) PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  purpose     varchar(20) NOT NULL CHECK (purpose IN ('verify_email', 'reset_password')),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz
);
CREATE INDEX ON user_tokens (user_id);

CREATE TABLE mfa_recovery_codes (
  user_id   uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  code_hash char(64) NOT NULL,
  used_at   timestamptz,
  PRIMARY KEY (user_id, code_hash)
);

-- Append-only. Each row carries the hash of the previous one in its chain, so an edit is detectable.
CREATE TABLE audit_logs (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  organization_id uuid REFERENCES organizations ON DELETE RESTRICT,  -- null: platform event, such as a failed sign-in
  occurred_at     timestamptz NOT NULL DEFAULT now(),
  actor_id        uuid,
  actor_label     varchar(254) NOT NULL,
  action          varchar(64) NOT NULL,
  target_type     varchar(40),
  target_id       varchar(80),
  outcome         varchar(16) NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
  ip              inet,
  detail          jsonb NOT NULL DEFAULT '{}',
  previous_hash   char(64) NOT NULL,
  hash            char(64) NOT NULL
);
CREATE INDEX ON audit_logs (organization_id, occurred_at DESC);

SELECT app.protect_tenant_table('organization_invitations');
SELECT app.protect_tenant_table('organization_members');
-- After sign-in a person may list their own memberships, to choose an organization.
CREATE POLICY own_memberships ON organization_members FOR SELECT USING (user_id = app.current_user_id());

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON organizations USING (id = app.current_org()) WITH CHECK (id = app.current_org());
CREATE POLICY own_organizations ON organizations FOR SELECT USING (
  EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = id AND m.user_id = app.current_user_id()));
GRANT SELECT, INSERT, UPDATE ON organizations TO aegis_app;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_logs FOR SELECT USING (organization_id = app.current_org());
CREATE POLICY tenant_append ON audit_logs FOR INSERT
  WITH CHECK (organization_id IS NULL OR organization_id = app.current_org());
GRANT SELECT, INSERT ON audit_logs TO aegis_app;  -- no UPDATE, no DELETE

GRANT SELECT, INSERT, UPDATE ON users, refresh_tokens, user_tokens, mfa_recovery_codes TO aegis_app;
GRANT DELETE ON refresh_tokens, user_tokens, mfa_recovery_codes TO aegis_app;
GRANT SELECT ON roles, permissions, role_permissions TO aegis_app;

INSERT INTO roles VALUES
  ('OWNER',          'Organization Owner',     'Everything in the organization, including members and closing it.'),
  ('SECURITY_ADMIN', 'Security Administrator', 'Configures security, approves response actions and manages members below owner.'),
  ('ANALYST',        'Security Analyst',       'Investigates and works on alerts, incidents and vulnerabilities.'),
  ('VIEWER',         'Read-only Viewer',       'Sees security information and changes nothing.');
INSERT INTO permissions VALUES
  ('org:read', 'See organization details'), ('org:manage', 'Change or close the organization'),
  ('members:read', 'See members'), ('members:manage', 'Invite, change and remove members'),
  ('audit:read', 'Read the audit trail'),
  ('dashboard:read', 'See the overview and security score'), ('score:configure', 'Change security score weights'),
  ('assets:read', 'See assets'), ('assets:write', 'Add and change assets'),
  ('domains:manage', 'Prove ownership and authorize scanning'), ('scans:run', 'Start a scan of an authorized asset'),
  ('vulns:read', 'See vulnerabilities'), ('vulns:write', 'Track and close vulnerabilities'),
  ('events:read', 'Search security events'), ('alerts:read', 'See alerts'), ('alerts:write', 'Work on alerts'),
  ('rules:read', 'See detection rules'), ('rules:write', 'Tune and suppress detection rules'),
  ('sources:manage', 'Manage log sources and their keys'),
  ('graph:read', 'See the infrastructure map and attack paths'),
  ('ai:use', 'Ask the AI analyst'),
  ('cloud:read', 'See cloud findings'), ('cloud:manage', 'Connect and remove cloud accounts'),
  ('incidents:read', 'See incidents'), ('incidents:write', 'Work on incidents'),
  ('actions:approve', 'Approve a response action'),
  ('compliance:read', 'See compliance status'), ('compliance:write', 'Record evidence and human reviews'),
  ('reports:read', 'Download reports'), ('reports:create', 'Create reports');
INSERT INTO role_permissions SELECT 'OWNER', code FROM permissions;
INSERT INTO role_permissions SELECT 'SECURITY_ADMIN', code FROM permissions WHERE code <> 'org:manage';
INSERT INTO role_permissions SELECT 'VIEWER', code FROM permissions WHERE code LIKE '%:read' AND code <> 'audit:read';
INSERT INTO role_permissions SELECT 'ANALYST', code FROM permissions
  WHERE (code LIKE '%:read' AND code <> 'audit:read')
     OR code IN ('scans:run', 'vulns:write', 'alerts:write', 'ai:use', 'incidents:write', 'reports:create');
