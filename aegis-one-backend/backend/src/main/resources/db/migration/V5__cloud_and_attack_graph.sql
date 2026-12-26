-- AWS assessment and the digital twin.

CREATE TABLE cloud_accounts (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  provider        varchar(8) NOT NULL DEFAULT 'aws' CHECK (provider = 'aws'),
  account_ref     varchar(12) NOT NULL CHECK (account_ref ~ '^[0-9]{12}$'),
  display_name    varchar(120) NOT NULL,
  role_arn        varchar(200) NOT NULL CHECK (role_arn ~ '^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+'),  -- a role, never a user or root
  external_id     uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,  -- stops another customer using this role through us
  regions         text[] NOT NULL,
  status          varchar(12) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'connected', 'error', 'disconnected')),
  last_error      text,
  last_assessed_at timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, account_ref),
  CHECK (split_part(role_arn, ':', 5) = account_ref)
);

CREATE TABLE cloud_resources (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  cloud_account_id uuid NOT NULL,
  asset_id        uuid,
  arn             varchar(2048) NOT NULL,
  resource_type   varchar(60) NOT NULL,
  region          varchar(30),
  configuration   jsonb NOT NULL,
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, arn),
  FOREIGN KEY (organization_id, cloud_account_id) REFERENCES cloud_accounts (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id) ON DELETE SET NULL (asset_id)
);

CREATE TABLE cloud_findings (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  cloud_account_id uuid NOT NULL,
  cloud_resource_id uuid,                             -- null: about the account itself
  check_code      varchar(40) NOT NULL,
  severity        varchar(14) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'informational')),
  status          varchar(12) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'accepted')),
  title           varchar(300) NOT NULL,
  evidence        jsonb NOT NULL,                     -- the configuration that was read
  remediation     text NOT NULL,
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  resolved_at     timestamptz,
  UNIQUE NULLS NOT DISTINCT (organization_id, cloud_account_id, cloud_resource_id, check_code),
  FOREIGN KEY (organization_id, cloud_account_id) REFERENCES cloud_accounts (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, cloud_resource_id) REFERENCES cloud_resources (organization_id, id) ON DELETE CASCADE
);
CREATE INDEX ON cloud_findings (organization_id, status, severity);

CREATE TABLE attack_graph_nodes (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  kind            varchar(16) NOT NULL CHECK (kind IN ('internet', 'user', 'server', 'application', 'cloud_resource', 'iam_role', 'network', 'database', 'storage')),
  external_key    varchar(400) NOT NULL,              -- stable across rebuilds
  label           varchar(255) NOT NULL,
  asset_id        uuid,
  is_entry_point  boolean NOT NULL DEFAULT false,
  value           smallint NOT NULL DEFAULT 1 CHECK (value BETWEEN 1 AND 5),  -- how much losing it would hurt
  properties      jsonb NOT NULL DEFAULT '{}',
  observed_at     timestamptz NOT NULL,
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, external_key),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id) ON DELETE CASCADE
);

CREATE TABLE attack_graph_edges (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  from_node_id    uuid NOT NULL,
  to_node_id      uuid NOT NULL,
  relation        varchar(16) NOT NULL CHECK (relation IN ('has_access_to', 'connects_to', 'depends_on', 'owns', 'can_access')),
  weakness        varchar(24) CHECK (weakness IN ('excessive_permission', 'public_exposure', 'weak_access_control', 'misconfiguration', 'vulnerable_dependency')),
  difficulty      numeric(4,3) NOT NULL CHECK (difficulty > 0 AND difficulty <= 1),  -- 1: hard to cross
  evidence        jsonb NOT NULL,                     -- where this relationship was observed
  observed_at     timestamptz NOT NULL,
  UNIQUE (organization_id, from_node_id, to_node_id, relation),
  FOREIGN KEY (organization_id, from_node_id) REFERENCES attack_graph_nodes (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, to_node_id) REFERENCES attack_graph_nodes (organization_id, id) ON DELETE CASCADE,
  CHECK (from_node_id <> to_node_id)
);
CREATE INDEX ON attack_graph_edges (organization_id, to_node_id);

CREATE TABLE attack_paths (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id uuid NOT NULL REFERENCES organizations ON DELETE CASCADE,
  entry_node_id   uuid NOT NULL,
  target_node_id  uuid NOT NULL,
  edge_ids        uuid[] NOT NULL CHECK (cardinality(edge_ids) > 0),
  risk_score      smallint NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  explanation     jsonb NOT NULL,                     -- one reason and one fix for each step
  fingerprint     char(64) NOT NULL,
  status          varchar(10) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'accepted')),
  first_seen_at   timestamptz NOT NULL DEFAULT now(),
  last_seen_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, fingerprint),
  FOREIGN KEY (organization_id, entry_node_id) REFERENCES attack_graph_nodes (organization_id, id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id, target_node_id) REFERENCES attack_graph_nodes (organization_id, id) ON DELETE CASCADE
);

SELECT app.protect_tenant_table(t::regclass) FROM unnest(ARRAY['cloud_accounts', 'cloud_resources', 'cloud_findings',
  'attack_graph_nodes', 'attack_graph_edges', 'attack_paths']) t;
