-- Runs as aegis_app, exactly as the Java service would.
\set A '11111111-1111-1111-1111-111111111111'
\set B '22222222-2222-2222-2222-222222222222'
SELECT t.act_as('');
SELECT t.is('no organization set: no assets visible', (SELECT count(*) FROM assets), 0::bigint);
SELECT t.is('no organization set: no events visible', (SELECT count(*) FROM security_events), 0::bigint);

SELECT t.act_as(:'B');
SELECT t.is('B sees its own asset', (SELECT count(*) FROM assets), 1::bigint);
SELECT t.is('B cannot read an asset of A by id', (SELECT count(*) FROM assets WHERE id = 'a2000000-0000-0000-0000-000000000001'), 0::bigint);
SELECT t.is('B cannot see incidents of A', (SELECT count(*) FROM incidents WHERE organization_id = :'A'), 0::bigint);
SELECT t.is('B cannot see events of A', (SELECT count(*) FROM security_events), 0::bigint);
SELECT t.is('B cannot see members of A', (SELECT count(*) FROM organization_members WHERE organization_id = :'A'), 0::bigint);
SELECT t.is('B cannot see the audit trail of A', (SELECT count(*) FROM audit_logs WHERE organization_id = :'A'), 0::bigint);
SELECT t.is('B cannot reach AI search text of A', (SELECT count(*) FROM (SELECT body FROM ai_chunks ORDER BY embedding <=> array_fill(0.1, ARRAY[1024])::vector LIMIT 5) x), 0::bigint);
SELECT t.is('B sees public threat indicators, not those of A', (SELECT string_agg(value, ',') FROM threat_indicators), '198.51.100.9');
WITH u AS (UPDATE assets SET name = 'stolen' WHERE organization_id = :'A' RETURNING 1) SELECT t.is('B cannot change assets of A', (SELECT count(*) FROM u), 0::bigint);
WITH d AS (DELETE FROM assets WHERE organization_id = :'A' RETURNING 1) SELECT t.is('B cannot delete assets of A', (SELECT count(*) FROM d), 0::bigint);
SELECT t.refused('B cannot create an asset inside A', $$INSERT INTO assets (organization_id, kind, name) VALUES ('11111111-1111-1111-1111-111111111111', 'server', 'planted')$$, 'row-level security');
SELECT t.refused('B cannot move its asset into A', $$UPDATE assets SET organization_id = '11111111-1111-1111-1111-111111111111'$$, 'row-level security');
SELECT t.refused('B cannot link its row to an asset of A', $$INSERT INTO asset_software (organization_id, asset_id, ecosystem, name, version, source) VALUES ('22222222-2222-2222-2222-222222222222', 'a2000000-0000-0000-0000-000000000001', 'npm', 'x', '1', 'manual')$$, 'foreign key');
SELECT t.refused('B cannot assign an incident to a member of A', $$UPDATE incidents SET assignee_id = 'a0000000-0000-0000-0000-000000000001'$$, 'foreign key');
SELECT t.refused('B cannot forge an audit entry for A', $$INSERT INTO audit_logs (organization_id, actor_label, action, outcome, previous_hash, hash) VALUES ('11111111-1111-1111-1111-111111111111', 'x', 'x', 'success', repeat('0',64), repeat('0',64))$$, 'row-level security');
SELECT t.refused('events cannot be read by going round the parent table', 'SELECT * FROM security_events_default', 'permission denied');
SELECT t.refused('publishing a public indicator is refused', $$INSERT INTO threat_indicators (kind, value, source) VALUES ('ip', '1.1.1.1', 'x')$$, 'row-level security');

SELECT t.act_as('', 'a0000000-0000-0000-0000-000000000001');
SELECT t.is('after sign-in, a person can list only their own organizations', (SELECT string_agg(name, ',') FROM organizations), 'A');

SELECT t.act_as(:'A');
SELECT t.refused('audit entries cannot be edited', $$UPDATE audit_logs SET action = 'x'$$, 'permission denied');
SELECT t.refused('audit entries cannot be deleted', 'DELETE FROM audit_logs', 'permission denied');
SELECT t.refused('incident timeline cannot be edited', $$UPDATE incident_timeline SET body = 'x'$$, 'permission denied');
SELECT t.refused('a real organization cannot become a demo', 'UPDATE organizations SET is_demo = true', 'between demo and real');

-- Scanning only what was proven
INSERT INTO asset_scans (organization_id, asset_id, kind) VALUES (:'A', 'a2000000-0000-0000-0000-000000000001', 'tls'), (:'A', 'a2000000-0000-0000-0000-000000000005', 'services');
SELECT t.is('scan allowed inside a verified domain and range', (SELECT count(*) FROM asset_scans WHERE authorization_id IS NOT NULL), 2::bigint);
SELECT t.refused('scan refused: ownership never proven', $$INSERT INTO asset_scans (organization_id, asset_id, kind) VALUES ('11111111-1111-1111-1111-111111111111', 'a2000000-0000-0000-0000-000000000004', 'tls')$$, 'no current scan authorization');
SELECT t.refused('scan refused: authorization expired', $$INSERT INTO asset_scans (organization_id, asset_id, kind) VALUES ('11111111-1111-1111-1111-111111111111', 'a2000000-0000-0000-0000-000000000003', 'tls')$$, 'no current scan authorization');
SELECT t.refused('scan refused: nota.example is not under a.example', $$INSERT INTO asset_scans (organization_id, asset_id, kind) VALUES ('11111111-1111-1111-1111-111111111111', 'a2000000-0000-0000-0000-000000000002', 'tls')$$, 'outside the authorized domain');
SELECT t.refused('scan refused: address next door to the range', $$INSERT INTO asset_scans (organization_id, asset_id, kind) VALUES ('11111111-1111-1111-1111-111111111111', 'a2000000-0000-0000-0000-000000000006', 'services')$$, 'outside the authorized address range');
SELECT t.act_as('dddddddd-dddd-dddd-dddd-dddddddddddd');
SELECT t.refused('scan refused: demo organization', $$INSERT INTO asset_scans (organization_id, asset_id, kind) VALUES ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'd2000000-0000-0000-0000-000000000001', 'tls')$$, 'Demo organizations cannot scan');

-- Human approval
SELECT t.act_as(:'A');
INSERT INTO response_actions (id, organization_id, title, target, incident_id, action_type, parameters, parameters_hash, impact, expires_at)
  VALUES ('a4000000-0000-0000-0000-000000000001', :'A', 't', 't', 'a3000000-0000-0000-0000-000000000001', 'disable_user', '{"user":"x"}', repeat('0', 64), 'x is signed out', now() + interval '1 hour');
SELECT t.refused('an action cannot be created already approved', $$INSERT INTO response_actions (organization_id, title, target, incident_id, action_type, parameters, parameters_hash, impact, expires_at, status, decided_by, decided_at) VALUES ('11111111-1111-1111-1111-111111111111', 't', 't', 'a3000000-0000-0000-0000-000000000001', 'x', '{}', repeat('0',64), 'x', now() + interval '1 hour', 'approved', 'a0000000-0000-0000-0000-000000000001', now())$$, 'starts as a proposal');
SELECT t.refused('an action cannot use a playbook of B', $$INSERT INTO response_actions (organization_id, title, target, incident_id, playbook_id, action_type, parameters, parameters_hash, impact, expires_at) VALUES ('11111111-1111-1111-1111-111111111111', 't', 't', 'a3000000-0000-0000-0000-000000000001', 'b5000000-0000-0000-0000-000000000001', 'x', '{}', repeat('0',64), 'x', now() + interval '1 hour')$$, 'Unknown playbook');
SELECT t.refused('an action cannot run without approval', $$UPDATE response_actions SET status = 'running'$$, 'from proposed to running');
SELECT t.refused('approval must name a person', $$UPDATE response_actions SET status = 'approved'$$, 'check constraint');
UPDATE response_actions SET status = 'approved', decided_by = 'a0000000-0000-0000-0000-000000000001', decided_at = now();
SELECT t.refused('parameters cannot change after approval', $$UPDATE response_actions SET parameters = '{"user":"everyone"}'$$, 'cannot be changed');
UPDATE response_actions SET status = 'running';
SELECT t.is('an approved action can run', (SELECT status::text FROM response_actions), 'running');

-- Honest data
SELECT t.refused('an anomaly cannot be shown as a confirmed threat', $$INSERT INTO alerts (organization_id, origin, certainty, title, explanation, severity, entity, first_seen_at, last_seen_at) VALUES ('11111111-1111-1111-1111-111111111111', 'anomaly', 'confirmed', 'x', 'x', 'high', 'x', now(), now())$$, 'check constraint');
SELECT t.refused('an AWS root ARN is refused', $$INSERT INTO cloud_accounts (organization_id, account_ref, display_name, role_arn, regions) VALUES ('11111111-1111-1111-1111-111111111111', '123456789012', 'x', 'arn:aws:iam::123456789012:root', '{eu-west-1}')$$, 'check constraint');
SELECT t.refused('a missing score is accepted only when data coverage is low', $$INSERT INTO security_score_snapshots (organization_id, score, coverage, factors, formula_version) VALUES ('11111111-1111-1111-1111-111111111111', NULL, 80, '{}', '1')$$, 'check constraint');
SELECT app.ensure_event_partition('2027-01-15');
SELECT app.ensure_event_partition('2027-01-20');
SELECT t.is('monthly partition is created once', to_regclass('public.security_events_2027_01') IS NOT NULL, true);
SELECT t.refused('a new partition is closed to the service too', 'SELECT * FROM security_events_2027_01', 'permission denied');
SELECT t.refused('the service cannot alter tables', 'ALTER TABLE assets DISABLE ROW LEVEL SECURITY', 'must be owner');

-- What the service added later
SELECT t.act_as('');
SELECT t.is('background jobs learn which organizations exist, and nothing more', (SELECT count(*) FROM app.active_organizations()), 3::bigint);
SELECT t.is('the shared view obeys isolation too', (SELECT count(*) FROM asset_overview), 0::bigint);
SELECT t.act_as(:'B');
SELECT t.is('the shared view shows B only its own systems', (SELECT count(*) FROM asset_overview), 1::bigint);
SELECT t.refused('B cannot link its system to one of A', $$INSERT INTO asset_links (organization_id, from_asset_id, to_asset_id, relation) VALUES ('22222222-2222-2222-2222-222222222222', 'b2000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000001', 'connects_to')$$, 'foreign key');
