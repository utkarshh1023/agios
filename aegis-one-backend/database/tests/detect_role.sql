-- Runs as aegis_detect, the Python worker.
SELECT t.act_as('11111111-1111-1111-1111-111111111111');
INSERT INTO detections (organization_id, rule_code, entity, severity, title, explanation, event_ids)
  VALUES ('11111111-1111-1111-1111-111111111111', 'AUTH-001', 'src=1', 'high', 't', 'e', '{}');
SELECT t.is('worker can record a detection', (SELECT count(*) FROM detections), 1::bigint);
SELECT t.refused('worker cannot record one for another organization', $$INSERT INTO detections (organization_id, rule_code, entity, severity, title, explanation, event_ids) VALUES ('22222222-2222-2222-2222-222222222222', 'AUTH-001', 'x', 'high', 't', 'e', '{}')$$, 'row-level security');
SELECT t.refused('worker cannot read users', 'SELECT * FROM users', 'permission denied');
SELECT t.refused('worker cannot read incidents', 'SELECT * FROM incidents', 'permission denied');
SELECT t.refused('worker cannot change assets', $$UPDATE assets SET criticality = 1$$, 'permission denied');
SELECT t.refused('worker cannot rewrite events', $$UPDATE security_events SET message = 'x'$$, 'permission denied');
SELECT t.refused('worker cannot list organizations', 'SELECT * FROM app.active_organizations()', 'permission denied');
