-- Test helpers, and two organizations: A (1111...) and B (2222...), plus a demo one (dddd...).
CREATE SCHEMA t;
CREATE TABLE t.results (id serial PRIMARY KEY, name text NOT NULL, ok boolean NOT NULL, detail text);
CREATE FUNCTION t.is(name text, actual anyelement, expected anyelement) RETURNS void LANGUAGE sql SECURITY DEFINER AS
$$ INSERT INTO t.results (name, ok, detail) VALUES (name, actual IS NOT DISTINCT FROM expected, format('got %s, expected %s', actual, expected)) $$;
-- Passes only if the statement fails with the expected message, so a typo cannot pass as a refusal.
CREATE FUNCTION t.refused(name text, statement text, message text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE outcome text;
BEGIN
  BEGIN EXECUTE statement; outcome := 'it was allowed'; EXCEPTION WHEN OTHERS THEN outcome := SQLERRM; END;
  PERFORM t.record(name, outcome LIKE '%' || message || '%', outcome);
END $$;
CREATE FUNCTION t.record(name text, ok boolean, detail text) RETURNS void LANGUAGE sql SECURITY DEFINER AS
$$ INSERT INTO t.results (name, ok, detail) VALUES (name, ok, detail) $$;
CREATE FUNCTION t.act_as(org text, usr text DEFAULT '') RETURNS void LANGUAGE sql AS
$$ SELECT set_config('app.organization_id', org, false), set_config('app.user_id', usr, false) $$;
GRANT USAGE ON SCHEMA t TO PUBLIC;

INSERT INTO users (id, email, full_name, password_hash) VALUES
  ('a0000000-0000-0000-0000-000000000001', 'owner@a.example', 'Owner A', 'x'),
  ('b0000000-0000-0000-0000-000000000001', 'owner@b.example', 'Owner B', 'x');
INSERT INTO organizations (id, name, slug, is_demo) VALUES
  ('11111111-1111-1111-1111-111111111111', 'A', 'a', false),
  ('22222222-2222-2222-2222-222222222222', 'B', 'b', false),
  ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'Demo', 'demo', true);
INSERT INTO organization_members (organization_id, user_id, role_code) VALUES
  ('11111111-1111-1111-1111-111111111111', 'a0000000-0000-0000-0000-000000000001', 'OWNER'),
  ('22222222-2222-2222-2222-222222222222', 'b0000000-0000-0000-0000-000000000001', 'OWNER');
INSERT INTO scan_authorizations (id, organization_id, scope_kind, scope_value, method, status, verified_at, expires_at) VALUES
  ('a1000000-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 'domain', 'a.example', 'dns_txt', 'verified', now(), now() + interval '90 days'),
  ('a1000000-0000-0000-0000-000000000002', '11111111-1111-1111-1111-111111111111', 'domain', 'old.example', 'dns_txt', 'verified', now() - interval '91 days', now() - interval '1 day'),
  ('a1000000-0000-0000-0000-000000000003', '11111111-1111-1111-1111-111111111111', 'cidr', '203.0.113.0/28', 'reviewed_letter', 'verified', now(), now() + interval '90 days'),
  ('d1000000-0000-0000-0000-000000000001', 'dddddddd-dddd-dddd-dddd-dddddddddddd', 'domain', 'demo.example', 'dns_txt', 'verified', now(), now() + interval '90 days');
INSERT INTO assets (id, organization_id, kind, name, address, authorization_id) VALUES
  ('a2000000-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 'domain', 'www.a.example', NULL, 'a1000000-0000-0000-0000-000000000001'),
  ('a2000000-0000-0000-0000-000000000002', '11111111-1111-1111-1111-111111111111', 'domain', 'nota.example', NULL, 'a1000000-0000-0000-0000-000000000001'),
  ('a2000000-0000-0000-0000-000000000003', '11111111-1111-1111-1111-111111111111', 'domain', 'www.old.example', NULL, 'a1000000-0000-0000-0000-000000000002'),
  ('a2000000-0000-0000-0000-000000000004', '11111111-1111-1111-1111-111111111111', 'domain', 'unproven.example', NULL, NULL),
  ('a2000000-0000-0000-0000-000000000005', '11111111-1111-1111-1111-111111111111', 'ip', 'edge', '203.0.113.5', 'a1000000-0000-0000-0000-000000000003'),
  ('a2000000-0000-0000-0000-000000000006', '11111111-1111-1111-1111-111111111111', 'ip', 'neighbour', '203.0.113.77', 'a1000000-0000-0000-0000-000000000003'),
  ('b2000000-0000-0000-0000-000000000001', '22222222-2222-2222-2222-222222222222', 'server', 'b-server', NULL, NULL),
  ('d2000000-0000-0000-0000-000000000001', 'dddddddd-dddd-dddd-dddd-dddddddddddd', 'domain', 'demo.example', NULL, 'd1000000-0000-0000-0000-000000000001');
INSERT INTO incidents (id, organization_id, number, title, severity, origin) VALUES
  ('a3000000-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 1, 'Incident A', 'high', 'manual'),
  ('b3000000-0000-0000-0000-000000000001', '22222222-2222-2222-2222-222222222222', 1, 'Incident B', 'high', 'manual');
INSERT INTO audit_logs (organization_id, actor_label, action, outcome, previous_hash, hash)
  SELECT id, 'setup', 'org.created', 'success', repeat('0', 64), repeat('1', 64) FROM organizations;
INSERT INTO threat_indicators (organization_id, kind, value, source) VALUES
  (NULL, 'ip', '198.51.100.9', 'public'), ('11111111-1111-1111-1111-111111111111', 'ip', '198.51.100.10', 'own');
INSERT INTO ml_models (id, name, version, algorithm, dataset, dataset_hash, artifact_hash, metrics, trained_at) VALUES
  ('e0000000-0000-0000-0000-000000000001', 'login', '0', 'isolation_forest', 'none', repeat('0',64), repeat('0',64), '{}', now());
INSERT INTO security_events (organization_id, occurred_at, dedupe_key, source_kind, category, action, message, raw)
  VALUES ('11111111-1111-1111-1111-111111111111', now(), repeat('a', 64), 'linux', 'auth', 'login', 'm', 'r');
INSERT INTO ai_chunks (organization_id, record_type, record_id, required_permission, body, embedding, embedding_model)
  SELECT '11111111-1111-1111-1111-111111111111', 'incident', '1', 'incidents:read', 'secret of A', array_fill(0.1, ARRAY[1024])::vector, 'test';
INSERT INTO response_playbooks (id, organization_id, code, name, description, steps)
  VALUES ('b5000000-0000-0000-0000-000000000001', '22222222-2222-2222-2222-222222222222', 'b', 'B', 'B', '[]');
