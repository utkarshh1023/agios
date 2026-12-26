"""Fills one organization with much data and measures the slowest pages: run scripts/run_stack.py first, then this.
Usage: python scripts/measure_api.py /path/to/stack/dir   (needs psql)"""
import base64
import hashlib
import hmac
import json  # noqa: E401
import pathlib
import re
import statistics
import struct
import subprocess
import sys
import time
import urllib.request

API, work = "http://127.0.0.1:8080/api/v1", pathlib.Path(sys.argv[1])


def call(method, path, body=None, token=None):
    r = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(r) as a:
        text = a.read()
        return json.loads(text) if text else None


def totp(secret):
    h = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    return f"{(struct.unpack('>I', h[h[19] & 15:(h[19] & 15) + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def sql(text):
    return subprocess.run(["psql", "-X", "-q", "-At", "-h", "localhost", "-p", "55440", "-U", "postgres", "-d", "aegis_test", "-v", "ON_ERROR_STOP=1", "-c", text], check=True, capture_output=True, text=True).stdout.strip()


mail, password = f"m{time.time_ns()}@example.com", "correct horse battery"
call("POST", "/auth/register", {"email": mail, "full_name": "M", "password": password, "organization_name": "Measured"})
time.sleep(2)
text = next((work / "mail").glob(f"*{mail}*")).read_text().replace("=\n", "").replace("=3D", "=")
call("POST", "/auth/verify-email", {"token": re.search(r"token=(\S+)", text)[1]})
first = call("POST", "/auth/login", {"email": mail, "password": password})
secret = call("POST", "/me/mfa/setup", {"current_password": password}, first["access_token"])["secret"]
call("POST", "/me/mfa/enable", {"code": totp(secret)}, first["access_token"])
org, token = first["organization"]["id"], first["access_token"]
sql(f"""
INSERT INTO assets (organization_id, kind, name, criticality, business_impact, source, internet_exposed, software_checked_at) SELECT '{org}', 'server', 'srv-' || n, 1 + n % 5, 1 + n % 5, 'manual', n % 7 = 0, now() FROM generate_series(1, 5000) n;
INSERT INTO vulnerabilities (cve_id, title, description, cvss_score, severity) SELECT 'CVE-2020-' || (10000 + n), 'Problem ' || n, 'x', 5, 'medium' FROM generate_series(1, 300) n ON CONFLICT DO NOTHING;
INSERT INTO asset_vulnerabilities (organization_id, asset_id, cve_id, matched_on, confidence, priority_score, priority_reason, due_on) SELECT '{org}', a.id, 'CVE-2020-' || (10000 + g), 'x', 'confirmed', 40, '{{"score":40,"band":"medium"}}', current_date + 30
  FROM (SELECT id, row_number() OVER () AS r FROM assets WHERE organization_id = '{org}') a, generate_series(1, 300) g WHERE (a.r + g) % 60 = 0;
INSERT INTO asset_links (organization_id, from_asset_id, to_asset_id, relation) SELECT '{org}', a.id, b.id, 'connects_to' FROM (SELECT id, row_number() OVER (ORDER BY id) r FROM assets WHERE organization_id = '{org}') a JOIN (SELECT id, row_number() OVER (ORDER BY id) r FROM assets WHERE organization_id = '{org}') b ON b.r IN (a.r + 1, a.r + 13, a.r * 2) ON CONFLICT DO NOTHING;
INSERT INTO security_events (organization_id, occurred_at, dedupe_key, source_kind, category, action, outcome, message, raw) SELECT '{org}', now() - n * interval '5 seconds', md5(n::text) || md5(n::text), 'linux', 'auth', 'login', 'failure', 'Failed password ' || n, 'r' FROM generate_series(1, 500000) n;
INSERT INTO alerts (organization_id, origin, rule_code, certainty, title, explanation, severity, entity, status, closed_reason, closed_at, first_seen_at, last_seen_at) SELECT '{org}', 'rule', 'AUTH-001', 'confirmed', 'Alert ' || n, 'x', 'medium', 'ip:' || n, 'resolved', 'x', now(), now() - n * interval '1 minute', now() - n * interval '1 minute' FROM generate_series(1, 20000) n;
ANALYZE;""")
print("5,000 systems, 25,000 vulnerabilities, 15,000 connections, 20,000 alerts, 500,000 events")
for path in ["/dashboard/overview", "/dashboard/threat-trends?days=30", "/assets", "/assets?q=srv-49", "/vulnerabilities", "/vulnerabilities/summary", "/alerts?status=all", "/events", "/events?q=499999", "/attack-graph", "/attack-paths", "/compliance/controls", "/search?q=srv-12"]:
    times = []
    for _ in range(15):
        start = time.perf_counter()
        call("GET", path, token=token)
        times.append((time.perf_counter() - start) * 1000)
    print(f"{path:36} middle {statistics.median(times):6.0f} ms   slowest {max(times):6.0f} ms")
