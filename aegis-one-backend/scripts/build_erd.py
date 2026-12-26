"""Writes the diagrams in docs/02-database.md from the running schema, so they cannot drift from it.
Usage: KEEP=1 ./database/tests/run.sh, then PGHOST=... PGPORT=... python3 scripts/build_erd.py [--check]"""
import csv
import io
import re
import subprocess
import sys
from pathlib import Path

GROUPS = {
    "Accounts and organizations": "users organizations roles permissions role_permissions organization_members organization_invitations refresh_tokens user_tokens mfa_recovery_codes audit_logs",
    "Assets and vulnerabilities": "scan_authorizations assets asset_scans asset_changes asset_software vulnerabilities vulnerability_affected asset_vulnerabilities asset_vulnerability_history asset_links",
    "Detection": "log_sources security_events threat_indicators detection_rules detection_suppressions ml_models detections anomalies alerts alert_events",
    "Incident response": "incidents incident_timeline incident_evidence response_playbooks response_actions",
    "Cloud and attack graph": "cloud_accounts cloud_resources cloud_findings attack_graph_nodes attack_graph_edges attack_paths",
    "AI analyst, compliance and reporting": "ai_conversations ai_messages ai_chunks compliance_frameworks compliance_controls compliance_assessments compliance_evidence reports notifications security_score_settings security_score_snapshots",
}
SKIP = {"created_at", "updated_at"}


def rows(sql):
    out = subprocess.run(["psql", "-X", "-U", "postgres", "-d", "aegis_test", "--csv", "-t", "-c", sql],
                         check=True, capture_output=True, text=True).stdout
    return list(csv.reader(io.StringIO(out)))


cols = rows("""SELECT c.relname, a.attname, regexp_replace(format_type(a.atttypid, NULL), '[^a-z0-9]+', '_', 'g'),
  EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND contype = 'p' AND a.attnum = ANY (conkey)),
  EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid = c.oid AND contype = 'f' AND a.attnum = ANY (conkey))
  FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
  WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition ORDER BY c.relname, a.attnum""")
links = rows("""SELECT conrelid::regclass, confrelid::regclass, (SELECT attname FROM pg_attribute WHERE attrelid = conrelid
    AND attnum = (SELECT x FROM unnest(conkey) x JOIN pg_attribute q ON q.attrelid = conrelid AND q.attnum = x
                  ORDER BY q.attname = 'organization_id' LIMIT 1))
  FROM pg_constraint WHERE contype = 'f' AND conparentid = 0 AND connamespace = 'public'::regnamespace ORDER BY 1, 2, 3""")
tables = {t: [r for r in cols if r[0] == t] for t in dict.fromkeys(r[0] for r in cols)}
listed = [t for g in GROUPS.values() for t in g.split()]
if set(listed) != set(tables):
    sys.exit(f"tables and groups differ: {set(listed) ^ set(tables)}")
SHORT = {"timestamp_with_time_zone": "timestamptz", "character_varying": "varchar", "character": "char", "double_precision": "float"}

out = []
for name, group in GROUPS.items():
    group = group.split()
    out += [f"### {name}", "", "```mermaid", "erDiagram"]
    for child, parent, col in links:
        if child in group and parent in group and not (parent == "organizations" and name != "Accounts and organizations"):
            out.append(f'  {parent} ||--o{{ {child} : "{col}"')
    for t in group:
        out.append(f"  {t} {{")
        for _, col, typ, pk, fk in tables[t]:
            if col not in SKIP and not (col == "organization_id" and name != "Accounts and organizations"):
                key = " PK" if pk == "t" else " FK" if fk == "t" else ""
                out.append(f"    {SHORT.get(typ, typ).strip('_')} {col}{key}")
        out.append("  }")
    out += ["```", ""]
    away = sorted({(c, p) for c, p, _ in links if c in group and p not in group and p not in ("organizations", "users")})
    if away:
        out += ["Links to other diagrams: " + ", ".join(f"`{c}` to `{p}`" for c, p in away) + ".", ""]
path = Path(__file__).parent.parent / "docs/02-database.md"
text = path.read_text()
new = re.sub(r"(<!-- diagrams -->\n).*(<!-- /diagrams -->)", lambda m: m[1] + "\n".join(out) + m[2], text, flags=re.S)
if "--check" in sys.argv:
    sys.exit(0 if new == text else "docs/02-database.md is out of date")
path.write_text(new)
print(len(tables), "tables,", len(links), "links")
