#!/usr/bin/env bash
# Applies every migration to a throwaway PostgreSQL 16 cluster and tests the rules the database enforces.
# Needs PostgreSQL 16 and pgvector installed. Touches no existing database.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$here/../.."
bin="${PG_BIN:-$(ls -d /usr/lib/postgresql/16/bin 2>/dev/null || dirname "$(command -v initdb)")}"
work="$(mktemp -d)"; export PGHOST="$work" PGPORT="${TEST_PGPORT:-55432}" PGDATABASE=aegis_test
as_pg() { if [ "$(id -u)" = 0 ]; then runuser -u postgres -- "$@"; else "$@"; fi; }
[ "$(id -u)" = 0 ] && chown postgres "$work"
cleanup() { [ -n "${KEEP:-}" ] || { as_pg "$bin/pg_ctl" -D "$work/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$work"; }; }
trap cleanup EXIT
as_pg "$bin/initdb" -D "$work/data" -U postgres -A trust -E UTF8 >/dev/null
as_pg "$bin/pg_ctl" -D "$work/data" -o "-k $work -p $PGPORT -c listen_addresses='${TEST_LISTEN:-}'" -l "$work/log" -w start >/dev/null
sql() { psql -X -q -v ON_ERROR_STOP=1 "$@"; }
sql -U postgres -d postgres -f "$root/infrastructure/postgres/00-roles.sql"
sql -U postgres -d postgres -c "CREATE DATABASE aegis_test OWNER aegis_owner"
sql -U postgres -f "$root/infrastructure/postgres/01-extensions.sql"
for f in $(ls "$root"/backend/src/main/resources/db/migration/V*.sql | sort -V); do
  sql -U aegis_owner -1 -f "$f" >/dev/null; echo "applied $(basename "$f")"
done
sql -U postgres -f "$here/setup.sql"
sql -U aegis_app -f "$here/isolation.sql" >/dev/null
sql -U aegis_detect -f "$here/detect_role.sql" >/dev/null
sql -U postgres -f "$here/catalogue.sql" >/dev/null
sql -U postgres -At -F ' ' -c "SELECT CASE WHEN ok THEN 'PASS' ELSE 'FAIL' END, name, CASE WHEN ok THEN '' ELSE '-> ' || detail END FROM t.results ORDER BY id"
failed="$(sql -U postgres -At -c "SELECT count(*) FROM t.results WHERE NOT ok")"
total="$(sql -U postgres -At -c "SELECT count(*) FROM t.results")"
echo "$((total - failed)) of $total passed"
[ -z "${KEEP:-}" ] || echo "Kept running: PGHOST=$work PGPORT=$PGPORT"
[ "$failed" = 0 ] && [ "$total" -gt 0 ]
