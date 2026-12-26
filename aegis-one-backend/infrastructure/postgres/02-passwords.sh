#!/bin/sh
# The PostgreSQL image runs this once, when the database is made.
set -eu
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v owner="$OWNER_PASSWORD" -v app="$APP_PASSWORD" -v detect="$DETECT_PASSWORD" <<'SQL'
ALTER ROLE aegis_owner PASSWORD :'owner';
ALTER ROLE aegis_app PASSWORD :'app';
ALTER ROLE aegis_detect PASSWORD :'detect';
SELECT format('ALTER DATABASE %I OWNER TO aegis_owner', current_database()) \gexec
ALTER SCHEMA public OWNER TO aegis_owner;
SQL
