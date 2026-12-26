#!/bin/sh
# Puts a backup back: infrastructure/restore.sh /path/to/aegis-20270101-020000     (the name without .dump)
# It replaces everything that is in the database now. Needs the .env file of the same installation.
set -eu
from="${1:?usage: restore.sh /path/to/aegis-DATE}"; cd "$(dirname "$0")/.."
[ -f "$from.dump" ] && [ -f "$from.files.tgz" ] || { echo "Both $from.dump and $from.files.tgz are needed."; exit 1; }
printf 'This replaces the current database. Type "replace" to go on: '; read -r answer; [ "$answer" = replace ] || exit 1
docker compose up -d --wait postgres
docker compose stop core worker
docker compose exec -T postgres psql -q -U postgres -d postgres -c 'DROP DATABASE IF EXISTS aegis WITH (FORCE)' -c 'CREATE DATABASE aegis OWNER aegis_owner'
docker compose exec -T postgres pg_restore -U postgres -d aegis --exit-on-error < "$from.dump"
docker compose run --rm -T --no-deps core tar -C /data -xzf - < "$from.files.tgz"
docker compose up -d
echo "Done. Sign in and open Settings, Audit trail, Check for changes."
