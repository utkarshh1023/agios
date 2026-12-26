#!/bin/sh
# Saves the database and the evidence files: infrastructure/backup.sh /path/to/folder
# Run it daily, for example with cron, and copy the folder to another place. The .env file belongs to the backup too: keep it separately and safe.
set -eu
to="${1:?usage: backup.sh folder}"; cd "$(dirname "$0")/.."; umask 077
name="$to/aegis-$(date -u +%Y%m%d-%H%M%S)"; mkdir -p "$to"
docker compose exec -T postgres pg_dump -U postgres -d aegis -Fc > "$name.dump.part"
docker compose exec -T postgres pg_restore -l < "$name.dump.part" > /dev/null   # unreadable backups fail here, not on the day they are needed
docker compose exec -T core tar -C /data -czf - . > "$name.files.tgz.part"
mv "$name.dump.part" "$name.dump"; mv "$name.files.tgz.part" "$name.files.tgz"
find "$to" -name 'aegis-*' -mtime +30 -type f -delete
echo "Saved $name.dump and $name.files.tgz"
