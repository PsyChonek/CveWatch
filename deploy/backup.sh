#!/usr/bin/env sh
# Nightly database dump, run from cron on the server:
#   15 2 * * * sh ~/apps/cvewatch/backup.sh >> ~/apps/cvewatch/backups/backup.log 2>&1  (installed by server-setup.sh)
# Keeps 14 daily dumps in ~/apps/cvewatch/backups. Copying them off the host is a separate step (see AGENTS.md).
set -eu
umask 077 # dumps hold every user's data: owner-only
cd "$(dirname "$0")"
mkdir -p backups
stamp=$(date -u +%Y%m%dT%H%M%SZ)
docker compose exec -T db pg_dump -U cvewatch -d cvewatch -Fc > "backups/cvewatch-$stamp.dump.tmp"
mv "backups/cvewatch-$stamp.dump.tmp" "backups/cvewatch-$stamp.dump"
find backups -name 'cvewatch-*.dump' -mtime +14 -delete
echo "$(date -u +%FT%TZ) backup ok: cvewatch-$stamp.dump ($(wc -c < "backups/cvewatch-$stamp.dump") bytes)"
