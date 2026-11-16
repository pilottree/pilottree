#!/bin/sh
# Creates the database password, once. It lives in deploy/secrets/ and
# reaches the containers as files — not through the environment, where every
# process and `docker inspect` could read it.
set -eu
cd "$(dirname "$0")"

if [ -e secrets/postgres_password ]; then
    echo "deploy/secrets already exists; nothing to do."
    exit 0
fi

umask 077
mkdir -p secrets
password=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)
printf '%s' "$password" > secrets/postgres_password
printf 'postgres://pilottree:%s@db/pilottree' "$password" > secrets/database_url
# The directory keeps other users of this host out; the files themselves
# must be readable by the container's unprivileged user.
chmod 700 secrets
chmod 644 secrets/postgres_password secrets/database_url
echo "Created deploy/secrets. Keep it out of version control and in your backups."
