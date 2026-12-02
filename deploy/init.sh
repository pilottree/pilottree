#!/bin/sh
# Creates the secrets a new installation needs, once each: the database
# password and the passphrase backups are encrypted with. They live in
# deploy/secrets/ and reach the containers as files — not through the
# environment, where every process and `docker inspect` could read them.
#
# Safe to run again: what exists is left alone.
set -eu
cd "$(dirname "$0")"

umask 077
mkdir -p secrets
# The directory keeps other users of this host out; the files themselves
# must be readable by the container's unprivileged user.
chmod 700 secrets

random() {
    head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "$1"
}

if [ ! -e secrets/postgres_password ]; then
    password=$(random 40)
    printf '%s' "$password" > secrets/postgres_password
    printf 'postgres://pilottree:%s@db/pilottree' "$password" > secrets/database_url
    chmod 644 secrets/postgres_password secrets/database_url
    echo "Created the database password."
fi

if [ ! -e secrets/backup_passphrase ]; then
    random 48 > secrets/backup_passphrase
    chmod 644 secrets/backup_passphrase
    echo "Created the backup passphrase: deploy/secrets/backup_passphrase"
    echo "  COPY IT SOMEWHERE ELSE NOW. A backup cannot be opened without it,"
    echo "  and a copy kept only on this machine is lost with this machine."
fi

# Empty until a bucket for backups is configured; then the bucket's secret
# access key goes here.
if [ ! -e secrets/backup_s3_secret ]; then
    : > secrets/backup_s3_secret
    chmod 644 secrets/backup_s3_secret
fi

# Where the console leaves what it asks of this host — look for a newer
# release, install it — and where the host answers (update/update.sh).
# Nothing reads what is asked until someone on this host says so. The
# first is written to by the container's unprivileged user; the directory
# above both keeps other users of this host out.
mkdir -p update/ask update/says
chmod 700 update
chmod 777 update/ask
chmod 755 update/says

echo "deploy/secrets is ready. Keep it out of version control."
