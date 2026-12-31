#!/bin/sh
# First start of the single-host PostgreSQL 16 container only (docker-entrypoint-initdb.d): create WebCheck's
# three roles and its database. Passwords come from Docker secrets, never from the environment or this file.
#
#   webcheck         owner / migration role: owns the database and schema public; NOT a superuser
#   webcheck_app     the web app (grants: python -m webcheck grant-app-role, run by the migrate service)
#   webcheck_worker  the scan workers (grants: python -m webcheck grant-worker-role, run by the migrate service)
#
# Roles are created in SQL, not by the image's POSTGRES_USER, so none of them gets superuser, CREATEDB or
# CREATEROLE (WebCheck refuses to start with such an app or worker role; docs/OPERATIONS.md §1).
set -eu

read_secret() {
    # one line, no trailing newline; refuse empty files
    value=$(cat "$1")
    [ -n "$value" ] || { echo "initdb: $1 is empty" >&2; exit 1; }
    printf '%s' "$value"
}

OWNER_PW=$(read_secret /run/secrets/db_owner_password)
APP_PW=$(read_secret /run/secrets/db_app_password)
WORKER_PW=$(read_secret /run/secrets/db_worker_password)

# psql variables (:'name') quote the passwords as SQL literals: no shell or SQL injection from secret contents
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
     -v owner_pw="$OWNER_PW" -v app_pw="$APP_PW" -v worker_pw="$WORKER_PW" <<'SQL'
CREATE ROLE webcheck LOGIN PASSWORD :'owner_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE ROLE webcheck_app LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE webcheck_worker LOGIN PASSWORD :'worker_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE DATABASE webcheck OWNER webcheck ENCODING 'UTF8' TEMPLATE template0;
\connect webcheck
ALTER SCHEMA public OWNER TO webcheck;
REVOKE ALL ON DATABASE webcheck FROM PUBLIC;
GRANT CONNECT ON DATABASE webcheck TO webcheck_app, webcheck_worker;
SQL
echo "initdb: WebCheck roles and database created; run the migrate service next."
