#!/bin/sh
set -eu

: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${MIGRATOR_DB_USER:?MIGRATOR_DB_USER is required}"
: "${MIGRATOR_DB_PASSWORD:?MIGRATOR_DB_PASSWORD is required}"
: "${API_DB_USER:?API_DB_USER is required}"
: "${API_DB_PASSWORD:?API_DB_PASSWORD is required}"
: "${WORKER_DB_USER:?WORKER_DB_USER is required}"
: "${WORKER_DB_PASSWORD:?WORKER_DB_PASSWORD is required}"
: "${DISPATCHER_DB_USER:?DISPATCHER_DB_USER is required}"
: "${DISPATCHER_DB_PASSWORD:?DISPATCHER_DB_PASSWORD is required}"
: "${RECONCILER_DB_USER:?RECONCILER_DB_USER is required}"
: "${RECONCILER_DB_PASSWORD:?RECONCILER_DB_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER}" --dbname "${POSTGRES_DB}" \
  -v migrator_user="${MIGRATOR_DB_USER}" -v migrator_pass="${MIGRATOR_DB_PASSWORD}" \
  -v api_user="${API_DB_USER}" -v api_pass="${API_DB_PASSWORD}" \
  -v worker_user="${WORKER_DB_USER}" -v worker_pass="${WORKER_DB_PASSWORD}" \
  -v dispatcher_user="${DISPATCHER_DB_USER}" -v dispatcher_pass="${DISPATCHER_DB_PASSWORD}" \
  -v reconciler_user="${RECONCILER_DB_USER}" -v reconciler_pass="${RECONCILER_DB_PASSWORD}" <<'EOSQL'
CREATE ROLE :"migrator_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'migrator_pass';
CREATE ROLE :"api_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'api_pass';
CREATE ROLE :"worker_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'worker_pass';
CREATE ROLE :"dispatcher_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'dispatcher_pass';
CREATE ROLE :"reconciler_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'reconciler_pass';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO :"migrator_user";
GRANT USAGE ON SCHEMA public TO :"api_user", :"worker_user", :"dispatcher_user", :"reconciler_user";
EOSQL
