#!/usr/bin/env bash

set -euo pipefail

psql \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    --set ON_ERROR_STOP=1 <<'SQL'

\getenv database_name POSTGRES_DB
\getenv migrator_password SMARTCARD_MIGRATOR_PASSWORD
\getenv api_password SMARTCARD_API_PASSWORD
\getenv worker_password SMARTCARD_WORKER_PASSWORD

CREATE ROLE smartcard_migrator
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'migrator_password';

CREATE ROLE smartcard_api
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'api_password';

CREATE ROLE smartcard_worker
    LOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD :'worker_password';

REVOKE ALL
    ON DATABASE :"database_name"
    FROM PUBLIC;

GRANT CONNECT, CREATE
    ON DATABASE :"database_name"
    TO smartcard_migrator;

GRANT CONNECT
    ON DATABASE :"database_name"
    TO smartcard_api, smartcard_worker;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT USAGE, CREATE
    ON SCHEMA public
    TO smartcard_migrator;

ALTER ROLE smartcard_migrator
    SET timezone TO 'UTC';

ALTER ROLE smartcard_api
    SET timezone TO 'UTC';

ALTER ROLE smartcard_worker
    SET timezone TO 'UTC';

ALTER ROLE smartcard_api
    SET statement_timeout TO '10s';

ALTER ROLE smartcard_worker
    SET statement_timeout TO '10s';

ALTER ROLE smartcard_api
    SET idle_in_transaction_session_timeout TO '15s';

ALTER ROLE smartcard_worker
    SET idle_in_transaction_session_timeout TO '15s';

SQL