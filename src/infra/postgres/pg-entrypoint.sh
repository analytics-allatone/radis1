#!/bin/sh
# Wraps the stock Postgres entrypoint (docker compose service "sentinelpg").
#
# POSTGRES_PASSWORD is only applied when the data volume is first created, so
# changing DB_PASSWORD in .env later leaves the API locked out
# ("password authentication failed"). After the server is up, this re-applies
# the password from .env over the in-container socket (trusted locally), making
# .env the single source of truth. A failure here never stops the database.
set -u
MARK=/tmp/.sentinel-pw-synced      # healthcheck waits for this
rm -f "$MARK"

docker-entrypoint.sh "$@" &
PID=$!
trap 'kill -TERM "$PID" 2>/dev/null' TERM INT

# the init-time temporary server listens on the socket only; wait for TCP so we
# talk to the real server
i=0
until pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; do
  i=$((i + 1))
  if [ $i -gt 120 ] || ! kill -0 "$PID" 2>/dev/null; then break; fi
  sleep 1
done

if pg_isready -h 127.0.0.1 -p 5432 -q 2>/dev/null; then
  # The volume may have been created with a different DB_USER (POSTGRES_USER only
  # applies to a brand-new volume). Connect as whichever superuser exists in it.
  SU=""
  for cand in "$POSTGRES_USER" "${PG_SUPERUSER:-}" sentinel postgres; do
    [ -n "$cand" ] || continue
    if [ "$(psql -h /var/run/postgresql -U "$cand" -d postgres -tAc 'select rolsuper from pg_roles where rolname = current_user' 2>/dev/null)" = "t" ]; then
      SU="$cand"; break
    fi
  done
  DB="${POSTGRES_DB:-$POSTGRES_USER}"
  if [ -z "$SU" ]; then
    echo "[sentinelpg] WARNING: no superuser found in this volume to sync DB_USER/DB_PASSWORD"
  elif psql -h /var/run/postgresql -U "$SU" -d postgres -v ON_ERROR_STOP=1 -q \
         -v usr="$POSTGRES_USER" -v pw="$POSTGRES_PASSWORD" -v db="$DB" -v su="$SU" >/tmp/pw-sync.out 2>/tmp/pw-sync.err <<'SQL'
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'usr') AS is_new \gset
SELECT format('CREATE ROLE %I LOGIN', :'usr') WHERE :'is_new' = 't' \gexec
ALTER ROLE :"usr" WITH LOGIN PASSWORD :'pw';
-- a role created on an existing volume inherits the original owner's objects
SELECT format('GRANT %I TO %I', :'su', :'usr') WHERE :'is_new' = 't' AND :'su' <> :'usr' \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'usr')
 WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db') \gexec
SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO %I', :'db', :'usr') \gexec
\echo is_new=:is_new
SQL
  then
    echo 'GRANT ALL ON SCHEMA public TO :"usr";' | \
      psql -h /var/run/postgresql -U "$SU" -d "$DB" -q -v usr="$POSTGRES_USER" >/dev/null 2>&1 || true
    if grep -q "is_new=t" /tmp/pw-sync.out; then
      echo "[sentinelpg] created role '$POSTGRES_USER' (volume was made for '$SU') and set its password from .env"
    else
      echo "[sentinelpg] password for role '$POSTGRES_USER' synced from .env"
    fi
  else
    echo "[sentinelpg] WARNING: could not sync DB_USER/DB_PASSWORD from .env: $(cat /tmp/pw-sync.err)"
  fi
fi

touch "$MARK"

# PID 1 must outlive postgres: a trapped SIGTERM interrupts `wait`, so keep
# waiting until the server has finished its shutdown checkpoint.
while kill -0 "$PID" 2>/dev/null; do
  wait "$PID"
done
